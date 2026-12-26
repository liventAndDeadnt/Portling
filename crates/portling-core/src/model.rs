use std::net::IpAddr;
use std::path::PathBuf;
use std::time::Instant;

#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub struct ProcessKey {
    pub pid: u32,
    pub creation_time_100ns: u64,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum ProcessCategory {
    Dev,
    BridgeWsl,
    BridgeDocker,
    System,
    ElevatedUnknown,
}

impl ProcessCategory {
    pub fn badge_label(self) -> Option<&'static str> {
        match self {
            ProcessCategory::Dev => None,
            ProcessCategory::BridgeWsl => Some("WSL2 Bridge"),
            ProcessCategory::BridgeDocker => Some("Docker Proxy"),
            ProcessCategory::System => Some("System"),
            ProcessCategory::ElevatedUnknown => Some("Elevated"),
        }
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum PortProtocol {
    HttpLike,
    Database(&'static str),
    TcpOther,
}

impl PortProtocol {
    pub fn badge_label(self) -> Option<&'static str> {
        match self {
            PortProtocol::Database(name) => Some(name),
            PortProtocol::HttpLike | PortProtocol::TcpOther => None,
        }
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum KillPolicy {
    Allowed,
    RequiresElevation,
    BridgeProtected { reason: &'static str },
    SystemProtected,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WslProcessInfo {
    pub linux_pid: u32,
    pub process_name: String,
    pub cwd: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HttpPeekResult {
    pub status_code: u16,
    pub reason: String,
    pub title: Option<String>,
}

impl HttpPeekResult {
    pub fn summary(&self) -> String {
        let base = if self.reason.is_empty() {
            format!("{}", self.status_code)
        } else {
            format!("{} {}", self.status_code, self.reason)
        };
        if let Some(ref title) = self.title {
            format!("{} (\"{}\")", base, title)
        } else {
            base
        }
    }
}

#[derive(Clone, Debug)]
pub struct StoppedProcessRecord {
    pub port: u16,
    pub process_name: String,
    pub project_label: Option<String>,
    pub framework: Option<String>,
    pub cwd: Option<PathBuf>,
    pub command_line: String,
}

#[derive(Clone, Debug)]
pub struct PortEntry {
    pub port: u16,
    pub bind_addr: IpAddr,
    pub bind_addrs: Vec<IpAddr>,
    pub process: ProcessKey,
    pub process_name: String,
    pub exe_path: Option<PathBuf>,
    pub cwd: Option<PathBuf>,
    pub command_line: Option<String>,
    pub project_label: Option<String>,
    pub framework: Option<String>,
    pub parent_label: Option<String>,
    pub is_orphan: bool,
    pub memory_mb: Option<f32>,
    pub cpu_percent: Option<f32>,
    pub uptime_secs: Option<u64>,
    pub wsl_info: Option<WslProcessInfo>,
    pub is_known_dev_runtime: bool,
    pub category: ProcessCategory,
    pub protocol: PortProtocol,
    pub kill_policy: KillPolicy,
}

impl PortEntry {
    pub fn can_open_in_browser(&self) -> bool {
        matches!(self.protocol, PortProtocol::HttpLike)
    }

    pub fn copy_target(&self) -> String {
        if self.can_open_in_browser() {
            format!("http://localhost:{}", self.port)
        } else {
            format!("localhost:{}", self.port)
        }
    }

    pub fn bind_label(&self) -> String {
        if self.bind_addrs.len() <= 1 {
            return format_ip(self.bind_addr);
        }

        let has_v4_loop = self
            .bind_addrs
            .iter()
            .any(|a| matches!(a, IpAddr::V4(v4) if v4.is_loopback()));
        let has_v6_loop = self
            .bind_addrs
            .iter()
            .any(|a| matches!(a, IpAddr::V6(v6) if v6.is_loopback()));
        if has_v4_loop && has_v6_loop && self.bind_addrs.len() == 2 {
            return "127.0.0.1 + ::1".to_string();
        }

        let has_v4_any = self
            .bind_addrs
            .iter()
            .any(|a| matches!(a, IpAddr::V4(v4) if v4.is_unspecified()));
        let has_v6_any = self
            .bind_addrs
            .iter()
            .any(|a| matches!(a, IpAddr::V6(v6) if v6.is_unspecified()));
        if has_v4_any && has_v6_any && self.bind_addrs.len() == 2 {
            return "0.0.0.0 + ::".to_string();
        }

        let first = format_ip(self.bind_addrs[0]);
        let second = format_ip(self.bind_addrs[1]);
        if self.bind_addrs.len() == 2 {
            format!("{} + {}", first, second)
        } else {
            format!("{} +{} more", first, self.bind_addrs.len() - 1)
        }
    }

    pub fn folder_path(&self) -> Option<PathBuf> {
        if let Some(cwd) = &self.cwd {
            return Some(cwd.clone());
        }
        self.exe_path
            .as_ref()
            .and_then(|p| p.parent().map(|d| d.to_path_buf()))
    }

    pub fn matches_query(&self, raw_query: &str) -> bool {
        let q = raw_query.trim();
        if q.is_empty() {
            return true;
        }
        let q_lower = q.to_ascii_lowercase();
        let port_str = self.port.to_string();
        let stripped = q_lower.strip_prefix(':').unwrap_or(&q_lower);

        if port_str.contains(stripped) {
            return true;
        }
        if self.process_name.to_ascii_lowercase().contains(&q_lower) {
            return true;
        }
        if let Some(ref project) = self.project_label {
            if project.to_ascii_lowercase().contains(&q_lower) {
                return true;
            }
        }
        if let Some(ref fw) = self.framework {
            if fw.to_ascii_lowercase().contains(&q_lower) {
                return true;
            }
        }
        if let Some(ref parent) = self.parent_label {
            if parent.to_ascii_lowercase().contains(&q_lower) {
                return true;
            }
        }
        if let Some(ref cwd) = self.cwd {
            if cwd
                .to_string_lossy()
                .to_ascii_lowercase()
                .contains(&q_lower)
            {
                return true;
            }
        }
        if let Some(ref path) = self.exe_path {
            if path
                .to_string_lossy()
                .to_ascii_lowercase()
                .contains(&q_lower)
            {
                return true;
            }
        }
        if let Some(ref wsl) = self.wsl_info {
            if wsl.process_name.to_ascii_lowercase().contains(&q_lower)
                || wsl
                    .cwd
                    .as_deref()
                    .is_some_and(|c| c.to_ascii_lowercase().contains(&q_lower))
            {
                return true;
            }
        }
        if let Some(proto) = self.protocol.badge_label() {
            if proto.to_ascii_lowercase().contains(&q_lower) {
                return true;
            }
        }
        if let Some(cat) = self.category.badge_label() {
            if cat.to_ascii_lowercase().contains(&q_lower) {
                return true;
            }
        }
        if self.is_orphan && "orphaned".contains(&q_lower) {
            return true;
        }
        if self.bind_label().to_ascii_lowercase().contains(&q_lower) {
            return true;
        }
        if self.process.pid.to_string().contains(&q_lower) {
            return true;
        }
        false
    }
}

fn format_ip(ip: IpAddr) -> String {
    match ip {
        IpAddr::V4(v4) => v4.to_string(),
        IpAddr::V6(v6) => format!("[{}]", v6),
    }
}

pub fn format_uptime(secs: u64) -> String {
    if secs < 60 {
        format!("{}s", secs)
    } else if secs < 3600 {
        format!("{}m", secs / 60)
    } else if secs < 86400 {
        let h = secs / 3600;
        let m = (secs % 3600) / 60;
        if m > 0 {
            format!("{}h {}m", h, m)
        } else {
            format!("{}h", h)
        }
    } else {
        let d = secs / 86400;
        let h = (secs % 86400) / 3600;
        format!("{}d {}h", d, h)
    }
}

#[derive(Clone, Debug)]
pub struct ScanSnapshot {
    pub entries: Vec<PortEntry>,
    pub scanned_at: Instant,
    pub scan_duration_ms: u64,
    pub is_elevated: bool,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct ExcludedPortRange {
    pub start_port: u16,
    pub end_port: u16,
}

impl ExcludedPortRange {
    pub fn contains(self, port: u16) -> bool {
        port >= self.start_port && port <= self.end_port
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WinNatDiagnostic {
    pub queried_port: u16,
    pub blocking_range: ExcludedPortRange,
    pub suggested_free_port: Option<u16>,
    pub reset_command: &'static str,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum KillOutcome {
    Terminated { terminated_pids: usize },
    PidReused,
    BlockedByPolicy(KillPolicy),
    AccessDenied,
    NotFound,
    Failed(String),
}
