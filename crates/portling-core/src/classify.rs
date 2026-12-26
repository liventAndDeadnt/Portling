use std::net::{IpAddr, Ipv4Addr};
use std::path::Path;

use crate::model::{KillPolicy, PortEntry, PortProtocol, ProcessCategory, ProcessKey};
use crate::process::ProcessDetails;

const CRITICAL_SYSTEM_NAMES: &[&str] = &[
    "system",
    "system idle process",
    "registry",
    "memory compression",
    "smss.exe",
    "csrss.exe",
    "wininit.exe",
    "services.exe",
    "lsass.exe",
    "lsaiso.exe",
    "svchost.exe",
    "winlogon.exe",
    "dwm.exe",
    "fontdrvhost.exe",
    "spoolsv.exe",
    "searchindexer.exe",
    "msdtc.exe",
    "dashost.exe",
    "dllhost.exe",
    "wudfhost.exe",
    "taskhostw.exe",
    "sihost.exe",
    "ctfmon.exe",
    "conhost.exe",
];

const WSL_BRIDGE_NAMES: &[&str] = &["wslrelay.exe", "wslhost.exe", "wslservice.exe"];

const DOCKER_BRIDGE_NAMES: &[&str] = &[
    "com.docker.backend.exe",
    "docker-proxy.exe",
    "vpnkit.exe",
    "vmmem",
    "vmmemwsl",
];

const KNOWN_DEV_RUNTIMES: &[&str] = &[
    "node.exe",
    "deno.exe",
    "bun.exe",
    "python.exe",
    "pythonw.exe",
    "python3.exe",
    "py.exe",
    "uvicorn.exe",
    "gunicorn.exe",
    "cargo.exe",
    "rustc.exe",
    "go.exe",
    "java.exe",
    "javaw.exe",
    "dotnet.exe",
    "ruby.exe",
    "php.exe",
    "php-cgi.exe",
    "vite.exe",
    "esbuild.exe",
    "next.exe",
    "tsx.exe",
    "ts-node.exe",
    "nodemon.exe",
    "caddy.exe",
    "nginx.exe",
    "httpd.exe",
    "postgres.exe",
    "mysqld.exe",
    "mariadbd.exe",
    "redis-server.exe",
    "mongod.exe",
    "sqlservr.exe",
    "erl.exe",
    "beam.smp.exe",
    "air.exe",
    "hugo.exe",
    "zola.exe",
    "trunk.exe",
    "wrangler.exe",
    "workerd.exe",
    "cloudflared.exe",
    "ngrok.exe",
    "ollama.exe",
    "llama-server.exe",
    "code.exe",
    "cursor.exe",
];

pub fn is_critical_system_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    CRITICAL_SYSTEM_NAMES.contains(&lower.as_str())
}

pub fn is_wsl_bridge_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    WSL_BRIDGE_NAMES.contains(&lower.as_str())
}

pub fn is_docker_bridge_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    DOCKER_BRIDGE_NAMES.contains(&lower.as_str())
}

pub fn is_known_dev_runtime(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    KNOWN_DEV_RUNTIMES.contains(&lower.as_str())
}

fn is_known_database_process(name: &str) -> Option<&'static str> {
    match name.to_ascii_lowercase().as_str() {
        "postgres.exe" => Some("PostgreSQL"),
        "mysqld.exe" | "mariadbd.exe" => Some("MySQL"),
        "redis-server.exe" => Some("Redis"),
        "mongod.exe" => Some("MongoDB"),
        "sqlservr.exe" => Some("SQL Server"),
        _ => None,
    }
}

fn is_windows_system_path(path: &Path) -> bool {
    let lower = path.to_string_lossy().to_ascii_lowercase();
    lower.contains("\\windows\\system32\\")
        || lower.contains("\\windows\\syswow64\\")
        || lower.starts_with("c:\\windows\\")
}

pub fn is_project_build_path(path: &Path) -> bool {
    let lower = path
        .to_string_lossy()
        .to_ascii_lowercase()
        .replace('/', "\\");
    lower.contains("\\target\\debug\\")
        || lower.contains("\\target\\release\\")
        || lower.contains("\\bin\\debug\\")
        || lower.contains("\\bin\\release\\")
        || lower.contains("\\out\\build\\")
        || lower.contains("\\cmake-build-")
        || lower.contains("\\node_modules\\.bin\\")
}

pub fn is_common_dev_port(port: u16) -> bool {
    matches!(
        port,
        1313
            | 1420
            | 1433
            | 2181
            | 3000..=3010
            | 3306
            | 3333
            | 4000
            | 4173
            | 4200
            | 4321
            | 4567
            | 5000..=5005
            | 5173..=5179
            | 5432
            | 5500
            | 5672
            | 6006
            | 6379
            | 7000
            | 8000..=8010
            | 8080..=8090
            | 8443
            | 8888
            | 9000..=9005
            | 9092
            | 9200
            | 9229
            | 11434
            | 15672
            | 24678
            | 27017
    )
}

pub fn classify_protocol(port: u16, process_name: &str, category: ProcessCategory) -> PortProtocol {
    if let Some(db) = is_known_database_process(process_name) {
        return PortProtocol::Database(db);
    }

    match port {
        5432 => PortProtocol::Database("PostgreSQL"),
        3306 | 33060 => PortProtocol::Database("MySQL"),
        6379 | 6380 => PortProtocol::Database("Redis"),
        27017 | 27018 => PortProtocol::Database("MongoDB"),
        5672 => PortProtocol::Database("RabbitMQ"),
        1433 | 1434 => PortProtocol::Database("SQL Server"),
        9092 | 9093 => PortProtocol::Database("Kafka"),
        2181 => PortProtocol::Database("ZooKeeper"),
        22 | 23 | 25 | 53 | 135 | 139 | 445 | 465 | 587 | 3389 | 5040 | 5900 | 7680 => {
            PortProtocol::TcpOther
        }
        _ => match category {
            ProcessCategory::System => {
                if matches!(port, 80 | 443 | 8080 | 8443) {
                    PortProtocol::HttpLike
                } else {
                    PortProtocol::TcpOther
                }
            }
            _ => PortProtocol::HttpLike,
        },
    }
}

pub fn classify_entry(
    port: u16,
    bind_addrs: Vec<IpAddr>,
    details: &ProcessDetails,
    current_is_elevated: bool,
) -> PortEntry {
    let bind_addr = bind_addrs
        .first()
        .copied()
        .unwrap_or(IpAddr::V4(Ipv4Addr::LOCALHOST));
    let name = &details.process_name;
    let known_dev = is_known_dev_runtime(name);
    let known_db = is_known_database_process(name).is_some();

    let (category, kill_policy) =
        if details.pid == 0 || details.pid == 4 || is_critical_system_name(name) {
            (ProcessCategory::System, KillPolicy::SystemProtected)
        } else if is_wsl_bridge_name(name) {
            (
                ProcessCategory::BridgeWsl,
                KillPolicy::BridgeProtected {
                    reason: "Protected WSL2 bridge (killing tears down all WSL forwards)",
                },
            )
        } else if is_docker_bridge_name(name) {
            (
                ProcessCategory::BridgeDocker,
                KillPolicy::BridgeProtected {
                    reason: "Protected Docker proxy (killing disrupts all containers)",
                },
            )
        } else if known_db {
            let policy = if !current_is_elevated
                && (details.access_denied
                    || details.is_system_account
                    || details.is_elevated_target == Some(true))
            {
                KillPolicy::RequiresElevation
            } else {
                KillPolicy::Allowed
            };
            (ProcessCategory::Dev, policy)
        } else if details.is_system_account
            || details
                .exe_path
                .as_deref()
                .is_some_and(is_windows_system_path)
        {
            (ProcessCategory::System, KillPolicy::SystemProtected)
        } else if details.access_denied {
            if port >= 49152 && !known_dev {
                (ProcessCategory::System, KillPolicy::RequiresElevation)
            } else {
                (
                    ProcessCategory::ElevatedUnknown,
                    KillPolicy::RequiresElevation,
                )
            }
        } else {
            let policy = if !current_is_elevated && details.is_elevated_target == Some(true) {
                KillPolicy::RequiresElevation
            } else {
                KillPolicy::Allowed
            };
            (ProcessCategory::Dev, policy)
        };

    let protocol = classify_protocol(port, name, category);

    PortEntry {
        port,
        bind_addr,
        bind_addrs,
        process: ProcessKey {
            pid: details.pid,
            creation_time_100ns: details.creation_time_100ns,
        },
        process_name: details.process_name.clone(),
        exe_path: details.exe_path.clone(),
        cwd: details.cwd.clone(),
        command_line: details.command_line.clone(),
        project_label: None,
        framework: None,
        parent_label: None,
        is_orphan: false,
        memory_mb: details.memory_mb,
        cpu_percent: None,
        uptime_secs: details.uptime_secs,
        wsl_info: None,
        is_known_dev_runtime: known_dev,
        category,
        protocol,
        kill_policy,
    }
}

/// Allowlist-based Dev Mode filter across all port ranges (1-65535).
/// System/critical processes are never shown in Dev Mode.
/// Non-system processes (including ElevatedUnknown) appear only when:
/// 1. The process is a known dev runtime/server/database, OR
/// 2. Its executable resides inside a project build output directory, OR
/// 3. It listens on a common local development port.
pub fn is_dev_mode_visible(entry: &PortEntry) -> bool {
    match entry.category {
        ProcessCategory::System => false,
        ProcessCategory::BridgeWsl | ProcessCategory::BridgeDocker => true,
        ProcessCategory::Dev | ProcessCategory::ElevatedUnknown => {
            entry.is_known_dev_runtime
                || entry.exe_path.as_deref().is_some_and(is_project_build_path)
                || is_common_dev_port(entry.port)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn mock_details(
        pid: u32,
        name: &str,
        path: Option<&str>,
        sys_account: bool,
        denied: bool,
    ) -> ProcessDetails {
        ProcessDetails {
            pid,
            creation_time_100ns: 12345,
            process_name: name.to_string(),
            exe_path: path.map(PathBuf::from),
            cwd: None,
            command_line: None,
            memory_mb: Some(24.0),
            cpu_time_100ns: None,
            uptime_secs: Some(60),
            is_system_account: sys_account,
            is_elevated_target: Some(false),
            access_denied: denied,
        }
    }

    #[test]
    fn svchost_ephemeral_port_never_leaks_into_dev_mode() {
        let d = mock_details(
            900,
            "svchost.exe",
            Some(r"C:\Windows\System32\svchost.exe"),
            true,
            false,
        );
        let entry = classify_entry(49668, vec![IpAddr::V4(Ipv4Addr::UNSPECIFIED)], &d, false);
        assert_eq!(entry.category, ProcessCategory::System);
        assert_eq!(entry.kill_policy, KillPolicy::SystemProtected);
        assert!(!is_dev_mode_visible(&entry));
    }

    #[test]
    fn node_dev_server_visible_and_http() {
        let d = mock_details(
            14820,
            "node.exe",
            Some(r"C:\Program Files\nodejs\node.exe"),
            false,
            false,
        );
        let entry = classify_entry(3000, vec![IpAddr::V4(Ipv4Addr::LOCALHOST)], &d, false);
        assert_eq!(entry.category, ProcessCategory::Dev);
        assert_eq!(entry.protocol, PortProtocol::HttpLike);
        assert_eq!(entry.kill_policy, KillPolicy::Allowed);
        assert!(is_dev_mode_visible(&entry));
        assert!(entry.can_open_in_browser());
    }

    #[test]
    fn wsl_bridge_visible_and_protected() {
        let d = mock_details(
            11204,
            "wslrelay.exe",
            Some(r"C:\Program Files\WSL\wslrelay.exe"),
            false,
            false,
        );
        let entry = classify_entry(5173, vec![IpAddr::V4(Ipv4Addr::LOCALHOST)], &d, false);
        assert_eq!(entry.category, ProcessCategory::BridgeWsl);
        assert!(matches!(
            entry.kill_policy,
            KillPolicy::BridgeProtected { .. }
        ));
        assert!(is_dev_mode_visible(&entry));
    }

    #[test]
    fn postgres_service_visible_as_db_not_browser() {
        let d = mock_details(
            8912,
            "postgres.exe",
            Some(r"C:\Program Files\PostgreSQL\16\bin\postgres.exe"),
            true,
            false,
        );
        let entry = classify_entry(5432, vec![IpAddr::V4(Ipv4Addr::LOCALHOST)], &d, false);
        assert_eq!(entry.category, ProcessCategory::Dev);
        assert_eq!(entry.protocol, PortProtocol::Database("PostgreSQL"));
        assert_eq!(entry.kill_policy, KillPolicy::RequiresElevation);
        assert!(is_dev_mode_visible(&entry));
        assert!(!entry.can_open_in_browser());
        assert_eq!(entry.copy_target(), "localhost:5432");
    }

    #[test]
    fn unknown_user_app_on_ephemeral_port_hidden_in_dev_mode() {
        let d = mock_details(
            4200,
            "random-updater.exe",
            Some(r"C:\Users\Dev\AppData\Local\random-updater.exe"),
            false,
            false,
        );
        let entry = classify_entry(55120, vec![IpAddr::V4(Ipv4Addr::LOCALHOST)], &d, false);
        assert!(!is_dev_mode_visible(&entry));
    }

    #[test]
    fn node_on_ephemeral_port_still_visible() {
        let d = mock_details(
            4201,
            "node.exe",
            Some(r"C:\Program Files\nodejs\node.exe"),
            false,
            false,
        );
        let entry = classify_entry(51730, vec![IpAddr::V4(Ipv4Addr::LOCALHOST)], &d, false);
        assert!(is_dev_mode_visible(&entry));
    }

    #[test]
    fn asus_software_manager_elevated_is_hidden_in_dev_mode() {
        let d = mock_details(4788, "AsusSoftwareManager.exe", None, false, true);
        let entry = classify_entry(24830, vec![IpAddr::V4(Ipv4Addr::LOCALHOST)], &d, false);
        assert_eq!(entry.category, ProcessCategory::ElevatedUnknown);
        assert!(!is_dev_mode_visible(&entry));
    }

    #[test]
    fn onedrive_sync_service_is_hidden_in_dev_mode() {
        let d = mock_details(
            16712,
            "OneDrive.Sync.Service.exe",
            Some(r"C:\Users\ASUS\AppData\Local\Microsoft\OneDrive\OneDrive.Sync.Service.exe"),
            false,
            false,
        );
        let entry = classify_entry(42050, vec![IpAddr::V4(Ipv4Addr::LOCALHOST)], &d, false);
        assert!(!is_dev_mode_visible(&entry));
    }

    #[test]
    fn node_on_vite_port_5173_is_visible_in_dev_mode() {
        let d = mock_details(
            9100,
            "node.exe",
            Some(r"C:\Program Files\nodejs\node.exe"),
            false,
            false,
        );
        let entry = classify_entry(5173, vec![IpAddr::V4(Ipv4Addr::LOCALHOST)], &d, false);
        assert!(is_dev_mode_visible(&entry));
    }

    #[test]
    fn unknown_exe_in_target_debug_is_visible_in_dev_mode() {
        let d = mock_details(
            12345,
            "my-custom-server.exe",
            Some(r"D:\Projects\my-app\target\debug\my-custom-server.exe"),
            false,
            false,
        );
        let entry = classify_entry(39123, vec![IpAddr::V4(Ipv4Addr::LOCALHOST)], &d, false);
        assert!(is_dev_mode_visible(&entry));
    }

    #[test]
    fn elevated_unknown_on_common_dev_port_is_visible() {
        let d = mock_details(7777, "custom-daemon.exe", None, false, true);
        let entry = classify_entry(8080, vec![IpAddr::V4(Ipv4Addr::LOCALHOST)], &d, false);
        assert_eq!(entry.category, ProcessCategory::ElevatedUnknown);
        assert!(is_dev_mode_visible(&entry));
    }
}
