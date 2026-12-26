use std::io::{Read, Write};
use std::net::{Ipv4Addr, Ipv6Addr, Shutdown, SocketAddr, TcpStream};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use crate::model::{ExcludedPortRange, PortEntry, WinNatDiagnostic};
use crate::runner::{slugify_service_id, ManagedServiceConfig, ServiceRunner};
use crate::trust::TrustStore;
use crate::winnat::diagnose_port;
use crate::workspace::{ReadyCheck, WorkspaceService, WorkspaceSpec};

const READY_CHECK_TIMEOUT: Duration = Duration::from_secs(20);
const READY_POLL_INTERVAL: Duration = Duration::from_millis(250);

#[derive(Clone, Debug)]
pub enum WorkspaceConflict {
    PortOccupied {
        service_id: String,
        port: u16,
        occupant: Box<PortEntry>,
    },
    WinNatBlocked {
        service_id: String,
        port: u16,
        diagnostic: WinNatDiagnostic,
    },
}

impl WorkspaceConflict {
    pub fn service_id(&self) -> &str {
        match self {
            WorkspaceConflict::PortOccupied { service_id, .. }
            | WorkspaceConflict::WinNatBlocked { service_id, .. } => service_id.as_str(),
        }
    }

    pub fn port(&self) -> u16 {
        match self {
            WorkspaceConflict::PortOccupied { port, .. }
            | WorkspaceConflict::WinNatBlocked { port, .. } => *port,
        }
    }

    pub fn summary(&self) -> String {
        match self {
            WorkspaceConflict::PortOccupied { occupant, .. } => {
                format!(
                    "Occupied by {} (PID {})",
                    occupant.process_name, occupant.process.pid
                )
            }
            WorkspaceConflict::WinNatBlocked { diagnostic, .. } => {
                format!(
                    "Blocked by WinNAT range {} to {}",
                    diagnostic.blocking_range.start_port, diagnostic.blocking_range.end_port
                )
            }
        }
    }
}

pub fn workspace_service_runner_id(workspace_name: &str, service_id: &str) -> String {
    format!(
        "ws-{}-{}",
        slugify_service_id(workspace_name, None),
        slugify_service_id(service_id, None)
    )
}

/// Checks whether any service port declared in `portling.toml` is already occupied
/// by a running listener or blocked by Windows WinNAT excluded port ranges.
pub fn detect_workspace_conflicts(
    spec: &WorkspaceSpec,
    live_entries: &[PortEntry],
    excluded_ranges: &[ExcludedPortRange],
) -> Vec<WorkspaceConflict> {
    let occupied_ports: Vec<u16> = live_entries.iter().map(|e| e.port).collect();
    let mut conflicts = Vec::new();

    for svc in &spec.services {
        let Some(port) = svc.port else {
            continue;
        };
        if let Some(occupant) = live_entries.iter().find(|e| e.port == port) {
            conflicts.push(WorkspaceConflict::PortOccupied {
                service_id: svc.id.clone(),
                port,
                occupant: Box::new(occupant.clone()),
            });
        } else if let Some(diag) = diagnose_port(port, excluded_ranges, &occupied_ports) {
            conflicts.push(WorkspaceConflict::WinNatBlocked {
                service_id: svc.id.clone(),
                port,
                diagnostic: diag,
            });
        }
    }

    conflicts
}

/// Starts all services in a trusted `portling.toml` workspace in topological
/// `depends_on` order, waiting for each service's `ready_check` before launching
/// downstream dependents. Refuses execution unconditionally if SHA-256 trust fails.
pub fn start_workspace_stack<F>(
    spec: &WorkspaceSpec,
    runner: &Arc<ServiceRunner>,
    mut on_progress: F,
) -> Result<usize, String>
where
    F: FnMut(String),
{
    let trust = TrustStore::load_default().check(&spec.file_path, &spec.raw_content);
    if !trust.is_trusted() {
        return Err(
            "Workspace is not trusted or has changed on disk. Explicit approval is required."
                .to_string(),
        );
    }

    let ordered = spec.topological_order()?;
    let mut started = 0usize;

    for svc in ordered {
        let runner_id = workspace_service_runner_id(&spec.name, &svc.id);
        runner.add_or_update(ManagedServiceConfig {
            id: runner_id.clone(),
            name: format!("{} / {}", spec.name, svc.name),
            command: svc.cmd.clone(),
            cwd: svc.cwd.clone(),
            port: svc.port,
        });

        on_progress(format!("Starting {}...", svc.name));
        match runner.start(&runner_id) {
            Ok(_) => started += 1,
            Err(err) if err.contains("already running") => started += 1,
            Err(err) => return Err(format!("Failed to start '{}': {}", svc.name, err)),
        }

        if svc.ready_check != ReadyCheck::None {
            on_progress(format!("Waiting for {} ready check...", svc.name));
            wait_for_ready_check(svc)?;
        } else {
            thread::sleep(Duration::from_millis(250));
        }
    }

    on_progress(format!(
        "Workspace '{}' running ({} services)",
        spec.name, started
    ));
    Ok(started)
}

/// Stops all services in a workspace in reverse topological order via Job Objects.
pub fn stop_workspace_stack(
    spec: &WorkspaceSpec,
    runner: &Arc<ServiceRunner>,
) -> Result<(), String> {
    let ordered = spec.topological_order()?;
    for svc in ordered.into_iter().rev() {
        let runner_id = workspace_service_runner_id(&spec.name, &svc.id);
        let _ = runner.stop(&runner_id);
    }
    Ok(())
}

fn wait_for_ready_check(svc: &WorkspaceService) -> Result<(), String> {
    let deadline = Instant::now() + READY_CHECK_TIMEOUT;
    loop {
        let ready = match &svc.ready_check {
            ReadyCheck::None => true,
            ReadyCheck::Tcp => svc.port.is_some_and(probe_tcp_loopback),
            ReadyCheck::Http { port, path } => probe_http_loopback(*port, path),
        };
        if ready {
            return Ok(());
        }
        if Instant::now() >= deadline {
            return Err(format!(
                "Timed out waiting for '{}' ready_check after {}s",
                svc.name,
                READY_CHECK_TIMEOUT.as_secs()
            ));
        }
        thread::sleep(READY_POLL_INTERVAL);
    }
}

fn probe_tcp_loopback(port: u16) -> bool {
    let timeout = Duration::from_millis(200);
    let v4 = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
    let v6 = SocketAddr::from((Ipv6Addr::LOCALHOST, port));
    TcpStream::connect_timeout(&v4, timeout).is_ok()
        || TcpStream::connect_timeout(&v6, timeout).is_ok()
}

fn probe_http_loopback(port: u16, path: &str) -> bool {
    // Use HEAD first so servers do not stream a body that triggers TCP RST
    // (WinError 10054) when closed early; fall back to GET if 405.
    match probe_http_method(port, path, "HEAD") {
        Some(code) if (200..400).contains(&code) => true,
        Some(405) => {
            probe_http_method(port, path, "GET").is_some_and(|code| (200..400).contains(&code))
        }
        _ => false,
    }
}

fn probe_http_method(port: u16, path: &str, method: &str) -> Option<u16> {
    let timeout = Duration::from_millis(250);
    let v4 = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
    let v6 = SocketAddr::from((Ipv6Addr::LOCALHOST, port));
    let mut stream = TcpStream::connect_timeout(&v4, timeout)
        .or_else(|_| TcpStream::connect_timeout(&v6, timeout))
        .ok()?;
    let _ = stream.set_read_timeout(Some(timeout));
    let _ = stream.set_write_timeout(Some(timeout));
    let req = format!(
        "{} {} HTTP/1.1\r\nHost: localhost:{}\r\nConnection: close\r\n\r\n",
        method, path, port
    );
    stream.write_all(req.as_bytes()).ok()?;
    let mut buf = [0u8; 512];
    let n = stream.read(&mut buf).ok()?;
    if n < 12 {
        return None;
    }
    let head = String::from_utf8_lossy(&buf[..n]);
    let code = head
        .split_whitespace()
        .nth(1)
        .and_then(|c| c.parse::<u16>().ok());
    // Drain remaining bytes briefly (bounded) and shutdown cleanly to avoid TCP RST.
    let mut drain = [0u8; 1024];
    for _ in 0..8 {
        match stream.read(&mut drain) {
            Ok(0) | Err(_) => break,
            Ok(_) => {}
        }
    }
    let _ = stream.shutdown(Shutdown::Both);
    code
}
