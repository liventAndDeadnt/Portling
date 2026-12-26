use std::os::windows::process::CommandExt;
use std::process::Command;

use windows_sys::Win32::System::Threading::CREATE_NO_WINDOW;

use crate::model::{PortEntry, ProcessCategory};

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BridgeStopOutcome {
    Stopped(String),
    NotFound(String),
    Unsupported(String),
    Failed(String),
}

/// Safely stops the specific service behind a WSL2 or Docker bridge port
/// without terminating the Windows host proxy (`wslrelay.exe` or `com.docker.backend.exe`).
pub fn stop_bridge_target(entry: &PortEntry) -> BridgeStopOutcome {
    match entry.category {
        ProcessCategory::BridgeWsl => {
            let Some(ref wsl) = entry.wsl_info else {
                return BridgeStopOutcome::NotFound(
                    "Linux PID not resolved for this WSL2 port. Refresh and try again.".to_string(),
                );
            };
            stop_wsl_linux_pid(wsl.linux_pid, &wsl.process_name)
        }
        ProcessCategory::BridgeDocker => stop_docker_port(entry.port),
        _ => BridgeStopOutcome::Unsupported("Not a WSL2 or Docker bridge entry".to_string()),
    }
}

pub fn stop_wsl_linux_pid(linux_pid: u32, proc_name: &str) -> BridgeStopOutcome {
    let pid_str = linux_pid.to_string();
    let output = Command::new("wsl.exe")
        .args(["--exec", "kill", "-TERM", &pid_str])
        .creation_flags(CREATE_NO_WINDOW)
        .output();

    match output {
        Ok(out) if out.status.success() => BridgeStopOutcome::Stopped(format!(
            "Sent SIGTERM to WSL2 {} (Linux PID {})",
            proc_name, linux_pid
        )),
        Ok(out) => {
            let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
            BridgeStopOutcome::Failed(if stderr.is_empty() {
                format!("Failed to stop WSL2 PID {}", linux_pid)
            } else {
                stderr
            })
        }
        Err(err) => BridgeStopOutcome::Failed(format!("Unable to run wsl.exe: {}", err)),
    }
}

pub fn find_docker_containers_for_port(port: u16) -> Result<Vec<(String, String)>, String> {
    let filter = format!("publish={}", port);
    let output = Command::new("docker")
        .args(["ps", "--filter", &filter, "--format", "{{.ID}}\t{{.Names}}"])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map_err(|e| format!("Unable to invoke docker CLI: {}", e))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        return Err(if stderr.is_empty() {
            "docker ps failed".to_string()
        } else {
            stderr
        });
    }

    let text = String::from_utf8_lossy(&output.stdout);
    Ok(parse_docker_ps_output(&text))
}

pub fn stop_docker_port(port: u16) -> BridgeStopOutcome {
    let containers = match find_docker_containers_for_port(port) {
        Ok(list) => list,
        Err(err) => return BridgeStopOutcome::Failed(err),
    };
    if containers.is_empty() {
        return BridgeStopOutcome::NotFound(format!(
            "No running Docker container publishes port {}",
            port
        ));
    }

    let mut stopped_names = Vec::new();
    for (id, name) in containers {
        match Command::new("docker")
            .args(["stop", &id])
            .creation_flags(CREATE_NO_WINDOW)
            .output()
        {
            Ok(out) if out.status.success() => {
                stopped_names.push(if name.is_empty() { id } else { name });
            }
            Ok(out) => {
                let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
                return BridgeStopOutcome::Failed(if err.is_empty() {
                    format!("docker stop {} failed", id)
                } else {
                    err
                });
            }
            Err(err) => {
                return BridgeStopOutcome::Failed(format!("Unable to run docker stop: {}", err));
            }
        }
    }

    BridgeStopOutcome::Stopped(format!(
        "Stopped Docker container {}",
        stopped_names.join(", ")
    ))
}

pub fn parse_docker_ps_output(output: &str) -> Vec<(String, String)> {
    output
        .lines()
        .filter_map(|line| {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                return None;
            }
            let mut parts = trimmed.split('\t');
            let id = parts.next()?.trim().to_string();
            let name = parts.next().unwrap_or("").trim().to_string();
            if id.is_empty() {
                None
            } else {
                Some((id, name))
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_docker_ps_tab_output() {
        let sample = "a1b2c3d4e5f6\tmy-postgres\n998877665544\tapi-redis\n";
        let parsed = parse_docker_ps_output(sample);
        assert_eq!(
            parsed,
            vec![
                ("a1b2c3d4e5f6".to_string(), "my-postgres".to_string()),
                ("998877665544".to_string(), "api-redis".to_string()),
            ]
        );
    }
}
