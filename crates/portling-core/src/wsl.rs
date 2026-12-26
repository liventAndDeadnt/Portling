use std::collections::HashMap;
use std::os::windows::process::CommandExt;
use std::process::Command;
use std::time::{Duration, Instant};

use windows_sys::Win32::System::Threading::CREATE_NO_WINDOW;

use crate::model::WslProcessInfo;

const WSL_CACHE_TTL: Duration = Duration::from_secs(15);

#[derive(Default)]
pub struct WslCache {
    last_refresh: Option<Instant>,
    by_port: HashMap<u16, WslProcessInfo>,
}

impl WslCache {
    pub fn get_or_refresh(&mut self, force: bool) -> &HashMap<u16, WslProcessInfo> {
        let stale = force
            || self
                .last_refresh
                .is_none_or(|t| t.elapsed() >= WSL_CACHE_TTL);
        if stale {
            self.by_port = query_wsl_listeners();
            self.last_refresh = Some(Instant::now());
        }
        &self.by_port
    }
}

/// Read-only inspection of listening TCP sockets inside the default WSL2 distro.
/// Extracts Linux process name, Linux PID, and `/proc/<pid>/cwd` in one fast shell invocation.
pub fn query_wsl_listeners() -> HashMap<u16, WslProcessInfo> {
    let script = r#"
ss -tlnp 2>/dev/null | awk 'NR>1 {print $4 "|" $6}' | while IFS='|' read -r addr proc; do
  port=$(printf "%s" "$addr" | sed -E 's/.*:([0-9]+)$/\1/')
  name=$(printf "%s" "$proc" | sed -nE 's/.*"([^"]+)".*/\1/p')
  pid=$(printf "%s" "$proc" | sed -nE 's/.*pid=([0-9]+).*/\1/p')
  if [ -n "$port" ] && [ -n "$pid" ]; then
    cwd=$(readlink -f "/proc/$pid/cwd" 2>/dev/null || true)
    printf "%s\t%s\t%s\t%s\n" "$port" "$pid" "$name" "$cwd"
  fi
done
"#;

    let Ok(output) = Command::new("wsl.exe")
        .args(["--exec", "sh", "-c", script])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
    else {
        return HashMap::new();
    };

    if !output.status.success() {
        return HashMap::new();
    }

    let text = String::from_utf8_lossy(&output.stdout);
    parse_wsl_listener_output(&text)
}

pub fn parse_wsl_listener_output(output: &str) -> HashMap<u16, WslProcessInfo> {
    let mut map = HashMap::new();
    for line in output.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let mut parts = trimmed.split('\t');
        let Some(port_s) = parts.next() else {
            continue;
        };
        let Some(pid_s) = parts.next() else {
            continue;
        };
        let name = parts.next().unwrap_or("").trim().to_string();
        let cwd = parts
            .next()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());

        let (Ok(port), Ok(linux_pid)) = (port_s.parse::<u16>(), pid_s.parse::<u32>()) else {
            continue;
        };
        if port == 0 || name.is_empty() {
            continue;
        }
        map.entry(port).or_insert(WslProcessInfo {
            linux_pid,
            process_name: name,
            cwd,
        });
    }
    map
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_wsl_ss_output_with_linux_pid_and_cwd() {
        let sample = "5173\t412\tnode\t/home/dev/my-app/web\n8000\t908\tuvicorn\t/home/dev/api\n";
        let parsed = parse_wsl_listener_output(sample);
        let vite = parsed.get(&5173).expect("should parse 5173");
        assert_eq!(vite.linux_pid, 412);
        assert_eq!(vite.process_name, "node");
        assert_eq!(vite.cwd.as_deref(), Some("/home/dev/my-app/web"));
    }
}
