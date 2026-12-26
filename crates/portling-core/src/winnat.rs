use std::os::windows::process::CommandExt;
use std::process::Command;

use windows_sys::Win32::System::Threading::CREATE_NO_WINDOW;

use crate::model::{ExcludedPortRange, WinNatDiagnostic};

pub const WINNAT_RESET_COMMAND: &str = "net stop winnat && net start winnat";

/// Queries Windows WinNAT / Hyper-V TCP excluded port ranges for IPv4 and IPv6
/// via `netsh` without spawning a visible console window.
pub fn query_excluded_tcp_ports() -> Vec<ExcludedPortRange> {
    let mut ranges = Vec::new();
    for family in ["ipv4", "ipv6"] {
        if let Ok(output) = Command::new("netsh")
            .args([
                "interface",
                family,
                "show",
                "excludedportrange",
                "protocol=tcp",
            ])
            .creation_flags(CREATE_NO_WINDOW)
            .output()
        {
            if output.status.success() {
                let text = String::from_utf8_lossy(&output.stdout);
                ranges.extend(parse_excluded_port_ranges(&text));
            }
        }
    }
    merge_ranges(ranges)
}

/// Locale-independent parser for `netsh interface <family> show excludedportrange`.
/// Finds table sections separated by dashed divider lines and parses numeric
/// `start  end` pairs regardless of Windows display language.
pub fn parse_excluded_port_ranges(output: &str) -> Vec<ExcludedPortRange> {
    let mut ranges = Vec::new();
    let mut in_table = false;

    for raw_line in output.lines() {
        let line = raw_line.trim();
        if line.is_empty() {
            in_table = false;
            continue;
        }
        if line.starts_with("----") {
            in_table = true;
            continue;
        }
        if !in_table {
            continue;
        }

        let mut parts = line.split_whitespace();
        let (Some(start_tok), Some(end_tok)) = (parts.next(), parts.next()) else {
            continue;
        };

        let Ok(start_port) = start_tok.parse::<u16>() else {
            continue;
        };
        let Ok(end_port) = end_tok.parse::<u16>() else {
            continue;
        };
        if start_port > 0 && start_port <= end_port {
            ranges.push(ExcludedPortRange {
                start_port,
                end_port,
            });
        }
    }

    merge_ranges(ranges)
}

fn merge_ranges(mut ranges: Vec<ExcludedPortRange>) -> Vec<ExcludedPortRange> {
    if ranges.is_empty() {
        return ranges;
    }
    ranges.sort_unstable();
    let mut merged: Vec<ExcludedPortRange> = Vec::with_capacity(ranges.len());
    for range in ranges {
        if let Some(last) = merged.last_mut() {
            if range.start_port <= last.end_port.saturating_add(1) {
                last.end_port = last.end_port.max(range.end_port);
                continue;
            }
        }
        merged.push(range);
    }
    merged
}

/// Checks whether a queried port is blocked by a Windows excluded port range
/// and suggests the nearest free port outside both excluded ranges and occupied ports.
pub fn diagnose_port(
    queried_port: u16,
    excluded: &[ExcludedPortRange],
    occupied_ports: &[u16],
) -> Option<WinNatDiagnostic> {
    let blocking = excluded
        .iter()
        .copied()
        .find(|r| r.contains(queried_port))?;
    let suggested = find_nearest_free_port(blocking, excluded, occupied_ports);

    Some(WinNatDiagnostic {
        queried_port,
        blocking_range: blocking,
        suggested_free_port: suggested,
        reset_command: WINNAT_RESET_COMMAND,
    })
}

fn is_port_free(port: u16, excluded: &[ExcludedPortRange], occupied_ports: &[u16]) -> bool {
    port >= 1024 && !excluded.iter().any(|r| r.contains(port)) && !occupied_ports.contains(&port)
}

fn find_nearest_free_port(
    blocking: ExcludedPortRange,
    excluded: &[ExcludedPortRange],
    occupied_ports: &[u16],
) -> Option<u16> {
    if blocking.end_port < u16::MAX {
        for candidate in (blocking.end_port + 1)..=u16::MAX {
            if is_port_free(candidate, excluded, occupied_ports) {
                return Some(candidate);
            }
        }
    }
    if blocking.start_port > 1024 {
        for candidate in (1024..blocking.start_port).rev() {
            if is_port_free(candidate, excluded, occupied_ports) {
                return Some(candidate);
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_english_and_non_english_netsh_output() {
        let sample = "\
Protocol tcp Port Exclusion Ranges

Start Port    End Port
----------    --------
      2980        3079
      3080        3179      *
      5000        5099

* - Administered port exclusions.
";
        let ranges = parse_excluded_port_ranges(sample);
        assert_eq!(
            ranges,
            vec![
                ExcludedPortRange {
                    start_port: 2980,
                    end_port: 3179
                },
                ExcludedPortRange {
                    start_port: 5000,
                    end_port: 5099
                },
            ]
        );
    }

    #[test]
    fn diagnoses_blocked_port_and_suggests_next_free_port() {
        let ranges = vec![ExcludedPortRange {
            start_port: 2980,
            end_port: 3079,
        }];
        let diag = diagnose_port(3000, &ranges, &[3080]).expect("should detect block");
        assert_eq!(diag.blocking_range.start_port, 2980);
        assert_eq!(diag.blocking_range.end_port, 3079);
        assert_eq!(diag.suggested_free_port, Some(3081));
        assert_eq!(diag.reset_command, WINNAT_RESET_COMMAND);
    }

    #[test]
    fn returns_none_for_unblocked_port() {
        let ranges = vec![ExcludedPortRange {
            start_port: 5000,
            end_port: 5099,
        }];
        assert!(diagnose_port(3000, &ranges, &[]).is_none());
    }
}
