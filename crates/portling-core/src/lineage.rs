use std::collections::HashSet;

use crate::model::{PortProtocol, ProcessCategory};
use crate::process::{query_process_creation_time_by_pid, ProcessSnapshot};

#[derive(Clone, Debug, Default)]
pub struct LineageInfo {
    pub parent_label: Option<String>,
    pub is_orphan: bool,
}

/// Traverses the parent PID chain to identify the launching host
/// (VS Code, Cursor, Windows Terminal, PowerShell, AI Agent, Service)
/// and detects orphaned dev servers whose parent process has already exited.
pub fn resolve_lineage(
    pid: u32,
    child_creation_time_100ns: u64,
    category: ProcessCategory,
    protocol: PortProtocol,
    snapshot: &ProcessSnapshot,
) -> LineageInfo {
    let Some(self_entry) = snapshot.by_pid.get(&pid) else {
        return LineageInfo::default();
    };
    let immediate_ppid = self_entry.parent_pid;

    // Detect orphan: immediate parent is gone or its PID was reused by a newer process.
    let parent_exited = if immediate_ppid == 0 || immediate_ppid == pid {
        false
    } else if !snapshot.by_pid.contains_key(&immediate_ppid) {
        true
    } else if child_creation_time_100ns > 0 {
        // If parent started AFTER child, Windows reused the parent's PID!
        query_process_creation_time_by_pid(immediate_ppid)
            .is_some_and(|parent_start| parent_start > child_creation_time_100ns)
    } else {
        false
    };

    // Only flag user Dev servers (not Windows DB services / System / Bridges) as Orphaned.
    let eligible_for_orphan =
        category == ProcessCategory::Dev && !matches!(protocol, PortProtocol::Database(_));

    if parent_exited && eligible_for_orphan {
        return LineageInfo {
            parent_label: Some("Orphaned".to_string()),
            is_orphan: true,
        };
    }

    let mut visited = HashSet::new();
    visited.insert(pid);
    let mut cursor = immediate_ppid;
    let mut fallback_shell: Option<&'static str> = None;

    for _ in 0..16 {
        if cursor == 0 || !visited.insert(cursor) {
            break;
        }
        let Some(entry) = snapshot.by_pid.get(&cursor) else {
            break;
        };
        let name = entry.exe_name.to_ascii_lowercase();
        if let Some(host) = classify_primary_host(&name) {
            return LineageInfo {
                parent_label: Some(host.to_string()),
                is_orphan: false,
            };
        }
        if fallback_shell.is_none() {
            fallback_shell = classify_shell_host(&name);
        }
        cursor = entry.parent_pid;
    }

    LineageInfo {
        parent_label: fallback_shell.map(|s| s.to_string()),
        is_orphan: false,
    }
}

fn classify_primary_host(name: &str) -> Option<&'static str> {
    match name {
        "code.exe" | "code - insiders.exe" => Some("VS Code"),
        "cursor.exe" => Some("Cursor"),
        "windsurf.exe" => Some("Windsurf"),
        "antigravity.exe" => Some("Antigravity"),
        "claude.exe" | "codex.exe" | "aider.exe" => Some("AI Agent"),
        "windowsterminal.exe" => Some("Windows Terminal"),
        "idea64.exe" | "webstorm64.exe" | "pycharm64.exe" | "rustrover64.exe" | "goland64.exe" => {
            Some("JetBrains")
        }
        "services.exe" => Some("Service"),
        _ => None,
    }
}

fn classify_shell_host(name: &str) -> Option<&'static str> {
    match name {
        "pwsh.exe" | "powershell.exe" => Some("PowerShell"),
        "cmd.exe" => Some("CMD"),
        "bash.exe" | "mintty.exe" | "sh.exe" => Some("Git Bash"),
        "openconsole.exe" | "conhost.exe" => Some("Terminal"),
        "explorer.exe" => Some("Explorer"),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::process::SnapshotEntry;

    #[test]
    fn attributes_vscode_through_shell_chain() {
        let mut snap = ProcessSnapshot::default();
        snap.by_pid.insert(
            100,
            SnapshotEntry {
                exe_name: "Code.exe".to_string(),
                parent_pid: 1,
            },
        );
        snap.by_pid.insert(
            200,
            SnapshotEntry {
                exe_name: "pwsh.exe".to_string(),
                parent_pid: 100,
            },
        );
        snap.by_pid.insert(
            300,
            SnapshotEntry {
                exe_name: "node.exe".to_string(),
                parent_pid: 200,
            },
        );

        let info = resolve_lineage(300, 0, ProcessCategory::Dev, PortProtocol::HttpLike, &snap);
        assert_eq!(info.parent_label.as_deref(), Some("VS Code"));
        assert!(!info.is_orphan);
    }

    #[test]
    fn flags_orphan_when_parent_terminal_exited() {
        let mut snap = ProcessSnapshot::default();
        snap.by_pid.insert(
            300,
            SnapshotEntry {
                exe_name: "node.exe".to_string(),
                parent_pid: 9999, // missing parent
            },
        );

        let info = resolve_lineage(300, 0, ProcessCategory::Dev, PortProtocol::HttpLike, &snap);
        assert_eq!(info.parent_label.as_deref(), Some("Orphaned"));
        assert!(info.is_orphan);
    }
}
