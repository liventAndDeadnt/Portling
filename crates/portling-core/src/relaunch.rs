use std::path::PathBuf;
use std::process::Command;

use crate::model::{PortEntry, StoppedProcessRecord};

pub const MAX_RELAUNCH_HISTORY: usize = 20;

#[derive(Clone, Debug, Default)]
pub struct RelaunchHistory {
    records: Vec<StoppedProcessRecord>,
}

impl RelaunchHistory {
    pub fn record_stopped(&mut self, entry: &PortEntry) {
        let Some(ref cmd) = entry.command_line else {
            return;
        };
        if cmd.trim().is_empty() {
            return;
        }
        let record = StoppedProcessRecord {
            port: entry.port,
            process_name: entry.process_name.clone(),
            project_label: entry.project_label.clone(),
            framework: entry.framework.clone(),
            cwd: entry.cwd.clone().or_else(|| entry.folder_path()),
            command_line: cmd.clone(),
        };

        // Deduplicate by (port, command_line) so most recent stays at front.
        self.records
            .retain(|r| !(r.port == record.port && r.command_line == record.command_line));
        self.records.insert(0, record);
        if self.records.len() > MAX_RELAUNCH_HISTORY {
            self.records.truncate(MAX_RELAUNCH_HISTORY);
        }
    }

    pub fn items(&self) -> &[StoppedProcessRecord] {
        &self.records
    }

    pub fn find_by_port(&self, port: u16) -> Option<&StoppedProcessRecord> {
        self.records.iter().find(|r| r.port == port)
    }

    pub fn remove_at(&mut self, idx: usize) {
        if idx < self.records.len() {
            self.records.remove(idx);
        }
    }
}

/// Launches a previously captured dev command inside Windows Terminal (`wt.exe`)
/// if available, falling back to PowerShell in the captured working directory.
pub fn relaunch_in_terminal(record: &StoppedProcessRecord) -> Result<(), String> {
    let cwd: PathBuf = record
        .cwd
        .clone()
        .filter(|p| p.exists())
        .unwrap_or_else(|| std::env::current_dir().unwrap_or_else(|_| PathBuf::from(".")));

    // Escape single quotes for PowerShell invocation
    let ps_cmd = format!(
        "Set-Location -LiteralPath '{}'; {}",
        cwd.to_string_lossy().replace('\'', "''"),
        record.command_line
    );

    // Prefer Windows Terminal if installed on PATH
    if Command::new("wt.exe")
        .args([
            "-d",
            &cwd.to_string_lossy(),
            "powershell.exe",
            "-NoExit",
            "-Command",
            &record.command_line,
        ])
        .spawn()
        .is_ok()
    {
        return Ok(());
    }

    Command::new("powershell.exe")
        .current_dir(&cwd)
        .args(["-NoExit", "-Command", &ps_cmd])
        .spawn()
        .map(|_| ())
        .map_err(|e| format!("Unable to open terminal: {}", e))
}
