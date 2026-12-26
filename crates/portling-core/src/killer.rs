use std::collections::HashSet;

use windows_sys::Win32::Foundation::{GetLastError, ERROR_ACCESS_DENIED, ERROR_INVALID_PARAMETER};
use windows_sys::Win32::System::Threading::{
    OpenProcess, TerminateProcess, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_TERMINATE,
};

use crate::classify::is_critical_system_name;
use crate::model::{KillOutcome, KillPolicy, PortEntry, ProcessKey};
use crate::process::{query_creation_time, OwnedHandle, ProcessSnapshot};

/// Safely terminates a process and its descendant tree after verifying:
/// 1. The entry's KillPolicy allows termination (never kills System or protected bridges).
/// 2. The target's `(PID, creation_time_100ns)` matches immediately before `TerminateProcess`
///    to eliminate PID reuse race conditions.
pub fn kill_process_tree(entry: &PortEntry) -> KillOutcome {
    match entry.kill_policy {
        KillPolicy::Allowed => {}
        policy => return KillOutcome::BlockedByPolicy(policy),
    }

    if entry.process.pid == 0
        || entry.process.pid == 4
        || is_critical_system_name(&entry.process_name)
    {
        return KillOutcome::BlockedByPolicy(KillPolicy::SystemProtected);
    }

    verify_and_kill_tree(entry.process)
}

fn verify_and_kill_tree(target: ProcessKey) -> KillOutcome {
    let raw_target = unsafe {
        OpenProcess(
            PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_TERMINATE,
            0,
            target.pid,
        )
    };
    let target_handle = OwnedHandle(raw_target);
    if !target_handle.is_valid() {
        return match unsafe { GetLastError() } {
            ERROR_ACCESS_DENIED => KillOutcome::AccessDenied,
            ERROR_INVALID_PARAMETER => KillOutcome::NotFound,
            code => KillOutcome::Failed(format!("OpenProcess failed (code {})", code)),
        };
    }

    if target.creation_time_100ns != 0 {
        let Some(live_creation_time) = query_creation_time(target_handle.0) else {
            return KillOutcome::Failed("Unable to verify process creation time".to_string());
        };
        if live_creation_time != target.creation_time_100ns {
            return KillOutcome::PidReused;
        }
    }

    let snapshot = ProcessSnapshot::capture();
    let descendants = collect_descendants(target.pid, &snapshot);

    let mut terminated_pids = 0usize;

    // Terminate descendants bottom-up first to prevent zombie child processes.
    for child_pid in descendants.into_iter().rev() {
        if let Some(info) = snapshot.by_pid.get(&child_pid) {
            if is_critical_system_name(&info.exe_name) {
                continue;
            }
        }
        let raw_child = unsafe { OpenProcess(PROCESS_TERMINATE, 0, child_pid) };
        let child_handle = OwnedHandle(raw_child);
        if child_handle.is_valid() && unsafe { TerminateProcess(child_handle.0, 1) } != 0 {
            terminated_pids += 1;
        }
    }

    // Re-verify creation time right before terminating the root target.
    if target.creation_time_100ns != 0 {
        if let Some(live_creation_time) = query_creation_time(target_handle.0) {
            if live_creation_time != target.creation_time_100ns {
                return KillOutcome::PidReused;
            }
        }
    }

    if unsafe { TerminateProcess(target_handle.0, 1) } != 0 {
        terminated_pids += 1;
        KillOutcome::Terminated { terminated_pids }
    } else {
        let code = unsafe { GetLastError() };
        if code == ERROR_ACCESS_DENIED {
            KillOutcome::AccessDenied
        } else {
            KillOutcome::Failed(format!("TerminateProcess failed (code {})", code))
        }
    }
}

fn collect_descendants(root_pid: u32, snapshot: &ProcessSnapshot) -> Vec<u32> {
    let mut visited = HashSet::new();
    visited.insert(root_pid);
    let mut queue = vec![root_pid];
    let mut order = Vec::new();

    while let Some(pid) = queue.pop() {
        if let Some(kids) = snapshot.children.get(&pid) {
            for &child in kids {
                if child != 0 && child != 4 && visited.insert(child) {
                    order.push(child);
                    queue.push(child);
                }
            }
        }
    }

    order
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{PortProtocol, ProcessCategory};
    use std::net::{IpAddr, Ipv4Addr};

    #[test]
    fn refuses_system_and_bridge_policies() {
        let sys_entry = PortEntry {
            port: 135,
            bind_addr: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            bind_addrs: vec![IpAddr::V4(Ipv4Addr::UNSPECIFIED)],
            process: ProcessKey {
                pid: 999999,
                creation_time_100ns: 1,
            },
            process_name: "svchost.exe".to_string(),
            exe_path: None,
            cwd: None,
            command_line: None,
            project_label: None,
            framework: None,
            parent_label: None,
            is_orphan: false,
            memory_mb: None,
            cpu_percent: None,
            uptime_secs: None,
            wsl_info: None,
            is_known_dev_runtime: false,
            category: ProcessCategory::System,
            protocol: PortProtocol::TcpOther,
            kill_policy: KillPolicy::SystemProtected,
        };
        assert_eq!(
            kill_process_tree(&sys_entry),
            KillOutcome::BlockedByPolicy(KillPolicy::SystemProtected)
        );
    }
}
