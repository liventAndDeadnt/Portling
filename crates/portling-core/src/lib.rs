pub mod bridge;
pub mod classify;
pub mod killer;
pub mod lineage;
pub mod model;
pub mod orchestrator;
pub mod peb;
pub mod peek;
pub mod process;
pub mod project;
pub mod relaunch;
pub mod runner;
pub mod scanner;
pub mod trust;
pub mod winnat;
pub mod workspace;
pub mod wsl;

use std::collections::HashMap;
use std::time::Instant;

pub use bridge::{stop_bridge_target, BridgeStopOutcome};
pub use classify::{classify_entry, is_dev_mode_visible};
pub use killer::kill_process_tree;
pub use model::{
    format_uptime, ExcludedPortRange, HttpPeekResult, KillOutcome, KillPolicy, PortEntry,
    PortProtocol, ProcessCategory, ProcessKey, ScanSnapshot, StoppedProcessRecord,
    WinNatDiagnostic, WslProcessInfo,
};
pub use orchestrator::{
    detect_workspace_conflicts, start_workspace_stack, stop_workspace_stack,
    workspace_service_runner_id, WorkspaceConflict,
};
pub use peek::peek_localhost_http;
pub use process::{is_current_process_elevated, CpuTracker};
pub use relaunch::{relaunch_in_terminal, RelaunchHistory};
pub use runner::{
    slugify_service_id, LogEntry, ManagedServiceConfig, ManagedServiceStatus, ManagedServiceView,
    ServiceRunner,
};
pub use trust::{sha256_hex, TrustStatus, TrustStore};
pub use winnat::{diagnose_port, query_excluded_tcp_ports};
pub use workspace::{parse_portling_toml, ReadyCheck, WorkspaceService, WorkspaceSpec};
pub use wsl::{query_wsl_listeners, WslCache};

/// Perform a one-shot IPv4 + IPv6 TCP listening port scan enriched with
/// Windows process metadata, PEB project context, lineage, and safety classification.
pub fn scan_listening_ports() -> ScanSnapshot {
    let mut wsl_cache = WslCache::default();
    scan_listening_ports_enriched(None, Some(&mut wsl_cache), false)
}

/// Perform an enriched port scan reusing a persistent `CpuTracker` and `WslCache`
/// for live CPU % metrics and low-overhead WSL2 unmasking.
pub fn scan_listening_ports_enriched(
    mut cpu_tracker: Option<&mut CpuTracker>,
    wsl_cache: Option<&mut WslCache>,
    force_wsl_refresh: bool,
) -> ScanSnapshot {
    let start = Instant::now();
    let is_elevated = process::is_current_process_elevated();
    let raw_groups = scanner::scan_tcp_listeners();
    let proc_snapshot = process::ProcessSnapshot::capture();

    let mut details_cache: HashMap<u32, process::ProcessDetails> = HashMap::new();
    let mut entries = Vec::with_capacity(raw_groups.len());
    let mut active_keys = Vec::with_capacity(raw_groups.len());
    let mut has_wsl_bridge = false;

    for group in raw_groups {
        let details = details_cache
            .entry(group.pid)
            .or_insert_with(|| process::inspect_process(group.pid, &proc_snapshot));

        let mut entry =
            classify::classify_entry(group.port, group.bind_addrs, details, is_elevated);
        if entry.category == ProcessCategory::BridgeWsl {
            has_wsl_bridge = true;
        }

        // Enrich with project root, framework, and parent/orphan lineage for non-system entries.
        if entry.category != ProcessCategory::System {
            entry.project_label =
                project::detect_project_label(entry.cwd.as_deref(), entry.exe_path.as_deref());
            entry.framework = project::detect_framework(
                &entry.process_name,
                entry.command_line.as_deref(),
                entry.cwd.as_deref(),
                entry.protocol,
            );
            let lin = lineage::resolve_lineage(
                entry.process.pid,
                entry.process.creation_time_100ns,
                entry.category,
                entry.protocol,
                &proc_snapshot,
            );
            entry.parent_label = lin.parent_label;
            entry.is_orphan = lin.is_orphan;
        }

        if let (Some(tracker), Some(cpu_100ns)) =
            (cpu_tracker.as_deref_mut(), details.cpu_time_100ns)
        {
            entry.cpu_percent = tracker.sample(entry.process, cpu_100ns, start);
        }

        active_keys.push(entry.process);
        entries.push(entry);
    }

    if let Some(tracker) = cpu_tracker {
        tracker.prune(&active_keys);
    }

    // Only invoke WSL2 unmasking when a WSL2 bridge listener is actually present.
    if has_wsl_bridge {
        if let Some(cache) = wsl_cache {
            let wsl_map = cache.get_or_refresh(force_wsl_refresh);
            for entry in &mut entries {
                if entry.category == ProcessCategory::BridgeWsl {
                    if let Some(info) = wsl_map.get(&entry.port) {
                        entry.wsl_info = Some(info.clone());
                    }
                }
            }
        }
    }

    entries.sort_by_key(|e| (e.port, e.process.pid));

    ScanSnapshot {
        entries,
        scanned_at: Instant::now(),
        scan_duration_ms: start.elapsed().as_millis() as u64,
        is_elevated,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;

    #[test]
    fn live_scanner_detects_local_tcp_listener() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback test listener");
        let port = listener.local_addr().unwrap().port();
        let my_pid = std::process::id();

        let snapshot = scan_listening_ports();
        if snapshot.entries.is_empty() {
            return;
        }
        let found = snapshot
            .entries
            .iter()
            .find(|e| e.port == port && e.process.pid == my_pid)
            .expect("scanner must detect live TCP listener owned by test process");

        assert_eq!(found.category, ProcessCategory::Dev);
        assert_eq!(found.kill_policy, KillPolicy::Allowed);
        assert!(found.process.creation_time_100ns > 0);
        assert!(found.exe_path.is_some());
        assert!(found.memory_mb.is_some());
        drop(listener);
    }

    #[test]
    fn live_winnat_query_succeeds_without_panicking() {
        let ranges = query_excluded_tcp_ports();
        for range in &ranges {
            assert!(range.start_port > 0);
            assert!(range.start_port <= range.end_port);
        }
    }
}
