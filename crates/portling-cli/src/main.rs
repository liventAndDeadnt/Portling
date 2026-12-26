mod json;
mod mcp;

use std::collections::BTreeMap;
use std::env;
use std::path::Path;
use std::process::ExitCode;

use portling_core::{
    detect_workspace_conflicts, diagnose_port, format_uptime, is_dev_mode_visible,
    kill_process_tree, peek_localhost_http, query_excluded_tcp_ports, scan_listening_ports,
    KillOutcome, KillPolicy, PortEntry, TrustStatus, TrustStore, WorkspaceSpec,
};

use crate::json::{
    entry_to_json, kill_outcome_to_json, peek_to_json, winnat_to_json, workspace_to_json, JsonValue,
};

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.is_empty() || args.iter().any(|a| a == "-h" || a == "--help") {
        print_help();
        return ExitCode::SUCCESS;
    }

    if args.iter().any(|a| a == "-V" || a == "--version") {
        println!("portling-cli {}", env!("CARGO_PKG_VERSION"));
        return ExitCode::SUCCESS;
    }

    if args[0] == "--mcp" || args[0] == "mcp" {
        mcp::run_mcp_stdio();
        return ExitCode::SUCCESS;
    }

    let as_json = args.iter().any(|a| a == "--json");

    match args[0].as_str() {
        "ls" | "list" => {
            let show_all = args.iter().any(|a| a == "--all" || a == "-a");
            cmd_ls(show_all, as_json)
        }
        "inspect" => {
            let Some(port) = parse_port_arg(args.get(1)) else {
                eprintln!("Usage: portling-cli inspect <port> [--peek] [--json]");
                return ExitCode::from(2);
            };
            let peek = args.iter().any(|a| a == "--peek");
            cmd_inspect(port, peek, as_json)
        }
        "check" => {
            let Some(port) = parse_port_arg(args.get(1)) else {
                eprintln!("Usage: portling-cli check <port> [--json]");
                return ExitCode::from(2);
            };
            cmd_check(port, as_json)
        }
        "kill" => {
            let Some(port) = parse_port_arg(args.get(1)) else {
                eprintln!("Usage: portling-cli kill <port> [--json]");
                return ExitCode::from(2);
            };
            cmd_kill(port, as_json)
        }
        "workspace" => cmd_workspace(&args[1..], as_json),
        other => {
            eprintln!("Unknown command: {}", other);
            print_help();
            ExitCode::from(2)
        }
    }
}

fn parse_port_arg(arg: Option<&String>) -> Option<u16> {
    let raw = arg?.trim();
    let stripped = raw.strip_prefix(':').unwrap_or(raw);
    stripped.parse::<u16>().ok().filter(|&p| p > 0)
}

fn cmd_ls(show_all: bool, as_json: bool) -> ExitCode {
    let snapshot = scan_listening_ports();
    let entries: Vec<&PortEntry> = snapshot
        .entries
        .iter()
        .filter(|e| show_all || is_dev_mode_visible(e))
        .collect();

    if as_json {
        let mut obj = BTreeMap::new();
        obj.insert("show_all".to_string(), JsonValue::Bool(show_all));
        obj.insert(
            "scan_duration_ms".to_string(),
            JsonValue::Number(snapshot.scan_duration_ms as f64),
        );
        obj.insert(
            "ports".to_string(),
            JsonValue::Array(entries.iter().map(|e| entry_to_json(e)).collect()),
        );
        println!("{}", JsonValue::Object(obj).to_json_string());
        return ExitCode::SUCCESS;
    }

    if entries.is_empty() {
        println!(
            "No active {} ports ({} ms)",
            if show_all { "listening" } else { "dev" },
            snapshot.scan_duration_ms
        );
        return ExitCode::SUCCESS;
    }

    println!(
        "{:<7} {:<24} {:<16} {:<8} {:<10} CONTEXT",
        "PORT", "PROCESS", "BIND", "PID", "RAM"
    );
    for entry in entries {
        let mut proc_label = entry.process_name.clone();
        if let Some(ref fw) = entry.framework {
            if !proc_label
                .to_ascii_lowercase()
                .contains(&fw.to_ascii_lowercase())
            {
                proc_label = format!("{} ({})", fw, proc_label);
            }
        }
        let ram = entry
            .memory_mb
            .map(|m| format!("{:.1} MB", m))
            .unwrap_or_else(|| "-".to_string());
        let mut context_parts: Vec<String> = Vec::new();
        if let Some(ref proj) = entry.project_label {
            context_parts.push(proj.clone());
        }
        if let Some(ref parent) = entry.parent_label {
            context_parts.push(parent.clone());
        }
        if let Some(ref wsl) = entry.wsl_info {
            context_parts.push(format!("WSL {} (PID {})", wsl.process_name, wsl.linux_pid));
        }
        println!(
            ":{:<6} {:<24} {:<16} {:<8} {:<10} {}",
            entry.port,
            truncate(&proc_label, 24),
            truncate(&entry.bind_label(), 16),
            entry.process.pid,
            ram,
            context_parts.join("  ")
        );
    }
    ExitCode::SUCCESS
}

fn cmd_inspect(port: u16, peek: bool, as_json: bool) -> ExitCode {
    let snapshot = scan_listening_ports();
    let matches: Vec<&PortEntry> = snapshot.entries.iter().filter(|e| e.port == port).collect();
    let peek_res = if peek && matches.iter().any(|e| e.can_open_in_browser()) {
        Some(peek_localhost_http(port))
    } else {
        None
    };

    let winnat_diag = if matches.is_empty() {
        let excluded = query_excluded_tcp_ports();
        let occupied: Vec<u16> = snapshot.entries.iter().map(|e| e.port).collect();
        diagnose_port(port, &excluded, &occupied)
    } else {
        None
    };

    if as_json {
        let mut obj = BTreeMap::new();
        obj.insert("port".to_string(), JsonValue::Number(port as f64));
        obj.insert(
            "listeners".to_string(),
            JsonValue::Array(matches.iter().map(|e| entry_to_json(e)).collect()),
        );
        if let Some(res) = peek_res {
            match res {
                Ok(p) => {
                    obj.insert("http_peek".to_string(), peek_to_json(&p));
                }
                Err(err) => {
                    obj.insert("http_peek_error".to_string(), JsonValue::String(err));
                }
            }
        }
        if let Some(diag) = winnat_diag {
            obj.insert("winnat_blocked".to_string(), winnat_to_json(&diag));
        }
        println!("{}", JsonValue::Object(obj).to_json_string());
        return ExitCode::SUCCESS;
    }

    if matches.is_empty() {
        if let Some(diag) = winnat_diag {
            println!(
                "Port {} is blocked by Windows WinNAT excluded range {} to {}.",
                port, diag.blocking_range.start_port, diag.blocking_range.end_port
            );
            if let Some(free) = diag.suggested_free_port {
                println!("Nearest free port: :{}", free);
            }
            println!("Reset command: {}", diag.reset_command);
            return ExitCode::from(1);
        }
        println!("Port {} is free (no active listener).", port);
        return ExitCode::SUCCESS;
    }

    for entry in matches {
        println!("Port:       :{}", entry.port);
        println!(
            "Process:    {} (PID {})",
            entry.process_name, entry.process.pid
        );
        println!("Bind:       {}", entry.bind_label());
        if let Some(ref fw) = entry.framework {
            println!("Framework:  {}", fw);
        }
        if let Some(ref proj) = entry.project_label {
            println!("Project:    {}", proj);
        }
        if let Some(ref parent) = entry.parent_label {
            println!("Parent:     {}", parent);
        }
        if let Some(mem) = entry.memory_mb {
            println!("Memory:     {:.1} MB", mem);
        }
        if let Some(up) = entry.uptime_secs {
            println!("Uptime:     {}", format_uptime(up));
        }
        if let Some(ref cwd) = entry.cwd {
            println!("CWD:        {}", cwd.display());
        }
        if let Some(ref exe) = entry.exe_path {
            println!("Executable: {}", exe.display());
        }
        if let Some(ref cmd) = entry.command_line {
            println!("Command:    {}", cmd);
        }
        if let Some(ref wsl) = entry.wsl_info {
            println!(
                "WSL2:       {} (Linux PID {}) {}",
                wsl.process_name,
                wsl.linux_pid,
                wsl.cwd.as_deref().unwrap_or("")
            );
        }
        if let Some(ref res) = peek_res {
            match res {
                Ok(p) => println!("HTTP Peek:  {}", p.summary()),
                Err(e) => println!("HTTP Peek:  {}", e),
            }
        }
        println!();
    }
    ExitCode::SUCCESS
}

fn cmd_check(port: u16, as_json: bool) -> ExitCode {
    let snapshot = scan_listening_ports();
    let listeners: Vec<&PortEntry> = snapshot.entries.iter().filter(|e| e.port == port).collect();
    let excluded = query_excluded_tcp_ports();
    let occupied: Vec<u16> = snapshot.entries.iter().map(|e| e.port).collect();
    let diag = diagnose_port(port, &excluded, &occupied);
    let available = listeners.is_empty() && diag.is_none();

    if as_json {
        let mut obj = BTreeMap::new();
        obj.insert("port".to_string(), JsonValue::Number(port as f64));
        obj.insert("available".to_string(), JsonValue::Bool(available));
        obj.insert(
            "listeners".to_string(),
            JsonValue::Array(listeners.iter().map(|e| entry_to_json(e)).collect()),
        );
        if let Some(ref d) = diag {
            obj.insert("winnat_blocked".to_string(), winnat_to_json(d));
        }
        println!("{}", JsonValue::Object(obj).to_json_string());
        return if available {
            ExitCode::SUCCESS
        } else {
            ExitCode::from(1)
        };
    }

    if available {
        println!("Port {} is available.", port);
        return ExitCode::SUCCESS;
    }

    for entry in &listeners {
        println!(
            "Port {} is in use by {} (PID {}, {}).",
            port,
            entry.process_name,
            entry.process.pid,
            entry.bind_label()
        );
    }
    if let Some(d) = diag {
        println!(
            "Port {} is reserved by WinNAT excluded range {} to {}.",
            port, d.blocking_range.start_port, d.blocking_range.end_port
        );
        if let Some(free) = d.suggested_free_port {
            println!("Nearest free port: :{}", free);
        }
        println!("Reset command: {}", d.reset_command);
    }
    ExitCode::from(1)
}

fn cmd_kill(port: u16, as_json: bool) -> ExitCode {
    let snapshot = scan_listening_ports();
    let matches: Vec<&PortEntry> = snapshot.entries.iter().filter(|e| e.port == port).collect();

    if matches.is_empty() {
        if as_json {
            let mut obj = BTreeMap::new();
            obj.insert("port".to_string(), JsonValue::Number(port as f64));
            obj.insert(
                "status".to_string(),
                JsonValue::String("not_found".to_string()),
            );
            println!("{}", JsonValue::Object(obj).to_json_string());
        } else {
            eprintln!("No listening process found on port {}.", port);
        }
        return ExitCode::from(1);
    }

    let mut json_results = Vec::new();
    let mut exit_code = ExitCode::SUCCESS;

    for entry in matches {
        let outcome = kill_process_tree(entry);
        if !matches!(outcome, KillOutcome::Terminated { .. }) {
            exit_code = ExitCode::from(1);
        }
        if as_json {
            let mut item = BTreeMap::new();
            item.insert(
                "pid".to_string(),
                JsonValue::Number(entry.process.pid as f64),
            );
            item.insert(
                "process".to_string(),
                JsonValue::String(entry.process_name.clone()),
            );
            item.insert("outcome".to_string(), kill_outcome_to_json(&outcome));
            json_results.push(JsonValue::Object(item));
        } else {
            match outcome {
                KillOutcome::Terminated { terminated_pids } => {
                    println!(
                        "Stopped {} on port {} ({} process(es)).",
                        entry.process_name, port, terminated_pids
                    );
                }
                KillOutcome::PidReused => {
                    eprintln!("Aborted: PID {} was reused by OS.", entry.process.pid);
                }
                KillOutcome::BlockedByPolicy(KillPolicy::BridgeProtected { reason }) => {
                    eprintln!("Refused: {}", reason);
                }
                KillOutcome::BlockedByPolicy(KillPolicy::SystemProtected) => {
                    eprintln!(
                        "Refused: {} is a protected Windows system process.",
                        entry.process_name
                    );
                }
                KillOutcome::BlockedByPolicy(KillPolicy::RequiresElevation)
                | KillOutcome::AccessDenied => {
                    eprintln!(
                        "Access denied stopping {} (PID {}). Run from an elevated terminal.",
                        entry.process_name, entry.process.pid
                    );
                }
                KillOutcome::BlockedByPolicy(KillPolicy::Allowed) => {}
                KillOutcome::NotFound => {
                    println!("Process {} already exited.", entry.process_name);
                }
                KillOutcome::Failed(err) => {
                    eprintln!("Failed to stop {}: {}", entry.process_name, err);
                }
            }
        }
    }

    if as_json {
        let mut obj = BTreeMap::new();
        obj.insert("port".to_string(), JsonValue::Number(port as f64));
        obj.insert("results".to_string(), JsonValue::Array(json_results));
        println!("{}", JsonValue::Object(obj).to_json_string());
    }
    exit_code
}

fn truncate(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        s.to_string()
    } else {
        let head: String = s.chars().take(max.saturating_sub(3)).collect();
        format!("{}...", head)
    }
}

fn cmd_workspace(args: &[String], as_json: bool) -> ExitCode {
    let sub = args.first().map(|s| s.as_str()).unwrap_or("");
    let path_arg = args.get(1).map(|s| s.as_str());

    match sub {
        "inspect" => {
            let Some(path_str) = path_arg else {
                eprintln!("Usage: portling-cli workspace inspect <portling.toml> [--json]");
                return ExitCode::from(2);
            };
            let spec = match WorkspaceSpec::load(Path::new(path_str)) {
                Ok(s) => s,
                Err(err) => {
                    eprintln!("Error: {}", err);
                    return ExitCode::from(1);
                }
            };
            let trust = TrustStore::load_default().check(&spec.file_path, &spec.raw_content);
            let snapshot = scan_listening_ports();
            let excluded = query_excluded_tcp_ports();
            let conflicts = detect_workspace_conflicts(&spec, &snapshot.entries, &excluded);

            if as_json {
                println!(
                    "{}",
                    workspace_to_json(&spec, &trust, &conflicts).to_json_string()
                );
                return ExitCode::SUCCESS;
            }

            println!("Workspace: {}", spec.name);
            println!("File:      {}", spec.file_path.display());
            match &trust {
                TrustStatus::Trusted { sha256 } => {
                    println!("Trust:     Trusted (SHA-256 {}...)", &sha256[..12]);
                }
                TrustStatus::UntrustedNew { sha256 } => {
                    println!(
                        "Trust:     Untrusted (new file, SHA-256 {}...)",
                        &sha256[..12]
                    );
                }
                TrustStatus::HashChanged {
                    previous_sha256,
                    current_sha256,
                } => {
                    println!(
                        "Trust:     Modified (re-approval required: {}... -> {}...)",
                        &previous_sha256[..12],
                        &current_sha256[..12]
                    );
                }
            }
            let ordered = spec.topological_order().unwrap_or_default();
            println!();
            println!("Startup Order ({} services):", ordered.len());
            for (idx, svc) in ordered.into_iter().enumerate() {
                let port_str = svc
                    .port
                    .map(|p| format!(":{}", p))
                    .unwrap_or_else(|| "no port".to_string());
                let deps = if svc.depends_on.is_empty() {
                    String::new()
                } else {
                    format!("  after [{}]", svc.depends_on.join(", "))
                };
                println!(
                    "  {}. {}  ({})  {}{}",
                    idx + 1,
                    svc.id,
                    port_str,
                    svc.cmd,
                    deps
                );
            }
            if !conflicts.is_empty() {
                println!();
                println!("Pre-flight Conflicts ({}):", conflicts.len());
                for c in &conflicts {
                    println!("  {}  :{}  {}", c.service_id(), c.port(), c.summary());
                }
            }
            ExitCode::SUCCESS
        }
        "trust" => {
            let Some(path_str) = path_arg else {
                eprintln!("Usage: portling-cli workspace trust <portling.toml>");
                return ExitCode::from(2);
            };
            let spec = match WorkspaceSpec::load(Path::new(path_str)) {
                Ok(s) => s,
                Err(err) => {
                    eprintln!("Error: {}", err);
                    return ExitCode::from(1);
                }
            };
            let mut store = TrustStore::load_default();
            match store.approve(&spec.file_path, &spec.raw_content) {
                Ok(hash) => {
                    println!(
                        "Trusted '{}' (SHA-256 {}...).",
                        spec.file_path.display(),
                        &hash[..12]
                    );
                    ExitCode::SUCCESS
                }
                Err(err) => {
                    eprintln!("Error: {}", err);
                    ExitCode::from(1)
                }
            }
        }
        "revoke" => {
            let Some(path_str) = path_arg else {
                eprintln!("Usage: portling-cli workspace revoke <portling.toml>");
                return ExitCode::from(2);
            };
            let mut store = TrustStore::load_default();
            match store.revoke(Path::new(path_str)) {
                Ok(true) => {
                    println!("Revoked trust for '{}'.", path_str);
                    ExitCode::SUCCESS
                }
                Ok(false) => {
                    println!("No trust entry found for '{}'.", path_str);
                    ExitCode::SUCCESS
                }
                Err(err) => {
                    eprintln!("Error: {}", err);
                    ExitCode::from(1)
                }
            }
        }
        _ => {
            eprintln!("Usage:");
            eprintln!("  portling-cli workspace inspect <portling.toml> [--json]");
            eprintln!("  portling-cli workspace trust <portling.toml>");
            eprintln!("  portling-cli workspace revoke <portling.toml>");
            ExitCode::from(2)
        }
    }
}

fn print_help() {
    println!("Portling CLI v{}", env!("CARGO_PKG_VERSION"));
    println!();
    println!("Usage:");
    println!("  portling-cli ls [--all] [--json]");
    println!("  portling-cli inspect <port> [--peek] [--json]");
    println!("  portling-cli check <port> [--json]");
    println!("  portling-cli kill <port> [--json]");
    println!("  portling-cli workspace inspect <portling.toml> [--json]");
    println!("  portling-cli workspace trust <portling.toml>");
    println!("  portling-cli workspace revoke <portling.toml>");
    println!("  portling-cli --mcp");
}
