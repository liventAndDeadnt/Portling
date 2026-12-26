use std::collections::BTreeMap;
use std::io::{self, BufRead, Write};
use std::path::Path;

use portling_core::{
    detect_workspace_conflicts, diagnose_port, is_dev_mode_visible, kill_process_tree,
    peek_localhost_http, query_excluded_tcp_ports, scan_listening_ports, KillOutcome, TrustStore,
    WorkspaceSpec,
};

use crate::json::{
    entry_to_json, kill_outcome_to_json, parse_json, peek_to_json, winnat_to_json,
    workspace_to_json, JsonValue,
};

/// Runs the local Model Context Protocol (MCP) JSON-RPC 2.0 server over stdio.
pub fn run_mcp_stdio() {
    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut out = stdout.lock();

    for line in stdin.lock().lines() {
        let Ok(raw) = line else {
            break;
        };
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }

        let response = match parse_json(trimmed) {
            Ok(req) => handle_request(&req),
            Err(err) => Some(jsonrpc_error(JsonValue::Null, -32700, &err)),
        };

        if let Some(resp) = response {
            let _ = writeln!(out, "{}", resp.to_json_string());
            let _ = out.flush();
        }
    }
}

fn handle_request(req: &JsonValue) -> Option<JsonValue> {
    let method = req.get("method").and_then(|v| v.as_str()).unwrap_or("");
    let id = req.get("id").cloned();

    // JSON-RPC notifications (no `id`) must not emit a response.
    let id = id?;

    match method {
        "initialize" => {
            let mut result = BTreeMap::new();
            result.insert(
                "protocolVersion".to_string(),
                JsonValue::String("2024-11-05".to_string()),
            );

            let mut tools_cap = BTreeMap::new();
            tools_cap.insert("listChanged".to_string(), JsonValue::Bool(false));
            let mut caps = BTreeMap::new();
            caps.insert("tools".to_string(), JsonValue::Object(tools_cap));
            result.insert("capabilities".to_string(), JsonValue::Object(caps));

            let mut info = BTreeMap::new();
            info.insert(
                "name".to_string(),
                JsonValue::String("portling".to_string()),
            );
            info.insert(
                "version".to_string(),
                JsonValue::String(env!("CARGO_PKG_VERSION").to_string()),
            );
            result.insert("serverInfo".to_string(), JsonValue::Object(info));

            Some(jsonrpc_result(id, JsonValue::Object(result)))
        }
        "ping" => Some(jsonrpc_result(id, JsonValue::Object(BTreeMap::new()))),
        "tools/list" => {
            let mut result = BTreeMap::new();
            result.insert("tools".to_string(), JsonValue::Array(build_tool_schemas()));
            Some(jsonrpc_result(id, JsonValue::Object(result)))
        }
        "tools/call" => {
            let params = req.get("params");
            let name = params
                .and_then(|p| p.get("name"))
                .and_then(|v| v.as_str())
                .unwrap_or("");
            let args = params.and_then(|p| p.get("arguments"));
            let (payload, is_err) = dispatch_tool(name, args);
            Some(jsonrpc_result(id, wrap_tool_result(&payload, is_err)))
        }
        _ => Some(jsonrpc_error(
            id,
            -32601,
            &format!("Method not found: {}", method),
        )),
    }
}

fn dispatch_tool(name: &str, args: Option<&JsonValue>) -> (JsonValue, bool) {
    match name {
        "list_ports" => {
            let include_all = args
                .and_then(|a| a.get("include_all"))
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            let snapshot = scan_listening_ports();
            let items: Vec<JsonValue> = snapshot
                .entries
                .iter()
                .filter(|e| include_all || is_dev_mode_visible(e))
                .map(entry_to_json)
                .collect();

            let mut out = BTreeMap::new();
            out.insert("include_all".to_string(), JsonValue::Bool(include_all));
            out.insert(
                "scan_duration_ms".to_string(),
                JsonValue::Number(snapshot.scan_duration_ms as f64),
            );
            out.insert("count".to_string(), JsonValue::Number(items.len() as f64));
            out.insert("ports".to_string(), JsonValue::Array(items));
            (JsonValue::Object(out), false)
        }
        "inspect_port" => {
            let Some(port) = extract_port_arg(args) else {
                return (
                    error_obj("Missing or invalid 'port' argument (1-65535)"),
                    true,
                );
            };
            let peek_http = args
                .and_then(|a| a.get("peek_http"))
                .and_then(|v| v.as_bool())
                .unwrap_or(false);

            let snapshot = scan_listening_ports();
            let matches: Vec<_> = snapshot.entries.iter().filter(|e| e.port == port).collect();

            let mut out = BTreeMap::new();
            out.insert("port".to_string(), JsonValue::Number(port as f64));
            out.insert(
                "listeners".to_string(),
                JsonValue::Array(matches.iter().map(|e| entry_to_json(e)).collect()),
            );

            if peek_http && matches.iter().any(|e| e.can_open_in_browser()) {
                match peek_localhost_http(port) {
                    Ok(peek) => {
                        out.insert("http_peek".to_string(), peek_to_json(&peek));
                    }
                    Err(err) => {
                        out.insert("http_peek_error".to_string(), JsonValue::String(err));
                    }
                }
            }

            if matches.is_empty() {
                let excluded = query_excluded_tcp_ports();
                let occupied: Vec<u16> = snapshot.entries.iter().map(|e| e.port).collect();
                if let Some(diag) = diagnose_port(port, &excluded, &occupied) {
                    out.insert("winnat_blocked".to_string(), winnat_to_json(&diag));
                }
            }
            (JsonValue::Object(out), false)
        }
        "check_port_availability" => {
            let Some(port) = extract_port_arg(args) else {
                return (
                    error_obj("Missing or invalid 'port' argument (1-65535)"),
                    true,
                );
            };
            let snapshot = scan_listening_ports();
            let listeners: Vec<JsonValue> = snapshot
                .entries
                .iter()
                .filter(|e| e.port == port)
                .map(entry_to_json)
                .collect();
            let excluded = query_excluded_tcp_ports();
            let occupied: Vec<u16> = snapshot.entries.iter().map(|e| e.port).collect();
            let diag = diagnose_port(port, &excluded, &occupied);

            let available = listeners.is_empty() && diag.is_none();
            let mut out = BTreeMap::new();
            out.insert("port".to_string(), JsonValue::Number(port as f64));
            out.insert("available".to_string(), JsonValue::Bool(available));
            out.insert("listeners".to_string(), JsonValue::Array(listeners));
            if let Some(d) = diag {
                out.insert("winnat_blocked".to_string(), winnat_to_json(&d));
            }
            (JsonValue::Object(out), false)
        }
        "kill_port" => {
            let Some(port) = extract_port_arg(args) else {
                return (
                    error_obj("Missing or invalid 'port' argument (1-65535)"),
                    true,
                );
            };
            let snapshot = scan_listening_ports();
            let matches: Vec<_> = snapshot.entries.iter().filter(|e| e.port == port).collect();
            if matches.is_empty() {
                return (
                    error_obj(&format!("No active listener found on port {}", port)),
                    true,
                );
            }

            let mut results = Vec::new();
            let mut any_error = false;
            for entry in matches {
                let outcome = kill_process_tree(entry);
                if !matches!(outcome, KillOutcome::Terminated { .. }) {
                    any_error = true;
                }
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
                results.push(JsonValue::Object(item));
            }

            let mut out = BTreeMap::new();
            out.insert("port".to_string(), JsonValue::Number(port as f64));
            out.insert("results".to_string(), JsonValue::Array(results));
            (JsonValue::Object(out), any_error)
        }
        "inspect_workspace" => {
            let Some(path_str) = args.and_then(|a| a.get("path")).and_then(|v| v.as_str()) else {
                return (
                    error_obj("Missing 'path' argument pointing to portling.toml"),
                    true,
                );
            };
            let spec = match WorkspaceSpec::load(Path::new(path_str)) {
                Ok(s) => s,
                Err(err) => return (error_obj(&err), true),
            };
            let trust = TrustStore::load_default().check(&spec.file_path, &spec.raw_content);
            let snapshot = scan_listening_ports();
            let excluded = query_excluded_tcp_ports();
            let conflicts = detect_workspace_conflicts(&spec, &snapshot.entries, &excluded);
            (workspace_to_json(&spec, &trust, &conflicts), false)
        }
        other => (error_obj(&format!("Unknown tool: {}", other)), true),
    }
}

fn extract_port_arg(args: Option<&JsonValue>) -> Option<u16> {
    let raw = args?.get("port")?.as_u64()?;
    if (1..=65535).contains(&raw) {
        Some(raw as u16)
    } else {
        None
    }
}

fn error_obj(msg: &str) -> JsonValue {
    let mut obj = BTreeMap::new();
    obj.insert("error".to_string(), JsonValue::String(msg.to_string()));
    JsonValue::Object(obj)
}

fn wrap_tool_result(payload: &JsonValue, is_error: bool) -> JsonValue {
    let mut text_block = BTreeMap::new();
    text_block.insert("type".to_string(), JsonValue::String("text".to_string()));
    text_block.insert(
        "text".to_string(),
        JsonValue::String(payload.to_json_string()),
    );

    let mut result = BTreeMap::new();
    result.insert(
        "content".to_string(),
        JsonValue::Array(vec![JsonValue::Object(text_block)]),
    );
    result.insert("isError".to_string(), JsonValue::Bool(is_error));
    JsonValue::Object(result)
}

fn jsonrpc_result(id: JsonValue, result: JsonValue) -> JsonValue {
    let mut obj = BTreeMap::new();
    obj.insert("jsonrpc".to_string(), JsonValue::String("2.0".to_string()));
    obj.insert("id".to_string(), id);
    obj.insert("result".to_string(), result);
    JsonValue::Object(obj)
}

fn jsonrpc_error(id: JsonValue, code: i32, message: &str) -> JsonValue {
    let mut err = BTreeMap::new();
    err.insert("code".to_string(), JsonValue::Number(code as f64));
    err.insert(
        "message".to_string(),
        JsonValue::String(message.to_string()),
    );

    let mut obj = BTreeMap::new();
    obj.insert("jsonrpc".to_string(), JsonValue::String("2.0".to_string()));
    obj.insert("id".to_string(), id);
    obj.insert("error".to_string(), JsonValue::Object(err));
    JsonValue::Object(obj)
}

fn build_tool_schemas() -> Vec<JsonValue> {
    vec![
        tool_def(
            "list_ports",
            "List active local TCP listening ports with dev context, project roots, frameworks, lineage, and memory metrics.",
            &[("include_all", "boolean", "Include Windows system and non-dev listeners")],
            &[],
        ),
        tool_def(
            "inspect_port",
            "Inspect processes listening on a specific TCP port, with optional localhost HTTP peek and WinNAT diagnostics.",
            &[
                ("port", "integer", "TCP port number (1-65535)"),
                ("peek_http", "boolean", "Perform a 150ms loopback HTTP GET / probe"),
            ],
            &["port"],
        ),
        tool_def(
            "check_port_availability",
            "Check if a TCP port is free or blocked by a listener or Windows WinNAT / Hyper-V excluded port range.",
            &[("port", "integer", "TCP port number (1-65535)")],
            &["port"],
        ),
        tool_def(
            "kill_port",
            "Safely terminate the dev process tree listening on a port after PID reuse verification. Protected system and WSL2/Docker bridge processes are refused.",
            &[("port", "integer", "TCP port number (1-65535)")],
            &["port"],
        ),
        tool_def(
            "inspect_workspace",
            "Read-only inspection of a portling.toml workspace file: returns topological service startup order, SHA-256 trust status, and pre-flight port or WinNAT conflicts without executing any command.",
            &[("path", "string", "Path to a portling.toml file")],
            &["path"],
        ),
    ]
}

fn tool_def(
    name: &str,
    description: &str,
    props: &[(&str, &str, &str)],
    required: &[&str],
) -> JsonValue {
    let mut prop_map = BTreeMap::new();
    for (pname, ptype, pdesc) in props {
        let mut p = BTreeMap::new();
        p.insert("type".to_string(), JsonValue::String((*ptype).to_string()));
        p.insert(
            "description".to_string(),
            JsonValue::String((*pdesc).to_string()),
        );
        prop_map.insert((*pname).to_string(), JsonValue::Object(p));
    }

    let mut schema = BTreeMap::new();
    schema.insert("type".to_string(), JsonValue::String("object".to_string()));
    schema.insert("properties".to_string(), JsonValue::Object(prop_map));
    schema.insert(
        "required".to_string(),
        JsonValue::Array(
            required
                .iter()
                .map(|r| JsonValue::String((*r).to_string()))
                .collect(),
        ),
    );

    let mut tool = BTreeMap::new();
    tool.insert("name".to_string(), JsonValue::String(name.to_string()));
    tool.insert(
        "description".to_string(),
        JsonValue::String(description.to_string()),
    );
    tool.insert("inputSchema".to_string(), JsonValue::Object(schema));
    JsonValue::Object(tool)
}
