use std::collections::BTreeMap;

use portling_core::{
    HttpPeekResult, KillOutcome, KillPolicy, PortEntry, PortProtocol, ProcessCategory, ReadyCheck,
    TrustStatus, WinNatDiagnostic, WorkspaceConflict, WorkspaceSpec,
};

/// Minimal zero-dependency JSON value & parser/serializer for CLI `--json` and MCP stdio.
#[derive(Clone, Debug, PartialEq)]
pub enum JsonValue {
    Null,
    Bool(bool),
    Number(f64),
    String(String),
    Array(Vec<JsonValue>),
    Object(BTreeMap<String, JsonValue>),
}

impl JsonValue {
    pub fn as_str(&self) -> Option<&str> {
        match self {
            JsonValue::String(s) => Some(s.as_str()),
            _ => None,
        }
    }

    pub fn as_bool(&self) -> Option<bool> {
        match self {
            JsonValue::Bool(b) => Some(*b),
            _ => None,
        }
    }

    pub fn as_u64(&self) -> Option<u64> {
        match self {
            JsonValue::Number(n) if *n >= 0.0 && n.fract() == 0.0 => Some(*n as u64),
            _ => None,
        }
    }

    pub fn get(&self, key: &str) -> Option<&JsonValue> {
        match self {
            JsonValue::Object(map) => map.get(key),
            _ => None,
        }
    }

    pub fn to_json_string(&self) -> String {
        let mut out = String::new();
        self.write_to(&mut out);
        out
    }

    fn write_to(&self, out: &mut String) {
        match self {
            JsonValue::Null => out.push_str("null"),
            JsonValue::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
            JsonValue::Number(n) => {
                if n.is_finite() {
                    if n.fract() == 0.0 && *n >= i64::MIN as f64 && *n <= i64::MAX as f64 {
                        out.push_str(&format!("{}", *n as i64));
                    } else {
                        out.push_str(&format!("{}", n));
                    }
                } else {
                    out.push_str("null");
                }
            }
            JsonValue::String(s) => write_escaped_str(s, out),
            JsonValue::Array(items) => {
                out.push('[');
                for (i, item) in items.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    item.write_to(out);
                }
                out.push(']');
            }
            JsonValue::Object(map) => {
                out.push('{');
                for (i, (k, v)) in map.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    write_escaped_str(k, out);
                    out.push(':');
                    v.write_to(out);
                }
                out.push('}');
            }
        }
    }
}

pub fn write_escaped_str(s: &str, out: &mut String) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
}

pub fn parse_json(input: &str) -> Result<JsonValue, String> {
    let mut parser = Parser {
        bytes: input.as_bytes(),
        pos: 0,
    };
    let val = parser.parse_value()?;
    parser.skip_ws();
    if parser.pos != parser.bytes.len() {
        return Err("Trailing characters after JSON value".to_string());
    }
    Ok(val)
}

struct Parser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Parser<'a> {
    fn skip_ws(&mut self) {
        while self.pos < self.bytes.len()
            && matches!(self.bytes[self.pos], b' ' | b'\n' | b'\r' | b'\t')
        {
            self.pos += 1;
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn parse_value(&mut self) -> Result<JsonValue, String> {
        self.skip_ws();
        match self.peek() {
            Some(b'n') => self.expect_literal(b"null", JsonValue::Null),
            Some(b't') => self.expect_literal(b"true", JsonValue::Bool(true)),
            Some(b'f') => self.expect_literal(b"false", JsonValue::Bool(false)),
            Some(b'"') => self.parse_string().map(JsonValue::String),
            Some(b'[') => self.parse_array(),
            Some(b'{') => self.parse_object(),
            Some(b'-' | b'0'..=b'9') => self.parse_number(),
            _ => Err(format!("Unexpected token at byte {}", self.pos)),
        }
    }

    fn expect_literal(&mut self, lit: &[u8], value: JsonValue) -> Result<JsonValue, String> {
        if self.bytes[self.pos..].starts_with(lit) {
            self.pos += lit.len();
            Ok(value)
        } else {
            Err(format!("Invalid literal at byte {}", self.pos))
        }
    }

    fn parse_string(&mut self) -> Result<String, String> {
        self.pos += 1; // opening '"'
        let mut out = String::new();
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            self.pos += 1;
            match b {
                b'"' => return Ok(out),
                b'\\' => {
                    if self.pos >= self.bytes.len() {
                        return Err("Unterminated escape".to_string());
                    }
                    let esc = self.bytes[self.pos];
                    self.pos += 1;
                    match esc {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\u{0008}'),
                        b'f' => out.push('\u{000C}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            if self.pos + 4 > self.bytes.len() {
                                return Err("Invalid unicode escape".to_string());
                            }
                            let hex = std::str::from_utf8(&self.bytes[self.pos..self.pos + 4])
                                .map_err(|_| "Invalid UTF-8 in unicode escape")?;
                            let code = u32::from_str_radix(hex, 16)
                                .map_err(|_| "Invalid hex in unicode escape")?;
                            self.pos += 4;
                            if let Some(ch) = char::from_u32(code) {
                                out.push(ch);
                            }
                        }
                        _ => return Err("Unknown escape sequence".to_string()),
                    }
                }
                _ => {
                    let start = self.pos - 1;
                    while self.pos < self.bytes.len()
                        && self.bytes[self.pos] != b'"'
                        && self.bytes[self.pos] != b'\\'
                    {
                        self.pos += 1;
                    }
                    let chunk = std::str::from_utf8(&self.bytes[start..self.pos])
                        .map_err(|_| "Invalid UTF-8 in string")?;
                    out.push_str(chunk);
                }
            }
        }
        Err("Unterminated JSON string".to_string())
    }

    fn parse_number(&mut self) -> Result<JsonValue, String> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        while let Some(b'0'..=b'9' | b'.' | b'e' | b'E' | b'+' | b'-') = self.peek() {
            self.pos += 1;
        }
        let s = std::str::from_utf8(&self.bytes[start..self.pos])
            .map_err(|_| "Invalid UTF-8 in number")?;
        let n = s
            .parse::<f64>()
            .map_err(|_| format!("Invalid number: {}", s))?;
        Ok(JsonValue::Number(n))
    }

    fn parse_array(&mut self) -> Result<JsonValue, String> {
        self.pos += 1; // '['
        let mut items = Vec::new();
        self.skip_ws();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(JsonValue::Array(items));
        }
        loop {
            items.push(self.parse_value()?);
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b']') => {
                    self.pos += 1;
                    return Ok(JsonValue::Array(items));
                }
                _ => return Err(format!("Expected ',' or ']' at byte {}", self.pos)),
            }
        }
    }

    fn parse_object(&mut self) -> Result<JsonValue, String> {
        self.pos += 1; // '{'
        let mut map = BTreeMap::new();
        self.skip_ws();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(JsonValue::Object(map));
        }
        loop {
            self.skip_ws();
            if self.peek() != Some(b'"') {
                return Err(format!("Expected object key string at byte {}", self.pos));
            }
            let key = self.parse_string()?;
            self.skip_ws();
            if self.peek() != Some(b':') {
                return Err(format!("Expected ':' at byte {}", self.pos));
            }
            self.pos += 1;
            let val = self.parse_value()?;
            map.insert(key, val);
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b'}') => {
                    self.pos += 1;
                    return Ok(JsonValue::Object(map));
                }
                _ => return Err(format!("Expected ',' or '}}' at byte {}", self.pos)),
            }
        }
    }
}

pub fn entry_to_json(entry: &PortEntry) -> JsonValue {
    let mut obj = BTreeMap::new();
    obj.insert("port".to_string(), JsonValue::Number(entry.port as f64));
    obj.insert("bind".to_string(), JsonValue::String(entry.bind_label()));
    obj.insert(
        "pid".to_string(),
        JsonValue::Number(entry.process.pid as f64),
    );
    obj.insert(
        "process".to_string(),
        JsonValue::String(entry.process_name.clone()),
    );
    obj.insert(
        "category".to_string(),
        JsonValue::String(
            match entry.category {
                ProcessCategory::Dev => "dev",
                ProcessCategory::BridgeWsl => "wsl2_bridge",
                ProcessCategory::BridgeDocker => "docker_proxy",
                ProcessCategory::System => "system",
                ProcessCategory::ElevatedUnknown => "elevated",
            }
            .to_string(),
        ),
    );
    obj.insert(
        "protocol".to_string(),
        JsonValue::String(match entry.protocol {
            PortProtocol::HttpLike => "http".to_string(),
            PortProtocol::Database(db) => db.to_string(),
            PortProtocol::TcpOther => "tcp".to_string(),
        }),
    );
    obj.insert(
        "kill_policy".to_string(),
        JsonValue::String(
            match entry.kill_policy {
                KillPolicy::Allowed => "allowed",
                KillPolicy::RequiresElevation => "requires_elevation",
                KillPolicy::BridgeProtected { .. } => "bridge_protected",
                KillPolicy::SystemProtected => "system_protected",
            }
            .to_string(),
        ),
    );
    obj.insert("is_orphan".to_string(), JsonValue::Bool(entry.is_orphan));

    if let Some(ref fw) = entry.framework {
        obj.insert("framework".to_string(), JsonValue::String(fw.clone()));
    }
    if let Some(ref project) = entry.project_label {
        obj.insert("project".to_string(), JsonValue::String(project.clone()));
    }
    if let Some(ref parent) = entry.parent_label {
        obj.insert("parent".to_string(), JsonValue::String(parent.clone()));
    }
    if let Some(ref cwd) = entry.cwd {
        obj.insert(
            "cwd".to_string(),
            JsonValue::String(cwd.to_string_lossy().into_owned()),
        );
    }
    if let Some(ref exe) = entry.exe_path {
        obj.insert(
            "exe_path".to_string(),
            JsonValue::String(exe.to_string_lossy().into_owned()),
        );
    }
    if let Some(ref cmd) = entry.command_line {
        obj.insert("command_line".to_string(), JsonValue::String(cmd.clone()));
    }
    if let Some(mem) = entry.memory_mb {
        obj.insert("memory_mb".to_string(), JsonValue::Number(mem as f64));
    }
    if let Some(cpu) = entry.cpu_percent {
        obj.insert("cpu_percent".to_string(), JsonValue::Number(cpu as f64));
    }
    if let Some(up) = entry.uptime_secs {
        obj.insert("uptime_secs".to_string(), JsonValue::Number(up as f64));
    }
    if let Some(ref wsl) = entry.wsl_info {
        let mut wobj = BTreeMap::new();
        wobj.insert(
            "linux_pid".to_string(),
            JsonValue::Number(wsl.linux_pid as f64),
        );
        wobj.insert(
            "process".to_string(),
            JsonValue::String(wsl.process_name.clone()),
        );
        if let Some(ref wcwd) = wsl.cwd {
            wobj.insert("cwd".to_string(), JsonValue::String(wcwd.clone()));
        }
        obj.insert("wsl".to_string(), JsonValue::Object(wobj));
    }
    JsonValue::Object(obj)
}

pub fn winnat_to_json(diag: &WinNatDiagnostic) -> JsonValue {
    let mut obj = BTreeMap::new();
    obj.insert(
        "queried_port".to_string(),
        JsonValue::Number(diag.queried_port as f64),
    );
    obj.insert(
        "range_start".to_string(),
        JsonValue::Number(diag.blocking_range.start_port as f64),
    );
    obj.insert(
        "range_end".to_string(),
        JsonValue::Number(diag.blocking_range.end_port as f64),
    );
    if let Some(free) = diag.suggested_free_port {
        obj.insert(
            "suggested_free_port".to_string(),
            JsonValue::Number(free as f64),
        );
    }
    obj.insert(
        "reset_command".to_string(),
        JsonValue::String(diag.reset_command.to_string()),
    );
    JsonValue::Object(obj)
}

pub fn peek_to_json(peek: &HttpPeekResult) -> JsonValue {
    let mut obj = BTreeMap::new();
    obj.insert(
        "status_code".to_string(),
        JsonValue::Number(peek.status_code as f64),
    );
    obj.insert("reason".to_string(), JsonValue::String(peek.reason.clone()));
    if let Some(ref title) = peek.title {
        obj.insert("title".to_string(), JsonValue::String(title.clone()));
    }
    JsonValue::Object(obj)
}

pub fn kill_outcome_to_json(outcome: &KillOutcome) -> JsonValue {
    let mut obj = BTreeMap::new();
    match outcome {
        KillOutcome::Terminated { terminated_pids } => {
            obj.insert(
                "status".to_string(),
                JsonValue::String("terminated".to_string()),
            );
            obj.insert(
                "terminated_pids".to_string(),
                JsonValue::Number(*terminated_pids as f64),
            );
        }
        KillOutcome::PidReused => {
            obj.insert(
                "status".to_string(),
                JsonValue::String("pid_reused".to_string()),
            );
        }
        KillOutcome::BlockedByPolicy(policy) => {
            obj.insert(
                "status".to_string(),
                JsonValue::String("blocked".to_string()),
            );
            let reason = match policy {
                KillPolicy::BridgeProtected { reason } => (*reason).to_string(),
                KillPolicy::SystemProtected => "Protected Windows system process".to_string(),
                KillPolicy::RequiresElevation => "Administrator elevation required".to_string(),
                KillPolicy::Allowed => "Allowed".to_string(),
            };
            obj.insert("reason".to_string(), JsonValue::String(reason));
        }
        KillOutcome::AccessDenied => {
            obj.insert(
                "status".to_string(),
                JsonValue::String("access_denied".to_string()),
            );
        }
        KillOutcome::NotFound => {
            obj.insert(
                "status".to_string(),
                JsonValue::String("not_found".to_string()),
            );
        }
        KillOutcome::Failed(err) => {
            obj.insert(
                "status".to_string(),
                JsonValue::String("failed".to_string()),
            );
            obj.insert("error".to_string(), JsonValue::String(err.clone()));
        }
    }
    JsonValue::Object(obj)
}

pub fn workspace_to_json(
    spec: &WorkspaceSpec,
    trust: &TrustStatus,
    conflicts: &[WorkspaceConflict],
) -> JsonValue {
    let mut obj = BTreeMap::new();
    obj.insert("name".to_string(), JsonValue::String(spec.name.clone()));
    obj.insert(
        "path".to_string(),
        JsonValue::String(spec.file_path.to_string_lossy().into_owned()),
    );

    let mut trust_obj = BTreeMap::new();
    match trust {
        TrustStatus::Trusted { sha256 } => {
            trust_obj.insert(
                "status".to_string(),
                JsonValue::String("trusted".to_string()),
            );
            trust_obj.insert("sha256".to_string(), JsonValue::String(sha256.clone()));
        }
        TrustStatus::UntrustedNew { sha256 } => {
            trust_obj.insert(
                "status".to_string(),
                JsonValue::String("untrusted_new".to_string()),
            );
            trust_obj.insert("sha256".to_string(), JsonValue::String(sha256.clone()));
        }
        TrustStatus::HashChanged {
            previous_sha256,
            current_sha256,
        } => {
            trust_obj.insert(
                "status".to_string(),
                JsonValue::String("hash_changed".to_string()),
            );
            trust_obj.insert(
                "previous_sha256".to_string(),
                JsonValue::String(previous_sha256.clone()),
            );
            trust_obj.insert(
                "sha256".to_string(),
                JsonValue::String(current_sha256.clone()),
            );
        }
    }
    obj.insert("trust".to_string(), JsonValue::Object(trust_obj));

    let ordered = spec.topological_order().unwrap_or_default();
    let services = ordered
        .into_iter()
        .map(|svc| {
            let mut s = BTreeMap::new();
            s.insert("id".to_string(), JsonValue::String(svc.id.clone()));
            s.insert("name".to_string(), JsonValue::String(svc.name.clone()));
            s.insert("cmd".to_string(), JsonValue::String(svc.cmd.clone()));
            s.insert(
                "cwd".to_string(),
                JsonValue::String(svc.cwd.to_string_lossy().into_owned()),
            );
            if let Some(p) = svc.port {
                s.insert("port".to_string(), JsonValue::Number(p as f64));
            }
            s.insert(
                "depends_on".to_string(),
                JsonValue::Array(
                    svc.depends_on
                        .iter()
                        .map(|d| JsonValue::String(d.clone()))
                        .collect(),
                ),
            );
            match &svc.ready_check {
                ReadyCheck::None => {}
                ReadyCheck::Tcp => {
                    s.insert(
                        "ready_check".to_string(),
                        JsonValue::String("tcp".to_string()),
                    );
                }
                ReadyCheck::Http { port, path } => {
                    s.insert(
                        "ready_check".to_string(),
                        JsonValue::String(format!("http://localhost:{}{}", port, path)),
                    );
                }
            }
            JsonValue::Object(s)
        })
        .collect();
    obj.insert("startup_order".to_string(), JsonValue::Array(services));

    let conflict_vals = conflicts
        .iter()
        .map(|c| {
            let mut co = BTreeMap::new();
            co.insert(
                "service_id".to_string(),
                JsonValue::String(c.service_id().to_string()),
            );
            co.insert("port".to_string(), JsonValue::Number(c.port() as f64));
            co.insert("summary".to_string(), JsonValue::String(c.summary()));
            JsonValue::Object(co)
        })
        .collect();
    obj.insert("conflicts".to_string(), JsonValue::Array(conflict_vals));

    JsonValue::Object(obj)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trips_json_rpc_request() {
        let raw = r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"inspect_port","arguments":{"port":3000,"peek_http":true}}}"#;
        let parsed = parse_json(raw).expect("valid JSON");
        assert_eq!(
            parsed.get("method").and_then(|v| v.as_str()),
            Some("tools/call")
        );
        assert_eq!(
            parsed
                .get("params")
                .and_then(|p| p.get("arguments"))
                .and_then(|a| a.get("port"))
                .and_then(|v| v.as_u64()),
            Some(3000)
        );
    }
}
