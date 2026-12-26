use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ReadyCheck {
    None,
    Tcp,
    Http { port: u16, path: String },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WorkspaceService {
    pub id: String,
    pub name: String,
    pub cmd: String,
    pub cwd: PathBuf,
    pub port: Option<u16>,
    pub depends_on: Vec<String>,
    pub ready_check: ReadyCheck,
}

#[derive(Clone, Debug)]
pub struct WorkspaceSpec {
    pub file_path: PathBuf,
    pub name: String,
    pub raw_content: String,
    pub services: Vec<WorkspaceService>,
}

impl WorkspaceSpec {
    pub fn load(path: &Path) -> Result<Self, String> {
        let canonical = fs::canonicalize(path)
            .map(|p| {
                let s = p.to_string_lossy();
                if let Some(stripped) = s.strip_prefix(r"\\?\") {
                    PathBuf::from(stripped)
                } else {
                    p
                }
            })
            .unwrap_or_else(|_| path.to_path_buf());
        let raw_content = fs::read_to_string(&canonical)
            .map_err(|e| format!("Failed to read {}: {}", canonical.display(), e))?;
        let base_dir = canonical
            .parent()
            .unwrap_or_else(|| Path::new("."))
            .to_path_buf();
        parse_portling_toml(&raw_content, &canonical, &base_dir)
    }

    /// Returns services in valid startup order honoring `depends_on`,
    /// failing cleanly if a cycle or unknown dependency exists.
    pub fn topological_order(&self) -> Result<Vec<&WorkspaceService>, String> {
        let by_id: HashMap<&str, &WorkspaceService> =
            self.services.iter().map(|s| (s.id.as_str(), s)).collect();

        let mut indegree: HashMap<&str, usize> = HashMap::new();
        let mut dependents: HashMap<&str, Vec<&str>> = HashMap::new();

        for svc in &self.services {
            indegree.entry(svc.id.as_str()).or_insert(0);
            for dep in &svc.depends_on {
                if !by_id.contains_key(dep.as_str()) {
                    return Err(format!(
                        "Service '{}' depends on unknown service '{}'",
                        svc.id, dep
                    ));
                }
                if dep == &svc.id {
                    return Err(format!("Service '{}' cannot depend on itself", svc.id));
                }
                *indegree.entry(svc.id.as_str()).or_insert(0) += 1;
                dependents
                    .entry(dep.as_str())
                    .or_default()
                    .push(svc.id.as_str());
            }
        }

        let mut queue: VecDeque<&str> = self
            .services
            .iter()
            .filter(|s| indegree.get(s.id.as_str()).copied().unwrap_or(0) == 0)
            .map(|s| s.id.as_str())
            .collect();

        let mut ordered = Vec::with_capacity(self.services.len());
        while let Some(id) = queue.pop_front() {
            ordered.push(by_id[id]);
            if let Some(children) = dependents.get(id) {
                for &child in children {
                    if let Some(deg) = indegree.get_mut(child) {
                        *deg -= 1;
                        if *deg == 0 {
                            queue.push_back(child);
                        }
                    }
                }
            }
        }

        if ordered.len() != self.services.len() {
            return Err("Dependency cycle detected in portling.toml".to_string());
        }

        Ok(ordered)
    }
}

/// Zero-dependency strict parser for declarative `portling.toml` workspace files.
pub fn parse_portling_toml(
    content: &str,
    file_path: &Path,
    base_dir: &Path,
) -> Result<WorkspaceSpec, String> {
    let mut workspace_name: Option<String> = None;
    let mut section = Section::Root;
    let mut raw_services: BTreeMap<String, PartialService> = BTreeMap::new();
    let mut service_order: Vec<String> = Vec::new();

    for (line_idx, raw_line) in content.lines().enumerate() {
        let line_no = line_idx + 1;
        let line = strip_toml_comment(raw_line).trim();
        if line.is_empty() {
            continue;
        }

        if line.starts_with('[') && line.ends_with(']') {
            let header = line[1..line.len() - 1].trim();
            if header == "workspace" {
                section = Section::Workspace;
            } else if let Some(id) = header.strip_prefix("services.") {
                let id = id.trim().trim_matches('"').to_string();
                if id.is_empty() {
                    return Err(format!("Line {}: empty service id", line_no));
                }
                if !raw_services.contains_key(&id) {
                    service_order.push(id.clone());
                    raw_services.insert(id.clone(), PartialService::default());
                }
                section = Section::Service(id);
            } else {
                return Err(format!(
                    "Line {}: unsupported section '[{}]'",
                    line_no, header
                ));
            }
            continue;
        }

        let Some((k, v)) = line.split_once('=') else {
            return Err(format!("Line {}: expected key = value", line_no));
        };
        let key = k.trim();
        let val = v.trim();

        match &section {
            Section::Workspace => {
                if key == "name" {
                    workspace_name = Some(parse_toml_string(val, line_no)?);
                }
            }
            Section::Service(id) => {
                let svc = raw_services.get_mut(id).expect("service section exists");
                match key {
                    "name" => svc.name = Some(parse_toml_string(val, line_no)?),
                    "cmd" => svc.cmd = Some(parse_toml_string(val, line_no)?),
                    "cwd" => svc.cwd = Some(parse_toml_string(val, line_no)?),
                    "port" => {
                        let port = val
                            .parse::<u16>()
                            .map_err(|_| format!("Line {}: invalid port '{}'", line_no, val))?;
                        if port == 0 {
                            return Err(format!("Line {}: port must be 1-65535", line_no));
                        }
                        svc.port = Some(port);
                    }
                    "depends_on" => {
                        svc.depends_on = parse_toml_string_array(val, line_no)?;
                    }
                    "ready_check" => {
                        svc.ready_check = Some(parse_toml_string(val, line_no)?);
                    }
                    _ => {}
                }
            }
            Section::Root => {}
        }
    }

    if service_order.is_empty() {
        return Err("No [services.<name>] entries defined in portling.toml".to_string());
    }

    let mut services = Vec::with_capacity(service_order.len());
    for id in service_order {
        let partial = raw_services.remove(&id).expect("service entry");
        let cmd = partial
            .cmd
            .filter(|c| !c.trim().is_empty())
            .ok_or_else(|| format!("Service '{}' is missing required 'cmd'", id))?;

        let cwd = match partial.cwd {
            Some(rel) => {
                let p = PathBuf::from(&rel);
                if p.is_absolute() {
                    p
                } else {
                    base_dir.join(p)
                }
            }
            None => base_dir.to_path_buf(),
        };

        let ready_check = parse_ready_check(partial.ready_check.as_deref(), partial.port, &id)?;

        // Deduplicate dependencies while preserving order
        let mut seen = HashSet::new();
        let mut deps = Vec::new();
        for d in partial.depends_on {
            if seen.insert(d.clone()) {
                deps.push(d);
            }
        }

        services.push(WorkspaceService {
            name: partial.name.unwrap_or_else(|| id.clone()),
            id,
            cmd,
            cwd,
            port: partial.port,
            depends_on: deps,
            ready_check,
        });
    }

    let fallback_name = base_dir
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "workspace".to_string());

    let spec = WorkspaceSpec {
        file_path: file_path.to_path_buf(),
        name: workspace_name.unwrap_or(fallback_name),
        raw_content: content.to_string(),
        services,
    };

    // Validate dependency graph eagerly so malformed files fail immediately on load.
    let _ = spec.topological_order()?;
    Ok(spec)
}

enum Section {
    Root,
    Workspace,
    Service(String),
}

#[derive(Default)]
struct PartialService {
    name: Option<String>,
    cmd: Option<String>,
    cwd: Option<String>,
    port: Option<u16>,
    depends_on: Vec<String>,
    ready_check: Option<String>,
}

fn parse_ready_check(raw: Option<&str>, port: Option<u16>, id: &str) -> Result<ReadyCheck, String> {
    let Some(val) = raw else {
        return Ok(ReadyCheck::None);
    };
    let trimmed = val.trim();
    if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("none") {
        return Ok(ReadyCheck::None);
    }
    if trimmed.eq_ignore_ascii_case("tcp") {
        if port.is_none() {
            return Err(format!(
                "Service '{}' uses ready_check = \"tcp\" without a 'port'",
                id
            ));
        }
        return Ok(ReadyCheck::Tcp);
    }
    if let Some(rest) = trimmed.strip_prefix("http://") {
        // Strictly restrict ready_check HTTP probes to loopback hosts for security!
        let (host_port, path) = match rest.find('/') {
            Some(idx) => (&rest[..idx], rest[idx..].to_string()),
            None => (rest, "/".to_string()),
        };
        let (host, parsed_port) = match host_port.rsplit_once(':') {
            Some((h, p)) => (
                h,
                p.parse::<u16>()
                    .map_err(|_| format!("Invalid port in ready_check '{}'", trimmed))?,
            ),
            None => (host_port, port.unwrap_or(80)),
        };
        if !matches!(host, "localhost" | "127.0.0.1" | "[::1]") {
            return Err(format!(
                "Service '{}' ready_check must target localhost / 127.0.0.1 (got '{}')",
                id, host
            ));
        }
        return Ok(ReadyCheck::Http {
            port: parsed_port,
            path,
        });
    }

    Err(format!(
        "Service '{}' has unsupported ready_check '{}' (use 'tcp' or 'http://localhost:<port>/path')",
        id, trimmed
    ))
}

fn strip_toml_comment(line: &str) -> &str {
    let mut in_double = false;
    let mut in_single = false;
    let mut escaped = false;
    for (idx, ch) in line.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        if ch == '\\' && in_double {
            escaped = true;
            continue;
        }
        if ch == '"' && !in_single {
            in_double = !in_double;
        } else if ch == '\'' && !in_double {
            in_single = !in_single;
        } else if ch == '#' && !in_double && !in_single {
            return &line[..idx];
        }
    }
    line
}

fn parse_toml_string(raw: &str, line_no: usize) -> Result<String, String> {
    let s = raw.trim();
    if s.starts_with('"') && s.ends_with('"') && s.len() >= 2 {
        let inner = &s[1..s.len() - 1];
        let mut out = String::with_capacity(inner.len());
        let mut chars = inner.chars();
        while let Some(c) = chars.next() {
            if c == '\\' {
                match chars.next() {
                    Some('"') => out.push('"'),
                    Some('\\') => out.push('\\'),
                    Some('n') => out.push('\n'),
                    Some('t') => out.push('\t'),
                    Some(other) => {
                        out.push('\\');
                        out.push(other);
                    }
                    None => out.push('\\'),
                }
            } else {
                out.push(c);
            }
        }
        return Ok(out);
    }
    if s.starts_with('\'') && s.ends_with('\'') && s.len() >= 2 {
        return Ok(s[1..s.len() - 1].to_string());
    }
    Err(format!(
        "Line {}: expected quoted string, got '{}'",
        line_no, s
    ))
}

fn parse_toml_string_array(raw: &str, line_no: usize) -> Result<Vec<String>, String> {
    let s = raw.trim();
    if !s.starts_with('[') || !s.ends_with(']') {
        return Err(format!("Line {}: expected array [...]", line_no));
    }
    let inner = s[1..s.len() - 1].trim();
    if inner.is_empty() {
        return Ok(Vec::new());
    }
    let mut items = Vec::new();
    for part in inner.split(',') {
        let trimmed = part.trim();
        if trimmed.is_empty() {
            continue;
        }
        items.push(parse_toml_string(trimmed, line_no)?);
    }
    Ok(items)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_prd_portling_toml_and_orders_dependencies() {
        let sample = r#"
[workspace]
name = "my-saas-app"

[services.web]
cwd = "./apps/web"
cmd = "pnpm dev"
port = 3000
depends_on = ["api"]

[services.db]
cmd = "docker compose up postgres"
port = 5432
ready_check = "tcp"

[services.api]
cwd = "./apps/api"
cmd = "cargo run"
port = 8080
depends_on = ["db"]
ready_check = "http://localhost:8080/health"
"#;
        let spec = parse_portling_toml(
            sample,
            Path::new(r"D:\repo\portling.toml"),
            Path::new(r"D:\repo"),
        )
        .expect("should parse valid portling.toml");

        assert_eq!(spec.name, "my-saas-app");
        let order: Vec<&str> = spec
            .topological_order()
            .unwrap()
            .into_iter()
            .map(|s| s.id.as_str())
            .collect();
        assert_eq!(order, vec!["db", "api", "web"]);
        assert_eq!(
            spec.services
                .iter()
                .find(|s| s.id == "api")
                .unwrap()
                .ready_check,
            ReadyCheck::Http {
                port: 8080,
                path: "/health".to_string()
            }
        );
    }

    #[test]
    fn rejects_dependency_cycles_and_non_loopback_ready_checks() {
        let cyclic = r#"
[services.a]
cmd = "echo a"
depends_on = ["b"]

[services.b]
cmd = "echo b"
depends_on = ["a"]
"#;
        assert!(parse_portling_toml(cyclic, Path::new("p.toml"), Path::new(".")).is_err());

        let external = r#"
[services.api]
cmd = "cargo run"
port = 8080
ready_check = "http://example.com:8080/health"
"#;
        assert!(parse_portling_toml(external, Path::new("p.toml"), Path::new(".")).is_err());
    }
}
