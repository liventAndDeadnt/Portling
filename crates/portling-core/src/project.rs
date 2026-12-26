use std::fs;
use std::path::{Path, PathBuf};

use crate::model::PortProtocol;

const PACKAGE_MARKERS: &[&str] = &[
    "package.json",
    "Cargo.toml",
    "pyproject.toml",
    "go.mod",
    "composer.json",
    "pom.xml",
    "build.gradle",
    "build.gradle.kts",
    "Gemfile",
    "mix.exs",
];

/// Walks upward from `cwd` (or executable directory fallback) to identify the
/// project root. Supports monorepos by formatting `"repo / subpackage"` when a
/// nested package manifest lives inside an outer `.git` root.
pub fn detect_project_label(cwd: Option<&Path>, exe_path: Option<&Path>) -> Option<String> {
    let start_dir = cwd.or_else(|| {
        let exe = exe_path?;
        // Only walk up from exe_path if it looks like a local project build artifact.
        let lower = exe.to_string_lossy().to_ascii_lowercase();
        if lower.contains("\\target\\debug\\")
            || lower.contains("\\target\\release\\")
            || lower.contains("\\bin\\debug\\")
            || lower.contains("\\bin\\release\\")
        {
            exe.parent()
        } else {
            None
        }
    })?;

    let mut nearest_pkg: Option<PathBuf> = None;
    let mut git_root: Option<PathBuf> = None;

    let mut current = Some(start_dir);
    for _ in 0..12 {
        let Some(dir) = current else {
            break;
        };
        if nearest_pkg.is_none() && has_package_marker(dir) {
            nearest_pkg = Some(dir.to_path_buf());
        }
        if dir.join(".git").exists() {
            git_root = Some(dir.to_path_buf());
            break;
        }
        current = dir.parent();
    }

    match (git_root, nearest_pkg) {
        (Some(repo), Some(pkg)) if pkg != repo => {
            let repo_name = dir_basename(&repo)?;
            let pkg_name = dir_basename(&pkg)?;
            if repo_name.eq_ignore_ascii_case(&pkg_name) {
                Some(repo_name)
            } else {
                Some(format!("{} / {}", repo_name, pkg_name))
            }
        }
        (Some(repo), _) => dir_basename(&repo),
        (None, Some(pkg)) => dir_basename(&pkg),
        (None, None) => None,
    }
}

fn has_package_marker(dir: &Path) -> bool {
    for marker in PACKAGE_MARKERS {
        if dir.join(marker).exists() {
            return true;
        }
    }
    if let Ok(entries) = fs::read_dir(dir) {
        for entry in entries.flatten().take(32) {
            if let Some(ext) = entry.path().extension() {
                if ext.eq_ignore_ascii_case("sln") || ext.eq_ignore_ascii_case("csproj") {
                    return true;
                }
            }
        }
    }
    false
}

fn dir_basename(path: &Path) -> Option<String> {
    let name = path.file_name()?.to_string_lossy().trim().to_string();
    if name.is_empty() {
        None
    } else {
        Some(name)
    }
}

/// Identifies the developer framework or service from command line arguments,
/// process name, protocol, and lightweight project manifest inspection.
pub fn detect_framework(
    process_name: &str,
    cmdline: Option<&str>,
    cwd: Option<&Path>,
    protocol: PortProtocol,
) -> Option<String> {
    if let PortProtocol::Database(db_name) = protocol {
        return Some(db_name.to_string());
    }

    let proc_lower = process_name.to_ascii_lowercase();
    let cmd_lower = cmdline.unwrap_or_default().to_ascii_lowercase();

    // Command-line fingerprinting first (fastest and most specific)
    let cmd_patterns: &[(&str, &str)] = &[
        ("next-server", "Next.js"),
        ("next\\dist\\bin\\next", "Next.js"),
        ("next/dist/bin/next", "Next.js"),
        (" next dev", "Next.js"),
        ("vite", "Vite"),
        ("astro", "Astro"),
        ("nuxt", "Nuxt"),
        ("remix", "Remix"),
        ("svelte-kit", "SvelteKit"),
        ("@angular/cli", "Angular"),
        ("ng serve", "Angular"),
        ("nest start", "NestJS"),
        ("nestjs", "NestJS"),
        ("webpack", "Webpack"),
        ("storybook", "Storybook"),
        ("wrangler", "Wrangler"),
        ("uvicorn", "FastAPI"),
        ("fastapi", "FastAPI"),
        ("manage.py runserver", "Django"),
        ("django", "Django"),
        ("flask", "Flask"),
        ("streamlit", "Streamlit"),
        ("jupyter", "Jupyter"),
        ("spring-boot", "Spring Boot"),
        ("spring", "Spring Boot"),
        ("rails server", "Rails"),
        ("artisan serve", "Laravel"),
        ("hugo", "Hugo"),
        ("trunk serve", "Trunk"),
    ];

    for (needle, label) in cmd_patterns {
        if cmd_lower.contains(needle) {
            return Some((*label).to_string());
        }
    }

    // Fallback: inspect local package.json / Cargo.toml (capped at 16 KB)
    if let Some(dir) = cwd {
        if let Some(fw) = sniff_manifest_framework(dir, &proc_lower) {
            return Some(fw.to_string());
        }
    }

    match proc_lower.as_str() {
        "ollama.exe" | "llama-server.exe" => Some("Ollama".to_string()),
        "caddy.exe" => Some("Caddy".to_string()),
        "nginx.exe" => Some("Nginx".to_string()),
        "hugo.exe" => Some("Hugo".to_string()),
        "go.exe" => Some("Go".to_string()),
        "dotnet.exe" => Some(".NET".to_string()),
        "deno.exe" => Some("Deno".to_string()),
        "bun.exe" => Some("Bun".to_string()),
        "node.exe" => Some("Node.js".to_string()),
        "python.exe" | "python3.exe" | "py.exe" => Some("Python".to_string()),
        _ => None,
    }
}

fn sniff_manifest_framework(dir: &Path, proc_lower: &str) -> Option<&'static str> {
    if matches!(
        proc_lower,
        "node.exe" | "bun.exe" | "deno.exe" | "tsx.exe" | "esbuild.exe"
    ) {
        let pkg = dir.join("package.json");
        if let Ok(bytes) = read_capped(&pkg, 16_384) {
            let text = String::from_utf8_lossy(&bytes);
            if text.contains("\"next\"") {
                return Some("Next.js");
            }
            if text.contains("\"astro\"") {
                return Some("Astro");
            }
            if text.contains("\"nuxt\"") {
                return Some("Nuxt");
            }
            if text.contains("\"@sveltejs/kit\"") {
                return Some("SvelteKit");
            }
            if text.contains("\"vite\"") {
                return Some("Vite");
            }
            if text.contains("\"@nestjs/core\"") {
                return Some("NestJS");
            }
            if text.contains("\"express\"") {
                return Some("Express");
            }
        }
    }

    let cargo = dir.join("Cargo.toml");
    if cargo.exists() {
        if let Ok(bytes) = read_capped(&cargo, 16_384) {
            let text = String::from_utf8_lossy(&bytes);
            if text.contains("axum") {
                return Some("Axum");
            }
            if text.contains("actix-web") {
                return Some("Actix");
            }
            if text.contains("rocket") {
                return Some("Rocket");
            }
        }
    }
    None
}

fn read_capped(path: &Path, max_bytes: usize) -> std::io::Result<Vec<u8>> {
    use std::io::Read;
    let file = fs::File::open(path)?;
    let mut buf = Vec::new();
    file.take(max_bytes as u64).read_to_end(&mut buf)?;
    Ok(buf)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fingerprints_common_dev_frameworks_from_cmdline() {
        assert_eq!(
            detect_framework(
                "node.exe",
                Some(r"node.exe D:\app\node_modules\vite\bin\vite.js --port 5173"),
                None,
                PortProtocol::HttpLike
            ),
            Some("Vite".to_string())
        );
        assert_eq!(
            detect_framework(
                "python.exe",
                Some("python -m uvicorn main:app --reload"),
                None,
                PortProtocol::HttpLike
            ),
            Some("FastAPI".to_string())
        );
        assert_eq!(
            detect_framework(
                "postgres.exe",
                None,
                None,
                PortProtocol::Database("PostgreSQL")
            ),
            Some("PostgreSQL".to_string())
        );
    }

    #[test]
    fn detects_monorepo_project_label() {
        let base = std::env::temp_dir().join(format!("portling_mono_test_{}", std::process::id()));
        let web = base.join("apps").join("web");
        let _ = fs::create_dir_all(base.join(".git"));
        let _ = fs::create_dir_all(&web);
        let _ = fs::write(web.join("package.json"), r#"{"name":"web"}"#);

        let label = detect_project_label(Some(&web), None);
        let expected_repo = base.file_name().unwrap().to_string_lossy().to_string();
        assert_eq!(label, Some(format!("{} / web", expected_repo)));

        let _ = fs::remove_dir_all(&base);
    }
}
