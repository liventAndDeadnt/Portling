use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

fn main() {
    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap());
    let repo_root = manifest_dir
        .parent()
        .and_then(|p| p.parent())
        .expect("workspace root");
    let icon_path = repo_root.join("assets").join("icon.ico");

    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed={}", icon_path.display());

    if !icon_path.exists() {
        return;
    }

    let out_dir = PathBuf::from(env::var("OUT_DIR").unwrap());
    let pkg_version = env::var("CARGO_PKG_VERSION").unwrap_or_else(|_| "0.1.0".to_string());
    let mut parts = pkg_version
        .split('.')
        .map(|s| s.parse::<u16>().unwrap_or(0));
    let major = parts.next().unwrap_or(0);
    let minor = parts.next().unwrap_or(1);
    let patch = parts.next().unwrap_or(0);

    let icon_rc_path = icon_path.to_string_lossy().replace('\\', "/");
    let rc_content = format!(
        r#"1 ICON "{icon_rc_path}"

1 VERSIONINFO
FILEVERSION {major},{minor},{patch},0
PRODUCTVERSION {major},{minor},{patch},0
FILEFLAGSMASK 0x3fL
FILEFLAGS 0x0L
FILEOS 0x40004L
FILETYPE 0x1L
FILESUBTYPE 0x0L
BEGIN
    BLOCK "StringFileInfo"
    BEGIN
        BLOCK "040904b0"
        BEGIN
            VALUE "CompanyName", "liventAndDeadnt"
            VALUE "FileDescription", "Portling Local Port and Dev Process Manager"
            VALUE "FileVersion", "{pkg_version}.0"
            VALUE "InternalName", "portling"
            VALUE "LegalCopyright", "Copyright (c) 2026 liventAndDeadnt"
            VALUE "OriginalFilename", "portling.exe"
            VALUE "ProductName", "Portling"
            VALUE "ProductVersion", "{pkg_version}"
        END
    END
    BLOCK "VarFileInfo"
    BEGIN
        VALUE "Translation", 0x0409, 1200
    END
END
"#
    );

    let rc_file = out_dir.join("portling.rc");
    fs::write(&rc_file, rc_content).expect("write portling.rc");

    let target_env = env::var("CARGO_CFG_TARGET_ENV").unwrap_or_default();
    if target_env == "msvc" {
        let res_file = out_dir.join("portling.res");
        if compile_msvc_rc(&rc_file, &res_file) {
            println!("cargo:rustc-link-arg-bin=portling={}", res_file.display());
        }
    } else if target_env == "gnu" {
        let obj_file = out_dir.join("portling_rc.o");
        if compile_gnu_rc(&rc_file, &obj_file) {
            println!("cargo:rustc-link-arg-bin=portling={}", obj_file.display());
        }
    }
}

fn compile_gnu_rc(rc_file: &Path, obj_file: &Path) -> bool {
    for tool in ["windres", "llvm-windres"] {
        if let Ok(status) = Command::new(tool)
            .args(["--input-format=rc", "--output-format=coff"])
            .arg(rc_file)
            .arg(obj_file)
            .status()
        {
            if status.success() {
                return true;
            }
        }
    }
    false
}

fn compile_msvc_rc(rc_file: &Path, res_file: &Path) -> bool {
    let mut candidates: Vec<PathBuf> = vec![PathBuf::from("rc.exe"), PathBuf::from("llvm-rc")];

    let kits_bin = Path::new(r"C:\Program Files (x86)\Windows Kits\10\bin");
    if let Ok(entries) = fs::read_dir(kits_bin) {
        let mut versions: Vec<PathBuf> = entries
            .filter_map(|e| e.ok().map(|entry| entry.path()))
            .filter(|p| p.is_dir())
            .collect();
        versions.sort();
        versions.reverse();
        for ver in versions {
            let rc = ver.join("x64").join("rc.exe");
            if rc.exists() {
                candidates.push(rc);
            }
        }
    }

    for tool in candidates {
        let status = Command::new(&tool)
            .arg("/nologo")
            .arg("/fo")
            .arg(res_file)
            .arg(rc_file)
            .status();
        if let Ok(st) = status {
            if st.success() {
                return true;
            }
        }
    }
    false
}
