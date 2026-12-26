use std::env;
use std::fs;
use std::path::PathBuf;

use windows::core::PCWSTR;
use windows::Win32::System::Registry::{
    RegCloseKey, RegDeleteValueW, RegOpenKeyExW, RegQueryValueExW, RegSetValueExW, HKEY,
    HKEY_CURRENT_USER, KEY_READ, KEY_WRITE, REG_SZ,
};
use windows::Win32::UI::Input::KeyboardAndMouse::{
    MOD_ALT, MOD_CONTROL, MOD_SHIFT, MOD_WIN, VK_BACK, VK_DELETE, VK_DOWN, VK_END, VK_F1, VK_F12,
    VK_HOME, VK_INSERT, VK_LEFT, VK_NEXT, VK_PRIOR, VK_RETURN, VK_RIGHT, VK_SPACE, VK_TAB, VK_UP,
};

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum ThemeMode {
    Auto,
    Dark,
    Light,
}

impl ThemeMode {
    pub fn as_str(self) -> &'static str {
        match self {
            ThemeMode::Auto => "auto",
            ThemeMode::Dark => "dark",
            ThemeMode::Light => "light",
        }
    }

    pub fn display_label(self) -> &'static str {
        match self {
            ThemeMode::Auto => "Auto (Windows)",
            ThemeMode::Dark => "Dark",
            ThemeMode::Light => "Light",
        }
    }

    pub fn cycle(self) -> Self {
        match self {
            ThemeMode::Auto => ThemeMode::Dark,
            ThemeMode::Dark => ThemeMode::Light,
            ThemeMode::Light => ThemeMode::Auto,
        }
    }

    fn from_str(value: &str) -> Self {
        match value.trim().to_ascii_lowercase().as_str() {
            "dark" => ThemeMode::Dark,
            "light" => ThemeMode::Light,
            _ => ThemeMode::Auto,
        }
    }
}

#[derive(Clone, Debug)]
pub struct Settings {
    pub theme_mode: ThemeMode,
    pub default_show_all: bool,
    pub hotkey_enabled: bool,
    pub hotkey_modifiers: u32,
    pub hotkey_vk: u32,
    pub pinned: bool,
    pub pinned_ports: Vec<u16>,
    pub last_workspace: Option<PathBuf>,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            theme_mode: ThemeMode::Auto,
            default_show_all: false,
            hotkey_enabled: true,
            hotkey_modifiers: MOD_ALT.0 | MOD_SHIFT.0,
            hotkey_vk: 'P' as u32,
            pinned: false,
            pinned_ports: Vec::new(),
            last_workspace: None,
        }
    }
}

impl Settings {
    pub fn config_path() -> Option<PathBuf> {
        let appdata = env::var_os("APPDATA")?;
        Some(PathBuf::from(appdata).join("Portling").join("settings.ini"))
    }

    pub fn load() -> Self {
        let mut settings = Self::default();
        let Some(path) = Self::config_path() else {
            return settings;
        };
        let Ok(content) = fs::read_to_string(path) else {
            return settings;
        };

        for line in content.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with(';') {
                continue;
            }
            let Some((key, val)) = trimmed.split_once('=') else {
                continue;
            };
            let key = key.trim();
            let val = val.trim();
            match key {
                "theme_mode" => settings.theme_mode = ThemeMode::from_str(val),
                "default_show_all" => settings.default_show_all = val == "true",
                "hotkey_enabled" => settings.hotkey_enabled = val != "false",
                "hotkey_modifiers" => {
                    if let Ok(m) = val.parse::<u32>() {
                        if m != 0 {
                            settings.hotkey_modifiers = m;
                        }
                    }
                }
                "hotkey_vk" => {
                    if let Ok(vk) = val.parse::<u32>() {
                        if vk != 0 {
                            settings.hotkey_vk = vk;
                        }
                    }
                }
                "pinned" => settings.pinned = val == "true",
                "pinned_ports" => {
                    settings.pinned_ports = val
                        .split(',')
                        .filter_map(|s| s.trim().parse::<u16>().ok())
                        .filter(|&p| p > 0)
                        .collect();
                    settings.pinned_ports.sort_unstable();
                    settings.pinned_ports.dedup();
                }
                "last_workspace" if !val.is_empty() => {
                    settings.last_workspace = Some(PathBuf::from(val));
                }
                _ => {}
            }
        }
        settings
    }

    pub fn save(&self) {
        let Some(path) = Self::config_path() else {
            return;
        };
        if let Some(parent) = path.parent() {
            let _ = fs::create_dir_all(parent);
        }
        let pinned_csv: Vec<String> = self.pinned_ports.iter().map(|p| p.to_string()).collect();
        let last_ws = self
            .last_workspace
            .as_ref()
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_default();
        let body = format!(
            "theme_mode={}\ndefault_show_all={}\nhotkey_enabled={}\nhotkey_modifiers={}\nhotkey_vk={}\npinned={}\npinned_ports={}\nlast_workspace={}\n",
            self.theme_mode.as_str(),
            self.default_show_all,
            self.hotkey_enabled,
            self.hotkey_modifiers,
            self.hotkey_vk,
            self.pinned,
            pinned_csv.join(","),
            last_ws,
        );
        let _ = fs::write(path, body);
    }

    pub fn is_port_pinned(&self, port: u16) -> bool {
        self.pinned_ports.contains(&port)
    }

    pub fn toggle_pinned_port(&mut self, port: u16) -> bool {
        if let Some(pos) = self.pinned_ports.iter().position(|&p| p == port) {
            self.pinned_ports.remove(pos);
            false
        } else {
            self.pinned_ports.push(port);
            self.pinned_ports.sort_unstable();
            self.pinned_ports.dedup();
            true
        }
    }

    pub fn reset_hotkey(&mut self) {
        let defaults = Self::default();
        self.hotkey_enabled = defaults.hotkey_enabled;
        self.hotkey_modifiers = defaults.hotkey_modifiers;
        self.hotkey_vk = defaults.hotkey_vk;
    }

    pub fn hotkey_label(&self) -> String {
        if !self.hotkey_enabled {
            return "Disabled".to_string();
        }
        format_hotkey(self.hotkey_modifiers, self.hotkey_vk)
    }
}

pub fn format_hotkey(modifiers: u32, vk: u32) -> String {
    let mut parts: Vec<String> = Vec::new();
    if modifiers & MOD_CONTROL.0 != 0 {
        parts.push("Ctrl".to_string());
    }
    if modifiers & MOD_ALT.0 != 0 {
        parts.push("Alt".to_string());
    }
    if modifiers & MOD_SHIFT.0 != 0 {
        parts.push("Shift".to_string());
    }
    if modifiers & MOD_WIN.0 != 0 {
        parts.push("Win".to_string());
    }
    parts.push(vk_to_name(vk));
    parts.join("+")
}

pub fn vk_to_name(vk: u32) -> String {
    match vk {
        0x30..=0x39 | 0x41..=0x5A => (vk as u8 as char).to_string(),
        v if v >= VK_F1.0 as u32 && v <= VK_F12.0 as u32 => {
            format!("F{}", v - VK_F1.0 as u32 + 1)
        }
        v if v == VK_SPACE.0 as u32 => "Space".to_string(),
        v if v == VK_TAB.0 as u32 => "Tab".to_string(),
        v if v == VK_RETURN.0 as u32 => "Enter".to_string(),
        v if v == VK_BACK.0 as u32 => "Backspace".to_string(),
        v if v == VK_DELETE.0 as u32 => "Delete".to_string(),
        v if v == VK_INSERT.0 as u32 => "Insert".to_string(),
        v if v == VK_HOME.0 as u32 => "Home".to_string(),
        v if v == VK_END.0 as u32 => "End".to_string(),
        v if v == VK_PRIOR.0 as u32 => "PgUp".to_string(),
        v if v == VK_NEXT.0 as u32 => "PgDn".to_string(),
        v if v == VK_UP.0 as u32 => "Up".to_string(),
        v if v == VK_DOWN.0 as u32 => "Down".to_string(),
        v if v == VK_LEFT.0 as u32 => "Left".to_string(),
        v if v == VK_RIGHT.0 as u32 => "Right".to_string(),
        0xC0 => "`".to_string(),
        0xBD => "-".to_string(),
        0xBB => "=".to_string(),
        0xDB => "[".to_string(),
        0xDD => "]".to_string(),
        0xDC => "\\".to_string(),
        0xBA => ";".to_string(),
        0xDE => "'".to_string(),
        0xBC => ",".to_string(),
        0xBE => ".".to_string(),
        0xBF => "/".to_string(),
        other => format!("0x{:02X}", other),
    }
}

fn to_wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

const RUN_SUBKEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";
const RUN_VALUE: &str = "Portling";

pub fn is_autostart_enabled() -> bool {
    let subkey = to_wide(RUN_SUBKEY);
    let value = to_wide(RUN_VALUE);
    let mut hkey = HKEY::default();
    let ok = unsafe {
        RegOpenKeyExW(
            HKEY_CURRENT_USER,
            PCWSTR(subkey.as_ptr()),
            0,
            KEY_READ,
            &mut hkey,
        )
    };
    if ok.is_err() {
        return false;
    }

    let mut data_len: u32 = 0;
    let exists = unsafe {
        RegQueryValueExW(
            hkey,
            PCWSTR(value.as_ptr()),
            None,
            None,
            None,
            Some(&mut data_len),
        )
    }
    .is_ok();
    unsafe {
        let _ = RegCloseKey(hkey);
    }
    exists && data_len > 0
}

pub fn set_autostart_enabled(enable: bool) -> bool {
    let subkey = to_wide(RUN_SUBKEY);
    let value = to_wide(RUN_VALUE);
    let mut hkey = HKEY::default();
    let ok = unsafe {
        RegOpenKeyExW(
            HKEY_CURRENT_USER,
            PCWSTR(subkey.as_ptr()),
            0,
            KEY_WRITE,
            &mut hkey,
        )
    };
    if ok.is_err() {
        return false;
    }

    let result = if enable {
        let exe = match env::current_exe() {
            Ok(p) => format!("\"{}\"", p.display()),
            Err(_) => {
                unsafe {
                    let _ = RegCloseKey(hkey);
                }
                return false;
            }
        };
        let wide = to_wide(&exe);
        let bytes =
            unsafe { std::slice::from_raw_parts(wide.as_ptr() as *const u8, wide.len() * 2) };
        unsafe { RegSetValueExW(hkey, PCWSTR(value.as_ptr()), 0, REG_SZ, Some(bytes)) }.is_ok()
    } else {
        unsafe { RegDeleteValueW(hkey, PCWSTR(value.as_ptr())) }.is_ok()
    };

    unsafe {
        let _ = RegCloseKey(hkey);
    }
    result
}
