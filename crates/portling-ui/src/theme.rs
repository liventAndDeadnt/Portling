use windows::core::PCWSTR;
use windows::Win32::Foundation::{BOOL, HWND};
use windows::Win32::Graphics::Direct2D::Common::D2D1_COLOR_F;
use windows::Win32::Graphics::Dwm::{
    DwmExtendFrameIntoClientArea, DwmSetWindowAttribute, DWMSBT_MAINWINDOW, DWMSBT_TRANSIENTWINDOW,
    DWMWA_SYSTEMBACKDROP_TYPE, DWMWA_USE_IMMERSIVE_DARK_MODE, DWMWA_WINDOW_CORNER_PREFERENCE,
    DWMWCP_ROUND,
};
use windows::Win32::System::Registry::{
    RegCloseKey, RegOpenKeyExW, RegQueryValueExW, HKEY, HKEY_CURRENT_USER, KEY_READ, REG_DWORD,
};
use windows::Win32::UI::Controls::MARGINS;

use crate::settings::ThemeMode;

#[derive(Copy, Clone, Debug)]
pub struct ThemePalette {
    pub is_dark: bool,
    pub bg_surface: D2D1_COLOR_F,
    pub bg_settings: D2D1_COLOR_F,
    pub bg_input: D2D1_COLOR_F,
    pub bg_row_hover: D2D1_COLOR_F,
    pub bg_row_selected: D2D1_COLOR_F,
    pub bg_button: D2D1_COLOR_F,
    pub bg_button_hover: D2D1_COLOR_F,
    pub bg_badge_neutral: D2D1_COLOR_F,
    pub border_subtle: D2D1_COLOR_F,
    pub border_strong: D2D1_COLOR_F,
    pub text_primary: D2D1_COLOR_F,
    pub text_secondary: D2D1_COLOR_F,
    pub text_muted: D2D1_COLOR_F,
    pub accent: D2D1_COLOR_F,
    pub accent_soft: D2D1_COLOR_F,
    pub accent_text: D2D1_COLOR_F,
    pub success: D2D1_COLOR_F,
    pub success_bg: D2D1_COLOR_F,
    pub success_text: D2D1_COLOR_F,
    pub danger: D2D1_COLOR_F,
    pub danger_bg: D2D1_COLOR_F,
    pub danger_text: D2D1_COLOR_F,
    pub warning_bg: D2D1_COLOR_F,
    pub warning_text: D2D1_COLOR_F,
    pub scrollbar_thumb: D2D1_COLOR_F,
    pub scrollbar_thumb_hover: D2D1_COLOR_F,
}

const fn rgba(r: u8, g: u8, b: u8, a: f32) -> D2D1_COLOR_F {
    D2D1_COLOR_F {
        r: r as f32 / 255.0,
        g: g as f32 / 255.0,
        b: b as f32 / 255.0,
        a,
    }
}

pub fn resolve_palette(mode: ThemeMode, acrylic_active: bool) -> ThemePalette {
    let is_dark = match mode {
        ThemeMode::Auto => !is_os_light_theme(),
        ThemeMode::Dark => true,
        ThemeMode::Light => false,
    };

    let (accent, accent_soft, accent_text) = read_windows_accent(is_dark);
    let surface_alpha = if acrylic_active {
        if is_dark {
            0.84
        } else {
            0.88
        }
    } else {
        1.0
    };

    if is_dark {
        ThemePalette {
            is_dark: true,
            bg_surface: rgba(24, 26, 31, surface_alpha),
            bg_settings: rgba(26, 28, 34, 1.0),
            bg_input: rgba(36, 39, 46, 0.92),
            bg_row_hover: rgba(255, 255, 255, 0.055),
            bg_row_selected: rgba(255, 255, 255, 0.095),
            bg_button: rgba(255, 255, 255, 0.07),
            bg_button_hover: rgba(255, 255, 255, 0.14),
            bg_badge_neutral: rgba(255, 255, 255, 0.09),
            border_subtle: rgba(255, 255, 255, 0.085),
            border_strong: rgba(255, 255, 255, 0.16),
            text_primary: rgba(242, 244, 248, 1.0),
            text_secondary: rgba(176, 183, 195, 1.0),
            text_muted: rgba(126, 134, 148, 1.0),
            accent,
            accent_soft,
            accent_text,
            success: rgba(63, 185, 80, 1.0),
            success_bg: rgba(63, 185, 80, 0.18),
            success_text: rgba(110, 224, 128, 1.0),
            danger: rgba(217, 83, 79, 1.0),
            danger_bg: rgba(217, 83, 79, 0.20),
            danger_text: rgba(252, 165, 165, 1.0),
            warning_bg: rgba(217, 155, 56, 0.18),
            warning_text: rgba(247, 206, 126, 1.0),
            scrollbar_thumb: rgba(255, 255, 255, 0.22),
            scrollbar_thumb_hover: rgba(255, 255, 255, 0.36),
        }
    } else {
        ThemePalette {
            is_dark: false,
            bg_surface: rgba(246, 247, 250, surface_alpha),
            bg_settings: rgba(248, 249, 251, 1.0),
            bg_input: rgba(255, 255, 255, 0.94),
            bg_row_hover: rgba(15, 23, 42, 0.045),
            bg_row_selected: rgba(15, 23, 42, 0.085),
            bg_button: rgba(15, 23, 42, 0.06),
            bg_button_hover: rgba(15, 23, 42, 0.12),
            bg_badge_neutral: rgba(15, 23, 42, 0.075),
            border_subtle: rgba(15, 23, 42, 0.10),
            border_strong: rgba(15, 23, 42, 0.18),
            text_primary: rgba(22, 26, 33, 1.0),
            text_secondary: rgba(78, 88, 104, 1.0),
            text_muted: rgba(118, 128, 144, 1.0),
            accent,
            accent_soft,
            accent_text,
            success: rgba(26, 127, 55, 1.0),
            success_bg: rgba(26, 127, 55, 0.13),
            success_text: rgba(22, 108, 46, 1.0),
            danger: rgba(196, 56, 52, 1.0),
            danger_bg: rgba(196, 56, 52, 0.13),
            danger_text: rgba(168, 36, 33, 1.0),
            warning_bg: rgba(180, 114, 18, 0.14),
            warning_text: rgba(146, 88, 10, 1.0),
            scrollbar_thumb: rgba(15, 23, 42, 0.22),
            scrollbar_thumb_hover: rgba(15, 23, 42, 0.36),
        }
    }
}

pub fn apply_window_chrome(hwnd: HWND, is_dark: bool, expanded: bool) -> bool {
    let dark_val = BOOL::from(is_dark);
    let corner_val = DWMWCP_ROUND;

    unsafe {
        let _ = DwmSetWindowAttribute(
            hwnd,
            DWMWA_USE_IMMERSIVE_DARK_MODE,
            &dark_val as *const _ as *const _,
            std::mem::size_of::<BOOL>() as u32,
        );
        let _ = DwmSetWindowAttribute(
            hwnd,
            DWMWA_WINDOW_CORNER_PREFERENCE,
            &corner_val as *const _ as *const _,
            std::mem::size_of::<u32>() as u32,
        );

        let backdrop = if expanded {
            DWMSBT_MAINWINDOW
        } else {
            DWMSBT_TRANSIENTWINDOW
        };
        let backdrop_ok = DwmSetWindowAttribute(
            hwnd,
            DWMWA_SYSTEMBACKDROP_TYPE,
            &backdrop as *const _ as *const _,
            std::mem::size_of::<u32>() as u32,
        )
        .is_ok();

        if backdrop_ok {
            let margins = MARGINS {
                cxLeftWidth: -1,
                cxRightWidth: -1,
                cyTopHeight: -1,
                cyBottomHeight: -1,
            };
            let _ = DwmExtendFrameIntoClientArea(hwnd, &margins);
        }
        backdrop_ok
    }
}

fn read_reg_dword(subkey: &str, value_name: &str) -> Option<u32> {
    let subkey_w: Vec<u16> = subkey.encode_utf16().chain(std::iter::once(0)).collect();
    let value_w: Vec<u16> = value_name
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    let mut hkey = HKEY::default();
    let open = unsafe {
        RegOpenKeyExW(
            HKEY_CURRENT_USER,
            PCWSTR(subkey_w.as_ptr()),
            0,
            KEY_READ,
            &mut hkey,
        )
    };
    if open.is_err() {
        return None;
    }

    let mut val: u32 = 0;
    let mut size = std::mem::size_of::<u32>() as u32;
    let mut reg_type = REG_DWORD;
    let ok = unsafe {
        RegQueryValueExW(
            hkey,
            PCWSTR(value_w.as_ptr()),
            None,
            Some(&mut reg_type),
            Some(&mut val as *mut u32 as *mut u8),
            Some(&mut size),
        )
    };
    unsafe {
        let _ = RegCloseKey(hkey);
    }
    if ok.is_ok() {
        Some(val)
    } else {
        None
    }
}

pub fn is_os_light_theme() -> bool {
    read_reg_dword(
        r"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize",
        "AppsUseLightTheme",
    )
    .map(|v| v != 0)
    .unwrap_or(false)
}

fn read_windows_accent(is_dark: bool) -> (D2D1_COLOR_F, D2D1_COLOR_F, D2D1_COLOR_F) {
    let raw = read_reg_dword(r"Software\Microsoft\Windows\DWM", "AccentColor");
    let (mut r, mut g, mut b) = if let Some(abgr) = raw {
        let r = (abgr & 0xFF) as f32 / 255.0;
        let g = ((abgr >> 8) & 0xFF) as f32 / 255.0;
        let b = ((abgr >> 16) & 0xFF) as f32 / 255.0;
        (r, g, b)
    } else if is_dark {
        (56.0 / 255.0, 189.0 / 255.0, 248.0 / 255.0)
    } else {
        (2.0 / 255.0, 132.0 / 255.0, 199.0 / 255.0)
    };

    // Keep accent readable against dark or light surfaces.
    let lum = 0.2126 * r + 0.7152 * g + 0.0722 * b;
    if is_dark && lum < 0.42 {
        let boost = (0.52 - lum).clamp(0.0, 0.35);
        r = (r + boost).min(1.0);
        g = (g + boost).min(1.0);
        b = (b + boost).min(1.0);
    } else if !is_dark && lum > 0.58 {
        let factor = 0.72;
        r *= factor;
        g *= factor;
        b *= factor;
    }

    let accent = D2D1_COLOR_F { r, g, b, a: 1.0 };
    let accent_soft = D2D1_COLOR_F {
        r,
        g,
        b,
        a: if is_dark { 0.20 } else { 0.14 },
    };
    let accent_text = if is_dark {
        D2D1_COLOR_F {
            r: (r + 0.18).min(1.0),
            g: (g + 0.18).min(1.0),
            b: (b + 0.18).min(1.0),
            a: 1.0,
        }
    } else {
        D2D1_COLOR_F {
            r: r * 0.85,
            g: g * 0.85,
            b: b * 0.85,
            a: 1.0,
        }
    };
    (accent, accent_soft, accent_text)
}
