use std::env;
use std::path::Path;
use std::sync::atomic::{AtomicIsize, Ordering};

use windows::core::PCWSTR;
use windows::Win32::Foundation::{GetLastError, HGLOBAL, HINSTANCE, HWND, POINT};
use windows::Win32::System::DataExchange::{
    CloseClipboard, EmptyClipboard, OpenClipboard, SetClipboardData,
};
use windows::Win32::System::Memory::{GlobalAlloc, GlobalLock, GlobalUnlock, GMEM_MOVEABLE};
use windows::Win32::UI::Input::KeyboardAndMouse::{
    RegisterHotKey, UnregisterHotKey, HOT_KEY_MODIFIERS, MOD_NOREPEAT,
};
use windows::Win32::UI::Shell::{
    ShellExecuteW, Shell_NotifyIconW, NIF_ICON, NIF_MESSAGE, NIF_TIP, NIM_ADD, NIM_DELETE,
    NOTIFYICONDATAW,
};
use windows::Win32::UI::WindowsAndMessaging::{
    AppendMenuW, CreatePopupMenu, DestroyMenu, GetCursorPos, LoadImageW, SetForegroundWindow,
    TrackPopupMenu, HICON, IMAGE_ICON, LR_DEFAULTSIZE, LR_SHARED, MF_CHECKED, MF_GRAYED,
    MF_SEPARATOR, MF_STRING, SW_SHOWNORMAL, TPM_BOTTOMALIGN, TPM_LEFTALIGN, TPM_NONOTIFY,
    TPM_RETURNCMD, WM_APP,
};

pub const WM_APP_TRAY: u32 = WM_APP + 1;
pub const HOTKEY_ID: i32 = 1;
pub const IDI_APP_ICON: u16 = 1;

pub const MENU_OPEN: usize = 1001;
pub const MENU_AUTOSTART: usize = 1002;
pub const MENU_RESTART_ADMIN: usize = 1003;
pub const MENU_QUIT: usize = 1004;

static MAIN_HWND: AtomicIsize = AtomicIsize::new(0);

pub fn register_main_hwnd(hwnd: HWND) {
    MAIN_HWND.store(hwnd.0 as isize, Ordering::SeqCst);
}

pub fn load_app_icon(hinstance: HINSTANCE) -> Option<HICON> {
    unsafe {
        let handle = LoadImageW(
            hinstance,
            PCWSTR(IDI_APP_ICON as usize as *const u16),
            IMAGE_ICON,
            0,
            0,
            LR_DEFAULTSIZE | LR_SHARED,
        )
        .ok()?;
        Some(HICON(handle.0))
    }
}

pub fn load_tray_icon(hinstance: HINSTANCE) -> Option<HICON> {
    unsafe {
        let handle = LoadImageW(
            hinstance,
            PCWSTR(IDI_APP_ICON as usize as *const u16),
            IMAGE_ICON,
            16,
            16,
            LR_SHARED,
        )
        .ok()?;
        Some(HICON(handle.0))
    }
}

pub fn add_tray_icon(hwnd: HWND, hinstance: HINSTANCE) -> bool {
    let icon = load_tray_icon(hinstance).or_else(|| load_app_icon(hinstance));
    let mut nid = NOTIFYICONDATAW {
        cbSize: std::mem::size_of::<NOTIFYICONDATAW>() as u32,
        hWnd: hwnd,
        uID: 1,
        uFlags: NIF_MESSAGE
            | NIF_TIP
            | if icon.is_some() {
                NIF_ICON
            } else {
                Default::default()
            },
        uCallbackMessage: WM_APP_TRAY,
        hIcon: icon.unwrap_or_default(),
        ..Default::default()
    };

    let tip = "Portling";
    for (i, unit) in tip.encode_utf16().enumerate() {
        if i + 1 < nid.szTip.len() {
            nid.szTip[i] = unit;
        }
    }

    unsafe { Shell_NotifyIconW(NIM_ADD, &nid).as_bool() }
}

pub fn remove_tray_icon(hwnd: HWND) {
    let target = if hwnd.0.is_null() {
        HWND(MAIN_HWND.load(Ordering::SeqCst) as *mut core::ffi::c_void)
    } else {
        hwnd
    };
    if target.0.is_null() {
        return;
    }
    let nid = NOTIFYICONDATAW {
        cbSize: std::mem::size_of::<NOTIFYICONDATAW>() as u32,
        hWnd: target,
        uID: 1,
        ..Default::default()
    };
    unsafe {
        let _ = Shell_NotifyIconW(NIM_DELETE, &nid);
    }
}

pub fn show_tray_context_menu(hwnd: HWND, autostart: bool, is_elevated: bool) -> usize {
    unsafe {
        let Ok(menu) = CreatePopupMenu() else {
            return 0;
        };

        let open_w = to_wide("Open Portling");
        let autostart_w = to_wide("Start with Windows");
        let admin_w = if is_elevated {
            to_wide("Running as Admin")
        } else {
            to_wide("Restart as Admin")
        };
        let quit_w = to_wide("Quit");

        let _ = AppendMenuW(menu, MF_STRING, MENU_OPEN, PCWSTR(open_w.as_ptr()));
        let _ = AppendMenuW(menu, MF_SEPARATOR, 0, PCWSTR::null());
        let _ = AppendMenuW(
            menu,
            MF_STRING
                | if autostart {
                    MF_CHECKED
                } else {
                    Default::default()
                },
            MENU_AUTOSTART,
            PCWSTR(autostart_w.as_ptr()),
        );
        let _ = AppendMenuW(
            menu,
            MF_STRING
                | if is_elevated {
                    MF_CHECKED | MF_GRAYED
                } else {
                    Default::default()
                },
            MENU_RESTART_ADMIN,
            PCWSTR(admin_w.as_ptr()),
        );
        let _ = AppendMenuW(menu, MF_SEPARATOR, 0, PCWSTR::null());
        let _ = AppendMenuW(menu, MF_STRING, MENU_QUIT, PCWSTR(quit_w.as_ptr()));

        let mut pt = POINT::default();
        let _ = GetCursorPos(&mut pt);
        let _ = SetForegroundWindow(hwnd);

        let cmd = TrackPopupMenu(
            menu,
            TPM_LEFTALIGN | TPM_BOTTOMALIGN | TPM_RETURNCMD | TPM_NONOTIFY,
            pt.x,
            pt.y,
            0,
            hwnd,
            None,
        );

        let _ = DestroyMenu(menu);
        cmd.0 as usize
    }
}

pub fn apply_global_hotkey(
    hwnd: HWND,
    enabled: bool,
    modifiers: u32,
    vk: u32,
) -> Result<(), String> {
    unsafe {
        let _ = UnregisterHotKey(hwnd, HOTKEY_ID);
        if !enabled {
            return Ok(());
        }
        let mods = HOT_KEY_MODIFIERS(modifiers | MOD_NOREPEAT.0);
        if RegisterHotKey(hwnd, HOTKEY_ID, mods, vk).is_ok() {
            Ok(())
        } else {
            let err = GetLastError();
            Err(format!(
                "Hotkey already in use by another app (code {})",
                err.0
            ))
        }
    }
}

pub fn copy_to_clipboard(hwnd: HWND, text: &str) -> bool {
    const CF_UNICODETEXT_VAL: u32 = 13;
    let wide = to_wide(text);
    let byte_len = wide.len() * std::mem::size_of::<u16>();

    unsafe {
        if OpenClipboard(hwnd).is_err() {
            return false;
        }
        let _ = EmptyClipboard();

        let Ok(hmem) = GlobalAlloc(GMEM_MOVEABLE, byte_len) else {
            let _ = CloseClipboard();
            return false;
        };

        let ptr = GlobalLock(hmem) as *mut u16;
        if ptr.is_null() {
            let _ = CloseClipboard();
            return false;
        }
        std::ptr::copy_nonoverlapping(wide.as_ptr(), ptr, wide.len());
        let _ = GlobalUnlock(hmem);

        let ok = SetClipboardData(
            CF_UNICODETEXT_VAL,
            windows::Win32::Foundation::HANDLE(hmem.0),
        )
        .is_ok();
        let _ = CloseClipboard();
        let _ = HGLOBAL(hmem.0);
        ok
    }
}

pub fn open_url_in_browser(url: &str) {
    let verb = to_wide("open");
    let target = to_wide(url);
    unsafe {
        let _ = ShellExecuteW(
            HWND::default(),
            PCWSTR(verb.as_ptr()),
            PCWSTR(target.as_ptr()),
            PCWSTR::null(),
            PCWSTR::null(),
            SW_SHOWNORMAL,
        );
    }
}

pub fn open_folder_in_explorer(folder: &Path) {
    let verb = to_wide("open");
    let target = to_wide(&folder.to_string_lossy());
    unsafe {
        let _ = ShellExecuteW(
            HWND::default(),
            PCWSTR(verb.as_ptr()),
            PCWSTR(target.as_ptr()),
            PCWSTR::null(),
            PCWSTR::null(),
            SW_SHOWNORMAL,
        );
    }
}

/// Launches an elevated instance of Portling via ShellExecuteW("runas").
/// Returns true if the UAC launch succeeded so the current instance can exit cleanly.
pub fn launch_elevated_self() -> bool {
    let Ok(exe) = env::current_exe() else {
        return false;
    };
    let verb = to_wide("runas");
    let path = to_wide(&exe.to_string_lossy());
    let args = to_wide("--elevated-takeover");

    let res = unsafe {
        ShellExecuteW(
            HWND::default(),
            PCWSTR(verb.as_ptr()),
            PCWSTR(path.as_ptr()),
            PCWSTR(args.as_ptr()),
            PCWSTR::null(),
            SW_SHOWNORMAL,
        )
    };
    (res.0 as isize) > 32
}

fn to_wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}
