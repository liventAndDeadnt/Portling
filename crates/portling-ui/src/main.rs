#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod app;
mod renderer;
mod settings;
mod theme;
mod tray;

use std::cell::RefCell;
use std::env;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use portling_core::{
    is_current_process_elevated, kill_process_tree, peek_localhost_http, query_excluded_tcp_ports,
    relaunch_in_terminal, scan_listening_ports_enriched, start_workspace_stack, stop_bridge_target,
    stop_workspace_stack, BridgeStopOutcome, CpuTracker, ExcludedPortRange, HttpPeekResult,
    KillOutcome, PortEntry, ScanSnapshot, ServiceRunner, WslCache,
};
use windows::core::{PCWSTR, PWSTR};
use windows::Win32::Foundation::{
    CloseHandle, GetLastError, ERROR_ALREADY_EXISTS, HANDLE, HINSTANCE, HWND, INVALID_HANDLE_VALUE,
    LPARAM, LRESULT, POINT, RECT, WPARAM,
};
use windows::Win32::Graphics::Gdi::{
    BeginPaint, EndPaint, GetMonitorInfoW, InvalidateRect, MonitorFromPoint, RedrawWindow,
    ScreenToClient, UpdateWindow, MONITORINFO, MONITOR_DEFAULTTOPRIMARY, PAINTSTRUCT,
    RDW_ALLCHILDREN, RDW_FRAME, RDW_INVALIDATE, RDW_UPDATENOW,
};
use windows::Win32::Storage::FileSystem::{
    CreateFileW, FlushFileBuffers, ReadFile, WriteFile, FILE_GENERIC_WRITE, OPEN_EXISTING,
    PIPE_ACCESS_INBOUND,
};
use windows::Win32::System::Com::{CoInitializeEx, CoUninitialize, COINIT_APARTMENTTHREADED};
use windows::Win32::System::LibraryLoader::GetModuleHandleW;
use windows::Win32::System::Pipes::{
    ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe, PIPE_READMODE_BYTE, PIPE_TYPE_BYTE,
    PIPE_WAIT,
};
use windows::Win32::System::Threading::CreateMutexW;
use windows::Win32::UI::Controls::Dialogs::{
    GetOpenFileNameW, OFN_FILEMUSTEXIST, OFN_NOCHANGEDIR, OFN_PATHMUSTEXIST, OPENFILENAMEW,
};
use windows::Win32::UI::Controls::WM_MOUSELEAVE;
use windows::Win32::UI::HiDpi::{
    GetDpiForMonitor, GetDpiForWindow, SetProcessDpiAwarenessContext,
    DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2, MDT_EFFECTIVE_DPI,
};
use windows::Win32::UI::Input::KeyboardAndMouse::{
    GetKeyState, ReleaseCapture, SetCapture, TrackMouseEvent, TME_LEAVE, TRACKMOUSEEVENT,
    VK_CONTROL, VK_MENU, VK_SHIFT,
};
use windows::Win32::UI::WindowsAndMessaging::{
    AllowSetForegroundWindow, CreateWindowExW, DefWindowProcW, DestroyWindow, DispatchMessageW,
    GetClientRect, GetCursorPos, GetMessageW, GetWindowLongPtrW, GetWindowRect, IsIconic, IsZoomed,
    KillTimer, LoadCursorW, PostMessageW, PostQuitMessage, RegisterClassExW, SetCursor,
    SetForegroundWindow, SetTimer, SetWindowLongPtrW, SetWindowPos, ShowWindow, TranslateMessage,
    ASFW_ANY, CS_DBLCLKS, CS_HREDRAW, CS_VREDRAW, GWLP_USERDATA, GWL_EXSTYLE, GWL_STYLE, HTBOTTOM,
    HTBOTTOMLEFT, HTBOTTOMRIGHT, HTCAPTION, HTCLIENT, HTLEFT, HTRIGHT, HTTOP, HTTOPLEFT,
    HTTOPRIGHT, HWND_NOTOPMOST, HWND_TOPMOST, IDC_ARROW, IDC_IBEAM, MINMAXINFO, MSG,
    SWP_FRAMECHANGED, SWP_NOACTIVATE, SWP_SHOWWINDOW, SW_HIDE, SW_MAXIMIZE, SW_RESTORE, SW_SHOW,
    WA_INACTIVE, WM_ACTIVATE, WM_APP, WM_CHAR, WM_CLOSE, WM_DESTROY, WM_DPICHANGED, WM_ERASEBKGND,
    WM_GETMINMAXINFO, WM_HOTKEY, WM_KEYDOWN, WM_LBUTTONDBLCLK, WM_LBUTTONDOWN, WM_LBUTTONUP,
    WM_MOUSEMOVE, WM_MOUSEWHEEL, WM_NCACTIVATE, WM_NCCALCSIZE, WM_NCHITTEST, WM_NCLBUTTONDBLCLK,
    WM_NCMOUSELEAVE, WM_NCMOUSEMOVE, WM_NCPAINT, WM_PAINT, WM_RBUTTONUP, WM_SETCURSOR,
    WM_SETTINGCHANGE, WM_SIZE, WM_SYSKEYDOWN, WM_TIMER, WNDCLASSEXW, WS_CLIPCHILDREN,
    WS_EX_TOOLWINDOW, WS_EX_TOPMOST, WS_MAXIMIZEBOX, WS_MINIMIZEBOX, WS_POPUP, WS_THICKFRAME,
};

use crate::app::{
    AppState, WinCmd, EXPANDED_DEFAULT_HEIGHT, EXPANDED_DEFAULT_WIDTH, EXPANDED_MIN_HEIGHT,
    EXPANDED_MIN_WIDTH, POPOVER_HEIGHT, POPOVER_WIDTH, TITLEBAR_HEIGHT,
};
use crate::renderer::Renderer;
use crate::settings::set_autostart_enabled;
use crate::theme::{apply_window_chrome, resolve_palette, ThemePalette};
use crate::tray::{
    add_tray_icon, apply_global_hotkey, copy_to_clipboard, launch_elevated_self, load_app_icon,
    open_folder_in_explorer, open_url_in_browser, register_main_hwnd, remove_tray_icon,
    show_tray_context_menu, HOTKEY_ID, MENU_AUTOSTART, MENU_OPEN, MENU_QUIT, MENU_RESTART_ADMIN,
    WM_APP_TRAY,
};

const MUTEX_NAME: &str = "Local\\Portling_SingleInstance_v1";
const PIPE_NAME: &str = r"\\.\pipe\Portling_IPC_v1";
const WINDOW_CLASS: &str = "PortlingPopoverWindow_v1";

const WM_APP_SHOW: u32 = WM_APP + 2;
const WM_APP_SCAN_DONE: u32 = WM_APP + 3;
const WM_APP_KILL_DONE: u32 = WM_APP + 4;
const WM_APP_PEEK_DONE: u32 = WM_APP + 5;
const WM_APP_BRIDGE_STOP_DONE: u32 = WM_APP + 6;
const WM_APP_RUNNER_UPDATE: u32 = WM_APP + 7;
const WM_APP_WORKSPACE_STATUS: u32 = WM_APP + 8;

const TIMER_SCAN_ID: usize = 1;
const TIMER_EXPIRE_ID: usize = 2;
const TIMER_CARET_ID: usize = 3;
const SCAN_INTERVAL_MS: u32 = 1500;
const EXPIRE_INTERVAL_MS: u32 = 400;
const CARET_BLINK_MS: u32 = 530;

static SCAN_IN_FLIGHT: AtomicBool = AtomicBool::new(false);
static SWITCHING_MODE: AtomicBool = AtomicBool::new(false);

struct ScanResultMsg {
    snapshot: ScanSnapshot,
    winnat: Option<Vec<ExcludedPortRange>>,
}

struct KillResultMsg {
    entry: PortEntry,
    outcome: KillOutcome,
}

struct PeekResultMsg {
    port: u16,
    result: Result<HttpPeekResult, String>,
}

enum WorkspaceMsg {
    Progress(String),
    Finished(Result<String, String>),
}

struct ScannerCaches {
    cpu: CpuTracker,
    wsl: WslCache,
}

struct Controller {
    state: AppState,
    renderer: Option<Renderer>,
    palette: ThemePalette,
    dpi: f32,
    tracking_mouse: bool,
    scanner_caches: Arc<Mutex<ScannerCaches>>,
    runner: Arc<ServiceRunner>,
    scan_tx: Sender<ScanResultMsg>,
    scan_rx: Receiver<ScanResultMsg>,
    kill_tx: Sender<KillResultMsg>,
    kill_rx: Receiver<KillResultMsg>,
    peek_tx: Sender<PeekResultMsg>,
    peek_rx: Receiver<PeekResultMsg>,
    bridge_tx: Sender<BridgeStopOutcome>,
    bridge_rx: Receiver<BridgeStopOutcome>,
    workspace_tx: Sender<WorkspaceMsg>,
    workspace_rx: Receiver<WorkspaceMsg>,
}

fn open_workspace_file_dialog(hwnd: HWND) -> Option<PathBuf> {
    let mut file_buf = vec![0u16; 1024];
    let filter: Vec<u16> =
        "Portling Workspace (portling.toml)\0portling.toml;*.toml\0All Files (*.*)\0*.*\0\0"
            .encode_utf16()
            .collect();
    let title = to_wide("Open portling.toml Workspace");

    let mut ofn = OPENFILENAMEW {
        lStructSize: std::mem::size_of::<OPENFILENAMEW>() as u32,
        hwndOwner: hwnd,
        lpstrFilter: PCWSTR(filter.as_ptr()),
        nFilterIndex: 1,
        lpstrFile: PWSTR(file_buf.as_mut_ptr()),
        nMaxFile: file_buf.len() as u32,
        lpstrTitle: PCWSTR(title.as_ptr()),
        Flags: OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST | OFN_NOCHANGEDIR,
        ..Default::default()
    };

    if unsafe { GetOpenFileNameW(&mut ofn).as_bool() } {
        let len = file_buf.iter().position(|&c| c == 0).unwrap_or(0);
        if len > 0 {
            return Some(PathBuf::from(String::from_utf16_lossy(&file_buf[..len])));
        }
    }
    None
}

fn to_wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn acquire_single_instance(elevated_takeover: bool) -> Option<HANDLE> {
    let mutex_w = to_wide(MUTEX_NAME);
    let attempts = if elevated_takeover { 25 } else { 1 };

    for attempt in 0..attempts {
        let handle = unsafe { CreateMutexW(None, false, PCWSTR(mutex_w.as_ptr())) };
        let Ok(handle) = handle else {
            return None;
        };
        if unsafe { GetLastError() } != ERROR_ALREADY_EXISTS {
            return Some(handle);
        }
        unsafe {
            let _ = CloseHandle(handle);
        }
        if elevated_takeover && attempt + 1 < attempts {
            thread::sleep(Duration::from_millis(100));
            continue;
        }
        notify_existing_instance();
        return None;
    }
    None
}

fn notify_existing_instance() {
    let pipe_w = to_wide(PIPE_NAME);
    unsafe {
        let _ = AllowSetForegroundWindow(ASFW_ANY);
        if let Ok(pipe) = CreateFileW(
            PCWSTR(pipe_w.as_ptr()),
            FILE_GENERIC_WRITE.0,
            Default::default(),
            None,
            OPEN_EXISTING,
            Default::default(),
            HANDLE::default(),
        ) {
            let msg = b"SHOW";
            let mut written = 0u32;
            let _ = WriteFile(pipe, Some(msg), Some(&mut written), None);
            let _ = FlushFileBuffers(pipe);
            let _ = CloseHandle(pipe);
        }
    }
}

fn spawn_ipc_server(hwnd_raw: isize) {
    thread::spawn(move || {
        let pipe_w = to_wide(PIPE_NAME);
        loop {
            let pipe = unsafe {
                CreateNamedPipeW(
                    PCWSTR(pipe_w.as_ptr()),
                    PIPE_ACCESS_INBOUND,
                    PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
                    4,
                    64,
                    64,
                    0,
                    None,
                )
            };
            if pipe == INVALID_HANDLE_VALUE || pipe.is_invalid() {
                thread::sleep(Duration::from_millis(250));
                continue;
            }

            let connected = unsafe { ConnectNamedPipe(pipe, None) };
            if connected.is_ok() || unsafe { GetLastError().0 } == 535 {
                let mut buf = [0u8; 32];
                let mut read = 0u32;
                let _ = unsafe { ReadFile(pipe, Some(&mut buf), Some(&mut read), None) };
                let cmd = &buf[..read as usize];
                if cmd.starts_with(b"SHOW") {
                    let hwnd = HWND(hwnd_raw as *mut core::ffi::c_void);
                    unsafe {
                        let _ = PostMessageW(hwnd, WM_APP_SHOW, WPARAM(0), LPARAM(0));
                    }
                }
            }
            unsafe {
                let _ = DisconnectNamedPipe(pipe);
                let _ = CloseHandle(pipe);
            }
        }
    });
}

fn active_monitor_work_and_dpi(hwnd: HWND, fallback_dpi: f32) -> (RECT, f32) {
    let mut pt = POINT::default();
    unsafe {
        let _ = GetCursorPos(&mut pt);
    }
    let hmon = unsafe { MonitorFromPoint(pt, MONITOR_DEFAULTTOPRIMARY) };

    let mut dpi_x: u32 = 0;
    let mut dpi_y: u32 = 0;
    let dpi = if unsafe { GetDpiForMonitor(hmon, MDT_EFFECTIVE_DPI, &mut dpi_x, &mut dpi_y) }
        .is_ok()
        && dpi_x >= 96
    {
        dpi_x as f32
    } else {
        let win_dpi = unsafe { GetDpiForWindow(hwnd) };
        if win_dpi >= 96 {
            win_dpi as f32
        } else {
            fallback_dpi.max(96.0)
        }
    };

    let mut mi = MONITORINFO {
        cbSize: std::mem::size_of::<MONITORINFO>() as u32,
        ..Default::default()
    };
    let work = if unsafe { GetMonitorInfoW(hmon, &mut mi).as_bool() } {
        mi.rcWork
    } else {
        RECT {
            left: 0,
            top: 0,
            right: 1920,
            bottom: 1040,
        }
    };

    (work, dpi)
}

fn position_flyout_window(hwnd: HWND, fallback_dpi: f32) -> f32 {
    let (work, dpi) = active_monitor_work_and_dpi(hwnd, fallback_dpi);
    let scale = dpi / 96.0;
    let w = (POPOVER_WIDTH * scale).round() as i32;
    let h = (POPOVER_HEIGHT * scale).round() as i32;
    let margin = (12.0 * scale).round() as i32;

    let x = (work.right - w - margin).max(work.left + margin);
    let y = (work.bottom - h - margin).max(work.top + margin);

    unsafe {
        let _ = SetWindowPos(
            hwnd,
            HWND_TOPMOST,
            x,
            y,
            w,
            h,
            SWP_NOACTIVATE | SWP_FRAMECHANGED,
        );
    }
    dpi
}

fn position_expanded_window(hwnd: HWND, fallback_dpi: f32) -> f32 {
    let (work, dpi) = active_monitor_work_and_dpi(hwnd, fallback_dpi);
    let scale = dpi / 96.0;
    let work_w = work.right - work.left;
    let work_h = work.bottom - work.top;
    let w = ((EXPANDED_DEFAULT_WIDTH * scale).round() as i32).min(work_w - 32);
    let h = ((EXPANDED_DEFAULT_HEIGHT * scale).round() as i32).min(work_h - 32);

    let x = work.left + (work_w - w) / 2;
    let y = work.top + (work_h - h) / 2;

    unsafe {
        let _ = SetWindowPos(
            hwnd,
            HWND_NOTOPMOST,
            x,
            y,
            w,
            h,
            SWP_FRAMECHANGED | SWP_SHOWWINDOW,
        );
    }
    dpi
}

fn apply_window_mode_styles(hwnd: HWND, expanded: bool) {
    unsafe {
        if expanded {
            let style =
                (WS_POPUP | WS_THICKFRAME | WS_CLIPCHILDREN | WS_MAXIMIZEBOX | WS_MINIMIZEBOX).0
                    as isize;
            let ex_style = 0isize;
            SetWindowLongPtrW(hwnd, GWL_STYLE, style);
            SetWindowLongPtrW(hwnd, GWL_EXSTYLE, ex_style);
        } else {
            if IsZoomed(hwnd).as_bool() {
                let _ = ShowWindow(hwnd, SW_RESTORE);
            }
            let style = (WS_POPUP | WS_CLIPCHILDREN).0 as isize;
            let ex_style = (WS_EX_TOOLWINDOW | WS_EX_TOPMOST).0 as isize;
            SetWindowLongPtrW(hwnd, GWL_STYLE, style);
            SetWindowLongPtrW(hwnd, GWL_EXSTYLE, ex_style);
        }
    }
}

fn is_key_down(vk: i32) -> bool {
    unsafe { (GetKeyState(vk) as u16 & 0x8000) != 0 }
}

fn main() {
    let args: Vec<String> = env::args().collect();
    let elevated_takeover = args.iter().any(|a| a == "--elevated-takeover");
    let show_on_start = args.iter().any(|a| a == "--show") || elevated_takeover;

    let Some(mutex_handle) = acquire_single_instance(elevated_takeover) else {
        return;
    };

    unsafe {
        let _ = SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2);
        let _ = CoInitializeEx(None, COINIT_APARTMENTTHREADED);
    }

    let hinstance: HINSTANCE = unsafe {
        GetModuleHandleW(None)
            .map(|h| HINSTANCE(h.0))
            .unwrap_or_default()
    };

    let class_w = to_wide(WINDOW_CLASS);
    let icon = load_app_icon(hinstance).unwrap_or_default();
    let wc = WNDCLASSEXW {
        cbSize: std::mem::size_of::<WNDCLASSEXW>() as u32,
        style: CS_HREDRAW | CS_VREDRAW | CS_DBLCLKS,
        lpfnWndProc: Some(wnd_proc),
        hInstance: hinstance,
        hIcon: icon,
        hIconSm: icon,
        hCursor: unsafe { LoadCursorW(None, IDC_ARROW).unwrap_or_default() },
        lpszClassName: PCWSTR(class_w.as_ptr()),
        ..Default::default()
    };

    if unsafe { RegisterClassExW(&wc) } == 0 {
        unsafe {
            CoUninitialize();
            let _ = CloseHandle(mutex_handle);
        }
        return;
    }

    let title_w = to_wide("Portling");
    let Ok(hwnd) = (unsafe {
        CreateWindowExW(
            WS_EX_TOOLWINDOW | WS_EX_TOPMOST,
            PCWSTR(class_w.as_ptr()),
            PCWSTR(title_w.as_ptr()),
            WS_POPUP | WS_CLIPCHILDREN,
            0,
            0,
            POPOVER_WIDTH as i32,
            POPOVER_HEIGHT as i32,
            None,
            None,
            hinstance,
            None,
        )
    }) else {
        unsafe {
            CoUninitialize();
            let _ = CloseHandle(mutex_handle);
        }
        return;
    };

    register_main_hwnd(hwnd);

    let dpi = unsafe { GetDpiForWindow(hwnd).max(96) as f32 };
    let is_elevated = is_current_process_elevated();
    let mut state = AppState::new(is_elevated);
    let init_palette = resolve_palette(state.settings.theme_mode, false);
    let acrylic = apply_window_chrome(hwnd, init_palette.is_dark, false);
    state.acrylic_active = acrylic;
    let palette = resolve_palette(state.settings.theme_mode, acrylic);

    let hwnd_raw_for_runner = hwnd.0 as isize;
    let runner = Arc::new(ServiceRunner::new(Arc::new(move || unsafe {
        let _ = PostMessageW(
            HWND(hwnd_raw_for_runner as *mut core::ffi::c_void),
            WM_APP_RUNNER_UPDATE,
            WPARAM(0),
            LPARAM(0),
        );
    })));
    let init_views = runner.list_views();
    let init_sel = init_views.first().map(|v| v.config.id.clone());
    let init_logs = init_sel
        .as_deref()
        .map(|id| runner.get_logs(id, ""))
        .unwrap_or_default();
    state.sync_runner_snapshot(init_views, init_logs);

    let (scan_tx, scan_rx) = mpsc::channel();
    let (kill_tx, kill_rx) = mpsc::channel();
    let (peek_tx, peek_rx) = mpsc::channel();
    let (bridge_tx, bridge_rx) = mpsc::channel();
    let (workspace_tx, workspace_rx) = mpsc::channel();
    let scanner_caches = Arc::new(Mutex::new(ScannerCaches {
        cpu: CpuTracker::new(),
        wsl: WslCache::default(),
    }));

    let ctrl_box = Box::new(RefCell::new(Controller {
        state,
        renderer: None,
        palette,
        dpi,
        tracking_mouse: false,
        scanner_caches,
        runner,
        scan_tx,
        scan_rx,
        kill_tx,
        kill_rx,
        peek_tx,
        peek_rx,
        bridge_tx,
        bridge_rx,
        workspace_tx,
        workspace_rx,
    }));
    let ctrl_ptr = Box::into_raw(ctrl_box);
    unsafe {
        SetWindowLongPtrW(hwnd, GWLP_USERDATA, ctrl_ptr as isize);
    }

    let _ = add_tray_icon(hwnd, hinstance);

    let (hk_enabled, hk_mods, hk_vk) = {
        let c = unsafe { &*ctrl_ptr }.borrow();
        (
            c.state.settings.hotkey_enabled,
            c.state.settings.hotkey_modifiers,
            c.state.settings.hotkey_vk,
        )
    };
    if let Err(err) = apply_global_hotkey(hwnd, hk_enabled, hk_mods, hk_vk) {
        if let Ok(mut c) = unsafe { &*ctrl_ptr }.try_borrow_mut() {
            c.state.hotkey_error = Some(err);
        }
    }

    spawn_ipc_server(hwnd.0 as isize);

    if show_on_start {
        unsafe {
            let _ = PostMessageW(hwnd, WM_APP_SHOW, WPARAM(0), LPARAM(0));
        }
    }

    let mut msg = MSG::default();
    unsafe {
        while GetMessageW(&mut msg, None, 0, 0).as_bool() {
            let _ = TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
    }

    // Stop all managed Job Object services cleanly on exit.
    if let Ok(c) = unsafe { &*ctrl_ptr }.try_borrow() {
        c.runner.stop_all();
    }

    remove_tray_icon(hwnd);
    unsafe {
        SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0);
        drop(Box::from_raw(ctrl_ptr));
        CoUninitialize();
        let _ = CloseHandle(mutex_handle);
    }
}

fn with_controller<F>(hwnd: HWND, f: F) -> Vec<WinCmd>
where
    F: FnOnce(&mut Controller, &mut Vec<WinCmd>),
{
    let ptr = unsafe { GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *const RefCell<Controller> };
    if ptr.is_null() {
        return Vec::new();
    }
    let mut cmds = Vec::new();
    if let Ok(mut guard) = unsafe { &*ptr }.try_borrow_mut() {
        f(&mut guard, &mut cmds);
    }
    cmds
}

fn sync_runner_state_into_controller(hwnd: HWND) {
    let _ = with_controller(hwnd, |c, _| {
        let views = c.runner.list_views();
        let active_id = c
            .state
            .selected_service_id
            .clone()
            .or_else(|| views.first().map(|v| v.config.id.clone()));
        let logs = active_id
            .as_deref()
            .map(|id| c.runner.get_logs(id, &c.state.log_filter))
            .unwrap_or_default();
        c.state.sync_runner_snapshot(views, logs);
    });
}

fn execute_commands(hwnd: HWND, cmds: Vec<WinCmd>) {
    let ptr = unsafe { GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *const RefCell<Controller> };

    for cmd in cmds {
        match cmd {
            WinCmd::ShowPopover => {
                let (fallback_dpi, expanded) = if !ptr.is_null() {
                    unsafe { &*ptr }
                        .try_borrow()
                        .map(|c| (c.dpi, c.state.expanded))
                        .unwrap_or((96.0, false))
                } else {
                    (96.0, false)
                };
                let active_dpi = if expanded {
                    position_expanded_window(hwnd, fallback_dpi)
                } else {
                    position_flyout_window(hwnd, fallback_dpi)
                };
                if !ptr.is_null() {
                    if let Ok(mut c) = unsafe { &*ptr }.try_borrow_mut() {
                        c.dpi = active_dpi;
                        if let Some(ref mut r) = c.renderer {
                            r.set_dpi(active_dpi);
                        }
                    }
                }
                unsafe {
                    let _ = ShowWindow(hwnd, SW_SHOW);
                    let _ = SetForegroundWindow(hwnd);
                }
            }
            WinCmd::HidePopover => {
                unsafe {
                    let _ = ShowWindow(hwnd, SW_HIDE);
                }
                if !ptr.is_null() {
                    if let Ok(mut c) = unsafe { &*ptr }.try_borrow_mut() {
                        if let Some(ref mut r) = c.renderer {
                            r.discard_resources();
                        }
                    }
                }
            }
            WinCmd::SetExpanded(expanded) => {
                // Temporarily hide the HWND while switching WS_THICKFRAME + DWM backdrop
                // (Mica <-> Acrylic) and discard the Direct2D HwndRenderTarget so DWM builds
                // a clean composition surface with zero stale framebuffer artifacts.
                SWITCHING_MODE.store(true, Ordering::SeqCst);
                unsafe {
                    let _ = ShowWindow(hwnd, SW_HIDE);
                }
                let (fallback_dpi, mode) = if !ptr.is_null() {
                    if let Ok(mut c) = unsafe { &*ptr }.try_borrow_mut() {
                        if let Some(ref mut r) = c.renderer {
                            r.discard_resources();
                        }
                        (c.dpi, c.state.settings.theme_mode)
                    } else {
                        (96.0, settings::ThemeMode::Auto)
                    }
                } else {
                    (96.0, settings::ThemeMode::Auto)
                };

                apply_window_mode_styles(hwnd, expanded);
                let probe = resolve_palette(mode, false);
                let backdrop = apply_window_chrome(hwnd, probe.is_dark, expanded);
                let resolved = resolve_palette(mode, backdrop);
                let active_dpi = if expanded {
                    position_expanded_window(hwnd, fallback_dpi)
                } else {
                    position_flyout_window(hwnd, fallback_dpi)
                };

                let mut client = RECT::default();
                let _ = unsafe { GetClientRect(hwnd, &mut client) };
                let scale = active_dpi / 96.0;
                let cw = ((client.right - client.left).max(1) as f32 / scale).max(POPOVER_WIDTH);
                let ch = ((client.bottom - client.top).max(1) as f32 / scale).max(400.0);

                if !ptr.is_null() {
                    if let Ok(mut c) = unsafe { &*ptr }.try_borrow_mut() {
                        c.dpi = active_dpi;
                        c.state.acrylic_active = backdrop;
                        c.state.window_w = cw;
                        c.state.window_h = ch;
                        c.state.clamp_scroll();
                        c.palette = resolved;
                        if let Some(ref mut r) = c.renderer {
                            r.discard_resources();
                            r.set_dpi(active_dpi);
                        }
                    }
                }
                sync_runner_state_into_controller(hwnd);
                unsafe {
                    let _ = ShowWindow(hwnd, SW_SHOW);
                    let _ = SetForegroundWindow(hwnd);
                    let _ = RedrawWindow(
                        hwnd,
                        None,
                        None,
                        RDW_INVALIDATE | RDW_UPDATENOW | RDW_FRAME | RDW_ALLCHILDREN,
                    );
                    let _ = UpdateWindow(hwnd);
                }
                SWITCHING_MODE.store(false, Ordering::SeqCst);
            }
            WinCmd::Invalidate => {
                sync_runner_state_into_controller(hwnd);
                unsafe {
                    let _ = InvalidateRect(hwnd, None, false);
                }
            }
            WinCmd::StartTimers => unsafe {
                let _ = SetTimer(hwnd, TIMER_SCAN_ID, SCAN_INTERVAL_MS, None);
            },
            WinCmd::StopTimers => unsafe {
                let _ = KillTimer(hwnd, TIMER_SCAN_ID);
                let _ = KillTimer(hwnd, TIMER_EXPIRE_ID);
                let _ = KillTimer(hwnd, TIMER_CARET_ID);
            },
            WinCmd::SyncCaretTimer(active) => unsafe {
                if active {
                    let _ = SetTimer(hwnd, TIMER_CARET_ID, CARET_BLINK_MS, None);
                } else {
                    let _ = KillTimer(hwnd, TIMER_CARET_ID);
                }
            },
            WinCmd::ScheduleConfirmCheck => unsafe {
                let _ = SetTimer(hwnd, TIMER_EXPIRE_ID, EXPIRE_INTERVAL_MS, None);
            },
            WinCmd::TriggerScan {
                include_winnat,
                force_wsl,
            } => {
                if ptr.is_null() {
                    continue;
                }
                if SCAN_IN_FLIGHT
                    .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
                    .is_err()
                {
                    continue;
                }
                let (tx, caches) = match unsafe { &*ptr }.try_borrow() {
                    Ok(c) => (c.scan_tx.clone(), c.scanner_caches.clone()),
                    Err(_) => {
                        SCAN_IN_FLIGHT.store(false, Ordering::SeqCst);
                        continue;
                    }
                };
                let hwnd_raw = hwnd.0 as isize;
                thread::spawn(move || {
                    let snapshot = if let Ok(mut guard) = caches.lock() {
                        let ScannerCaches { cpu, wsl } = &mut *guard;
                        scan_listening_ports_enriched(Some(cpu), Some(wsl), force_wsl)
                    } else {
                        scan_listening_ports_enriched(None, None, false)
                    };
                    let winnat = if include_winnat {
                        Some(query_excluded_tcp_ports())
                    } else {
                        None
                    };
                    let _ = tx.send(ScanResultMsg { snapshot, winnat });
                    SCAN_IN_FLIGHT.store(false, Ordering::SeqCst);
                    unsafe {
                        let _ = PostMessageW(
                            HWND(hwnd_raw as *mut core::ffi::c_void),
                            WM_APP_SCAN_DONE,
                            WPARAM(0),
                            LPARAM(0),
                        );
                    }
                });
            }
            WinCmd::ExecuteKill { entry } => {
                if ptr.is_null() {
                    continue;
                }
                let tx = match unsafe { &*ptr }.try_borrow() {
                    Ok(c) => c.kill_tx.clone(),
                    Err(_) => continue,
                };
                let hwnd_raw = hwnd.0 as isize;
                thread::spawn(move || {
                    let outcome = kill_process_tree(&entry);
                    let _ = tx.send(KillResultMsg {
                        entry: *entry,
                        outcome,
                    });
                    unsafe {
                        let _ = PostMessageW(
                            HWND(hwnd_raw as *mut core::ffi::c_void),
                            WM_APP_KILL_DONE,
                            WPARAM(0),
                            LPARAM(0),
                        );
                    }
                });
            }
            WinCmd::ExecuteBridgeStop { entry } => {
                if ptr.is_null() {
                    continue;
                }
                let tx = match unsafe { &*ptr }.try_borrow() {
                    Ok(c) => c.bridge_tx.clone(),
                    Err(_) => continue,
                };
                let hwnd_raw = hwnd.0 as isize;
                thread::spawn(move || {
                    let outcome = stop_bridge_target(&entry);
                    let _ = tx.send(outcome);
                    unsafe {
                        let _ = PostMessageW(
                            HWND(hwnd_raw as *mut core::ffi::c_void),
                            WM_APP_BRIDGE_STOP_DONE,
                            WPARAM(0),
                            LPARAM(0),
                        );
                    }
                });
            }
            WinCmd::ExecuteHttpPeek { port } => {
                if ptr.is_null() {
                    continue;
                }
                let tx = match unsafe { &*ptr }.try_borrow() {
                    Ok(c) => c.peek_tx.clone(),
                    Err(_) => continue,
                };
                let hwnd_raw = hwnd.0 as isize;
                thread::spawn(move || {
                    let result = peek_localhost_http(port);
                    let _ = tx.send(PeekResultMsg { port, result });
                    unsafe {
                        let _ = PostMessageW(
                            HWND(hwnd_raw as *mut core::ffi::c_void),
                            WM_APP_PEEK_DONE,
                            WPARAM(0),
                            LPARAM(0),
                        );
                    }
                });
            }
            WinCmd::ExecuteRelaunch { record } => {
                let res = relaunch_in_terminal(&record);
                let follow = with_controller(hwnd, |c, next| match res {
                    Ok(()) => {
                        c.state.history_open = false;
                        c.state.set_toast(
                            format!("Relaunched :{} in terminal", record.port),
                            false,
                            next,
                        );
                    }
                    Err(err) => {
                        c.state.set_toast(err, true, next);
                    }
                });
                execute_commands(hwnd, follow);
            }
            WinCmd::RunnerAddService { config, auto_start } => {
                let runner = if !ptr.is_null() {
                    unsafe { &*ptr }.try_borrow().ok().map(|c| c.runner.clone())
                } else {
                    None
                };
                if let Some(runner) = runner {
                    let id = runner.add_or_update(*config);
                    if auto_start {
                        let _ = runner.start(&id);
                    }
                }
                sync_runner_state_into_controller(hwnd);
                unsafe {
                    let _ = InvalidateRect(hwnd, None, false);
                }
            }
            WinCmd::RunnerStart(id) => {
                let runner = if !ptr.is_null() {
                    unsafe { &*ptr }.try_borrow().ok().map(|c| c.runner.clone())
                } else {
                    None
                };
                if let Some(runner) = runner {
                    if let Err(err) = runner.start(&id) {
                        let follow = with_controller(hwnd, |c, next| {
                            c.state.set_toast(err, true, next);
                        });
                        execute_commands(hwnd, follow);
                    }
                }
                sync_runner_state_into_controller(hwnd);
                unsafe {
                    let _ = InvalidateRect(hwnd, None, false);
                }
            }
            WinCmd::RunnerStop(id) => {
                let runner = if !ptr.is_null() {
                    unsafe { &*ptr }.try_borrow().ok().map(|c| c.runner.clone())
                } else {
                    None
                };
                if let Some(runner) = runner {
                    let _ = runner.stop(&id);
                }
                sync_runner_state_into_controller(hwnd);
                unsafe {
                    let _ = InvalidateRect(hwnd, None, false);
                }
            }
            WinCmd::RunnerRestart(id) => {
                let runner = if !ptr.is_null() {
                    unsafe { &*ptr }.try_borrow().ok().map(|c| c.runner.clone())
                } else {
                    None
                };
                if let Some(runner) = runner {
                    thread::spawn(move || {
                        let _ = runner.restart(&id);
                    });
                }
            }
            WinCmd::RunnerRemove(id) => {
                let runner = if !ptr.is_null() {
                    unsafe { &*ptr }.try_borrow().ok().map(|c| c.runner.clone())
                } else {
                    None
                };
                if let Some(runner) = runner {
                    runner.remove_service(&id);
                }
                sync_runner_state_into_controller(hwnd);
                unsafe {
                    let _ = InvalidateRect(hwnd, None, false);
                }
            }
            WinCmd::RunnerClearLogs(id) => {
                let runner = if !ptr.is_null() {
                    unsafe { &*ptr }.try_borrow().ok().map(|c| c.runner.clone())
                } else {
                    None
                };
                if let Some(runner) = runner {
                    runner.clear_logs(&id);
                }
                sync_runner_state_into_controller(hwnd);
                unsafe {
                    let _ = InvalidateRect(hwnd, None, false);
                }
            }
            WinCmd::OpenWorkspacePicker => {
                // Executed outside any RefCell borrow so modal GetOpenFileNameW re-entrancy is 100% safe.
                SWITCHING_MODE.store(true, Ordering::SeqCst);
                let picked = open_workspace_file_dialog(hwnd);
                SWITCHING_MODE.store(false, Ordering::SeqCst);
                if let Some(path) = picked {
                    let follow = with_controller(hwnd, |c, next| {
                        c.state.load_workspace_file(&path, next);
                    });
                    execute_commands(hwnd, follow);
                }
            }
            WinCmd::WorkspaceStartStack { spec } => {
                if ptr.is_null() {
                    continue;
                }
                let (runner, tx) = match unsafe { &*ptr }.try_borrow() {
                    Ok(c) => (c.runner.clone(), c.workspace_tx.clone()),
                    Err(_) => continue,
                };
                let hwnd_raw = hwnd.0 as isize;
                thread::spawn(move || {
                    let ws_name = spec.name.clone();
                    let tx_prog = tx.clone();
                    let res = start_workspace_stack(&spec, &runner, move |msg| {
                        let _ = tx_prog.send(WorkspaceMsg::Progress(msg));
                        unsafe {
                            let _ = PostMessageW(
                                HWND(hwnd_raw as *mut core::ffi::c_void),
                                WM_APP_WORKSPACE_STATUS,
                                WPARAM(0),
                                LPARAM(0),
                            );
                        }
                    });
                    let final_msg = match res {
                        Ok(count) => Ok(format!(
                            "Workspace '{}' started ({} services)",
                            ws_name, count
                        )),
                        Err(err) => Err(err),
                    };
                    let _ = tx.send(WorkspaceMsg::Finished(final_msg));
                    unsafe {
                        let _ = PostMessageW(
                            HWND(hwnd_raw as *mut core::ffi::c_void),
                            WM_APP_WORKSPACE_STATUS,
                            WPARAM(0),
                            LPARAM(0),
                        );
                    }
                });
            }
            WinCmd::WorkspaceStopStack { spec } => {
                if ptr.is_null() {
                    continue;
                }
                let (runner, tx) = match unsafe { &*ptr }.try_borrow() {
                    Ok(c) => (c.runner.clone(), c.workspace_tx.clone()),
                    Err(_) => continue,
                };
                let hwnd_raw = hwnd.0 as isize;
                thread::spawn(move || {
                    let ws_name = spec.name.clone();
                    let res = stop_workspace_stack(&spec, &runner)
                        .map(|()| format!("Stopped workspace '{}'", ws_name));
                    let _ = tx.send(WorkspaceMsg::Finished(res));
                    unsafe {
                        let _ = PostMessageW(
                            HWND(hwnd_raw as *mut core::ffi::c_void),
                            WM_APP_WORKSPACE_STATUS,
                            WPARAM(0),
                            LPARAM(0),
                        );
                    }
                });
            }
            WinCmd::OpenUrl(url) => {
                open_url_in_browser(&url);
            }
            WinCmd::CopyText { text, toast } => {
                let ok = copy_to_clipboard(hwnd, &text);
                let follow = with_controller(hwnd, |c, next| {
                    if ok {
                        c.state.set_toast(toast, false, next);
                    } else {
                        c.state.set_toast("Failed to access clipboard", true, next);
                    }
                });
                execute_commands(hwnd, follow);
            }
            WinCmd::OpenFolder(folder) => {
                open_folder_in_explorer(&folder);
            }
            WinCmd::RestartAsAdmin => {
                if launch_elevated_self() {
                    remove_tray_icon(hwnd);
                    unsafe {
                        let _ = PostMessageW(hwnd, WM_CLOSE, WPARAM(0), LPARAM(0));
                    }
                } else {
                    let follow = with_controller(hwnd, |c, next| {
                        c.state.set_toast("Elevation canceled", true, next);
                    });
                    execute_commands(hwnd, follow);
                }
            }
            WinCmd::ApplyHotkey {
                enabled,
                modifiers,
                vk,
            } => {
                let res = apply_global_hotkey(hwnd, enabled, modifiers, vk);
                let follow = with_controller(hwnd, |c, next| match res {
                    Ok(()) => {
                        c.state.hotkey_error = None;
                        let msg = if enabled {
                            format!("Hotkey set to {}", c.state.settings.hotkey_label())
                        } else {
                            "Global hotkey disabled".to_string()
                        };
                        c.state.set_toast(msg, false, next);
                    }
                    Err(err) => {
                        c.state.hotkey_error = Some(err);
                        next.push(WinCmd::Invalidate);
                    }
                });
                execute_commands(hwnd, follow);
            }
            WinCmd::ApplyTheme => {
                if !ptr.is_null() {
                    let (mode, expanded) = unsafe { &*ptr }
                        .try_borrow()
                        .map(|c| (c.state.settings.theme_mode, c.state.expanded))
                        .unwrap_or((settings::ThemeMode::Auto, false));
                    let probe = resolve_palette(mode, false);
                    let acrylic = apply_window_chrome(hwnd, probe.is_dark, expanded);
                    let resolved = resolve_palette(mode, acrylic);
                    if let Ok(mut c) = unsafe { &*ptr }.try_borrow_mut() {
                        c.state.acrylic_active = acrylic;
                        c.palette = resolved;
                    }
                    unsafe {
                        let _ = InvalidateRect(hwnd, None, false);
                    }
                }
            }
            WinCmd::SetAutostart(enable) => {
                let ok = set_autostart_enabled(enable);
                let follow = with_controller(hwnd, |c, next| {
                    if ok {
                        c.state.autostart = enable;
                        let msg = if enable {
                            "Start with Windows enabled"
                        } else {
                            "Start with Windows disabled"
                        };
                        c.state.set_toast(msg, false, next);
                    } else {
                        c.state
                            .set_toast("Unable to update Windows startup entry", true, next);
                    }
                });
                execute_commands(hwnd, follow);
            }
            WinCmd::Quit => {
                remove_tray_icon(hwnd);
                unsafe {
                    let _ = PostMessageW(hwnd, WM_CLOSE, WPARAM(0), LPARAM(0));
                }
            }
        }
    }
}

unsafe extern "system" fn wnd_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    match msg {
        WM_ERASEBKGND => LRESULT(1),
        WM_NCCALCSIZE => {
            let expanded = {
                let ptr = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *const RefCell<Controller>;
                !ptr.is_null()
                    && (&*ptr)
                        .try_borrow()
                        .map(|c| c.state.expanded)
                        .unwrap_or(false)
            };
            if expanded && wparam.0 != 0 {
                return LRESULT(0);
            }
            DefWindowProcW(hwnd, msg, wparam, lparam)
        }
        WM_NCACTIVATE => {
            let expanded = {
                let ptr = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *const RefCell<Controller>;
                !ptr.is_null()
                    && (&*ptr)
                        .try_borrow()
                        .map(|c| c.state.expanded)
                        .unwrap_or(false)
            };
            if expanded && !IsIconic(hwnd).as_bool() {
                return LRESULT(1);
            }
            DefWindowProcW(hwnd, msg, wparam, lparam)
        }
        WM_NCPAINT => {
            let expanded = {
                let ptr = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *const RefCell<Controller>;
                !ptr.is_null()
                    && (&*ptr)
                        .try_borrow()
                        .map(|c| c.state.expanded)
                        .unwrap_or(false)
            };
            if expanded {
                return LRESULT(0);
            }
            DefWindowProcW(hwnd, msg, wparam, lparam)
        }
        WM_GETMINMAXINFO => {
            let ptr = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *const RefCell<Controller>;
            if !ptr.is_null() {
                if let Ok(c) = (&*ptr).try_borrow() {
                    if c.state.expanded {
                        let scale = c.dpi / 96.0;
                        let mmi = &mut *(lparam.0 as *mut MINMAXINFO);
                        mmi.ptMinTrackSize.x = (EXPANDED_MIN_WIDTH * scale).round() as i32;
                        mmi.ptMinTrackSize.y = (EXPANDED_MIN_HEIGHT * scale).round() as i32;
                        return LRESULT(0);
                    }
                }
            }
            DefWindowProcW(hwnd, msg, wparam, lparam)
        }
        WM_NCHITTEST => {
            let ptr = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *const RefCell<Controller>;
            if !ptr.is_null() {
                if let Ok(c) = (&*ptr).try_borrow() {
                    if c.state.expanded {
                        let sx = (lparam.0 & 0xFFFF) as i16 as i32;
                        let sy = ((lparam.0 >> 16) & 0xFFFF) as i16 as i32;
                        let mut wr = RECT::default();
                        let _ = GetWindowRect(hwnd, &mut wr);
                        let border = (6.0 * (c.dpi / 96.0)).round() as i32;

                        if !IsZoomed(hwnd).as_bool() {
                            let left = sx < wr.left + border;
                            let right = sx >= wr.right - border;
                            let top = sy < wr.top + border;
                            let bottom = sy >= wr.bottom - border;
                            if top && left {
                                return LRESULT(HTTOPLEFT as isize);
                            }
                            if top && right {
                                return LRESULT(HTTOPRIGHT as isize);
                            }
                            if bottom && left {
                                return LRESULT(HTBOTTOMLEFT as isize);
                            }
                            if bottom && right {
                                return LRESULT(HTBOTTOMRIGHT as isize);
                            }
                            if left {
                                return LRESULT(HTLEFT as isize);
                            }
                            if right {
                                return LRESULT(HTRIGHT as isize);
                            }
                            if top {
                                return LRESULT(HTTOP as isize);
                            }
                            if bottom {
                                return LRESULT(HTBOTTOM as isize);
                            }
                        }

                        let mut pt = POINT { x: sx, y: sy };
                        let _ = ScreenToClient(hwnd, &mut pt);
                        let scale = c.dpi / 96.0;
                        let dip_x = pt.x as f32 / scale;
                        let dip_y = pt.y as f32 / scale;
                        if dip_y < TITLEBAR_HEIGHT
                            && !c.state.titlebar_compact_rect().contains(dip_x, dip_y)
                            && !c.state.titlebar_close_rect().contains(dip_x, dip_y)
                        {
                            return LRESULT(HTCAPTION as isize);
                        }
                        return LRESULT(HTCLIENT as isize);
                    }
                }
            }
            DefWindowProcW(hwnd, msg, wparam, lparam)
        }
        WM_NCLBUTTONDBLCLK => {
            if wparam.0 == HTCAPTION as usize {
                if IsZoomed(hwnd).as_bool() {
                    let _ = ShowWindow(hwnd, SW_RESTORE);
                } else {
                    let _ = ShowWindow(hwnd, SW_MAXIMIZE);
                }
                return LRESULT(0);
            }
            DefWindowProcW(hwnd, msg, wparam, lparam)
        }
        WM_NCMOUSEMOVE | WM_NCMOUSELEAVE => {
            let cmds = with_controller(hwnd, |c, cmds| {
                if c.state.hovered != crate::app::HitTarget::None {
                    c.state.hovered = crate::app::HitTarget::None;
                    cmds.push(WinCmd::Invalidate);
                }
            });
            execute_commands(hwnd, cmds);
            DefWindowProcW(hwnd, msg, wparam, lparam)
        }
        WM_SETCURSOR => {
            let hit_code = (lparam.0 & 0xFFFF) as u32;
            if hit_code == HTCLIENT {
                let mut pt = POINT::default();
                let _ = GetCursorPos(&mut pt);
                let _ = ScreenToClient(hwnd, &mut pt);
                let over_text = {
                    let ptr = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *const RefCell<Controller>;
                    if !ptr.is_null() {
                        (&*ptr)
                            .try_borrow()
                            .map(|c| {
                                let scale = c.dpi / 96.0;
                                c.state
                                    .is_over_text_input(pt.x as f32 / scale, pt.y as f32 / scale)
                            })
                            .unwrap_or(false)
                    } else {
                        false
                    }
                };
                let cursor_id = if over_text { IDC_IBEAM } else { IDC_ARROW };
                if let Ok(cur) = LoadCursorW(None, cursor_id) {
                    SetCursor(cur);
                    return LRESULT(1);
                }
            }
            DefWindowProcW(hwnd, msg, wparam, lparam)
        }
        WM_PAINT => {
            let mut ps = PAINTSTRUCT::default();
            let _ = BeginPaint(hwnd, &mut ps);
            let mut rect = RECT::default();
            let _ = GetClientRect(hwnd, &mut rect);
            let w = (rect.right - rect.left).max(1) as u32;
            let h = (rect.bottom - rect.top).max(1) as u32;

            let ptr = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *const RefCell<Controller>;
            if !ptr.is_null() {
                if let Ok(mut guard) = (&*ptr).try_borrow_mut() {
                    let Controller {
                        state,
                        renderer,
                        palette,
                        dpi,
                        ..
                    } = &mut *guard;
                    if renderer.is_none() {
                        *renderer = Renderer::new(*dpi).ok();
                    }
                    if let Some(ref mut r) = renderer {
                        r.paint(hwnd, w, h, state, palette);
                    }
                }
            }

            let _ = EndPaint(hwnd, &ps);
            LRESULT(0)
        }
        WM_SIZE => {
            let w = (lparam.0 & 0xFFFF) as u32;
            let h = ((lparam.0 >> 16) & 0xFFFF) as u32;
            let _ = with_controller(hwnd, |c, _| {
                let scale = c.dpi / 96.0;
                c.state.window_w = (w as f32 / scale).max(POPOVER_WIDTH);
                c.state.window_h = (h as f32 / scale).max(400.0);
                c.state.clamp_scroll();
                if let Some(ref mut r) = c.renderer {
                    r.resize(w, h);
                }
            });
            LRESULT(0)
        }
        WM_DPICHANGED => {
            let new_dpi = ((wparam.0 & 0xFFFF) as f32).max(96.0);
            let scale = new_dpi / 96.0;
            let suggested = *(lparam.0 as *const RECT);
            let mut expanded = false;
            let _ = with_controller(hwnd, |c, _| {
                c.dpi = new_dpi;
                expanded = c.state.expanded;
                if let Some(ref mut r) = c.renderer {
                    r.set_dpi(c.dpi);
                    c.state.port_col_width = r.measure_port_column_width();
                }
            });
            let (w, h) = if expanded {
                (
                    suggested.right - suggested.left,
                    suggested.bottom - suggested.top,
                )
            } else {
                (
                    (POPOVER_WIDTH * scale).round() as i32,
                    (POPOVER_HEIGHT * scale).round() as i32,
                )
            };
            let _ = SetWindowPos(
                hwnd,
                if expanded {
                    HWND_NOTOPMOST
                } else {
                    HWND_TOPMOST
                },
                suggested.left,
                suggested.top,
                w,
                h,
                SWP_NOACTIVATE | SWP_SHOWWINDOW,
            );
            let _ = InvalidateRect(hwnd, None, false);
            LRESULT(0)
        }
        WM_SETTINGCHANGE => {
            execute_commands(hwnd, vec![WinCmd::ApplyTheme]);
            LRESULT(0)
        }
        WM_ACTIVATE => {
            let active_state = (wparam.0 & 0xFFFF) as u32;
            if active_state == WA_INACTIVE && !SWITCHING_MODE.load(Ordering::SeqCst) {
                let cmds = with_controller(hwnd, |c, cmds| {
                    c.state.on_focus_lost(cmds);
                });
                execute_commands(hwnd, cmds);
            }
            LRESULT(0)
        }
        WM_HOTKEY => {
            if wparam.0 as i32 == HOTKEY_ID {
                let cmds = with_controller(hwnd, |c, cmds| {
                    c.state.on_toggle(cmds);
                });
                execute_commands(hwnd, cmds);
            }
            LRESULT(0)
        }
        WM_APP_SHOW => {
            let cmds = with_controller(hwnd, |c, cmds| {
                c.state.on_show(cmds);
            });
            execute_commands(hwnd, cmds);
            LRESULT(0)
        }
        WM_APP_TRAY => {
            let event = (lparam.0 & 0xFFFF) as u32;
            if event == WM_LBUTTONUP {
                let cmds = with_controller(hwnd, |c, cmds| {
                    c.state.on_toggle(cmds);
                });
                execute_commands(hwnd, cmds);
            } else if event == WM_RBUTTONUP {
                let (autostart, is_elevated) = {
                    let ptr = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *const RefCell<Controller>;
                    if !ptr.is_null() {
                        (&*ptr)
                            .try_borrow()
                            .map(|c| (c.state.autostart, c.state.is_elevated))
                            .unwrap_or((false, false))
                    } else {
                        (false, false)
                    }
                };
                let choice = show_tray_context_menu(hwnd, autostart, is_elevated);
                match choice {
                    MENU_OPEN => {
                        let cmds = with_controller(hwnd, |c, cmds| c.state.on_show(cmds));
                        execute_commands(hwnd, cmds);
                    }
                    MENU_AUTOSTART => {
                        execute_commands(hwnd, vec![WinCmd::SetAutostart(!autostart)]);
                    }
                    MENU_RESTART_ADMIN => {
                        execute_commands(hwnd, vec![WinCmd::RestartAsAdmin]);
                    }
                    MENU_QUIT => {
                        execute_commands(hwnd, vec![WinCmd::Quit]);
                    }
                    _ => {}
                }
            }
            LRESULT(0)
        }
        WM_TIMER => {
            if wparam.0 == TIMER_SCAN_ID {
                let cmds = with_controller(hwnd, |c, cmds| {
                    if c.state.visible {
                        cmds.push(WinCmd::TriggerScan {
                            include_winnat: !c.state.winnat_loaded,
                            force_wsl: false,
                        });
                    }
                });
                execute_commands(hwnd, cmds);
            } else if wparam.0 == TIMER_EXPIRE_ID {
                let mut should_stop = false;
                let cmds = with_controller(hwnd, |c, cmds| {
                    c.state.on_expire_check(cmds);
                    if c.state.pending_kill.is_none() && c.state.toast.is_none() {
                        should_stop = true;
                    }
                });
                if should_stop {
                    let _ = KillTimer(hwnd, TIMER_EXPIRE_ID);
                }
                execute_commands(hwnd, cmds);
            } else if wparam.0 == TIMER_CARET_ID {
                let cmds = with_controller(hwnd, |c, cmds| {
                    c.state.on_caret_blink(cmds);
                });
                execute_commands(hwnd, cmds);
            }
            LRESULT(0)
        }
        WM_APP_SCAN_DONE => {
            let cmds = with_controller(hwnd, |c, cmds| {
                while let Ok(res) = c.scan_rx.try_recv() {
                    c.state.on_scan_done(res.snapshot, res.winnat, cmds);
                }
            });
            execute_commands(hwnd, cmds);
            LRESULT(0)
        }
        WM_APP_KILL_DONE => {
            let cmds = with_controller(hwnd, |c, cmds| {
                while let Ok(res) = c.kill_rx.try_recv() {
                    c.state.on_kill_done(res.entry, res.outcome, cmds);
                }
            });
            execute_commands(hwnd, cmds);
            LRESULT(0)
        }
        WM_APP_PEEK_DONE => {
            let cmds = with_controller(hwnd, |c, cmds| {
                while let Ok(res) = c.peek_rx.try_recv() {
                    c.state.on_peek_done(res.port, res.result, cmds);
                }
            });
            execute_commands(hwnd, cmds);
            LRESULT(0)
        }
        WM_APP_BRIDGE_STOP_DONE => {
            let cmds = with_controller(hwnd, |c, cmds| {
                while let Ok(outcome) = c.bridge_rx.try_recv() {
                    c.state.on_bridge_stop_done(outcome, cmds);
                }
            });
            execute_commands(hwnd, cmds);
            LRESULT(0)
        }
        WM_APP_RUNNER_UPDATE => {
            sync_runner_state_into_controller(hwnd);
            let _ = InvalidateRect(hwnd, None, false);
            LRESULT(0)
        }
        WM_APP_WORKSPACE_STATUS => {
            let cmds = with_controller(hwnd, |c, cmds| {
                while let Ok(msg) = c.workspace_rx.try_recv() {
                    match msg {
                        WorkspaceMsg::Progress(text) => c.state.on_workspace_progress(text, cmds),
                        WorkspaceMsg::Finished(res) => c.state.on_workspace_finished(res, cmds),
                    }
                }
            });
            sync_runner_state_into_controller(hwnd);
            execute_commands(hwnd, cmds);
            LRESULT(0)
        }
        WM_MOUSEMOVE => {
            let px = (lparam.0 & 0xFFFF) as i16 as f32;
            let py = ((lparam.0 >> 16) & 0xFFFF) as i16 as f32;
            let mut need_track = false;
            let cmds = with_controller(hwnd, |c, cmds| {
                if !c.tracking_mouse {
                    c.tracking_mouse = true;
                    need_track = true;
                }
                let scale = c.dpi / 96.0;
                c.state.on_mouse_move(px / scale, py / scale, cmds);
            });
            if need_track {
                let mut tme = TRACKMOUSEEVENT {
                    cbSize: std::mem::size_of::<TRACKMOUSEEVENT>() as u32,
                    dwFlags: TME_LEAVE,
                    hwndTrack: hwnd,
                    dwHoverTime: 0,
                };
                let _ = TrackMouseEvent(&mut tme);
            }
            execute_commands(hwnd, cmds);
            LRESULT(0)
        }
        WM_MOUSELEAVE => {
            let cmds = with_controller(hwnd, |c, cmds| {
                c.tracking_mouse = false;
                if !c.state.dragging_scrollbar && c.state.hovered != crate::app::HitTarget::None {
                    c.state.hovered = crate::app::HitTarget::None;
                    cmds.push(WinCmd::Invalidate);
                }
            });
            execute_commands(hwnd, cmds);
            LRESULT(0)
        }
        WM_LBUTTONDOWN => {
            let px = (lparam.0 & 0xFFFF) as i16 as f32;
            let py = ((lparam.0 >> 16) & 0xFFFF) as i16 as f32;
            let mut capture = false;
            let cmds = with_controller(hwnd, |c, cmds| {
                let scale = c.dpi / 96.0;
                c.state.on_mouse_down(px / scale, py / scale, cmds);
                capture = c.state.dragging_scrollbar;
            });
            if capture {
                SetCapture(hwnd);
            }
            execute_commands(hwnd, cmds);
            LRESULT(0)
        }
        WM_LBUTTONDBLCLK => {
            let px = (lparam.0 & 0xFFFF) as i16 as f32;
            let py = ((lparam.0 >> 16) & 0xFFFF) as i16 as f32;
            let cmds = with_controller(hwnd, |c, cmds| {
                let scale = c.dpi / 96.0;
                c.state.on_double_click(px / scale, py / scale, cmds);
            });
            execute_commands(hwnd, cmds);
            LRESULT(0)
        }
        WM_LBUTTONUP => {
            let mut release = false;
            let _ = with_controller(hwnd, |c, _| {
                if c.state.dragging_scrollbar {
                    c.state.on_mouse_up();
                    release = true;
                }
            });
            if release {
                let _ = ReleaseCapture();
            }
            LRESULT(0)
        }
        WM_MOUSEWHEEL => {
            let delta = ((wparam.0 >> 16) & 0xFFFF) as i16 as f32 / 120.0;
            let mut pt = POINT {
                x: (lparam.0 & 0xFFFF) as i16 as i32,
                y: ((lparam.0 >> 16) & 0xFFFF) as i16 as i32,
            };
            let _ = ScreenToClient(hwnd, &mut pt);
            let cmds = with_controller(hwnd, |c, cmds| {
                let scale = c.dpi / 96.0;
                c.state.on_scroll(pt.x as f32 / scale, delta * 1.5, cmds);
            });
            execute_commands(hwnd, cmds);
            LRESULT(0)
        }
        WM_CHAR => {
            if let Some(ch) = char::from_u32(wparam.0 as u32) {
                let cmds = with_controller(hwnd, |c, cmds| {
                    c.state.on_char(ch, cmds);
                });
                execute_commands(hwnd, cmds);
            }
            LRESULT(0)
        }
        WM_KEYDOWN | WM_SYSKEYDOWN => {
            let vk = wparam.0 as u32;
            let ctrl = is_key_down(VK_CONTROL.0 as i32);
            let alt = is_key_down(VK_MENU.0 as i32);
            let shift = is_key_down(VK_SHIFT.0 as i32);
            let cmds = with_controller(hwnd, |c, cmds| {
                c.state.on_key_down(vk, ctrl, alt, shift, cmds);
            });
            execute_commands(hwnd, cmds);
            LRESULT(0)
        }
        WM_CLOSE => {
            remove_tray_icon(hwnd);
            let _ = DestroyWindow(hwnd);
            LRESULT(0)
        }
        WM_DESTROY => {
            remove_tray_icon(hwnd);
            PostQuitMessage(0);
            LRESULT(0)
        }
        _ => DefWindowProcW(hwnd, msg, wparam, lparam),
    }
}
