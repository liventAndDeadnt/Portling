use std::collections::{HashMap, VecDeque};
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Instant;

use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, INVALID_HANDLE_VALUE};
use windows_sys::Win32::Storage::FileSystem::ReadFile;
use windows_sys::Win32::System::Console::{ClosePseudoConsole, CreatePseudoConsole, COORD, HPCON};
use windows_sys::Win32::System::JobObjects::{
    AssignProcessToJobObject, CreateJobObjectW, JobObjectExtendedLimitInformation,
    SetInformationJobObject, TerminateJobObject, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
    JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
};
use windows_sys::Win32::System::Pipes::CreatePipe;
use windows_sys::Win32::System::Threading::{
    CreateProcessW, DeleteProcThreadAttributeList, GetExitCodeProcess,
    InitializeProcThreadAttributeList, ResumeThread, UpdateProcThreadAttribute,
    WaitForSingleObject, CREATE_SUSPENDED, EXTENDED_STARTUPINFO_PRESENT, INFINITE,
    LPPROC_THREAD_ATTRIBUTE_LIST, PROCESS_INFORMATION, PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE,
    STARTUPINFOEXW,
};

pub const MAX_LOG_LINES: usize = 2000;
const CRASH_LOG_TAIL_LINES: usize = 100;

#[derive(Clone, Debug)]
pub struct ManagedServiceConfig {
    pub id: String,
    pub name: String,
    pub command: String,
    pub cwd: PathBuf,
    pub port: Option<u16>,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum ManagedServiceStatus {
    Stopped,
    Running { pid: u32 },
    Crashed { exit_code: u32 },
}

#[derive(Clone, Debug)]
pub struct LogEntry {
    pub seq: u64,
    pub text: String,
    pub is_system: bool,
}

#[derive(Clone, Debug)]
pub struct ManagedServiceView {
    pub config: ManagedServiceConfig,
    pub status: ManagedServiceStatus,
    pub started_at: Option<Instant>,
    pub log_count: usize,
    pub last_crash_exit: Option<u32>,
}

struct ActiveHandle {
    job: isize,
    hpc: isize,
    pty_in_write: isize,
    process: isize,
}

struct RuntimeSlot {
    config: ManagedServiceConfig,
    status: ManagedServiceStatus,
    started_at: Option<Instant>,
    last_crash_exit: Option<u32>,
    logs: VecDeque<LogEntry>,
    next_seq: u64,
    active: Option<ActiveHandle>,
}

impl RuntimeSlot {
    fn new(config: ManagedServiceConfig) -> Self {
        let mut slot = Self {
            config,
            status: ManagedServiceStatus::Stopped,
            started_at: None,
            last_crash_exit: None,
            logs: VecDeque::with_capacity(256),
            next_seq: 1,
            active: None,
        };
        slot.load_persisted_crash_log();
        slot
    }

    fn push_line(&mut self, text: String, is_system: bool) {
        if self.logs.len() >= MAX_LOG_LINES {
            self.logs.pop_front();
        }
        let seq = self.next_seq;
        self.next_seq += 1;
        self.logs.push_back(LogEntry {
            seq,
            text,
            is_system,
        });
    }

    fn persist_crash_log(&self) {
        let Some(path) = crash_log_path(&self.config.id) else {
            return;
        };
        if let Some(parent) = path.parent() {
            let _ = fs::create_dir_all(parent);
        }
        let start = self.logs.len().saturating_sub(CRASH_LOG_TAIL_LINES);
        let body: Vec<&str> = self
            .logs
            .iter()
            .skip(start)
            .map(|l| l.text.as_str())
            .collect();
        let _ = fs::write(path, body.join("\n"));
    }

    fn load_persisted_crash_log(&mut self) {
        let Some(path) = crash_log_path(&self.config.id) else {
            return;
        };
        let Ok(content) = fs::read_to_string(path) else {
            return;
        };
        if content.trim().is_empty() {
            return;
        }
        self.push_line("Last crash log loaded from disk:".to_string(), true);
        for line in content.lines().take(CRASH_LOG_TAIL_LINES) {
            self.push_line(line.to_string(), false);
        }
    }
}

pub type WakeCallback = Arc<dyn Fn() + Send + Sync>;

/// Windows-native Managed Service Runner backed by Windows Job Objects
/// (`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`) and Windows ConPTY (`CreatePseudoConsole`).
pub struct ServiceRunner {
    slots: Arc<Mutex<HashMap<String, RuntimeSlot>>>,
    order: Arc<Mutex<Vec<String>>>,
    on_update: WakeCallback,
}

impl ServiceRunner {
    pub fn new(on_update: WakeCallback) -> Self {
        let runner = Self {
            slots: Arc::new(Mutex::new(HashMap::new())),
            order: Arc::new(Mutex::new(Vec::new())),
            on_update,
        };
        for cfg in load_saved_services() {
            runner.register_internal(cfg, false);
        }
        runner
    }

    pub fn add_or_update(&self, config: ManagedServiceConfig) -> String {
        let id = config.id.clone();
        self.register_internal(config, true);
        id
    }

    fn register_internal(&self, config: ManagedServiceConfig, persist: bool) {
        let id = config.id.clone();
        if let Ok(mut slots) = self.slots.lock() {
            if let Some(existing) = slots.get_mut(&id) {
                existing.config = config;
            } else {
                slots.insert(id.clone(), RuntimeSlot::new(config));
                if let Ok(mut order) = self.order.lock() {
                    if !order.contains(&id) {
                        order.push(id);
                    }
                }
            }
        }
        if persist {
            self.save_configs();
        }
        (self.on_update)();
    }

    pub fn remove_service(&self, id: &str) {
        let _ = self.stop(id);
        if let Ok(mut slots) = self.slots.lock() {
            slots.remove(id);
        }
        if let Ok(mut order) = self.order.lock() {
            order.retain(|x| x != id);
        }
        self.save_configs();
        (self.on_update)();
    }

    pub fn list_views(&self) -> Vec<ManagedServiceView> {
        let order = self.order.lock().map(|o| o.clone()).unwrap_or_default();
        let Ok(slots) = self.slots.lock() else {
            return Vec::new();
        };
        order
            .iter()
            .filter_map(|id| slots.get(id))
            .map(|s| ManagedServiceView {
                config: s.config.clone(),
                status: s.status,
                started_at: s.started_at,
                log_count: s.logs.len(),
                last_crash_exit: s.last_crash_exit,
            })
            .collect()
    }

    pub fn get_logs(&self, id: &str, filter: &str) -> Vec<LogEntry> {
        let Ok(slots) = self.slots.lock() else {
            return Vec::new();
        };
        let Some(slot) = slots.get(id) else {
            return Vec::new();
        };
        let q = filter.trim().to_ascii_lowercase();
        if q.is_empty() {
            slot.logs.iter().cloned().collect()
        } else {
            slot.logs
                .iter()
                .filter(|l| l.text.to_ascii_lowercase().contains(&q))
                .cloned()
                .collect()
        }
    }

    pub fn clear_logs(&self, id: &str) {
        if let Ok(mut slots) = self.slots.lock() {
            if let Some(slot) = slots.get_mut(id) {
                slot.logs.clear();
            }
        }
        (self.on_update)();
    }

    pub fn start(&self, id: &str) -> Result<u32, String> {
        let config = {
            let mut slots = self.slots.lock().map_err(|_| "Runner lock poisoned")?;
            let slot = slots
                .get_mut(id)
                .ok_or_else(|| format!("Service '{}' not found", id))?;
            if matches!(slot.status, ManagedServiceStatus::Running { .. }) {
                return Err("Service is already running".to_string());
            }
            slot.push_line(
                format!(
                    "Starting `{}` in {}",
                    slot.config.command,
                    slot.config.cwd.display()
                ),
                true,
            );
            slot.config.clone()
        };

        let spawned = spawn_conpty_job_process(&config.command, &config.cwd)?;
        let pid = spawned.pid;

        {
            let mut slots = self.slots.lock().map_err(|_| "Runner lock poisoned")?;
            if let Some(slot) = slots.get_mut(id) {
                slot.status = ManagedServiceStatus::Running { pid };
                slot.started_at = Some(Instant::now());
                slot.active = Some(ActiveHandle {
                    job: spawned.job,
                    hpc: spawned.hpc,
                    pty_in_write: spawned.pty_in_write,
                    process: spawned.process,
                });
            }
        }

        // Reader thread streams ConPTY output lines without blocking UI.
        let slots_for_read = self.slots.clone();
        let wake_for_read = self.on_update.clone();
        let id_for_read = id.to_string();
        let pty_out_read = spawned.pty_out_read;
        thread::spawn(move || {
            let handle = pty_out_read as HANDLE;
            let mut buf = [0u8; 4096];
            let mut partial = String::new();
            loop {
                let mut read: u32 = 0;
                let ok = unsafe {
                    ReadFile(
                        handle,
                        buf.as_mut_ptr(),
                        buf.len() as u32,
                        &mut read,
                        std::ptr::null_mut(),
                    )
                };
                if ok == 0 || read == 0 {
                    break;
                }
                let chunk = String::from_utf8_lossy(&buf[..read as usize]);
                partial.push_str(&chunk);

                let mut completed = Vec::new();
                while let Some(pos) = partial.find('\n') {
                    let raw_line = partial[..pos].trim_end_matches('\r');
                    let clean = strip_ansi(raw_line);
                    if !clean.is_empty() {
                        completed.push(clean);
                    }
                    partial.drain(..=pos);
                }

                if !completed.is_empty() {
                    if let Ok(mut guard) = slots_for_read.lock() {
                        if let Some(slot) = guard.get_mut(&id_for_read) {
                            for line in completed {
                                slot.push_line(line, false);
                            }
                        }
                    }
                    (wake_for_read)();
                }
            }

            if !partial.trim().is_empty() {
                let clean = strip_ansi(partial.trim());
                if !clean.is_empty() {
                    if let Ok(mut guard) = slots_for_read.lock() {
                        if let Some(slot) = guard.get_mut(&id_for_read) {
                            slot.push_line(clean, false);
                        }
                    }
                    (wake_for_read)();
                }
            }
            unsafe {
                CloseHandle(handle);
            }
        });

        // Monitor thread waits on process exit to record clean stop or crash exit code.
        let slots_for_wait = self.slots.clone();
        let wake_for_wait = self.on_update.clone();
        let id_for_wait = id.to_string();
        let proc_raw = spawned.process;
        thread::spawn(move || {
            let proc_handle = proc_raw as HANDLE;
            unsafe {
                WaitForSingleObject(proc_handle, INFINITE);
            }
            let mut exit_code: u32 = 0;
            unsafe {
                GetExitCodeProcess(proc_handle, &mut exit_code);
            }

            let cleanup_handle = {
                if let Ok(mut guard) = slots_for_wait.lock() {
                    if let Some(slot) = guard.get_mut(&id_for_wait) {
                        let taken = slot.active.take();
                        let was_running = matches!(
                            slot.status,
                            ManagedServiceStatus::Running { pid: p } if p == pid
                        );
                        if was_running {
                            if exit_code == 0 {
                                slot.status = ManagedServiceStatus::Stopped;
                                slot.push_line("Process exited cleanly (code 0)".to_string(), true);
                            } else {
                                slot.status = ManagedServiceStatus::Crashed { exit_code };
                                slot.last_crash_exit = Some(exit_code);
                                slot.push_line(
                                    format!("Process crashed with exit code {}", exit_code),
                                    true,
                                );
                                slot.persist_crash_log();
                            }
                            slot.started_at = None;
                        }
                        taken
                    } else {
                        None
                    }
                } else {
                    None
                }
            };

            if let Some(active) = cleanup_handle {
                close_active_handle(active, false);
            }
            (wake_for_wait)();
        });

        (self.on_update)();
        Ok(pid)
    }

    pub fn stop(&self, id: &str) -> Result<(), String> {
        let taken = {
            let mut slots = self.slots.lock().map_err(|_| "Runner lock poisoned")?;
            let Some(slot) = slots.get_mut(id) else {
                return Ok(());
            };
            slot.status = ManagedServiceStatus::Stopped;
            slot.started_at = None;
            if slot.active.is_some() {
                slot.push_line(
                    "Stopping service process tree via Job Object...".to_string(),
                    true,
                );
            }
            slot.active.take()
        };

        if let Some(active) = taken {
            close_active_handle(active, true);
        }
        (self.on_update)();
        Ok(())
    }

    pub fn restart(&self, id: &str) -> Result<u32, String> {
        self.stop(id)?;
        thread::sleep(std::time::Duration::from_millis(120));
        self.start(id)
    }

    pub fn stop_all(&self) {
        let ids: Vec<String> = self.order.lock().map(|o| o.clone()).unwrap_or_default();
        for id in ids {
            let _ = self.stop(&id);
        }
    }

    fn save_configs(&self) {
        let Some(path) = services_config_path() else {
            return;
        };
        if let Some(parent) = path.parent() {
            let _ = fs::create_dir_all(parent);
        }
        let views = self.list_views();
        let mut lines = Vec::new();
        for v in views {
            lines.push(format!("[{}]", v.config.id));
            lines.push(format!("name={}", v.config.name));
            lines.push(format!("command={}", v.config.command));
            lines.push(format!("cwd={}", v.config.cwd.display()));
            if let Some(p) = v.config.port {
                lines.push(format!("port={}", p));
            }
            lines.push(String::new());
        }
        let _ = fs::write(path, lines.join("\n"));
    }
}

impl Drop for ServiceRunner {
    fn drop(&mut self) {
        self.stop_all();
    }
}

fn close_active_handle(active: ActiveHandle, terminate: bool) {
    unsafe {
        if terminate && active.job != 0 {
            TerminateJobObject(active.job as HANDLE, 0);
        }
        if active.hpc != 0 {
            ClosePseudoConsole(active.hpc as HPCON);
        }
        if active.pty_in_write != 0 {
            CloseHandle(active.pty_in_write as HANDLE);
        }
        if active.process != 0 {
            CloseHandle(active.process as HANDLE);
        }
        if active.job != 0 {
            CloseHandle(active.job as HANDLE);
        }
    }
}

struct SpawnedConPty {
    pid: u32,
    job: isize,
    hpc: isize,
    pty_in_write: isize,
    pty_out_read: isize,
    process: isize,
}

fn spawn_conpty_job_process(command: &str, cwd: &Path) -> Result<SpawnedConPty, String> {
    unsafe {
        let job = CreateJobObjectW(std::ptr::null(), std::ptr::null());
        if job.is_null() || job == INVALID_HANDLE_VALUE {
            return Err("CreateJobObjectW failed".to_string());
        }

        let mut limit: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = std::mem::zeroed();
        limit.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        let ok_limit = SetInformationJobObject(
            job,
            JobObjectExtendedLimitInformation,
            &limit as *const _ as *const core::ffi::c_void,
            std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
        );
        if ok_limit == 0 {
            CloseHandle(job);
            return Err("SetInformationJobObject failed".to_string());
        }

        let mut pty_in_read: HANDLE = std::ptr::null_mut();
        let mut pty_in_write: HANDLE = std::ptr::null_mut();
        let mut pty_out_read: HANDLE = std::ptr::null_mut();
        let mut pty_out_write: HANDLE = std::ptr::null_mut();

        if CreatePipe(&mut pty_in_read, &mut pty_in_write, std::ptr::null(), 0) == 0
            || CreatePipe(&mut pty_out_read, &mut pty_out_write, std::ptr::null(), 0) == 0
        {
            if !pty_in_read.is_null() {
                CloseHandle(pty_in_read);
            }
            if !pty_in_write.is_null() {
                CloseHandle(pty_in_write);
            }
            if !pty_out_read.is_null() {
                CloseHandle(pty_out_read);
            }
            if !pty_out_write.is_null() {
                CloseHandle(pty_out_write);
            }
            CloseHandle(job);
            return Err("CreatePipe failed".to_string());
        }

        let mut hpc: HPCON = 0;
        let hr = CreatePseudoConsole(
            COORD { X: 120, Y: 36 },
            pty_in_read,
            pty_out_write,
            0,
            &mut hpc,
        );
        CloseHandle(pty_in_read);
        CloseHandle(pty_out_write);
        if hr < 0 {
            CloseHandle(pty_in_write);
            CloseHandle(pty_out_read);
            CloseHandle(job);
            return Err(format!("CreatePseudoConsole failed (HRESULT 0x{:08X})", hr));
        }

        let mut attr_size: usize = 0;
        InitializeProcThreadAttributeList(std::ptr::null_mut(), 1, 0, &mut attr_size);
        let mut attr_buf = vec![0u8; attr_size.max(64)];
        let attr_list = attr_buf.as_mut_ptr() as LPPROC_THREAD_ATTRIBUTE_LIST;

        if InitializeProcThreadAttributeList(attr_list, 1, 0, &mut attr_size) == 0 {
            ClosePseudoConsole(hpc);
            CloseHandle(pty_in_write);
            CloseHandle(pty_out_read);
            CloseHandle(job);
            return Err("InitializeProcThreadAttributeList failed".to_string());
        }

        if UpdateProcThreadAttribute(
            attr_list,
            0,
            PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE as usize,
            hpc as *const core::ffi::c_void,
            std::mem::size_of::<HPCON>(),
            std::ptr::null_mut(),
            std::ptr::null(),
        ) == 0
        {
            DeleteProcThreadAttributeList(attr_list);
            ClosePseudoConsole(hpc);
            CloseHandle(pty_in_write);
            CloseHandle(pty_out_read);
            CloseHandle(job);
            return Err("UpdateProcThreadAttribute failed".to_string());
        }

        let mut si: STARTUPINFOEXW = std::mem::zeroed();
        si.StartupInfo.cb = std::mem::size_of::<STARTUPINFOEXW>() as u32;
        si.lpAttributeList = attr_list;

        let mut pi: PROCESS_INFORMATION = std::mem::zeroed();
        let full_cmd = format!("cmd.exe /C {}", command);
        let mut cmd_w: Vec<u16> = full_cmd.encode_utf16().chain(std::iter::once(0)).collect();
        let cwd_w: Vec<u16> = cwd
            .to_string_lossy()
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();
        let cwd_ptr = if cwd.exists() {
            cwd_w.as_ptr()
        } else {
            std::ptr::null()
        };

        let created = CreateProcessW(
            std::ptr::null(),
            cmd_w.as_mut_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            0,
            EXTENDED_STARTUPINFO_PRESENT | CREATE_SUSPENDED,
            std::ptr::null(),
            cwd_ptr,
            &si.StartupInfo,
            &mut pi,
        );

        DeleteProcThreadAttributeList(attr_list);

        if created == 0 {
            ClosePseudoConsole(hpc);
            CloseHandle(pty_in_write);
            CloseHandle(pty_out_read);
            CloseHandle(job);
            return Err("CreateProcessW failed to start managed service".to_string());
        }

        let _ = AssignProcessToJobObject(job, pi.hProcess);
        ResumeThread(pi.hThread);
        CloseHandle(pi.hThread);

        Ok(SpawnedConPty {
            pid: pi.dwProcessId,
            job: job as isize,
            hpc,
            pty_in_write: pty_in_write as isize,
            pty_out_read: pty_out_read as isize,
            process: pi.hProcess as isize,
        })
    }
}

/// Strips ANSI CSI (`ESC [ ... final`) and OSC (`ESC ] ... BEL/ST`) control sequences
/// so ConPTY logs render cleanly in DirectWrite.
pub fn strip_ansi(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0;

    while i < bytes.len() {
        if bytes[i] == 0x1B {
            i += 1;
            if i >= bytes.len() {
                break;
            }
            match bytes[i] {
                b'[' => {
                    i += 1;
                    while i < bytes.len() && !(0x40..=0x7E).contains(&bytes[i]) {
                        i += 1;
                    }
                    if i < bytes.len() {
                        i += 1;
                    }
                }
                b']' => {
                    i += 1;
                    while i < bytes.len() {
                        if bytes[i] == 0x07 {
                            i += 1;
                            break;
                        }
                        if bytes[i] == 0x1B && i + 1 < bytes.len() && bytes[i + 1] == b'\\' {
                            i += 2;
                            break;
                        }
                        i += 1;
                    }
                }
                _ => {
                    i += 1;
                }
            }
            continue;
        }

        let ch_start = i;
        while i < bytes.len() && bytes[i] != 0x1B {
            i += 1;
        }
        if let Ok(chunk) = std::str::from_utf8(&bytes[ch_start..i]) {
            for ch in chunk.chars() {
                if !ch.is_control() || ch == '\t' {
                    out.push(ch);
                }
            }
        }
    }
    out.trim_end().to_string()
}

fn services_config_path() -> Option<PathBuf> {
    let appdata = env::var_os("APPDATA")?;
    Some(PathBuf::from(appdata).join("Portling").join("services.ini"))
}

fn crash_log_path(id: &str) -> Option<PathBuf> {
    let appdata = env::var_os("APPDATA")?;
    let safe_id: String = id
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect();
    Some(
        PathBuf::from(appdata)
            .join("Portling")
            .join("crashes")
            .join(format!("{}.log", safe_id)),
    )
}

pub fn load_saved_services() -> Vec<ManagedServiceConfig> {
    let Some(path) = services_config_path() else {
        return Vec::new();
    };
    let Ok(content) = fs::read_to_string(path) else {
        return Vec::new();
    };
    parse_services_ini(&content)
}

pub fn parse_services_ini(content: &str) -> Vec<ManagedServiceConfig> {
    let mut out = Vec::new();
    let mut current: Option<ManagedServiceConfig> = None;

    for raw_line in content.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') && line.len() > 2 {
            if let Some(cfg) = current.take() {
                if !cfg.command.is_empty() {
                    out.push(cfg);
                }
            }
            let id = line[1..line.len() - 1].trim().to_string();
            current = Some(ManagedServiceConfig {
                id: id.clone(),
                name: id,
                command: String::new(),
                cwd: PathBuf::from("."),
                port: None,
            });
            continue;
        }
        if let (Some(cfg), Some((k, v))) = (current.as_mut(), line.split_once('=')) {
            match k.trim() {
                "name" => cfg.name = v.trim().to_string(),
                "command" => cfg.command = v.trim().to_string(),
                "cwd" => cfg.cwd = PathBuf::from(v.trim()),
                "port" => cfg.port = v.trim().parse::<u16>().ok(),
                _ => {}
            }
        }
    }

    if let Some(cfg) = current {
        if !cfg.command.is_empty() {
            out.push(cfg);
        }
    }
    out
}

pub fn slugify_service_id(name: &str, port: Option<u16>) -> String {
    let mut slug: String = name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() {
                c.to_ascii_lowercase()
            } else {
                '-'
            }
        })
        .collect();
    while slug.contains("--") {
        slug = slug.replace("--", "-");
    }
    let slug = slug.trim_matches('-').to_string();
    let base = if slug.is_empty() {
        "service".to_string()
    } else {
        slug
    };
    if let Some(p) = port {
        format!("{}-{}", base, p)
    } else {
        base
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strips_ansi_color_and_osc_sequences() {
        let raw = "\x1b[32mVITE v6.0\x1b[0m  ready in \x1b[1m142 ms\x1b[0m\x1b]0;Window Title\x07";
        assert_eq!(strip_ansi(raw), "VITE v6.0  ready in 142 ms");
    }

    #[test]
    fn parses_services_ini() {
        let ini =
            "[web-3000]\nname=Web Frontend\ncommand=pnpm dev\ncwd=D:\\Projects\\app\nport=3000\n";
        let list = parse_services_ini(ini);
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].id, "web-3000");
        assert_eq!(list[0].name, "Web Frontend");
        assert_eq!(list[0].command, "pnpm dev");
        assert_eq!(list[0].port, Some(3000));
    }
}
