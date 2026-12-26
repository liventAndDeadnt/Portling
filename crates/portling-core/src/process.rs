use std::collections::HashMap;
use std::ffi::OsString;
use std::os::windows::ffi::OsStringExt;
use std::path::PathBuf;
use std::time::Instant;

use windows_sys::Win32::Foundation::{
    CloseHandle, GetLastError, ERROR_ACCESS_DENIED, FILETIME, HANDLE, INVALID_HANDLE_VALUE,
};
use windows_sys::Win32::Security::{
    CreateWellKnownSid, EqualSid, GetTokenInformation, TokenElevation, TokenUser,
    WinLocalServiceSid, WinLocalSystemSid, WinNetworkServiceSid, SECURITY_MAX_SID_SIZE,
    TOKEN_ELEVATION, TOKEN_QUERY, TOKEN_USER,
};
use windows_sys::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W, TH32CS_SNAPPROCESS,
};
use windows_sys::Win32::System::ProcessStatus::{
    K32GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS_EX,
};
use windows_sys::Win32::System::SystemInformation::{
    GetSystemInfo, GetSystemTimeAsFileTime, SYSTEM_INFO,
};
use windows_sys::Win32::System::Threading::{
    GetCurrentProcess, GetProcessTimes, OpenProcess, OpenProcessToken, QueryFullProcessImageNameW,
    PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION,
};

use crate::model::ProcessKey;
use crate::peb::read_peb_info;

pub struct OwnedHandle(pub HANDLE);

impl OwnedHandle {
    pub fn is_valid(&self) -> bool {
        !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE
    }
}

impl Drop for OwnedHandle {
    fn drop(&mut self) {
        if self.is_valid() {
            unsafe {
                CloseHandle(self.0);
            }
        }
    }
}

#[derive(Clone, Debug)]
pub struct SnapshotEntry {
    pub exe_name: String,
    pub parent_pid: u32,
}

#[derive(Clone, Debug, Default)]
pub struct ProcessSnapshot {
    pub by_pid: HashMap<u32, SnapshotEntry>,
    pub children: HashMap<u32, Vec<u32>>,
}

impl ProcessSnapshot {
    pub fn capture() -> Self {
        let mut snapshot = Self::default();
        let raw = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
        let handle = OwnedHandle(raw);
        if !handle.is_valid() {
            return snapshot;
        }

        let mut entry: PROCESSENTRY32W = unsafe { std::mem::zeroed() };
        entry.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;

        let ok = unsafe { Process32FirstW(handle.0, &mut entry) };
        if ok == 0 {
            return snapshot;
        }

        loop {
            let len = entry
                .szExeFile
                .iter()
                .position(|&c| c == 0)
                .unwrap_or(entry.szExeFile.len());
            let exe_name = OsString::from_wide(&entry.szExeFile[..len])
                .to_string_lossy()
                .into_owned();
            let pid = entry.th32ProcessID;
            let parent_pid = entry.th32ParentProcessID;

            snapshot.by_pid.insert(
                pid,
                SnapshotEntry {
                    exe_name,
                    parent_pid,
                },
            );
            if pid != parent_pid {
                snapshot.children.entry(parent_pid).or_default().push(pid);
            }

            if unsafe { Process32NextW(handle.0, &mut entry) } == 0 {
                break;
            }
        }

        snapshot
    }
}

#[derive(Clone, Debug)]
pub struct ProcessDetails {
    pub pid: u32,
    pub creation_time_100ns: u64,
    pub process_name: String,
    pub exe_path: Option<PathBuf>,
    pub cwd: Option<PathBuf>,
    pub command_line: Option<String>,
    pub memory_mb: Option<f32>,
    pub cpu_time_100ns: Option<u64>,
    pub uptime_secs: Option<u64>,
    pub is_system_account: bool,
    pub is_elevated_target: Option<bool>,
    pub access_denied: bool,
}

#[derive(Default)]
pub struct CpuTracker {
    samples: HashMap<ProcessKey, (u64, Instant)>,
    logical_cpus: f64,
}

impl CpuTracker {
    pub fn new() -> Self {
        let mut info: SYSTEM_INFO = unsafe { std::mem::zeroed() };
        unsafe { GetSystemInfo(&mut info) };
        let cpus = (info.dwNumberOfProcessors.max(1)) as f64;
        Self {
            samples: HashMap::new(),
            logical_cpus: cpus,
        }
    }

    pub fn sample(&mut self, key: ProcessKey, cpu_time_100ns: u64, now: Instant) -> Option<f32> {
        let prev = self.samples.insert(key, (cpu_time_100ns, now));
        let (prev_cpu, prev_time) = prev?;
        let elapsed_secs = now.saturating_duration_since(prev_time).as_secs_f64();
        if elapsed_secs < 0.05 {
            return None;
        }
        let cpu_delta_secs = cpu_time_100ns.saturating_sub(prev_cpu) as f64 / 10_000_000.0;
        let pct = ((cpu_delta_secs / (elapsed_secs * self.logical_cpus)) * 100.0).clamp(0.0, 100.0);
        Some((pct * 10.0).round() as f32 / 10.0)
    }

    pub fn prune(&mut self, active_keys: &[ProcessKey]) {
        self.samples.retain(|k, _| active_keys.contains(k));
    }
}

pub fn inspect_process(pid: u32, snapshot: &ProcessSnapshot) -> ProcessDetails {
    let fallback_name = if pid == 0 {
        "System Idle Process".to_string()
    } else if pid == 4 {
        "System".to_string()
    } else {
        snapshot
            .by_pid
            .get(&pid)
            .map(|e| e.exe_name.clone())
            .unwrap_or_else(|| format!("PID {}", pid))
    };

    if pid == 0 || pid == 4 {
        return ProcessDetails {
            pid,
            creation_time_100ns: 0,
            process_name: fallback_name,
            exe_path: None,
            cwd: None,
            command_line: None,
            memory_mb: None,
            cpu_time_100ns: None,
            uptime_secs: None,
            is_system_account: true,
            is_elevated_target: Some(true),
            access_denied: true,
        };
    }

    let raw_handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    let handle = OwnedHandle(raw_handle);
    if !handle.is_valid() {
        let err = unsafe { GetLastError() };
        return ProcessDetails {
            pid,
            creation_time_100ns: 0,
            process_name: fallback_name,
            exe_path: None,
            cwd: None,
            command_line: None,
            memory_mb: None,
            cpu_time_100ns: None,
            uptime_secs: None,
            is_system_account: false,
            is_elevated_target: None,
            access_denied: err == ERROR_ACCESS_DENIED,
        };
    }

    let (creation_time_100ns, cpu_time_100ns) = query_process_times(handle.0);
    let uptime_secs = compute_uptime_secs(creation_time_100ns);
    let exe_path = query_exe_path(handle.0);
    let memory_mb = query_memory_mb(handle.0);
    let process_name = exe_path
        .as_ref()
        .and_then(|p| p.file_name())
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or(fallback_name);

    let (is_system_account, is_elevated_target) = query_token_info(handle.0);

    // Read CWD & CommandLine from PEB for non-system user processes (graceful None on failure).
    let peb = if !is_system_account {
        read_peb_info(pid)
    } else {
        Default::default()
    };

    ProcessDetails {
        pid,
        creation_time_100ns,
        process_name,
        exe_path,
        cwd: peb.cwd,
        command_line: peb.command_line,
        memory_mb,
        cpu_time_100ns,
        uptime_secs,
        is_system_account,
        is_elevated_target,
        access_denied: false,
    }
}

fn filetime_to_u64(ft: FILETIME) -> u64 {
    ((ft.dwHighDateTime as u64) << 32) | (ft.dwLowDateTime as u64)
}

fn query_process_times(handle: HANDLE) -> (u64, Option<u64>) {
    let mut create: FILETIME = unsafe { std::mem::zeroed() };
    let mut exit: FILETIME = unsafe { std::mem::zeroed() };
    let mut kernel: FILETIME = unsafe { std::mem::zeroed() };
    let mut user: FILETIME = unsafe { std::mem::zeroed() };

    let ok = unsafe { GetProcessTimes(handle, &mut create, &mut exit, &mut kernel, &mut user) };
    if ok == 0 {
        return (0, None);
    }
    let created = filetime_to_u64(create);
    let total_cpu = filetime_to_u64(kernel).saturating_add(filetime_to_u64(user));
    (created, Some(total_cpu))
}

fn compute_uptime_secs(creation_time_100ns: u64) -> Option<u64> {
    if creation_time_100ns == 0 {
        return None;
    }
    let mut now_ft: FILETIME = unsafe { std::mem::zeroed() };
    unsafe { GetSystemTimeAsFileTime(&mut now_ft) };
    let now = filetime_to_u64(now_ft);
    Some(now.saturating_sub(creation_time_100ns) / 10_000_000)
}

fn query_memory_mb(handle: HANDLE) -> Option<f32> {
    let mut counters: PROCESS_MEMORY_COUNTERS_EX = unsafe { std::mem::zeroed() };
    counters.cb = std::mem::size_of::<PROCESS_MEMORY_COUNTERS_EX>() as u32;
    let ok = unsafe {
        K32GetProcessMemoryInfo(
            handle,
            &mut counters as *mut PROCESS_MEMORY_COUNTERS_EX as *mut _,
            counters.cb,
        )
    };
    if ok == 0 {
        return None;
    }
    let bytes = if counters.PrivateUsage > 0 {
        counters.PrivateUsage
    } else {
        counters.WorkingSetSize
    };
    Some((bytes as f64 / (1024.0 * 1024.0) * 10.0).round() as f32 / 10.0)
}

pub(crate) fn query_creation_time(handle: HANDLE) -> Option<u64> {
    let (created, _) = query_process_times(handle);
    if created == 0 {
        None
    } else {
        Some(created)
    }
}

pub(crate) fn query_process_creation_time_by_pid(pid: u32) -> Option<u64> {
    if pid == 0 || pid == 4 {
        return None;
    }
    let raw = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    let handle = OwnedHandle(raw);
    if !handle.is_valid() {
        return None;
    }
    query_creation_time(handle.0)
}

fn query_exe_path(handle: HANDLE) -> Option<PathBuf> {
    let mut buf = vec![0u16; 512];
    let mut len = buf.len() as u32;
    let ok = unsafe {
        QueryFullProcessImageNameW(handle, PROCESS_NAME_WIN32, buf.as_mut_ptr(), &mut len)
    };
    if ok == 0 || len == 0 {
        return None;
    }
    buf.truncate(len as usize);
    Some(PathBuf::from(OsString::from_wide(&buf)))
}

fn query_token_info(process_handle: HANDLE) -> (bool, Option<bool>) {
    let mut raw_token: HANDLE = std::ptr::null_mut();
    let ok = unsafe { OpenProcessToken(process_handle, TOKEN_QUERY, &mut raw_token) };
    if ok == 0 {
        return (false, None);
    }
    let token = OwnedHandle(raw_token);
    let is_sys = is_token_system_account(token.0);
    let is_elev = is_token_elevated(token.0);
    (is_sys, is_elev)
}

fn is_token_system_account(token: HANDLE) -> bool {
    let mut needed: u32 = 0;
    unsafe {
        GetTokenInformation(token, TokenUser, std::ptr::null_mut(), 0, &mut needed);
    }
    if needed == 0 {
        return false;
    }

    let mut buf = vec![0u8; needed as usize];
    let ok = unsafe {
        GetTokenInformation(
            token,
            TokenUser,
            buf.as_mut_ptr() as *mut core::ffi::c_void,
            needed,
            &mut needed,
        )
    };
    if ok == 0 {
        return false;
    }

    let token_user = unsafe { &*(buf.as_ptr() as *const TOKEN_USER) };
    let user_sid = token_user.User.Sid;
    if user_sid.is_null() {
        return false;
    }

    for well_known in [WinLocalSystemSid, WinLocalServiceSid, WinNetworkServiceSid] {
        let mut sid_buf = [0u8; SECURITY_MAX_SID_SIZE as usize];
        let mut sid_size = sid_buf.len() as u32;
        let created = unsafe {
            CreateWellKnownSid(
                well_known,
                std::ptr::null_mut(),
                sid_buf.as_mut_ptr() as *mut core::ffi::c_void,
                &mut sid_size,
            )
        };
        if created != 0
            && unsafe { EqualSid(user_sid, sid_buf.as_mut_ptr() as *mut core::ffi::c_void) } != 0
        {
            return true;
        }
    }

    false
}

fn is_token_elevated(token: HANDLE) -> Option<bool> {
    let mut elevation = TOKEN_ELEVATION { TokenIsElevated: 0 };
    let mut returned: u32 = 0;
    let ok = unsafe {
        GetTokenInformation(
            token,
            TokenElevation,
            &mut elevation as *mut TOKEN_ELEVATION as *mut core::ffi::c_void,
            std::mem::size_of::<TOKEN_ELEVATION>() as u32,
            &mut returned,
        )
    };
    if ok == 0 {
        return None;
    }
    Some(elevation.TokenIsElevated != 0)
}

pub fn is_current_process_elevated() -> bool {
    let mut raw_token: HANDLE = std::ptr::null_mut();
    let ok = unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut raw_token) };
    if ok == 0 {
        return false;
    }
    let token = OwnedHandle(raw_token);
    is_token_elevated(token.0).unwrap_or(false)
}
