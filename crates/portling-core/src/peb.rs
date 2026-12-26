use std::ffi::OsString;
use std::os::windows::ffi::OsStringExt;
use std::path::PathBuf;

use windows_sys::Win32::Foundation::HANDLE;
use windows_sys::Win32::System::Diagnostics::Debug::ReadProcessMemory;
use windows_sys::Win32::System::LibraryLoader::{GetModuleHandleW, GetProcAddress};
use windows_sys::Win32::System::Threading::{
    OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_VM_READ,
};

use crate::process::OwnedHandle;

#[derive(Clone, Debug, Default)]
pub struct PebProcessInfo {
    pub cwd: Option<PathBuf>,
    pub command_line: Option<String>,
}

#[repr(C)]
struct ProcessBasicInformation {
    exit_status: isize,
    peb_base_address: usize,
    affinity_mask: usize,
    base_priority: isize,
    unique_process_id: usize,
    inherited_from_unique_process_id: usize,
}

#[repr(C)]
#[derive(Copy, Clone, Default)]
struct UnicodeString64 {
    length: u16,
    maximum_length: u16,
    _pad: u32,
    buffer: u64,
}

type NtQueryInformationProcessFn = unsafe extern "system" fn(
    process_handle: HANDLE,
    process_information_class: u32,
    process_information: *mut core::ffi::c_void,
    process_information_length: u32,
    return_length: *mut u32,
) -> i32;

const PROCESS_BASIC_INFORMATION_CLASS: u32 = 0;
const PEB_OFFSET_PROCESS_PARAMETERS_X64: usize = 0x20;
const RTL_USER_PROCESS_PARAMS_CWD_DOSPATH_X64: usize = 0x38;
const RTL_USER_PROCESS_PARAMS_CMDLINE_X64: usize = 0x70;
const MAX_PEB_STRING_BYTES: usize = 16_384;

/// Reads `CWD` and `CommandLine` from a remote 64-bit Windows process PEB.
/// Returns `None` fields gracefully on `ACCESS_DENIED`, PPL, or exited targets.
pub fn read_peb_info(pid: u32) -> PebProcessInfo {
    if pid == 0 || pid == 4 {
        return PebProcessInfo::default();
    }

    let raw = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_VM_READ, 0, pid) };
    let handle = OwnedHandle(raw);
    if !handle.is_valid() {
        return PebProcessInfo::default();
    }

    let Some(nt_query) = resolve_nt_query_information_process() else {
        return PebProcessInfo::default();
    };

    let mut pbi = ProcessBasicInformation {
        exit_status: 0,
        peb_base_address: 0,
        affinity_mask: 0,
        base_priority: 0,
        unique_process_id: 0,
        inherited_from_unique_process_id: 0,
    };
    let mut ret_len: u32 = 0;
    let status = unsafe {
        nt_query(
            handle.0,
            PROCESS_BASIC_INFORMATION_CLASS,
            &mut pbi as *mut _ as *mut core::ffi::c_void,
            std::mem::size_of::<ProcessBasicInformation>() as u32,
            &mut ret_len,
        )
    };
    if status < 0 || pbi.peb_base_address == 0 {
        return PebProcessInfo::default();
    }

    let Some(params_addr) = read_u64(
        handle.0,
        pbi.peb_base_address + PEB_OFFSET_PROCESS_PARAMETERS_X64,
    ) else {
        return PebProcessInfo::default();
    };
    if params_addr == 0 {
        return PebProcessInfo::default();
    }

    let cwd = read_unicode_string(
        handle.0,
        params_addr as usize + RTL_USER_PROCESS_PARAMS_CWD_DOSPATH_X64,
    )
    .map(|raw_cwd| {
        let trimmed = raw_cwd.trim_end_matches(['\\', '/']);
        if trimmed.len() == 2 && trimmed.ends_with(':') {
            PathBuf::from(format!("{}\\", trimmed))
        } else {
            PathBuf::from(trimmed)
        }
    })
    .filter(|p| !p.as_os_str().is_empty());

    let command_line = read_unicode_string(
        handle.0,
        params_addr as usize + RTL_USER_PROCESS_PARAMS_CMDLINE_X64,
    )
    .map(|s| s.trim().to_string())
    .filter(|s| !s.is_empty());

    PebProcessInfo { cwd, command_line }
}

fn resolve_nt_query_information_process() -> Option<NtQueryInformationProcessFn> {
    let ntdll: Vec<u16> = "ntdll.dll\0".encode_utf16().collect();
    let module = unsafe { GetModuleHandleW(ntdll.as_ptr()) };
    if module.is_null() {
        return None;
    }
    let proc =
        unsafe { GetProcAddress(module, c"NtQueryInformationProcess".as_ptr() as *const u8) }?;
    Some(unsafe {
        std::mem::transmute::<unsafe extern "system" fn() -> isize, NtQueryInformationProcessFn>(
            proc,
        )
    })
}

fn read_u64(handle: HANDLE, address: usize) -> Option<u64> {
    let mut val: u64 = 0;
    let mut read: usize = 0;
    let ok = unsafe {
        ReadProcessMemory(
            handle,
            address as *const core::ffi::c_void,
            &mut val as *mut u64 as *mut core::ffi::c_void,
            std::mem::size_of::<u64>(),
            &mut read,
        )
    };
    if ok != 0 && read == std::mem::size_of::<u64>() {
        Some(val)
    } else {
        None
    }
}

fn read_unicode_string(handle: HANDLE, address: usize) -> Option<String> {
    let mut us = UnicodeString64::default();
    let mut read: usize = 0;
    let ok = unsafe {
        ReadProcessMemory(
            handle,
            address as *const core::ffi::c_void,
            &mut us as *mut UnicodeString64 as *mut core::ffi::c_void,
            std::mem::size_of::<UnicodeString64>(),
            &mut read,
        )
    };
    if ok == 0 || read != std::mem::size_of::<UnicodeString64>() {
        return None;
    }

    let byte_len = us.length as usize;
    if byte_len == 0
        || byte_len > MAX_PEB_STRING_BYTES
        || us.buffer == 0
        || !byte_len.is_multiple_of(2)
    {
        return None;
    }

    let mut wide = vec![0u16; byte_len / 2];
    let mut str_read: usize = 0;
    let ok2 = unsafe {
        ReadProcessMemory(
            handle,
            us.buffer as usize as *const core::ffi::c_void,
            wide.as_mut_ptr() as *mut core::ffi::c_void,
            byte_len,
            &mut str_read,
        )
    };
    if ok2 == 0 || str_read < 2 {
        return None;
    }
    wide.truncate(str_read / 2);
    if let Some(nul) = wide.iter().position(|&c| c == 0) {
        wide.truncate(nul);
    }
    Some(OsString::from_wide(&wide).to_string_lossy().into_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_current_process_peb_cwd_and_cmdline() {
        let info = read_peb_info(std::process::id());
        assert!(info.cwd.is_some(), "should read own process CWD from PEB");
        assert!(
            info.command_line.is_some(),
            "should read own process CommandLine from PEB"
        );
    }
}
