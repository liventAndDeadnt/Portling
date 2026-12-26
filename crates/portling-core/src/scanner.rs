use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use windows_sys::Win32::Foundation::{ERROR_INSUFFICIENT_BUFFER, NO_ERROR};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    GetExtendedTcpTable, MIB_TCP6ROW_OWNER_PID, MIB_TCP6TABLE_OWNER_PID, MIB_TCPROW_OWNER_PID,
    MIB_TCPTABLE_OWNER_PID, TCP_TABLE_OWNER_PID_LISTENER,
};
use windows_sys::Win32::Networking::WinSock::{AF_INET, AF_INET6};

#[derive(Clone, Debug)]
pub struct RawPortGroup {
    pub port: u16,
    pub pid: u32,
    pub bind_addrs: Vec<IpAddr>,
}

/// Queries all IPv4 and IPv6 TCP listening sockets and groups dual-stack
/// sockets by (port, pid) so a server listening on both IPv4 and IPv6 renders
/// as a single clean entry.
pub fn scan_tcp_listeners() -> Vec<RawPortGroup> {
    let mut grouped: BTreeMap<(u16, u32), Vec<IpAddr>> = BTreeMap::new();

    for (port, pid, addr) in scan_ipv4_listeners() {
        let addrs = grouped.entry((port, pid)).or_default();
        if !addrs.contains(&addr) {
            addrs.push(addr);
        }
    }

    for (port, pid, addr) in scan_ipv6_listeners() {
        let addrs = grouped.entry((port, pid)).or_default();
        if !addrs.contains(&addr) {
            addrs.push(addr);
        }
    }

    grouped
        .into_iter()
        .map(|((port, pid), mut bind_addrs)| {
            bind_addrs.sort_by_key(|ip| match ip {
                IpAddr::V4(_) => 0u8,
                IpAddr::V6(_) => 1u8,
            });
            RawPortGroup {
                port,
                pid,
                bind_addrs,
            }
        })
        .collect()
}

fn parse_ipv4_table(buf: &[u8]) -> Vec<(u16, u32, IpAddr)> {
    if buf.len() < std::mem::size_of::<u32>() {
        return Vec::new();
    }

    unsafe {
        let table = buf.as_ptr() as *const MIB_TCPTABLE_OWNER_PID;
        let count = (*table).dwNumEntries as usize;
        let rows_offset = std::mem::offset_of!(MIB_TCPTABLE_OWNER_PID, table);
        let row_size = std::mem::size_of::<MIB_TCPROW_OWNER_PID>();
        let max_rows = buf.len().saturating_sub(rows_offset) / row_size;
        let safe_count = count.min(max_rows);

        let rows_ptr = buf.as_ptr().add(rows_offset) as *const MIB_TCPROW_OWNER_PID;
        let mut results = Vec::with_capacity(safe_count);
        for i in 0..safe_count {
            let row = rows_ptr.add(i).read_unaligned();
            let port = u16::from_be((row.dwLocalPort & 0xFFFF) as u16);
            if port == 0 {
                continue;
            }
            let addr = IpAddr::V4(Ipv4Addr::from(row.dwLocalAddr.to_ne_bytes()));
            results.push((port, row.dwOwningPid, addr));
        }
        results
    }
}

fn scan_ipv4_listeners() -> Vec<(u16, u32, IpAddr)> {
    let Some(buf) = fetch_tcp_table(AF_INET as u32) else {
        return Vec::new();
    };
    parse_ipv4_table(&buf)
}

fn parse_ipv6_table(buf: &[u8]) -> Vec<(u16, u32, IpAddr)> {
    if buf.len() < std::mem::size_of::<u32>() {
        return Vec::new();
    }

    unsafe {
        let table = buf.as_ptr() as *const MIB_TCP6TABLE_OWNER_PID;
        let count = (*table).dwNumEntries as usize;
        let rows_offset = std::mem::offset_of!(MIB_TCP6TABLE_OWNER_PID, table);
        let row_size = std::mem::size_of::<MIB_TCP6ROW_OWNER_PID>();
        let max_rows = buf.len().saturating_sub(rows_offset) / row_size;
        let safe_count = count.min(max_rows);

        let rows_ptr = buf.as_ptr().add(rows_offset) as *const MIB_TCP6ROW_OWNER_PID;
        let mut results = Vec::with_capacity(safe_count);
        for i in 0..safe_count {
            let row = rows_ptr.add(i).read_unaligned();
            let port = u16::from_be((row.dwLocalPort & 0xFFFF) as u16);
            if port == 0 {
                continue;
            }
            let addr = IpAddr::V6(Ipv6Addr::from(row.ucLocalAddr));
            results.push((port, row.dwOwningPid, addr));
        }
        results
    }
}

fn scan_ipv6_listeners() -> Vec<(u16, u32, IpAddr)> {
    let Some(buf) = fetch_tcp_table(AF_INET6 as u32) else {
        return Vec::new();
    };
    parse_ipv6_table(&buf)
}

fn fetch_tcp_table(family: u32) -> Option<Vec<u8>> {
    let mut size: u32 = 0;

    unsafe {
        let status = GetExtendedTcpTable(
            std::ptr::null_mut(),
            &mut size,
            0,
            family,
            TCP_TABLE_OWNER_PID_LISTENER,
            0,
        );
        if status != ERROR_INSUFFICIENT_BUFFER && status != NO_ERROR {
            return None;
        }
    }

    for _ in 0..4 {
        if size == 0 {
            return None;
        }
        let mut buf = vec![0u8; size as usize];
        let status = unsafe {
            GetExtendedTcpTable(
                buf.as_mut_ptr() as *mut core::ffi::c_void,
                &mut size,
                0,
                family,
                TCP_TABLE_OWNER_PID_LISTENER,
                0,
            )
        };
        if status == NO_ERROR {
            return Some(buf);
        }
        if status != ERROR_INSUFFICIENT_BUFFER {
            return None;
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_ipv4_and_ipv6_tcp_table_bytes_correctly() {
        let row4 = MIB_TCPROW_OWNER_PID {
            dwState: 2,
            dwLocalAddr: u32::from_ne_bytes([127, 0, 0, 1]),
            dwLocalPort: u16::to_be(3000) as u32,
            dwRemoteAddr: 0,
            dwRemotePort: 0,
            dwOwningPid: 14820,
        };
        let table4 = MIB_TCPTABLE_OWNER_PID {
            dwNumEntries: 1,
            table: [row4],
        };
        let bytes4 = unsafe {
            std::slice::from_raw_parts(
                &table4 as *const MIB_TCPTABLE_OWNER_PID as *const u8,
                std::mem::size_of::<MIB_TCPTABLE_OWNER_PID>(),
            )
        };
        let parsed4 = parse_ipv4_table(bytes4);
        assert_eq!(
            parsed4,
            vec![(3000, 14820, IpAddr::V4(Ipv4Addr::LOCALHOST))]
        );

        let row6 = MIB_TCP6ROW_OWNER_PID {
            ucLocalAddr: Ipv6Addr::LOCALHOST.octets(),
            dwLocalScopeId: 0,
            dwLocalPort: u16::to_be(3000) as u32,
            ucRemoteAddr: [0; 16],
            dwRemoteScopeId: 0,
            dwRemotePort: 0,
            dwState: 2,
            dwOwningPid: 14820,
        };
        let table6 = MIB_TCP6TABLE_OWNER_PID {
            dwNumEntries: 1,
            table: [row6],
        };
        let bytes6 = unsafe {
            std::slice::from_raw_parts(
                &table6 as *const MIB_TCP6TABLE_OWNER_PID as *const u8,
                std::mem::size_of::<MIB_TCP6TABLE_OWNER_PID>(),
            )
        };
        let parsed6 = parse_ipv6_table(bytes6);
        assert_eq!(
            parsed6,
            vec![(3000, 14820, IpAddr::V6(Ipv6Addr::LOCALHOST))]
        );
    }
}
