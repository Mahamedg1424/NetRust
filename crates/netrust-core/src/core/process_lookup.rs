//! Bounded socket-to-process attribution for App / Process routing rules.
//!
//! Linux uses `NETLINK_SOCK_DIAG` first and falls back to `/proc/net/*` plus
//! `/proc/<pid>/fd/*`. Windows uses `GetExtendedTcpTable`/`GetExtendedUdpTable`
//! and `QueryFullProcessImageNameW`. Results are cached per client socket with
//! a short TTL and a hard entry cap so per-connection lookups cannot grow
//! memory or spin on `/proc` for repeated flows. Android and other platforms
//! return no process identity and keep their existing behavior.

use std::net::SocketAddr;
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

use crate::models::ProcessIdentity;

/// Hard cap on cached socket attributions.
pub const MAX_PROCESS_CACHE_ENTRIES: usize = 256;
/// How long one socket attribution remains fresh.
pub const PROCESS_CACHE_TTL: Duration = Duration::from_secs(5);
/// Hard cap on the running-app picker list.
pub const MAX_RUNNING_PROCESSES: usize = 512;
/// Bound one socket-to-process lookup so a slow procfs/netlink scan cannot
/// stall an accepted connection.
pub const PROCESS_LOOKUP_TIMEOUT: Duration = Duration::from_millis(400);

#[derive(Clone)]
struct CacheEntry {
    process: Option<ProcessIdentity>,
    expires_at: Instant,
    last_used: u64,
}

struct ProcessCache {
    entries: std::collections::HashMap<SocketAddr, CacheEntry>,
    tick: u64,
}

impl ProcessCache {
    fn new() -> Self {
        Self {
            entries: std::collections::HashMap::new(),
            tick: 0,
        }
    }

    fn get(&mut self, peer: SocketAddr, now: Instant) -> Option<Option<ProcessIdentity>> {
        if self
            .entries
            .get(&peer)
            .is_some_and(|entry| entry.expires_at <= now)
        {
            self.entries.remove(&peer);
            return None;
        }
        self.tick = self.tick.wrapping_add(1);
        let entry = self.entries.get_mut(&peer)?;
        entry.last_used = self.tick;
        Some(entry.process.clone())
    }

    fn insert(&mut self, peer: SocketAddr, process: Option<ProcessIdentity>, now: Instant) {
        if !self.entries.contains_key(&peer) && self.entries.len() >= MAX_PROCESS_CACHE_ENTRIES {
            self.entries.retain(|_, entry| entry.expires_at > now);
            if self.entries.len() >= MAX_PROCESS_CACHE_ENTRIES
                && let Some(oldest) = self
                    .entries
                    .iter()
                    .min_by_key(|(_, entry)| entry.last_used)
                    .map(|(peer, _)| *peer)
            {
                self.entries.remove(&oldest);
            }
        }
        self.tick = self.tick.wrapping_add(1);
        self.entries.insert(
            peer,
            CacheEntry {
                process,
                expires_at: now + PROCESS_CACHE_TTL,
                last_used: self.tick,
            },
        );
    }

    fn clear(&mut self) {
        self.entries.clear();
        self.entries.shrink_to_fit();
    }
}

fn cache() -> &'static Mutex<ProcessCache> {
    static CACHE: OnceLock<Mutex<ProcessCache>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(ProcessCache::new()))
}

/// Look up the process owning the client socket `peer`, bounded by the TTL
/// cache. Returns `None` when the platform or permissions cannot identify it.
pub fn lookup_socket_process(peer: SocketAddr) -> Option<ProcessIdentity> {
    let now = Instant::now();
    {
        let mut cache = cache()
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(hit) = cache.get(peer, now) {
            return hit;
        }
    }
    let process = platform_lookup(peer);
    cache()
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .insert(peer, process.clone(), Instant::now());
    process
}

/// Async wrapper for proxy/bridge tasks: a cache hit is checked without
/// blocking, while a miss runs the bounded socket-table scan on Tokio's
/// blocking pool and fails open to `None` if the lookup budget expires.
pub async fn lookup_socket_process_async(peer: SocketAddr) -> Option<ProcessIdentity> {
    let now = Instant::now();
    if let Some(hit) = cache()
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .get(peer, now)
    {
        return hit;
    }
    match tokio::time::timeout(
        PROCESS_LOOKUP_TIMEOUT,
        tokio::task::spawn_blocking(move || lookup_socket_process(peer)),
    )
    .await
    {
        Ok(Ok(process)) => process,
        _ => None,
    }
}

/// Drop all cached socket attributions at a route/session boundary.
pub fn clear_process_cache() {
    cache()
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .clear();
}

/// List deduplicated active user processes for the on-demand Routing picker.
/// The caller must only invoke this when the dialog actually opens.
pub fn list_running_processes() -> Vec<ProcessIdentity> {
    let mut processes = platform_list();
    processes.sort_by(|left, right| {
        left.name
            .to_ascii_lowercase()
            .cmp(&right.name.to_ascii_lowercase())
            .then_with(|| {
                left.path
                    .as_deref()
                    .unwrap_or("")
                    .to_ascii_lowercase()
                    .cmp(
                        &right
                            .path
                            .as_deref()
                            .unwrap_or("")
                            .to_ascii_lowercase(),
                    )
            })
    });
    let mut seen = std::collections::HashSet::new();
    processes.retain(|process| {
        seen.insert((
            process.name.to_ascii_lowercase(),
            process
                .path
                .as_deref()
                .unwrap_or("")
                .replace('\\', "/")
                .to_ascii_lowercase(),
        ))
    });
    processes.truncate(MAX_RUNNING_PROCESSES);
    processes
}

#[cfg(target_os = "linux")]
fn platform_lookup(peer: SocketAddr) -> Option<ProcessIdentity> {
    linux::lookup(peer)
}

#[cfg(target_os = "windows")]
fn platform_lookup(peer: SocketAddr) -> Option<ProcessIdentity> {
    windows::lookup(peer)
}

#[cfg(not(any(target_os = "linux", target_os = "windows")))]
fn platform_lookup(_peer: SocketAddr) -> Option<ProcessIdentity> {
    None
}

#[cfg(target_os = "linux")]
fn platform_list() -> Vec<ProcessIdentity> {
    linux::list_running()
}

#[cfg(target_os = "windows")]
fn platform_list() -> Vec<ProcessIdentity> {
    windows::list_running()
}

#[cfg(not(any(target_os = "linux", target_os = "windows")))]
fn platform_list() -> Vec<ProcessIdentity> {
    Vec::new()
}

#[cfg(target_os = "linux")]
mod linux {
    use super::ProcessIdentity;
    use std::collections::HashSet;
    use std::fs;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

    /// One parsed `/proc/net/{tcp,tcp6,udp,udp6}` row.
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub(super) struct ProcSocketEntry {
        pub local_addr: IpAddr,
        pub local_port: u16,
        pub inode: u32,
    }

    /// Parse one `/proc/net/{tcp,tcp6,udp,udp6}` table. Malformed rows are
    /// skipped so a transient kernel row cannot abort attribution.
    pub(super) fn parse_proc_net_table(contents: &str, ipv6: bool) -> Vec<ProcSocketEntry> {
        let mut entries = Vec::new();
        for line in contents.lines().skip(1) {
            let fields: Vec<&str> = line.split_whitespace().collect();
            if fields.len() < 10 {
                continue;
            }
            let Some((address_hex, port_hex)) = fields[1].split_once(':') else {
                continue;
            };
            let Ok(port) = u16::from_str_radix(port_hex, 16) else {
                continue;
            };
            let Some(local_addr) = parse_proc_address(address_hex, ipv6) else {
                continue;
            };
            let Ok(inode) = fields[9].parse::<u32>() else {
                continue;
            };
            entries.push(ProcSocketEntry {
                local_addr,
                local_port: port,
                inode,
            });
        }
        entries
    }

    fn parse_proc_address(hex: &str, ipv6: bool) -> Option<IpAddr> {
        if ipv6 {
            if hex.len() != 32 {
                return None;
            }
            let mut octets = [0u8; 16];
            for (index, chunk) in hex.as_bytes().chunks_exact(8).enumerate() {
                let group = u32::from_str_radix(std::str::from_utf8(chunk).ok()?, 16).ok()?;
                octets[index * 4..index * 4 + 4].copy_from_slice(&group.to_le_bytes());
            }
            Some(IpAddr::V6(Ipv6Addr::from(octets)))
        } else {
            if hex.len() != 8 {
                return None;
            }
            let value = u32::from_str_radix(hex, 16).ok()?;
            Some(IpAddr::V4(Ipv4Addr::from(value.to_le_bytes())))
        }
    }

    #[repr(C)]
    #[allow(dead_code)]
    struct SockAddrNl {
        nl_family: u16,
        nl_pad: u16,
        nl_pid: u32,
        nl_groups: u32,
    }

    #[repr(C)]
    #[allow(dead_code)]
    struct NlMsgHdr {
        nlmsg_len: u32,
        nlmsg_type: u16,
        nlmsg_flags: u16,
        nlmsg_seq: u32,
        nlmsg_pid: u32,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    #[allow(dead_code)]
    struct InetDiagSockId {
        sport: u16,
        dport: u16,
        src: [u32; 4],
        dst: [u32; 4],
        if_index: u32,
        cookie: [u32; 2],
    }

    #[repr(C)]
    #[allow(dead_code)]
    struct InetDiagReqV2 {
        family: u8,
        protocol: u8,
        ext: u8,
        pad: u8,
        states: u32,
        id: InetDiagSockId,
    }

    #[repr(C)]
    #[allow(dead_code)]
    struct InetDiagMsg {
        family: u8,
        state: u8,
        timer: u8,
        retrans: u8,
        id: InetDiagSockId,
        expires: u32,
        rqueue: u32,
        wqueue: u32,
        uid: u32,
        inode: u32,
    }

    const AF_INET: u8 = 2;
    const AF_INET6: u8 = 23;
    const IPPROTO_TCP: u8 = 6;
    const IPPROTO_UDP: u8 = 17;
    const NETLINK_SOCK_DIAG: libc::c_int = 4;
    const SOCK_DIAG_BY_FAMILY: u16 = 20;
    const NLM_F_REQUEST: u16 = 0x1;
    const NLM_F_DUMP: u16 = 0x300;
    const NLMSG_DONE: u16 = 3;
    const NLMSG_ERROR: u16 = 2;

    fn diag_query(family: u8, protocol: u8) -> Option<Vec<ProcSocketEntry>> {
        // SAFETY: every syscall below receives initialized buffers with the
        // sizes declared by libc, and the socket is always closed.
        unsafe {
            let fd = libc::socket(
                libc::AF_NETLINK,
                libc::SOCK_DGRAM | libc::SOCK_CLOEXEC,
                NETLINK_SOCK_DIAG,
            );
            if fd < 0 {
                return None;
            }
            let mut local = SockAddrNl {
                nl_family: libc::AF_NETLINK as u16,
                nl_pad: 0,
                nl_pid: 0,
                nl_groups: 0,
            };
            if libc::bind(
                fd,
                (&mut local as *mut SockAddrNl).cast(),
                std::mem::size_of::<SockAddrNl>() as libc::socklen_t,
            ) != 0
            {
                libc::close(fd);
                return None;
            }
            let receive_timeout = libc::timeval { tv_sec: 0, tv_usec: 200_000 };
            let _ = libc::setsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_RCVTIMEO,
                (&receive_timeout as *const libc::timeval).cast(),
                std::mem::size_of::<libc::timeval>() as libc::socklen_t,
            );
            let header = NlMsgHdr {
                nlmsg_len: (std::mem::size_of::<NlMsgHdr>()
                    + std::mem::size_of::<InetDiagReqV2>()) as u32,
                nlmsg_type: SOCK_DIAG_BY_FAMILY,
                nlmsg_flags: NLM_F_REQUEST | NLM_F_DUMP,
                nlmsg_seq: 1,
                nlmsg_pid: 0,
            };
            let request = InetDiagReqV2 {
                family,
                protocol,
                ext: 0,
                pad: 0,
                states: u32::MAX,
                id: InetDiagSockId {
                    sport: 0,
                    dport: 0,
                    src: [0; 4],
                    dst: [0; 4],
                    if_index: 0,
                    cookie: [0; 2],
                },
            };
            let mut packet = Vec::with_capacity(header.nlmsg_len as usize);
            packet.extend_from_slice(std::slice::from_raw_parts(
                &header as *const NlMsgHdr as *const u8,
                std::mem::size_of::<NlMsgHdr>(),
            ));
            packet.extend_from_slice(std::slice::from_raw_parts(
                &request as *const InetDiagReqV2 as *const u8,
                std::mem::size_of::<InetDiagReqV2>(),
            ));
            let mut kernel = SockAddrNl {
                nl_family: libc::AF_NETLINK as u16,
                nl_pad: 0,
                nl_pid: 0,
                nl_groups: 0,
            };
            let sent = libc::sendto(
                fd,
                packet.as_ptr().cast(),
                packet.len(),
                0,
                (&mut kernel as *mut SockAddrNl).cast(),
                std::mem::size_of::<SockAddrNl>() as libc::socklen_t,
            );
            if sent < 0 {
                libc::close(fd);
                return None;
            }
            let mut entries = Vec::new();
            let mut buffer = vec![0u8; 32 * 1024];
            loop {
                let received = libc::recv(fd, buffer.as_mut_ptr().cast(), buffer.len(), 0);
                if received <= 0 {
                    break;
                }
                let mut offset = 0usize;
                let length = received as usize;
                let mut done = false;
                while offset + std::mem::size_of::<NlMsgHdr>() <= length {
                    let header = std::ptr::read_unaligned(
                        buffer.as_ptr().add(offset) as *const NlMsgHdr,
                    );
                    let message_len = header.nlmsg_len as usize;
                    if message_len < std::mem::size_of::<NlMsgHdr>()
                        || offset + message_len > length
                    {
                        done = true;
                        break;
                    }
                    if header.nlmsg_type == NLMSG_DONE || header.nlmsg_type == NLMSG_ERROR {
                        done = true;
                        break;
                    }
                    if header.nlmsg_type == SOCK_DIAG_BY_FAMILY
                        && message_len >= std::mem::size_of::<NlMsgHdr>()
                            + std::mem::size_of::<InetDiagMsg>()
                    {
                        let message = std::ptr::read_unaligned(
                            buffer
                                .as_ptr()
                                .add(offset + std::mem::size_of::<NlMsgHdr>())
                                as *const InetDiagMsg,
                        );
                        let port = u16::from_be(message.id.sport);
                        let address = if message.family == AF_INET {
                            Some(IpAddr::V4(Ipv4Addr::from(message.id.src[0].to_ne_bytes())))
                        } else if message.family == AF_INET6 {
                            let mut octets = [0u8; 16];
                            for (index, word) in message.id.src.iter().enumerate() {
                                octets[index * 4..index * 4 + 4]
                                    .copy_from_slice(&word.to_ne_bytes());
                            }
                            Some(IpAddr::V6(Ipv6Addr::from(octets)))
                        } else {
                            None
                        };
                        if let Some(local_addr) = address {
                            entries.push(ProcSocketEntry {
                                local_addr,
                                local_port: port,
                                inode: message.inode,
                            });
                        }
                    }
                    let aligned = (message_len + 3) & !3;
                    if aligned == 0 {
                        break;
                    }
                    offset += aligned;
                }
                if done {
                    break;
                }
            }
            libc::close(fd);
            Some(entries)
        }
    }

    fn socket_entries_from_diag() -> Option<Vec<ProcSocketEntry>> {
        let mut entries = Vec::new();
        let mut any = false;
        for (family, protocol) in [
            (AF_INET, IPPROTO_TCP),
            (AF_INET6, IPPROTO_TCP),
            (AF_INET, IPPROTO_UDP),
            (AF_INET6, IPPROTO_UDP),
        ] {
            if let Some(found) = diag_query(family, protocol) {
                any = true;
                entries.extend(found);
            }
        }
        any.then_some(entries)
    }

    fn socket_entries_from_proc() -> Vec<ProcSocketEntry> {
        let mut entries = Vec::new();
        for (path, ipv6) in [
            ("/proc/net/tcp", false),
            ("/proc/net/tcp6", true),
            ("/proc/net/udp", false),
            ("/proc/net/udp6", true),
        ] {
            if let Ok(contents) = fs::read_to_string(path) {
                entries.extend(parse_proc_net_table(&contents, ipv6));
            }
        }
        entries
    }

    fn find_inode(peer: SocketAddr) -> Option<u32> {
        if let Some(entries) = socket_entries_from_diag() {
            if let Some(entry) = entries.into_iter().find(|entry| {
                entry.local_addr == peer.ip() && entry.local_port == peer.port() && entry.inode != 0
            }) {
                return Some(entry.inode);
            }
            // Netlink succeeded but the socket may have raced/closed; fall
            // through to /proc as a safe second chance.
        }
        socket_entries_from_proc()
            .into_iter()
            .find(|entry| {
                entry.local_addr == peer.ip() && entry.local_port == peer.port() && entry.inode != 0
            })
            .map(|entry| entry.inode)
    }

    fn process_for_inode(inode: u32) -> Option<ProcessIdentity> {
        let wanted = format!("socket:[{inode}]");
        let entries = fs::read_dir("/proc").ok()?;
        for entry in entries.flatten() {
            let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
                continue;
            };
            if !name.chars().all(|character| character.is_ascii_digit()) {
                continue;
            }
            let Ok(fds) = fs::read_dir(entry.path().join("fd")) else {
                continue;
            };
            let mut matched = false;
            for fd in fds.flatten() {
                if let Ok(target) = fs::read_link(fd.path())
                    && target.to_string_lossy() == wanted
                {
                    matched = true;
                    break;
                }
            }
            if !matched {
                continue;
            }
            let path = entry.path();
            let comm = fs::read_to_string(path.join("comm"))
                .ok()
                .map(|value| value.trim().to_owned())
                .filter(|value| !value.is_empty());
            let exe = fs::read_link(path.join("exe"))
                .ok()
                .map(|value| value.to_string_lossy().into_owned());
            let name = exe
                .as_deref()
                .and_then(|value| std::path::Path::new(value).file_name())
                .and_then(|value| value.to_str())
                .map(str::to_owned)
                .or(comm)?;
            return Some(ProcessIdentity::new(name, exe));
        }
        None
    }

    pub(super) fn lookup(peer: SocketAddr) -> Option<ProcessIdentity> {
        let inode = find_inode(peer)?;
        process_for_inode(inode)
    }

    pub(super) fn list_running() -> Vec<ProcessIdentity> {
        let own_uid = unsafe { libc::geteuid() };
        let mut processes = Vec::new();
        let mut seen = HashSet::new();
        let Ok(entries) = fs::read_dir("/proc") else {
            return processes;
        };
        for entry in entries.flatten() {
            let Some(pid) = entry.file_name().to_str().map(str::to_owned) else {
                continue;
            };
            if !pid.chars().all(|character| character.is_ascii_digit()) {
                continue;
            }
            let path = entry.path();
            let Ok(status) = fs::read_to_string(path.join("status")) else {
                continue;
            };
            let uid_matches = status
                .lines()
                .find_map(|line| line.strip_prefix("Uid:"))
                .and_then(|value| value.split_whitespace().next())
                .and_then(|value| value.parse::<u32>().ok())
                .is_some_and(|uid| own_uid == 0 || uid == own_uid);
            if !uid_matches {
                continue;
            }
            let comm = fs::read_to_string(path.join("comm"))
                .ok()
                .map(|value| value.trim().to_owned())
                .filter(|value| !value.is_empty());
            let exe = fs::read_link(path.join("exe"))
                .ok()
                .map(|value| value.to_string_lossy().into_owned());
            let name = exe
                .as_deref()
                .and_then(|value| std::path::Path::new(value).file_name())
                .and_then(|value| value.to_str())
                .map(str::to_owned)
                .or(comm);
            let Some(name) = name else {
                continue;
            };
            let key = (
                name.to_ascii_lowercase(),
                exe.as_deref().unwrap_or("").replace('\\', "/").to_ascii_lowercase(),
            );
            if seen.insert(key) {
                processes.push(ProcessIdentity::new(name, exe));
            }
            if processes.len() >= super::MAX_RUNNING_PROCESSES {
                break;
            }
        }
        processes
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn parses_ipv4_tcp_udp_and_ipv6_proc_fixtures() {
            let v4 = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n   0: 0100007F:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 12345 1 0 100 0 0 10 0\n";
            let entries = parse_proc_net_table(v4, false);
            assert_eq!(entries.len(), 1);
            assert_eq!(entries[0].local_addr, IpAddr::V4(Ipv4Addr::LOCALHOST));
            assert_eq!(entries[0].local_port, 0x1F90);
            assert_eq!(entries[0].inode, 12345);

            let v6 = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n   0: 00000000000000000000000001000000:0050 00000000000000000000000000000000:0000 07 00000000:00000000 00:00000000 00000000  1000        0 54321 2 0\n";
            let entries = parse_proc_net_table(v6, true);
            assert_eq!(entries.len(), 1);
            assert_eq!(entries[0].local_addr, IpAddr::V6(Ipv6Addr::LOCALHOST));
            assert_eq!(entries[0].local_port, 80);
            assert_eq!(entries[0].inode, 54321);
        }

        #[test]
        fn malformed_proc_rows_are_skipped() {
            let contents = "header\nnot a row\n0: xyz:0050 00000000:0000 0A 00000000:00000000 00:00000000 00000000 1000 0 1\n";
            assert!(parse_proc_net_table(contents, false).is_empty());
        }
    }
}

#[cfg(target_os = "windows")]
mod windows {
    use super::ProcessIdentity;
    use std::ffi::c_void;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
    use std::path::Path;

    type Handle = *mut c_void;
    const AF_INET: u32 = 2;
    const AF_INET6: u32 = 23;
    const TCP_TABLE_OWNER_PID_ALL: u32 = 5;
    const UDP_TABLE_OWNER_PID: u32 = 1;
    const ERROR_INSUFFICIENT_BUFFER: u32 = 122;
    const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;
    const TH32CS_SNAPPROCESS: u32 = 0x2;

    #[repr(C)]
    #[allow(dead_code)]
    struct MibTcpRowOwnerPid {
        state: u32,
        local_addr: u32,
        local_port: u32,
        remote_addr: u32,
        remote_port: u32,
        owning_pid: u32,
    }

    #[repr(C)]
    #[allow(dead_code)]
    struct MibTcp6RowOwnerPid {
        local_addr: [u8; 16],
        local_scope_id: u32,
        local_port: u32,
        remote_addr: [u8; 16],
        remote_scope_id: u32,
        remote_port: u32,
        state: u32,
        owning_pid: u32,
    }

    #[repr(C)]
    #[allow(dead_code)]
    struct MibUdpRowOwnerPid {
        local_addr: u32,
        local_port: u32,
        owning_pid: u32,
    }

    #[repr(C)]
    #[allow(dead_code)]
    struct MibUdp6RowOwnerPid {
        local_addr: [u8; 16],
        local_scope_id: u32,
        local_port: u32,
        owning_pid: u32,
    }

    #[repr(C)]
    #[allow(dead_code)]
    struct ProcessEntry32W {
        dw_size: u32,
        cnt_usage: u32,
        th32_process_id: u32,
        th32_default_heap_id: usize,
        th32_module_id: u32,
        cnt_threads: u32,
        th32_parent_process_id: u32,
        pc_pri_class_base: i32,
        dw_flags: u32,
        sz_exe_file: [u16; 260],
    }

    #[link(name = "iphlpapi")]
    unsafe extern "system" {
        fn GetExtendedTcpTable(
            table: *mut c_void,
            size: *mut u32,
            order: i32,
            af: u32,
            table_class: u32,
            reserved: u32,
        ) -> u32;
        fn GetExtendedUdpTable(
            table: *mut c_void,
            size: *mut u32,
            order: i32,
            af: u32,
            table_class: u32,
            reserved: u32,
        ) -> u32;
    }

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn OpenProcess(access: u32, inherit: i32, pid: u32) -> Handle;
        fn CloseHandle(handle: Handle) -> i32;
        fn QueryFullProcessImageNameW(
            process: Handle,
            flags: u32,
            exe_name: *mut u16,
            size: *mut u32,
        ) -> i32;
        fn CreateToolhelp32Snapshot(flags: u32, pid: u32) -> Handle;
        fn Process32FirstW(snapshot: Handle, entry: *mut ProcessEntry32W) -> i32;
        fn Process32NextW(snapshot: Handle, entry: *mut ProcessEntry32W) -> i32;
    }

    fn port_from_u32(port: u32) -> u16 {
        u16::from_be((port & 0xFFFF) as u16)
    }

    fn table_bytes(
        query: unsafe extern "system" fn(*mut c_void, *mut u32, i32, u32, u32, u32) -> u32,
        af: u32,
        class: u32,
    ) -> Option<Vec<u8>> {
        let mut size = 0u32;
        // SAFETY: passing a null buffer asks the OS for the required size.
        let status = unsafe { query(std::ptr::null_mut(), &mut size, 0, af, class, 0) };
        if status != ERROR_INSUFFICIENT_BUFFER && status != 0 {
            return None;
        }
        if size == 0 {
            return None;
        }
        let mut buffer = vec![0u8; size as usize];
        // SAFETY: buffer has `size` writable bytes.
        let status = unsafe { query(buffer.as_mut_ptr().cast(), &mut size, 0, af, class, 0) };
        (status == 0).then_some(buffer)
    }

    fn pid_for_socket(peer: SocketAddr) -> Option<u32> {
        for af in [AF_INET, AF_INET6] {
            if let Some(buffer) = table_bytes(GetExtendedTcpTable, af, TCP_TABLE_OWNER_PID_ALL)
                && buffer.len() >= 4
            {
                let count = u32::from_ne_bytes([buffer[0], buffer[1], buffer[2], buffer[3]])
                    as usize;
                let row_size = if af == AF_INET {
                    std::mem::size_of::<MibTcpRowOwnerPid>()
                } else {
                    std::mem::size_of::<MibTcp6RowOwnerPid>()
                };
                for index in 0..count {
                    let offset = 4 + index * row_size;
                    if offset + row_size > buffer.len() {
                        break;
                    }
                    let pid = if af == AF_INET {
                        let row = unsafe {
                            std::ptr::read_unaligned(
                                buffer.as_ptr().add(offset) as *const MibTcpRowOwnerPid,
                            )
                        };
                        let address = IpAddr::V4(Ipv4Addr::from(row.local_addr.to_ne_bytes()));
                        (address == peer.ip()
                            && port_from_u32(row.local_port) == peer.port())
                        .then_some(row.owning_pid)
                    } else {
                        let row = unsafe {
                            std::ptr::read_unaligned(
                                buffer.as_ptr().add(offset) as *const MibTcp6RowOwnerPid,
                            )
                        };
                        let address = IpAddr::V6(Ipv6Addr::from(row.local_addr));
                        (address == peer.ip()
                            && port_from_u32(row.local_port) == peer.port())
                        .then_some(row.owning_pid)
                    };
                    if let Some(pid) = pid {
                        return Some(pid);
                    }
                }
            }
            if let Some(buffer) = table_bytes(GetExtendedUdpTable, af, UDP_TABLE_OWNER_PID)
                && buffer.len() >= 4
            {
                let count = u32::from_ne_bytes([buffer[0], buffer[1], buffer[2], buffer[3]])
                    as usize;
                let row_size = if af == AF_INET {
                    std::mem::size_of::<MibUdpRowOwnerPid>()
                } else {
                    std::mem::size_of::<MibUdp6RowOwnerPid>()
                };
                for index in 0..count {
                    let offset = 4 + index * row_size;
                    if offset + row_size > buffer.len() {
                        break;
                    }
                    let pid = if af == AF_INET {
                        let row = unsafe {
                            std::ptr::read_unaligned(
                                buffer.as_ptr().add(offset) as *const MibUdpRowOwnerPid,
                            )
                        };
                        let address = IpAddr::V4(Ipv4Addr::from(row.local_addr.to_ne_bytes()));
                        (address == peer.ip()
                            && port_from_u32(row.local_port) == peer.port())
                        .then_some(row.owning_pid)
                    } else {
                        let row = unsafe {
                            std::ptr::read_unaligned(
                                buffer.as_ptr().add(offset) as *const MibUdp6RowOwnerPid,
                            )
                        };
                        let address = IpAddr::V6(Ipv6Addr::from(row.local_addr));
                        (address == peer.ip()
                            && port_from_u32(row.local_port) == peer.port())
                        .then_some(row.owning_pid)
                    };
                    if let Some(pid) = pid {
                        return Some(pid);
                    }
                }
            }
        }
        None
    }

    fn process_image(pid: u32) -> Option<String> {
        // SAFETY: handle is closed before returning; buffer length is passed in UTF-16 units.
        unsafe {
            let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
            if handle.is_null() {
                return None;
            }
            let mut buffer = vec![0u16; 1024];
            let mut size = buffer.len() as u32;
            let ok = QueryFullProcessImageNameW(handle, 0, buffer.as_mut_ptr(), &mut size);
            CloseHandle(handle);
            if ok == 0 || size == 0 {
                return None;
            }
            Some(String::from_utf16_lossy(&buffer[..size as usize]))
        }
    }

    fn identity_for_pid(pid: u32) -> Option<ProcessIdentity> {
        let path = process_image(pid);
        let name = path
            .as_deref()
            .and_then(|value| Path::new(value).file_name())
            .and_then(|value| value.to_str())
            .map(str::to_owned)?;
        Some(ProcessIdentity::new(name, path))
    }

    pub(super) fn lookup(peer: SocketAddr) -> Option<ProcessIdentity> {
        let pid = pid_for_socket(peer)?;
        identity_for_pid(pid)
    }

    pub(super) fn list_running() -> Vec<ProcessIdentity> {
        let mut processes = Vec::new();
        // SAFETY: snapshot handle is closed and the entry is initialized with dwSize.
        unsafe {
            let snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
            if snapshot.is_null() || snapshot == (-1isize as Handle) {
                return processes;
            }
            let mut entry: ProcessEntry32W = std::mem::zeroed();
            entry.dw_size = std::mem::size_of::<ProcessEntry32W>() as u32;
            if Process32FirstW(snapshot, &mut entry) != 0 {
                loop {
                    let end = entry
                        .sz_exe_file
                        .iter()
                        .position(|unit| *unit == 0)
                        .unwrap_or(entry.sz_exe_file.len());
                    let name = String::from_utf16_lossy(&entry.sz_exe_file[..end]);
                    if !name.is_empty() {
                        let path = process_image(entry.th32_process_id);
                        processes.push(ProcessIdentity::new(name, path));
                    }
                    if processes.len() >= super::MAX_RUNNING_PROCESSES {
                        break;
                    }
                    if Process32NextW(snapshot, &mut entry) == 0 {
                        break;
                    }
                }
            }
            CloseHandle(snapshot);
        }
        processes
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr};

    #[test]
    fn cache_evicts_lru_and_expires_entries() {
        let mut cache = ProcessCache::new();
        let now = Instant::now();
        let process =
            ProcessIdentity::new("example-app", Some(String::from("/usr/bin/example-app")));
        for index in 0..MAX_PROCESS_CACHE_ENTRIES {
            let peer = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), (index + 1) as u16);
            cache.insert(peer, Some(process.clone()), now);
        }
        assert_eq!(cache.entries.len(), MAX_PROCESS_CACHE_ENTRIES);
        let extra = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 65000);
        cache.insert(extra, Some(process.clone()), now);
        assert_eq!(cache.entries.len(), MAX_PROCESS_CACHE_ENTRIES);
        assert!(cache.get(extra, now).is_some());
        assert!(cache.get(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 1), now).is_none());
        assert!(cache.get(extra, now + PROCESS_CACHE_TTL).is_none());
    }
}
