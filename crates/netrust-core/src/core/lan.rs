//! Local LAN and hotspot IPv4 discovery.
//!
//! The mixed listener can bind `0.0.0.0` so phones on the same Wi-Fi network
//! or mobile hotspot can use NetRust without root or administrator rights.
//! This module enumerates active non-loopback IPv4 addresses with the
//! platform API (`getifaddrs` on Unix, `GetAdaptersAddresses` on Windows),
//! filters link-local and loopback entries, and sorts likely hotspot and
//! Wi-Fi subnets first.

use std::net::Ipv4Addr;

use crate::models::LanInterfaceInfo;

/// Return active non-loopback IPv4 addresses, likely hotspot/Wi-Fi first.
///
/// Entries are de-duplicated by address and sorted by subnet rank:
/// `192.168.43.*` and `192.168.137.*` (Android/Windows hotspots), then
/// other `192.168.*`, `10.*`, and `172.16/12` ranges. The list is empty
/// when the platform call fails; callers show a neutral "no LAN address"
/// state instead of treating discovery as fatal.
pub fn detect_lan_ipv4_addresses() -> Vec<LanInterfaceInfo> {
    let mut found = platform_addresses();
    found.retain(|entry| {
        is_usable_lan_ipv4(entry.address) && !is_ignored_interface_name(&entry.name)
    });
    found.sort_by_key(|entry| (lan_rank(entry.address), entry.address.octets()));
    found.dedup_by_key(|entry| entry.address);
    found
}

/// The most likely address to print on another device's manual proxy screen.
pub fn primary_lan_ipv4_address() -> Option<LanInterfaceInfo> {
    detect_lan_ipv4_addresses().into_iter().next()
}

/// Subnet priority used by the UI. Lower ranks sort first.
pub fn lan_rank(address: Ipv4Addr) -> u8 {
    let [first, second, third, _] = address.octets();
    match (first, second, third) {
        (192, 168, 43) | (192, 168, 137) => 0,
        (192, 168, _) => 1,
        (10, _, _) => 2,
        (172, 16..=31, _) => 3,
        _ => 4,
    }
}

/// Virtual, VPN, cellular, and container interfaces must never be offered as
/// the LAN proxy address; the tunnel's own `10.0.0.2` or a container bridge
/// would otherwise appear in the list.
fn is_ignored_interface_name(name: &str) -> bool {
    const IGNORED_PREFIXES: &[&str] = &[
        "tun",
        "tap",
        "utun",
        "ppp",
        "ipsec",
        "wireguard",
        "wg",
        "netrust",
        "vpn",
        "tailscale",
        "zt",
        "docker",
        "veth",
        "br-",
        "virbr",
        "vmnet",
        "vboxnet",
        "vethernet",
        "rmnet",
        "p2p",
        "ccmni",
        "clat",
        "dummy",
        "bluetooth",
    ];
    let name = name.trim().to_ascii_lowercase();
    IGNORED_PREFIXES
        .iter()
        .any(|prefix| name.starts_with(prefix))
}

/// True for an address that can be offered to another device.
pub fn is_usable_lan_ipv4(address: Ipv4Addr) -> bool {
    !address.is_loopback()
        && !address.is_link_local()
        && !address.is_unspecified()
        && !address.is_multicast()
        && !address.is_broadcast()
}

#[cfg(unix)]
fn platform_addresses() -> Vec<LanInterfaceInfo> {
    use std::ffi::CStr;
    use std::ptr;

    let mut head: *mut libc::ifaddrs = ptr::null_mut();
    // SAFETY: `getifaddrs` fills a linked list owned by libc; every node is
    // read only while the list is alive and freed exactly once below.
    if unsafe { libc::getifaddrs(&mut head) } != 0 {
        return Vec::new();
    }

    let mut entries = Vec::new();
    let mut cursor = head;
    while !cursor.is_null() {
        // SAFETY: `cursor` comes from the list returned above.
        let item = unsafe { &*cursor };
        let flags = item.ifa_flags as libc::c_int;
        let is_up = flags & libc::IFF_UP != 0;
        let is_loopback = flags & libc::IFF_LOOPBACK != 0;
        if is_up && !is_loopback && !item.ifa_addr.is_null() {
            // SAFETY: `ifa_addr` is non-null and its family is checked before
            // the cast to `sockaddr_in`.
            let family = unsafe { (*item.ifa_addr).sa_family as libc::c_int };
            if family == libc::AF_INET {
                // SAFETY: an AF_INET address points at a `sockaddr_in`.
                let address = unsafe {
                    let sockaddr = &*(item.ifa_addr as *const libc::sockaddr_in);
                    Ipv4Addr::from(u32::from_be(sockaddr.sin_addr.s_addr))
                };
                let name = if item.ifa_name.is_null() {
                    String::new()
                } else {
                    // SAFETY: `ifa_name` is a NUL-terminated C string.
                    unsafe { CStr::from_ptr(item.ifa_name) }
                        .to_string_lossy()
                        .into_owned()
                };
                entries.push(LanInterfaceInfo { name, address });
            }
        }
        cursor = item.ifa_next;
    }

    // SAFETY: `head` is the list allocated by `getifaddrs`.
    unsafe { libc::freeifaddrs(head) };
    entries
}

#[cfg(windows)]
fn platform_addresses() -> Vec<LanInterfaceInfo> {
    use std::ptr;

    use windows_sys::Win32::Foundation::{ERROR_BUFFER_OVERFLOW, NO_ERROR};
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GAA_FLAG_SKIP_ANYCAST, GAA_FLAG_SKIP_DNS_SERVER, GAA_FLAG_SKIP_MULTICAST,
        GetAdaptersAddresses, IP_ADAPTER_ADDRESSES_LH,
    };
    use windows_sys::Win32::NetworkManagement::Ndis::IfOperStatusUp;
    use windows_sys::Win32::Networking::WinSock::{AF_INET, AF_UNSPEC, SOCKADDR_IN};

    // SAFETY: the buffer is sized by the API contract; each call either grows
    // it on ERROR_BUFFER_OVERFLOW or fills it with a valid linked list.
    unsafe {
        let mut size: u32 = 16 * 1024;
        let mut buffer: Vec<u8> = Vec::new();
        loop {
            buffer.resize(size as usize, 0);
            let result = GetAdaptersAddresses(
                AF_UNSPEC as u32,
                GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER,
                ptr::null(),
                buffer.as_mut_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>(),
                &mut size,
            );
            if result == ERROR_BUFFER_OVERFLOW {
                continue;
            }
            if result != NO_ERROR {
                return Vec::new();
            }
            break;
        }

        let mut entries = Vec::new();
        let mut adapter = buffer.as_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>();
        while !adapter.is_null() {
            let item = &*adapter;
            if item.OperStatus == IfOperStatusUp {
                let name = wide_to_string(item.FriendlyName);
                let mut unicast = item.FirstUnicastAddress;
                while !unicast.is_null() {
                    let entry = &*unicast;
                    let sockaddr = entry.Address.lpSockaddr;
                    if !sockaddr.is_null() && (*sockaddr).sa_family == AF_INET {
                        let ipv4 = &*(sockaddr.cast::<SOCKADDR_IN>());
                        // `S_addr` is stored in network byte order.
                        let address = Ipv4Addr::from(ipv4.sin_addr.S_un.S_addr.to_ne_bytes());
                        entries.push(LanInterfaceInfo {
                            name: name.clone(),
                            address,
                        });
                    }
                    unicast = entry.Next;
                }
            }
            adapter = item.Next;
        }
        entries
    }
}

#[cfg(windows)]
fn wide_to_string(pointer: *const u16) -> String {
    if pointer.is_null() {
        return String::new();
    }
    let mut length = 0usize;
    // SAFETY: `FriendlyName` is a NUL-terminated UTF-16 buffer owned by the
    // adapter list; the loop stops at the terminator.
    unsafe {
        while *pointer.add(length) != 0 {
            length += 1;
        }
        String::from_utf16_lossy(std::slice::from_raw_parts(pointer, length))
    }
}

#[cfg(not(any(unix, windows)))]
fn platform_addresses() -> Vec<LanInterfaceInfo> {
    Vec::new()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hotspot_and_private_subnets_sort_before_public_addresses() {
        assert_eq!(lan_rank(Ipv4Addr::new(192, 168, 43, 1)), 0);
        assert_eq!(lan_rank(Ipv4Addr::new(192, 168, 137, 1)), 0);
        assert_eq!(lan_rank(Ipv4Addr::new(192, 168, 1, 20)), 1);
        assert_eq!(lan_rank(Ipv4Addr::new(10, 0, 0, 5)), 2);
        assert_eq!(lan_rank(Ipv4Addr::new(172, 20, 0, 5)), 3);
        assert_eq!(lan_rank(Ipv4Addr::new(203, 0, 113, 5)), 4);
    }

    #[test]
    fn loopback_and_link_local_addresses_are_not_offered() {
        assert!(!is_usable_lan_ipv4(Ipv4Addr::LOCALHOST));
        assert!(!is_usable_lan_ipv4(Ipv4Addr::new(169, 254, 10, 1)));
        assert!(!is_usable_lan_ipv4(Ipv4Addr::UNSPECIFIED));
        assert!(!is_usable_lan_ipv4(Ipv4Addr::new(224, 0, 0, 1)));
        assert!(is_usable_lan_ipv4(Ipv4Addr::new(192, 168, 43, 1)));
        assert!(is_usable_lan_ipv4(Ipv4Addr::new(10, 0, 0, 2)));
    }

    #[test]
    fn virtual_and_vpn_interfaces_are_not_offered() {
        assert!(is_ignored_interface_name("tun0"));
        assert!(is_ignored_interface_name("netrust0"));
        assert!(is_ignored_interface_name("rmnet_data0"));
        assert!(is_ignored_interface_name("vEthernet (WSL)"));
        assert!(is_ignored_interface_name("docker0"));
        assert!(is_ignored_interface_name("WireGuard"));
        assert!(!is_ignored_interface_name("wlan0"));
        assert!(!is_ignored_interface_name("ap0"));
        assert!(!is_ignored_interface_name("eth0"));
        assert!(!is_ignored_interface_name("Wi-Fi"));
        assert!(!is_ignored_interface_name("Local Area Connection* 10"));
    }

    #[test]
    fn detection_never_returns_loopback_or_link_local() {
        for entry in detect_lan_ipv4_addresses() {
            assert!(!entry.address.is_loopback());
            assert!(!entry.address.is_link_local());
        }
    }
}
