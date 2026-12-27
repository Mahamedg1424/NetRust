//! NetRust engine.
//!
//! This crate owns every non-UI concern: profile models and persistence, URI
//! parsers, the mixed SOCKS5/HTTP ingress used on loopback or LAN, outbound protocols (VLESS, VMess,
//! Trojan, Shadowsocks, SOCKS5, HTTP, SSH), the routing policy
//! engine, TUN forwarding, and the platform hooks needed by a mobile host.
//!
//! It deliberately has no GUI or desktop-shell dependency: `netrust-desktop`
//! adds eframe/egui, the system tray, and the embedded icon on top of this
//! library, while an Android host can embed it directly and supply a
//! [`SocketProtector`] plus an externally created TUN descriptor.

pub mod core;
pub mod free_nodes;
mod http;
pub mod models;
pub mod parser;
pub mod storage;
pub mod updater;

pub use core::bulk_tester;
pub use core::lan::{
    detect_lan_addresses, detect_lan_ipv4_addresses, primary_lan_address, primary_lan_ipv4_address,
};
pub use core::socket_protect::{
    NoopSocketProtector, SocketProtector, install_socket_protector, socket_protector,
};
pub use core::tun_mode::TunRuntime;
