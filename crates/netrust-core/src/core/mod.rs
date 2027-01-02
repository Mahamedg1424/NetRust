//! Background engine and network subsystems.
//!
//! Everything in this module runs off the egui thread. Async work belongs to
//! the dedicated Tokio runtime; blocking work must use a bounded
//! `spawn_blocking` boundary.

pub mod bulk_tester;
pub mod config_fingerprint;
pub mod direct_bridge;
pub mod dns;
pub mod dns_cache;
pub mod host_checker;
pub mod host_resolver;
pub mod hotspot;
pub mod instance;
pub mod lan;
pub mod lifecycle;
pub mod lifetime_traffic;
pub mod memory;
pub mod outbound_iface;
pub mod power;
pub mod process_lookup;
pub mod profile_file;
pub mod proxy_server;
pub mod qr;
pub mod runtime;
pub mod secondary_proxy;
pub mod socket_config;
pub mod socket_protect;
pub mod ssh_tunnel;
pub mod system_proxy;
pub mod tls_fragment;
pub mod tun_dns;
pub mod tun_mode;
pub mod tun_sniff;
pub mod xray_engine;

#[cfg(test)]
mod transport_regression_tests;
