//! Portable socket address types for the picoquic FFI.
//!
//! picoquic speaks the C `sockaddr` ABI. Unix gets those definitions from
//! `libc`; on Windows the same layouts come from WinSock, which names the
//! structures differently and nests the address unions. Callers only need an
//! opaque `sockaddr_storage` plus a `sockaddr` pointer for the FFI, so this
//! module provides both under the C-like names used across the crates.
#![allow(non_camel_case_types)]

#[cfg(not(windows))]
pub use libc::{sockaddr, sockaddr_storage, AF_INET, AF_INET6};

#[cfg(windows)]
pub type sockaddr = windows_sys::Win32::Networking::WinSock::SOCKADDR;
#[cfg(windows)]
pub type sockaddr_storage = windows_sys::Win32::Networking::WinSock::SOCKADDR_STORAGE;
#[cfg(windows)]
pub use windows_sys::Win32::Networking::WinSock::{AF_INET, AF_INET6};
