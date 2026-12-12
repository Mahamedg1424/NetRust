//! Secondary tun2proxy bridge for Android's Shizuku-created test network.
//!
//! The main VPN owns the VpnService `tun0` descriptor. A Shizuku hotspot
//! session asks `ITestNetworkManager` for a separate `testtun0` device and
//! registers it as a test upstream for the tethering stack. This module attaches
//! tun2proxy to that second descriptor without touching the primary session or
//! any route table.
//!
//! The host detaches the `ParcelFileDescriptor` immediately before calling
//! `start`; ownership of the raw descriptor transfers here. Every error path
//! before the `tun` device claims the descriptor closes it, and stopping the
//! returned runtime aborts the bridge so the kernel device is released without
//! leaking an fd.

use std::net::IpAddr;

#[cfg(unix)]
use std::os::fd::IntoRawFd;
#[cfg(unix)]
use std::sync::Arc;
#[cfg(unix)]
use std::time::Duration;

#[cfg(unix)]
use tokio::runtime::Runtime;
#[cfg(unix)]
use tokio::task::JoinHandle;
#[cfg(unix)]
use tun2proxy::{ArgDns, Args, CancellationToken, LevelFilter, ProxyParameters};

use crate::core::tun_mode::LogSink;
#[cfg(unix)]
use crate::core::tun_mode::ReadyDevice;
#[cfg(unix)]
use crate::models::{LogLevel, MIN_LOCAL_PORT};

/// Name Android gives the test TUN created through `ITestNetworkManager`.
pub const HOTSPOT_TUN_NAME: &str = "testtun0";
/// MTU used by the test network and its userspace bridge.
pub const HOTSPOT_MTU: u16 = 1500;

/// A running secondary tun2proxy task and the runtime that owns it.
///
/// The struct is deliberately synchronous at its edges: the FFI layer calls
/// `start` and `stop` from a blocking coroutine, and both operations bound the
/// amount of time they can spend waiting for the bridge.
#[cfg(unix)]
pub struct HotspotTunRuntime {
    runtime: Runtime,
    cancel: CancellationToken,
    task: Option<JoinHandle<Result<(), String>>>,
    logs: LogSink,
}

#[cfg(unix)]
impl HotspotTunRuntime {
    /// Abort the bridge and release the test-network descriptor.
    pub fn stop(mut self) {
        self.cancel.cancel();
        if let Some(task) = self.task.take() {
            task.abort();
            let _ = self
                .runtime
                .block_on(tokio::time::timeout(Duration::from_millis(500), task));
        }
        (self.logs)(
            LogLevel::Info,
            String::from("Shizuku hotspot TUN bridge stopped."),
        );
        // Dropping the runtime after the abort drops any task that missed the
        // 500 ms window, which closes its `AsyncDevice` and the raw fd.
    }

    /// True while the bridge task is still alive.
    pub fn is_running(&self) -> bool {
        self.task.as_ref().is_some_and(|task| !task.is_finished())
    }
}

#[cfg(unix)]
impl Drop for HotspotTunRuntime {
    fn drop(&mut self) {
        self.cancel.cancel();
        if let Some(task) = self.task.take() {
            task.abort();
        }
    }
}

/// Start an independent tun2proxy bridge on an externally created test TUN.
///
/// `tun_fd` is the detached descriptor from Shizuku's
/// `TestNetworkInterface.getFileDescriptor()`. `local_socks_port` is NetRust's
/// live mixed listener; `primary_dns` is the resolver tun2proxy sends
/// intercepted port-53 traffic to over TCP. `secondary_dns` is validated and
/// logged by the FFI layer; tun2proxy has a single DNS destination.
#[cfg(unix)]
pub fn start(
    tun_fd: std::os::fd::OwnedFd,
    local_socks_port: u16,
    primary_dns: IpAddr,
    secondary_dns: IpAddr,
    logs: LogSink,
) -> Result<HotspotTunRuntime, String> {
    if !(MIN_LOCAL_PORT..=u16::MAX).contains(&local_socks_port) {
        return Err(format!(
            "hotspot proxy port must be between {MIN_LOCAL_PORT} and 65535, got {local_socks_port}"
        ));
    }

    let proxy_url = format!("socks5://127.0.0.1:{local_socks_port}");
    let proxy = ProxyParameters::try_from(proxy_url.as_str())
        .map_err(|error| format!("invalid hotspot SOCKS5 endpoint {proxy_url}: {error}"))?;
    let mut args = Args {
        udp_timeout: 120,
        ..Args::default()
    };
    args.proxy(proxy)
        .tun(String::from(HOTSPOT_TUN_NAME))
        .setup(false)
        .dns(ArgDns::OverTcp)
        .dns_addr(primary_dns)
        .ipv6_enabled(false)
        .verbosity(LevelFilter::Warn);

    // Hand the descriptor to the `tun` crate before its fallible call. Its
    // raw-fd path wraps the value in `Fd::new(fd, true)` first and closes it
    // on every later failure, so releasing our owner here cannot leak it and
    // cannot produce a second close either.
    let raw_fd = tun_fd.into_raw_fd();
    let mut configuration = tun::Configuration::default();
    configuration
        .raw_fd(raw_fd)
        .close_fd_on_drop(true)
        .mtu(HOTSPOT_MTU)
        .layer(tun::Layer::L3);
    let device = tun::create_as_async(&configuration)
        .map_err(|error| format!("cannot attach to the Shizuku test TUN descriptor: {error}"))?;

    logs(
        LogLevel::Info,
        format!(
            "Shizuku hotspot TUN descriptor is ready ({HOTSPOT_MTU} MTU); bridging TCP/UDP/DNS to {proxy_url} (DNS {primary_dns}, secondary {secondary_dns})."
        ),
    );

    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .thread_name("netrust-hotspot")
        .max_blocking_threads(16)
        .thread_stack_size(1024 * 1024)
        .enable_all()
        .build()
        .map_err(|error| format!("failed to create the hotspot runtime: {error}"))?;
    let cancel = CancellationToken::new();
    let task_cancel = cancel.clone();
    let task_logs = Arc::clone(&logs);
    let (ready_tx, ready_rx) = tokio::sync::oneshot::channel();
    let mut task = runtime.spawn(async move {
        let device = ReadyDevice::new(device, ready_tx);
        let message = match tun2proxy::run(device, HOTSPOT_MTU, args, task_cancel).await {
            Ok(_) => String::from("Shizuku hotspot TUN bridge stopped unexpectedly."),
            Err(error) => format!("Shizuku hotspot TUN bridge stopped with an error: {error}"),
        };
        task_logs(LogLevel::Warn, message.clone());
        Err(message)
    });

    // The first device poll is the readiness edge. A bad descriptor or proxy
    // URL still fails immediately because the task exits before that poll.
    let startup = runtime.block_on(async {
        tokio::select! {
            biased;
            outcome = &mut task => Err(match outcome {
                Ok(Err(message)) => message,
                Ok(Ok(())) => String::from("Shizuku hotspot TUN bridge exited during startup."),
                Err(error) => format!("Shizuku hotspot TUN bridge task failed during startup: {error}"),
            }),
            signal = ready_rx => match signal {
                Ok(()) => Ok(()),
                Err(_) => Err(String::from(
                    "the Shizuku hotspot bridge dropped its device before reading it",
                )),
            },
            _ = tokio::time::sleep(Duration::from_secs(3)) => Err(String::from(
                "the Shizuku hotspot bridge did not begin reading the TUN device within 3 seconds",
            )),
        }
    });
    if let Err(message) = startup {
        task.abort();
        logs(LogLevel::Error, message.clone());
        return Err(message);
    }

    Ok(HotspotTunRuntime {
        runtime,
        cancel,
        task: Some(task),
        logs,
    })
}

#[cfg(not(unix))]
pub struct HotspotTunRuntime;

#[cfg(not(unix))]
impl HotspotTunRuntime {
    pub fn stop(self) {}

    pub fn is_running(&self) -> bool {
        false
    }
}

#[cfg(not(unix))]
pub fn start(
    _tun_fd: i32,
    _local_socks_port: u16,
    _primary_dns: IpAddr,
    _secondary_dns: IpAddr,
    _logs: LogSink,
) -> Result<HotspotTunRuntime, String> {
    Err(String::from(
        "the Shizuku hotspot TUN bridge requires an Android or Unix host",
    ))
}
