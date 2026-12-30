//! Secondary Direct L3 Bridge for Android's Shizuku-created test network.
//!
//! The primary VPN owns the VpnService `tun0` descriptor and the active
//! `DirectBridgeContext`. A Shizuku hotspot session asks `ITestNetworkManager`
//! for a separate `testtun0` device and registers it as a test upstream for
//! the tethering stack. This module attaches the Direct In-Core L3 Bridge to
//! that second descriptor without touching the primary session or any route
//! table, and without a loopback SOCKS5 hop.

use std::net::IpAddr;

#[cfg(unix)]
use std::os::fd::IntoRawFd;
#[cfg(unix)]
use std::sync::Arc;
#[cfg(unix)]
use std::time::Duration;

#[cfg(unix)]
use tokio::task::JoinHandle;

#[cfg(unix)]
use crate::core::direct_bridge;
use crate::core::tun_mode::LogSink;
#[cfg(unix)]
use crate::core::tun_mode::{CancellationToken, ReadyDevice};
#[cfg(unix)]
use crate::models::LogLevel;

/// Name Android gives the test TUN created through `ITestNetworkManager`.
pub const HOTSPOT_TUN_NAME: &str = "testtun0";
/// MTU used by the test network and its userspace bridge.
pub const HOTSPOT_MTU: u16 = 1500;

/// A running secondary bridge task on the shared core runtime.
#[cfg(unix)]
pub struct HotspotTunRuntime {
    cancel: CancellationToken,
    task: Option<JoinHandle<Result<(), String>>>,
    logs: LogSink,
}

#[cfg(unix)]
impl HotspotTunRuntime {
    /// Cancel the bridge and release the test-network descriptor.
    pub fn stop(mut self) {
        self.cancel.cancel();
        if let Some(task) = self.task.take() {
            task.abort();
            let _ = crate::core::runtime::block_on(tokio::time::timeout(
                Duration::from_millis(500),
                task,
            ));
        }
        (self.logs)(
            LogLevel::Info,
            String::from("Shizuku hotspot Direct L3 Bridge stopped."),
        );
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

/// Start an independent Direct L3 Bridge on an externally created test TUN.
///
/// `tun_fd` is the detached descriptor from Shizuku's
/// `TestNetworkInterface.getFileDescriptor()`. `local_socks_port` remains in
/// the signature for compatibility but is no longer used for forwarding;
/// traffic goes directly through the active engine connector. `primary_dns`
/// and `secondary_dns` override the active session's resolvers for this TUN.
#[cfg(unix)]
pub fn start(
    tun_fd: std::os::fd::OwnedFd,
    local_socks_port: u16,
    primary_dns: IpAddr,
    secondary_dns: IpAddr,
    logs: LogSink,
) -> Result<HotspotTunRuntime, String> {
    let _ = local_socks_port;
    let active = direct_bridge::active_context().ok_or_else(|| {
        String::from("the primary Direct L3 Bridge is not ready yet")
    })?;
    let context = Arc::new(active.with_dns(primary_dns, secondary_dns));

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
            "Shizuku hotspot TUN descriptor is ready ({HOTSPOT_MTU} MTU); bridging directly into netrust-core (DNS {primary_dns}, secondary {secondary_dns})."
        ),
    );

    let cancel = CancellationToken::new();
    let task_cancel = cancel.subscribe();
    let task_logs = Arc::clone(&logs);
    let failure_logs = Arc::clone(&logs);
    let (ready_tx, ready_rx) = tokio::sync::oneshot::channel();
    let mut task = crate::core::runtime::spawn(async move {
        let device = ReadyDevice::new(device, ready_tx);
        let result = direct_bridge::run(
            device,
            HOTSPOT_MTU,
            context,
            task_logs,
            task_cancel,
        )
        .await;
        let message = match result {
            Ok(()) => String::from("Shizuku hotspot Direct L3 Bridge stopped unexpectedly."),
            Err(error) => format!("Shizuku hotspot Direct L3 Bridge stopped with an error: {error}"),
        };
        (failure_logs)(LogLevel::Warn, message.clone());
        Err(message)
    });

    let startup = crate::core::runtime::block_on(async {
        tokio::select! {
            biased;
            outcome = &mut task => Err(match outcome {
                Ok(Err(message)) => message,
                Ok(Ok(())) => String::from("Shizuku hotspot Direct L3 Bridge exited during startup."),
                Err(error) => format!("Shizuku hotspot Direct L3 Bridge task failed during startup: {error}"),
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
