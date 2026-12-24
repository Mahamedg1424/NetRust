//! Independent secondary SOCKS5/HTTP proxy listener.
//!
//! The listener is deliberately separate from the primary route: it owns its
//! own connector, port, and stop watch, so it can run while the primary is in
//! Proxy mode, TUN mode, or disconnected. SOCKS5 domain targets and HTTP
//! CONNECT hostnames are passed to the selected outbound unchanged, so DNS is
//! resolved by the secondary exit rather than the local host.
//!
//! When desktop TUN is active the server address is pinned to its physical
//! IPv4, a `/32` host route is installed through the physical gateway, and the
//! connector binds the physical source. This prevents the secondary transport
//! from entering `netrust0` and chaining through the primary tunnel. If TUN
//! starts while the secondary is already running, the engine adds the
//! registered secondary address to the TUN bypass list.

use std::net::Ipv4Addr;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::Duration;

use tokio::sync::{mpsc, watch};

use crate::core::xray_engine::{self, EngineEvent, EventSender, TrafficCounters};
use crate::core::{proxy_server, tun_mode};
use crate::models::{MIN_LOCAL_PORT, Profile};
use crate::storage;

const SECONDARY_START_TIMEOUT: Duration = Duration::from_secs(5);
const SECONDARY_RESOLVE_TIMEOUT: Duration = Duration::from_secs(5);

static ACTIVE_SERVER: AtomicU32 = AtomicU32::new(0);
static STATE: OnceLock<Mutex<SecondaryState>> = OnceLock::new();

/// Public status of the independent secondary listener.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SecondaryProxyStatus {
    pub active: bool,
    pub port: u16,
    pub profile_id: Option<String>,
    pub profile_name: String,
    pub error: Option<String>,
}

impl Default for SecondaryProxyStatus {
    fn default() -> Self {
        Self {
            active: false,
            port: crate::models::DEFAULT_SECONDARY_PROXY_PORT,
            profile_id: None,
            profile_name: String::new(),
            error: None,
        }
    }
}

struct SecondaryInstance {
    shutdown: watch::Sender<bool>,
    thread: std::thread::JoinHandle<()>,
    port: u16,
    profile_id: String,
    profile_name: String,
    server_ip: Option<Ipv4Addr>,
    bypass: Option<tun_mode::SecondaryBypass>,
}

#[derive(Default)]
struct SecondaryState {
    instance: Option<SecondaryInstance>,
    error: Option<String>,
}

fn state() -> &'static Mutex<SecondaryState> {
    STATE.get_or_init(|| Mutex::new(SecondaryState::default()))
}

/// Start or hot-switch the secondary listener.
///
/// `profile_id` accepts either a persisted profile id or full profile JSON,
/// which lets the Android host use its own profile store. Starting while the
/// listener is active stops the previous listener first.
pub fn start_secondary_proxy(profile_id: &str, port: u16) -> Result<(), String> {
    if !(MIN_LOCAL_PORT..=u16::MAX).contains(&port) {
        return Err(format!(
            "secondary proxy port must be between {MIN_LOCAL_PORT} and 65535"
        ));
    }
    let profile = resolve_profile(profile_id)?;
    let profile_name = profile.display_name();
    let profile_id = profile.id.to_string();

    // A hot switch must not leave the old listener or its route behind.
    stop_secondary_proxy();

    let tun_active = tun_mode::is_active();
    let resolve_runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|error| format!("could not start the secondary proxy resolver: {error}"))?;
    let resolved = resolve_runtime.block_on(async {
        tokio::time::timeout(
            SECONDARY_RESOLVE_TIMEOUT,
            tun_mode::resolve_server_ipv4(&profile),
        )
        .await
        .ok()
        .and_then(Result::ok)
    });
    drop(resolve_runtime);

    let server_ip = resolved;
    let mut bypass: Option<tun_mode::SecondaryBypass> = None;
    let mut bind_ip: Option<Ipv4Addr> = None;
    if let Some(server_ip) = server_ip {
        #[cfg(any(target_os = "linux", target_os = "windows"))]
        if tun_active {
            match tun_mode::install_secondary_bypass(server_ip) {
                Ok(route) => {
                    let local = route.local_ip();
                    if !local.is_unspecified() {
                        bind_ip = Some(local);
                    }
                    bypass = Some(route);
                }
                Err(error) => return Err(format!("secondary proxy bypass route: {error}")),
            }
        } else {
            // Bind the physical source even before TUN is active. The same
            // connector then stays pinned if TUN starts while the secondary
            // listener is already running.
            if let Ok(local) = tun_mode::physical_local_ipv4(server_ip) {
                bind_ip = Some(local);
            }
        }
        #[cfg(not(any(target_os = "linux", target_os = "windows")))]
        {
            let _ = server_ip;
        }
    } else if tun_active {
        return Err(String::from(
            "secondary proxy needs an IPv4 server address while TUN mode is active",
        ));
    }

    let pinned = match server_ip {
        Some(server_ip) => tun_mode::pin_server_ip(&profile, server_ip),
        None => profile.clone(),
    };
    let connector = match xray_engine::build_secondary_connector(&pinned, bind_ip) {
        Ok(connector) => connector,
        Err(error) => {
            if let Some(mut route) = bypass {
                route.remove();
            }
            return Err(error);
        }
    };

    let listener = match std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, port)) {
        Ok(listener) => listener,
        Err(error) => {
            if let Some(mut route) = bypass {
                route.remove();
            }
            return Err(format!("could not bind 127.0.0.1:{port}: {error}"));
        }
    };
    if let Err(error) = listener.set_nonblocking(true) {
        if let Some(mut route) = bypass {
            route.remove();
        }
        return Err(format!("could not configure 127.0.0.1:{port}: {error}"));
    }

    let (ready_tx, ready_rx) = std::sync::mpsc::channel();
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let traffic = std::sync::Arc::new(TrafficCounters::default());
    let thread = std::thread::Builder::new()
        .name(String::from("netrust-secondary-proxy"))
        .spawn(move || {
            let runtime = match tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            {
                Ok(runtime) => runtime,
                Err(error) => {
                    let _ = ready_tx.send(Err(format!(
                        "could not start the secondary proxy runtime: {error}"
                    )));
                    return;
                }
            };
            runtime.block_on(async move {
                let listener = match tokio::net::TcpListener::from_std(listener) {
                    Ok(listener) => listener,
                    Err(error) => {
                        let _ = ready_tx
                            .send(Err(format!("could not register 127.0.0.1:{port}: {error}")));
                        return;
                    }
                };
                let (events, _events_rx) = mpsc::channel::<EngineEvent>(8);
                let events = EventSender::new(events);
                let _ = ready_tx.send(Ok(()));
                proxy_server::serve(
                    listener,
                    connector,
                    events,
                    shutdown_rx,
                    traffic,
                    proxy_server::RelayPolicy::default(),
                )
                .await;
            });
        });
    let thread = match thread {
        Ok(thread) => thread,
        Err(error) => {
            if let Some(mut route) = bypass {
                route.remove();
            }
            return Err(format!(
                "could not start the secondary proxy thread: {error}"
            ));
        }
    };
    match ready_rx.recv_timeout(SECONDARY_START_TIMEOUT) {
        Ok(Ok(())) => {}
        Ok(Err(error)) => {
            let _ = thread.join();
            if let Some(mut route) = bypass {
                route.remove();
            }
            return Err(error);
        }
        Err(_) => {
            let _ = shutdown_tx.send(true);
            let _ = thread.join();
            if let Some(mut route) = bypass {
                route.remove();
            }
            return Err(String::from(
                "the secondary proxy listener did not become ready in time",
            ));
        }
    }

    if let Some(server_ip) = server_ip {
        ACTIVE_SERVER.store(u32::from(server_ip), Ordering::Relaxed);
    }
    let mut guard = state().lock().unwrap_or_else(|error| error.into_inner());
    guard.error = None;
    guard.instance = Some(SecondaryInstance {
        shutdown: shutdown_tx,
        thread,
        port,
        profile_id,
        profile_name,
        server_ip,
        bypass,
    });
    Ok(())
}

/// Stop the secondary listener and remove its host route. Idempotent.
pub fn stop_secondary_proxy() {
    let instance = {
        let mut guard = state().lock().unwrap_or_else(|error| error.into_inner());
        guard.error = None;
        guard.instance.take()
    };
    stop_instance(instance);
}

fn stop_instance(instance: Option<SecondaryInstance>) {
    let Some(mut instance) = instance else {
        ACTIVE_SERVER.store(0, Ordering::Relaxed);
        return;
    };
    let _ = instance.shutdown.send(true);
    let _ = instance.thread.join();
    if let Some(mut route) = instance.bypass.take() {
        route.remove();
    }
    if let Some(server_ip) = instance.server_ip {
        let current = ACTIVE_SERVER.load(Ordering::Relaxed);
        if current == u32::from(server_ip) {
            ACTIVE_SERVER.store(0, Ordering::Relaxed);
        }
    }
}

/// Current status for the desktop/Android badges and Home indicator.
pub fn get_secondary_proxy_status() -> SecondaryProxyStatus {
    let mut guard = state().lock().unwrap_or_else(|error| error.into_inner());
    if guard
        .instance
        .as_ref()
        .is_some_and(|instance| instance.thread.is_finished())
    {
        let instance = guard.instance.take();
        drop(guard);
        stop_instance(instance);
        guard = state().lock().unwrap_or_else(|error| error.into_inner());
        guard.error = Some(String::from("the secondary proxy listener stopped"));
    }
    match guard.instance.as_ref() {
        Some(instance) => SecondaryProxyStatus {
            active: true,
            port: instance.port,
            profile_id: Some(instance.profile_id.clone()),
            profile_name: instance.profile_name.clone(),
            error: guard.error.clone(),
        },
        None => SecondaryProxyStatus {
            active: false,
            port: crate::models::DEFAULT_SECONDARY_PROXY_PORT,
            profile_id: None,
            profile_name: String::new(),
            error: guard.error.clone(),
        },
    }
}

/// Secondary server addresses a new TUN session must bypass.
pub(crate) fn active_server_ips() -> Vec<Ipv4Addr> {
    match ACTIVE_SERVER.load(Ordering::Relaxed) {
        0 => Vec::new(),
        address => vec![Ipv4Addr::from(address)],
    }
}

fn resolve_profile(input: &str) -> Result<Profile, String> {
    let input = input.trim();
    if input.is_empty() {
        return Err(String::from("select a profile for the secondary proxy"));
    }
    if input.starts_with('{') {
        return serde_json::from_str(input)
            .map_err(|error| format!("invalid secondary profile JSON: {error}"));
    }
    let profiles = storage::load_profiles()
        .map_err(|error| format!("could not load the secondary profile: {error}"))?
        .unwrap_or_default();
    profiles
        .into_iter()
        .find(|profile| profile.id.to_string() == input)
        .ok_or_else(|| format!("secondary profile {input} was not found"))
}
