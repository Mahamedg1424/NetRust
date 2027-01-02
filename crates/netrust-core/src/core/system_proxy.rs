//! Automatic desktop proxy configuration for Linux and Windows.
//!
//! Linux snapshots the GNOME proxy schema with `gsettings`, applies the
//! loopback SOCKS/HTTP endpoints, and restores the exact prior values. When
//! `gsettings` or its proxy schema is unavailable, the current process
//! environment is used as a best-effort fallback. Windows snapshots the per-user Internet Settings
//! registry values and refreshes WinINet so browsers notice the change.
//!
//! The guard owns its snapshot. Dropping an active guard attempts a restore, so
//! a normal application exit does not leave the desktop pointing at a stopped
//! local proxy. [`SystemProxyController`] runs the guard on a worker thread so
//! the egui thread never waits for `gsettings` or registry calls, and its exit
//! path shares one 2-second budget so a hung backend cannot stall shutdown.

#[cfg(target_os = "linux")]
use std::env;
#[cfg(target_os = "linux")]
use std::ffi::{OsStr, OsString};
#[cfg(target_os = "linux")]
use std::process::{Command, Stdio};
use std::sync::mpsc::{self, Receiver, Sender};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

#[cfg(target_os = "windows")]
use std::ptr::{null, null_mut};
#[cfg(target_os = "windows")]
use windows_sys::Win32::Foundation::{ERROR_FILE_NOT_FOUND, ERROR_SUCCESS};
#[cfg(target_os = "windows")]
use windows_sys::Win32::Networking::WinInet::{
    INTERNET_OPTION_REFRESH, INTERNET_OPTION_SETTINGS_CHANGED, InternetSetOptionW,
};
#[cfg(target_os = "windows")]
use windows_sys::Win32::System::Registry::{
    HKEY, HKEY_CURRENT_USER, KEY_QUERY_VALUE, KEY_SET_VALUE, REG_DWORD, REG_SAM_FLAGS, REG_SZ,
    REG_VALUE_TYPE, RegCloseKey, RegDeleteValueW, RegOpenKeyExW, RegQueryValueExW, RegSetValueExW,
};

/// How long application exit waits for the desktop-proxy worker.
const SHUTDOWN_DEADLINE: Duration = Duration::from_secs(2);

/// A snapshot-backed guard for the desktop's manual proxy settings.
#[derive(Debug)]
pub struct SystemProxyGuard {
    active: bool,
    #[cfg(target_os = "linux")]
    snapshot: Option<LinuxSnapshot>,
    #[cfg(target_os = "linux")]
    gsettings_program: OsString,
    #[cfg(target_os = "windows")]
    snapshot: Option<WindowsSnapshot>,
}

/// Wall-clock budget shared by a sequence of desktop-proxy calls.
///
/// A normal restore gives every `gsettings` invocation its own timeout. During
/// shutdown the whole restore has to fit in [`SHUTDOWN_DEADLINE`], so each call
/// receives the remaining time and the sequence stops once the budget is spent.
#[derive(Clone, Copy, Debug)]
struct SettingsDeadline(#[allow(dead_code)] Instant);

impl SettingsDeadline {
    fn after(budget: Duration) -> Self {
        Self(Instant::now() + budget)
    }

    /// Remaining time, or `None` once the budget is spent. The Linux
    /// `gsettings` sequence spends the budget one call at a time; the Windows
    /// registry restore is bounded by the OS, so it only checks the budget
    /// before it starts.
    #[cfg(any(target_os = "linux", target_os = "windows"))]
    fn remaining(&self) -> Option<Duration> {
        let now = Instant::now();
        (now < self.0).then(|| self.0 - now)
    }
}

impl Default for SystemProxyGuard {
    fn default() -> Self {
        Self::new()
    }
}

impl SystemProxyGuard {
    pub fn new() -> Self {
        Self {
            active: false,
            #[cfg(target_os = "linux")]
            snapshot: None,
            #[cfg(target_os = "linux")]
            gsettings_program: OsString::from("gsettings"),
            #[cfg(target_os = "windows")]
            snapshot: None,
        }
    }

    /// Human-readable backend used by the active snapshot.
    pub fn backend_label(&self) -> Option<&'static str> {
        if !self.active {
            return None;
        }
        #[cfg(target_os = "linux")]
        {
            self.snapshot.as_ref().map(|snapshot| match snapshot {
                LinuxSnapshot::Gsettings(_) => "GNOME gsettings",
                LinuxSnapshot::Environment(_) => "process environment",
            })
        }
        #[cfg(target_os = "windows")]
        {
            Some("Windows Internet Settings")
        }
        #[cfg(not(any(target_os = "linux", target_os = "windows")))]
        {
            None
        }
    }

    /// Snapshot the current desktop settings and point them at the local
    /// listeners. Calling this while already active is a no-op.
    pub fn enable(&mut self, socks_port: u16, http_port: u16) -> Result<(), String> {
        if self.active {
            return Ok(());
        }

        #[cfg(not(target_os = "linux"))]
        let _ = socks_port;
        #[cfg(not(any(target_os = "linux", target_os = "windows")))]
        let _ = http_port;

        #[cfg(target_os = "linux")]
        {
            let snapshot = capture_linux(&self.gsettings_program)?;
            self.snapshot = Some(snapshot);
            self.active = true;
            let applied = match self.snapshot.as_ref() {
                Some(snapshot) => {
                    apply_linux(snapshot, &self.gsettings_program, socks_port, http_port)
                }
                None => Err(String::from("system proxy snapshot disappeared")),
            };
            if let Err(error) = applied {
                let rollback = self.restore();
                return Err(match rollback {
                    Ok(()) => error,
                    Err(rollback_error) => {
                        format!("{error}; rollback also failed: {rollback_error}")
                    }
                });
            }
            Ok(())
        }

        #[cfg(target_os = "windows")]
        {
            let snapshot = capture_windows()?;
            self.snapshot = Some(snapshot);
            self.active = true;
            let applied = match self.snapshot.as_ref() {
                Some(snapshot) => apply_windows(snapshot, http_port),
                None => Err(String::from("system proxy snapshot disappeared")),
            };
            if let Err(error) = applied {
                let rollback = self.restore();
                return Err(match rollback {
                    Ok(()) => error,
                    Err(rollback_error) => {
                        format!("{error}; rollback also failed: {rollback_error}")
                    }
                });
            }
            Ok(())
        }

        #[cfg(not(any(target_os = "linux", target_os = "windows")))]
        {
            Err(String::from(
                "automatic system proxy is not supported on this platform",
            ))
        }
    }

    /// Restore the snapshot captured by [`Self::enable`]. A failed restore
    /// keeps the snapshot so [`Drop`] or a later application STOP can retry.
    pub fn restore(&mut self) -> Result<(), String> {
        self.restore_bounded(None)
    }

    /// Restore on a shared budget so the whole sequence fits in
    /// [`SHUTDOWN_DEADLINE`] instead of 5 s per `gsettings` call.
    fn restore_with_deadline(&mut self, deadline: SettingsDeadline) -> Result<(), String> {
        self.restore_bounded(Some(deadline))
    }

    fn restore_bounded(&mut self, deadline: Option<SettingsDeadline>) -> Result<(), String> {
        if !self.active {
            return Ok(());
        }
        #[cfg(not(any(target_os = "linux", target_os = "windows")))]
        let _ = deadline;

        #[cfg(target_os = "linux")]
        {
            let Some(snapshot) = self.snapshot.take() else {
                self.active = false;
                return Ok(());
            };
            match restore_linux(&snapshot, &self.gsettings_program, deadline) {
                Ok(()) => {
                    self.active = false;
                    Ok(())
                }
                Err(error) => {
                    self.snapshot = Some(snapshot);
                    Err(error)
                }
            }
        }

        #[cfg(target_os = "windows")]
        {
            if let Some(deadline) = deadline
                && deadline.remaining().is_none()
            {
                return Err(String::from(
                    "shutdown deadline expired before the registry restore",
                ));
            }
            let Some(snapshot) = self.snapshot.take() else {
                self.active = false;
                return Ok(());
            };
            match restore_windows(&snapshot) {
                Ok(()) => {
                    self.active = false;
                    Ok(())
                }
                Err(error) => {
                    self.snapshot = Some(snapshot);
                    Err(error)
                }
            }
        }

        #[cfg(not(any(target_os = "linux", target_os = "windows")))]
        {
            self.active = false;
            Ok(())
        }
    }
}

impl Drop for SystemProxyGuard {
    fn drop(&mut self) {
        // Keep the retry-on-drop contract but bound it, so a hung desktop
        // backend cannot stall the worker thread or application exit.
        let _ = self.restore_bounded(Some(SettingsDeadline::after(SHUTDOWN_DEADLINE)));
    }
}

/// The operation a queued request performs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SystemProxyAction {
    Enable,
    Restore,
}

/// Completion notification from the system-proxy worker.
#[derive(Debug)]
pub enum SystemProxyEvent {
    Enabled {
        id: u64,
        backend: &'static str,
    },
    Restored {
        id: u64,
    },
    Failed {
        id: u64,
        action: SystemProxyAction,
        message: String,
    },
}

enum SystemProxyRequest {
    Enable {
        id: u64,
        socks_port: u16,
        http_port: u16,
    },
    Restore {
        id: u64,
    },
    Shutdown,
}

/// Serializes blocking desktop-proxy work on a dedicated thread so the egui
/// thread never waits for `gsettings` or registry APIs.
///
/// `Drop` sends a shutdown request and joins the worker; the worker restores
/// the guard before exiting, so the desktop is not left pointing at a stopped
/// listener on a normal application shutdown.
pub struct SystemProxyController {
    requests: Sender<SystemProxyRequest>,
    events: Receiver<SystemProxyEvent>,
    /// Signaled by the worker once it has finished its shutdown restore.
    finished: Receiver<()>,
    thread: Option<JoinHandle<()>>,
    next_id: u64,
}

impl SystemProxyController {
    pub fn new() -> Result<Self, String> {
        let (request_tx, request_rx) = mpsc::channel();
        let (event_tx, event_rx) = mpsc::channel();
        let (finished_tx, finished_rx) = mpsc::channel();
        let thread = thread::Builder::new()
            .name(String::from("netrust-system-proxy"))
            .spawn(move || run_system_proxy_worker(&request_rx, &event_tx, &finished_tx))
            .map_err(|error| format!("could not start the system proxy worker: {error}"))?;
        Ok(Self {
            requests: request_tx,
            events: event_rx,
            finished: finished_rx,
            thread: Some(thread),
            next_id: 0,
        })
    }

    pub fn enable(&mut self, socks_port: u16, http_port: u16) -> Option<u64> {
        let id = self.next_id;
        self.next_id = self.next_id.wrapping_add(1);
        self.requests
            .send(SystemProxyRequest::Enable {
                id,
                socks_port,
                http_port,
            })
            .ok()
            .map(|()| id)
    }

    pub fn restore(&mut self) -> Option<u64> {
        let id = self.next_id;
        self.next_id = self.next_id.wrapping_add(1);
        self.requests
            .send(SystemProxyRequest::Restore { id })
            .ok()
            .map(|()| id)
    }

    pub fn try_event(&self) -> Option<SystemProxyEvent> {
        self.events.try_recv().ok()
    }
}

impl Drop for SystemProxyController {
    fn drop(&mut self) {
        let _ = self.requests.send(SystemProxyRequest::Shutdown);
        // The worker's shutdown restore shares one 2 s budget across its
        // `gsettings` calls, so waiting the same 2 s here bounds the whole
        // exit path. A worker that misses the deadline is detached and dies
        // with the process instead of blocking application exit.
        let finished = self.finished.recv_timeout(SHUTDOWN_DEADLINE).is_ok();
        // A worker that missed the deadline is left detached: dropping the
        // handle does not join, so a stuck desktop backend cannot block exit.
        if let Some(thread) = self.thread.take()
            && finished
        {
            let _ = thread.join();
        }
    }
}

fn run_system_proxy_worker(
    requests: &Receiver<SystemProxyRequest>,
    events: &Sender<SystemProxyEvent>,
    finished: &Sender<()>,
) {
    let mut guard = SystemProxyGuard::new();
    while let Ok(request) = requests.recv() {
        match request {
            SystemProxyRequest::Enable {
                id,
                socks_port,
                http_port,
            } => match guard.enable(socks_port, http_port) {
                Ok(()) => {
                    let backend = guard.backend_label().unwrap_or("desktop proxy");
                    let _ = events.send(SystemProxyEvent::Enabled { id, backend });
                }
                Err(message) => {
                    let _ = events.send(SystemProxyEvent::Failed {
                        id,
                        action: SystemProxyAction::Enable,
                        message,
                    });
                }
            },
            SystemProxyRequest::Restore { id } => match guard.restore() {
                Ok(()) => {
                    let _ = events.send(SystemProxyEvent::Restored { id });
                }
                Err(message) => {
                    let _ = events.send(SystemProxyEvent::Failed {
                        id,
                        action: SystemProxyAction::Restore,
                        message,
                    });
                }
            },
            SystemProxyRequest::Shutdown => {
                let deadline = SettingsDeadline::after(SHUTDOWN_DEADLINE);
                let _ = guard.restore_with_deadline(deadline);
                break;
            }
        }
    }
    // Dropping the guard retries a failed restore on the same bounded budget,
    // so this thread cannot outlive application exit by more than one call.
    drop(guard);
    let _ = finished.send(());
}

#[cfg(target_os = "linux")]
const GSETTINGS_SCHEMA: &str = "org.gnome.system.proxy";
#[cfg(target_os = "linux")]
const GSETTINGS_TIMEOUT: Duration = Duration::from_secs(5);
#[cfg(target_os = "linux")]
const IGNORE_HOSTS: &str =
    "['localhost', '127.0.0.0/8', '10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16']";
#[cfg(target_os = "linux")]
const NO_PROXY_HOSTS: &str = "localhost,127.0.0.0/8,10.0.0.0/8,172.16.0.0/12,192.168.0.0/16";
#[cfg(target_os = "linux")]
const PROXY_ENVIRONMENT: [&str; 8] = [
    "ALL_PROXY",
    "all_proxy",
    "HTTP_PROXY",
    "http_proxy",
    "HTTPS_PROXY",
    "https_proxy",
    "NO_PROXY",
    "no_proxy",
];

#[cfg(target_os = "linux")]
#[derive(Debug)]
enum LinuxSnapshot {
    Gsettings(Vec<(&'static str, String)>),
    Environment(EnvironmentSnapshot),
}

#[cfg(target_os = "linux")]
#[derive(Debug)]
struct EnvironmentSnapshot {
    values: Vec<(&'static str, Option<OsString>)>,
}

#[cfg(target_os = "linux")]
enum GsettingsError {
    Unavailable,
    Failed(String),
}

// `mode` is last so a restore puts the hosts back before leaving manual mode.
#[cfg(target_os = "linux")]
const GSETTINGS_KEYS: [&str; 8] = [
    "socks host",
    "socks port",
    "http host",
    "http port",
    "https host",
    "https port",
    "ignore-hosts",
    "mode",
];

#[cfg(target_os = "linux")]
fn capture_linux(program: &OsStr) -> Result<LinuxSnapshot, String> {
    match capture_gsettings(program) {
        Ok(values) => Ok(LinuxSnapshot::Gsettings(values)),
        Err(GsettingsError::Unavailable | GsettingsError::Failed(_)) => {
            Ok(LinuxSnapshot::Environment(capture_environment()))
        }
    }
}

#[cfg(target_os = "linux")]
fn apply_linux(
    snapshot: &LinuxSnapshot,
    program: &OsStr,
    socks_port: u16,
    http_port: u16,
) -> Result<(), String> {
    match snapshot {
        LinuxSnapshot::Gsettings(_) => {
            // The GNOME manual proxy schema stores host/port pairs rather
            // than a URL scheme. SOCKS5 clients using this setting send the
            // destination hostname (ATYP=0x03) to NetRust, and the HTTP/HTTPS
            // entries use CONNECT with the authority intact, so NetRust's
            // configured/Split DNS resolves the name instead of the OS.
            let socks_port = socks_port.to_string();
            let http_port = http_port.to_string();
            for (key, value) in [
                ("socks host", "'127.0.0.1'"),
                ("socks port", socks_port.as_str()),
                ("http host", "'127.0.0.1'"),
                ("http port", http_port.as_str()),
                ("https host", "'127.0.0.1'"),
                ("https port", http_port.as_str()),
                ("ignore-hosts", IGNORE_HOSTS),
            ] {
                set_gsettings(program, key, value, GSETTINGS_TIMEOUT)?;
            }
            set_gsettings(program, "mode", "'manual'", GSETTINGS_TIMEOUT)
        }
        LinuxSnapshot::Environment(_) => {
            apply_environment(socks_port, http_port);
            Ok(())
        }
    }
}

#[cfg(target_os = "linux")]
fn restore_linux(
    snapshot: &LinuxSnapshot,
    program: &OsStr,
    deadline: Option<SettingsDeadline>,
) -> Result<(), String> {
    match snapshot {
        LinuxSnapshot::Gsettings(values) => restore_gsettings(program, values, deadline),
        LinuxSnapshot::Environment(environment) => {
            restore_environment(environment);
            Ok(())
        }
    }
}

#[cfg(target_os = "linux")]
fn capture_gsettings(program: &OsStr) -> Result<Vec<(&'static str, String)>, GsettingsError> {
    let mut values = Vec::with_capacity(GSETTINGS_KEYS.len());
    for key in GSETTINGS_KEYS {
        let value = run_gsettings(program, &["get", GSETTINGS_SCHEMA, key], GSETTINGS_TIMEOUT)?;
        if value.is_empty() {
            return Err(GsettingsError::Failed(format!(
                "gsettings returned an empty value for {key}"
            )));
        }
        values.push((key, value));
    }
    Ok(values)
}

#[cfg(target_os = "linux")]
fn restore_gsettings(
    program: &OsStr,
    values: &[(&'static str, String)],
    deadline: Option<SettingsDeadline>,
) -> Result<(), String> {
    let mut first_error = None;
    for (key, value) in values {
        let limit = match deadline {
            Some(deadline) => match deadline.remaining() {
                Some(remaining) => remaining.min(GSETTINGS_TIMEOUT),
                None => {
                    first_error.get_or_insert(String::from(
                        "shutdown restore deadline expired before every setting was written",
                    ));
                    break;
                }
            },
            None => GSETTINGS_TIMEOUT,
        };
        if let Err(error) = set_gsettings(program, key, value, limit) {
            first_error.get_or_insert(error);
        }
    }
    first_error.map_or(Ok(()), Err)
}

#[cfg(target_os = "linux")]
fn set_gsettings(program: &OsStr, key: &str, value: &str, limit: Duration) -> Result<(), String> {
    run_gsettings(program, &["set", GSETTINGS_SCHEMA, key, value], limit)
        .map(|_| ())
        .map_err(|error| match error {
            GsettingsError::Unavailable => String::from("gsettings is unavailable"),
            GsettingsError::Failed(error) => error,
        })
}

#[cfg(target_os = "linux")]
fn run_gsettings(
    program: &OsStr,
    args: &[&str],
    limit: Duration,
) -> Result<String, GsettingsError> {
    let mut child = Command::new(program)
        .args(args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|error| {
            if error.kind() == std::io::ErrorKind::NotFound {
                GsettingsError::Unavailable
            } else {
                GsettingsError::Failed(format!("could not run gsettings: {error}"))
            }
        })?;

    let deadline = Instant::now() + limit;
    loop {
        match child.try_wait() {
            Ok(Some(_)) => {
                let output = child.wait_with_output().map_err(|error| {
                    GsettingsError::Failed(format!("could not read gsettings output: {error}"))
                })?;
                if !output.status.success() {
                    let stderr = String::from_utf8_lossy(&output.stderr);
                    return Err(GsettingsError::Failed(format!(
                        "gsettings {} failed: {}",
                        args.join(" "),
                        stderr.trim()
                    )));
                }
                return Ok(String::from_utf8_lossy(&output.stdout)
                    .trim_end()
                    .to_string());
            }
            Ok(None) if Instant::now() >= deadline => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(GsettingsError::Failed(format!(
                    "gsettings {} timed out",
                    args.join(" ")
                )));
            }
            Ok(None) => thread::sleep(Duration::from_millis(10)),
            Err(error) => {
                return Err(GsettingsError::Failed(format!(
                    "could not wait for gsettings: {error}"
                )));
            }
        }
    }
}

#[cfg(target_os = "linux")]
fn capture_environment() -> EnvironmentSnapshot {
    EnvironmentSnapshot {
        values: PROXY_ENVIRONMENT
            .iter()
            .map(|key| (*key, env::var_os(key)))
            .collect(),
    }
}

#[cfg(target_os = "linux")]
fn apply_environment(socks_port: u16, http_port: u16) {
    // `socks5h://` is the explicit remote-DNS form: clients send hostnames to
    // the local SOCKS5 listener instead of resolving them with OS DNS first.
    let socks = socks_environment_url(socks_port);
    let http = http_environment_url(http_port);
    for key in ["ALL_PROXY", "all_proxy"] {
        set_environment(key, &socks);
    }
    for key in ["HTTP_PROXY", "http_proxy", "HTTPS_PROXY", "https_proxy"] {
        set_environment(key, &http);
    }
    for key in ["NO_PROXY", "no_proxy"] {
        set_environment(key, NO_PROXY_HOSTS);
    }
}

#[cfg(target_os = "linux")]
fn socks_environment_url(socks_port: u16) -> String {
    format!("socks5h://127.0.0.1:{socks_port}")
}

#[cfg(target_os = "linux")]
fn http_environment_url(http_port: u16) -> String {
    format!("http://127.0.0.1:{http_port}")
}

#[cfg(target_os = "linux")]
fn restore_environment(snapshot: &EnvironmentSnapshot) {
    for (key, value) in &snapshot.values {
        match value {
            Some(value) => set_environment_os(key, value),
            None => remove_environment(key),
        }
    }
}

#[cfg(target_os = "linux")]
fn set_environment(key: &str, value: &str) {
    set_environment_os(key, OsStr::new(value));
}

#[cfg(target_os = "linux")]
fn set_environment_os(key: &str, value: &OsStr) {
    // SAFETY: this fallback runs only from the single owner of the guard when
    // gsettings is absent. The snapshot and restore are serialized, and the
    // application does not read proxy variables after startup. This is the
    // narrowest way to provide the requested process-level environment
    // fallback without launching a helper process.
    unsafe { env::set_var(key, value) };
}

#[cfg(target_os = "linux")]
fn remove_environment(key: &str) {
    // SAFETY: see `set_environment_os`; the guard serializes this fallback.
    unsafe { env::remove_var(key) };
}

#[cfg(target_os = "windows")]
const INTERNET_SETTINGS_KEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings";
#[cfg(target_os = "windows")]
const PROXY_VALUE_NAMES: [&str; 3] = ["ProxyEnable", "ProxyServer", "ProxyOverride"];
#[cfg(target_os = "windows")]
const PROXY_OVERRIDE: &str = "<local>;10.*;172.16.*;192.168.*";

#[cfg(target_os = "windows")]
#[derive(Debug)]
struct WindowsSnapshot {
    values: Vec<(&'static str, Option<RegistryValue>)>,
}

#[cfg(target_os = "windows")]
#[derive(Debug)]
struct RegistryValue {
    kind: REG_VALUE_TYPE,
    bytes: Vec<u8>,
}

#[cfg(target_os = "windows")]
struct RegistryKey(HKEY);

#[cfg(target_os = "windows")]
impl Drop for RegistryKey {
    fn drop(&mut self) {
        // SAFETY: the handle came from `RegOpenKeyExW` and is closed once.
        unsafe { RegCloseKey(self.0) };
    }
}

#[cfg(target_os = "windows")]
fn capture_windows() -> Result<WindowsSnapshot, String> {
    let key = open_internet_settings()?;
    let mut values = Vec::with_capacity(PROXY_VALUE_NAMES.len());
    for name in PROXY_VALUE_NAMES {
        values.push((name, read_registry_value(key.0, name)?));
    }
    Ok(WindowsSnapshot { values })
}

#[cfg(target_os = "windows")]
fn apply_windows(_snapshot: &WindowsSnapshot, http_port: u16) -> Result<(), String> {
    let key = open_internet_settings()?;
    write_registry_value(key.0, "ProxyEnable", REG_DWORD, &1u32.to_le_bytes())?;
    // WinINet's HTTP proxy uses CONNECT for HTTPS and forwards the request
    // authority unchanged, so hostnames reach NetRust for remote resolution.
    // Raw UDP :53 from apps that ignore this setting still needs TUN mode.
    let server = format!("127.0.0.1:{http_port}");
    write_registry_string(key.0, "ProxyServer", &server)?;
    write_registry_string(key.0, "ProxyOverride", PROXY_OVERRIDE)?;
    notify_settings_changed()
}

#[cfg(target_os = "windows")]
fn restore_windows(snapshot: &WindowsSnapshot) -> Result<(), String> {
    let key = open_internet_settings()?;
    let mut first_error = None;
    for (name, value) in &snapshot.values {
        let result = match value {
            Some(value) => write_registry_value(key.0, name, value.kind, &value.bytes),
            None => delete_registry_value(key.0, name),
        };
        if let Err(error) = result {
            first_error.get_or_insert(error);
        }
    }
    if let Some(error) = first_error {
        return Err(error);
    }
    notify_settings_changed()
}

#[cfg(target_os = "windows")]
fn open_internet_settings() -> Result<RegistryKey, String> {
    let path = wide(INTERNET_SETTINGS_KEY);
    let mut key = null_mut();
    let access: REG_SAM_FLAGS = KEY_QUERY_VALUE | KEY_SET_VALUE;
    // SAFETY: `path` is NUL-terminated and `key` points at writable storage.
    let status = unsafe { RegOpenKeyExW(HKEY_CURRENT_USER, path.as_ptr(), 0, access, &mut key) };
    if status != ERROR_SUCCESS {
        return Err(windows_error("RegOpenKeyExW", status));
    }
    Ok(RegistryKey(key))
}

#[cfg(target_os = "windows")]
fn read_registry_value(key: HKEY, name: &str) -> Result<Option<RegistryValue>, String> {
    let name = wide(name);
    let mut kind: REG_VALUE_TYPE = 0;
    let mut size = 0u32;
    // SAFETY: the name is NUL-terminated and all output pointers are valid.
    let status =
        unsafe { RegQueryValueExW(key, name.as_ptr(), null(), &mut kind, null_mut(), &mut size) };
    if status == ERROR_FILE_NOT_FOUND {
        return Ok(None);
    }
    if status != ERROR_SUCCESS {
        return Err(windows_error("RegQueryValueExW", status));
    }

    let mut bytes = vec![0u8; size as usize];
    let mut read_size = size;
    let data = if bytes.is_empty() {
        null_mut()
    } else {
        bytes.as_mut_ptr()
    };
    // SAFETY: `bytes` has room for `read_size` bytes and the name is
    // NUL-terminated.
    let status =
        unsafe { RegQueryValueExW(key, name.as_ptr(), null(), &mut kind, data, &mut read_size) };
    if status != ERROR_SUCCESS {
        return Err(windows_error("RegQueryValueExW", status));
    }
    bytes.truncate(read_size as usize);
    Ok(Some(RegistryValue { kind, bytes }))
}

#[cfg(target_os = "windows")]
fn write_registry_string(key: HKEY, name: &str, value: &str) -> Result<(), String> {
    let bytes = wide(value)
        .into_iter()
        .flat_map(u16::to_le_bytes)
        .collect::<Vec<_>>();
    write_registry_value(key, name, REG_SZ, &bytes)
}

#[cfg(target_os = "windows")]
fn write_registry_value(
    key: HKEY,
    name: &str,
    kind: REG_VALUE_TYPE,
    bytes: &[u8],
) -> Result<(), String> {
    let name = wide(name);
    let data = if bytes.is_empty() {
        null()
    } else {
        bytes.as_ptr()
    };
    // SAFETY: the name is NUL-terminated and `data` points at `bytes.len()`
    // readable bytes.
    let status = unsafe { RegSetValueExW(key, name.as_ptr(), 0, kind, data, bytes.len() as u32) };
    if status == ERROR_SUCCESS {
        Ok(())
    } else {
        Err(windows_error("RegSetValueExW", status))
    }
}

#[cfg(target_os = "windows")]
fn delete_registry_value(key: HKEY, name: &str) -> Result<(), String> {
    let name = wide(name);
    // SAFETY: the value name is NUL-terminated.
    let status = unsafe { RegDeleteValueW(key, name.as_ptr()) };
    if status == ERROR_SUCCESS || status == ERROR_FILE_NOT_FOUND {
        Ok(())
    } else {
        Err(windows_error("RegDeleteValueW", status))
    }
}

#[cfg(target_os = "windows")]
fn notify_settings_changed() -> Result<(), String> {
    for option in [INTERNET_OPTION_SETTINGS_CHANGED, INTERNET_OPTION_REFRESH] {
        // SAFETY: both options accept null buffers with a zero length.
        let changed = unsafe { InternetSetOptionW(null(), option, null(), 0) };
        if changed == 0 {
            return Err(format!(
                "InternetSetOptionW({option}) failed: {}",
                std::io::Error::last_os_error()
            ));
        }
    }
    Ok(())
}

#[cfg(target_os = "windows")]
fn wide(value: &str) -> Vec<u16> {
    value.encode_utf16().chain(std::iter::once(0)).collect()
}

#[cfg(target_os = "windows")]
fn windows_error(context: &str, status: u32) -> String {
    format!(
        "{context} failed: {}",
        std::io::Error::from_raw_os_error(status as i32)
    )
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use std::fs;
    use std::os::unix::fs::PermissionsExt;
    use std::path::{Path, PathBuf};
    use std::time::{SystemTime, UNIX_EPOCH};

    use super::{
        LinuxSnapshot, SystemProxyGuard, capture_linux, http_environment_url, socks_environment_url,
    };

    fn state_dir() -> PathBuf {
        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |duration| duration.as_nanos());
        let path = std::env::temp_dir().join(format!(
            "netrust-system-proxy-{}-{unique}",
            std::process::id()
        ));
        fs::create_dir_all(&path).expect("state dir should be created");
        path
    }

    fn write_fake_gsettings(dir: &Path) -> PathBuf {
        let script = dir.join("gsettings");
        let body = format!(
            "#!/bin/sh\nstate='{}'\nkey=$(printf '%s' \"$3\" | tr ' ' '_')\ncase \"$1\" in\n  get) cat \"$state/$key\" ;;\n  set) printf '%s\\n' \"$4\" > \"$state/$key\" ;;\n  *) exit 2 ;;\nesac\n",
            dir.display()
        );
        fs::write(&script, body).expect("fake gsettings should be written");
        let mut permissions = fs::metadata(&script)
            .expect("script metadata should exist")
            .permissions();
        permissions.set_mode(0o755);
        fs::set_permissions(&script, permissions).expect("script should be executable");
        script
    }

    fn seed(dir: &Path, key: &str, value: &str) {
        fs::write(dir.join(key.replace(' ', "_")), format!("{value}\n"))
            .expect("initial state should be written");
    }

    fn initial_state() -> [(&'static str, &'static str); 8] {
        [
            ("mode", "'none'"),
            ("socks host", "''"),
            ("socks port", "0"),
            ("http host", "''"),
            ("http port", "0"),
            ("https host", "''"),
            ("https port", "0"),
            ("ignore-hosts", "['localhost']"),
        ]
    }

    fn fixture() -> (PathBuf, SystemProxyGuard) {
        let dir = state_dir();
        for (key, value) in initial_state() {
            seed(&dir, key, value);
        }
        let program = write_fake_gsettings(&dir);
        let guard = SystemProxyGuard {
            active: false,
            snapshot: None,
            gsettings_program: program.into_os_string(),
        };
        (dir, guard)
    }

    #[test]
    fn gsettings_snapshot_is_restored_exactly() {
        let (dir, mut guard) = fixture();
        let initial = initial_state();

        guard.enable(10808, 8080).expect("enable should succeed");
        assert!(guard.active);
        assert_eq!(guard.backend_label(), Some("GNOME gsettings"));
        assert_eq!(read_state(&dir, "mode"), "'manual'");
        assert_eq!(read_state(&dir, "socks host"), "'127.0.0.1'");
        assert_eq!(read_state(&dir, "socks port"), "10808");
        assert_eq!(read_state(&dir, "http port"), "8080");
        assert_eq!(read_state(&dir, "https port"), "8080");
        assert_eq!(
            read_state(&dir, "ignore-hosts"),
            "['localhost', '127.0.0.0/8', '10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16']"
        );

        guard.restore().expect("restore should succeed");
        assert!(!guard.active);
        for (key, value) in initial {
            assert_eq!(read_state(&dir, key), value, "{key} was not restored");
        }

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn missing_gsettings_uses_environment_fallback() {
        let dir = state_dir();
        let program = dir.join("missing-gsettings");

        let snapshot = capture_linux(program.as_os_str()).expect("fallback should be captured");
        match snapshot {
            LinuxSnapshot::Environment(environment) => {
                assert_eq!(environment.values.len(), 8);
            }
            LinuxSnapshot::Gsettings(_) => panic!("missing gsettings should use the environment"),
        }

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn environment_proxy_urls_preserve_remote_dns_hostnames() {
        assert_eq!(
            socks_environment_url(10808),
            "socks5h://127.0.0.1:10808",
            "SOCKS clients must send hostnames to NetRust, not resolve via OS DNS"
        );
        assert_eq!(http_environment_url(8080), "http://127.0.0.1:8080");
    }

    #[test]
    fn dropping_an_active_guard_restores_the_snapshot() {
        let (dir, mut guard) = fixture();
        guard.enable(10808, 8080).expect("enable should succeed");
        drop(guard);

        for (key, value) in initial_state() {
            assert_eq!(read_state(&dir, key), value, "{key} was not restored");
        }
        let _ = fs::remove_dir_all(&dir);
    }

    fn read_state(dir: &Path, key: &str) -> String {
        fs::read_to_string(dir.join(key.replace(' ', "_")))
            .expect("state should exist")
            .trim_end()
            .to_string()
    }
}
