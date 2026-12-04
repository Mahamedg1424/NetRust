//! Async SSH dynamic port forwarding (SOCKS5 over SSH `direct-tcpip`).
//!
//! One authenticated SSH session is multiplexed across every SOCKS5/HTTP
//! `CONNECT` requested by the local listener. Each connection opens its own
//! `direct-tcpip` channel, and the channel stream counts plaintext bytes into
//! the engine-wide live traffic counters.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use async_trait::async_trait;
use russh_extra::{
    Client, Identity, Keepalive, KnownHosts, Session, TcpEndpoint, Timeouts, TunnelStream,
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::time::timeout;

use crate::core::xray_engine::{
    BoxedStream, ConnectError, OutboundConnector, Target, TrafficCounters,
};
use crate::models::{LogLevel, Profile, Protocol};

const SSH_CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
const SSH_CHANNEL_TIMEOUT: Duration = Duration::from_secs(15);
const SSH_KEEPALIVE_INTERVAL: Duration = Duration::from_secs(20);
const SSH_KEEPALIVE_MAX_MISSED: u32 = 3;
const SSH_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(1);

pub(crate) type LogSink = Arc<dyn Fn(LogLevel, String) + Send + Sync>;

struct SshAuth {
    username: String,
    password: String,
    private_key: Option<PathBuf>,
    key_passphrase: Option<String>,
}

impl SshAuth {
    fn method(&self) -> &'static str {
        if self.private_key.is_some() {
            "private-key"
        } else {
            "password"
        }
    }
}

fn resolve_auth(profile: &Profile) -> Result<SshAuth, String> {
    if profile.protocol != Protocol::Ssh {
        return Err(String::from("profile is not an SSH outbound"));
    }

    let username = first_non_empty(&profile.ssh_username, &profile.username);
    if username.is_empty() {
        return Err(String::from("SSH username is required"));
    }
    let password = if profile.ssh_password.is_empty() {
        profile.credential.clone()
    } else {
        profile.ssh_password.clone()
    };
    let key_path = profile.ssh_private_key_path.trim();
    let private_key = (!key_path.is_empty()).then(|| expand_home(key_path));
    if private_key.is_none() && password.is_empty() {
        return Err(String::from("SSH password or private key path is required"));
    }
    let key_passphrase = private_key.as_ref().and_then(|_| {
        (!profile.ssh_key_passphrase.is_empty()).then(|| profile.ssh_key_passphrase.clone())
    });

    Ok(SshAuth {
        username: username.to_owned(),
        password,
        private_key,
        key_passphrase,
    })
}

/// A configured SSH outbound. The first connection establishes the session;
/// later connections reuse it and only open channels.
pub(crate) struct SshRoute {
    host: String,
    port: u16,
    username: String,
    password: String,
    private_key: Option<PathBuf>,
    key_passphrase: Option<String>,
    known_hosts_path: PathBuf,
    traffic: Arc<TrafficCounters>,
    /// Shared so `Drop` can queue a disconnect behind an in-flight connection
    /// instead of leaking the session when the mutex is currently held.
    session: Arc<tokio::sync::Mutex<Option<Session>>>,
    log: Option<LogSink>,
}

impl SshRoute {
    pub(crate) fn new(
        profile: &Profile,
        traffic: Arc<TrafficCounters>,
        log: Option<LogSink>,
    ) -> Result<Self, String> {
        if profile.protocol != Protocol::Ssh {
            return Err(String::from("profile is not an SSH outbound"));
        }
        let known_hosts_path = ssh_known_hosts_path().ok_or_else(|| {
            String::from("cannot locate the user home directory for SSH host keys")
        })?;
        Self::with_known_hosts(profile, traffic, log, known_hosts_path)
    }

    /// Same route with an explicit known-hosts file. Tests use a temporary
    /// fixture; the Slipstream + SSH chain uses the user's real file.
    pub(crate) fn with_known_hosts(
        profile: &Profile,
        traffic: Arc<TrafficCounters>,
        log: Option<LogSink>,
        known_hosts_path: PathBuf,
    ) -> Result<Self, String> {
        if profile.protocol != Protocol::Ssh {
            return Err(String::from("profile is not an SSH outbound"));
        }

        let auth = resolve_auth(profile)?;
        if !known_hosts_path.is_file() {
            return Err(format!(
                "{} is missing; add the server key before connecting",
                known_hosts_path.display()
            ));
        }

        let method = auth.method();
        let route = Self {
            host: profile.address.clone(),
            port: profile.port,
            username: auth.username,
            password: auth.password,
            private_key: auth.private_key,
            key_passphrase: auth.key_passphrase,
            known_hosts_path,
            traffic,
            session: Arc::new(tokio::sync::Mutex::new(None)),
            log,
        };
        route.log(
            LogLevel::Info,
            format!(
                "SSH route configured for {}:{} with {method} authentication.",
                route.host, route.port
            ),
        );
        Ok(route)
    }

    /// Whether the pooled session is still usable. Used by the Slipstream + SSH
    /// chain to rebuild its loopback bridge after a dropped session.
    pub(crate) async fn has_live_session(&self) -> bool {
        self.session
            .lock()
            .await
            .as_ref()
            .is_some_and(|session| session.is_connected())
    }

    async fn session(&self) -> Result<Session, ConnectError> {
        let mut guard = self.session.lock().await;
        if let Some(session) = guard.as_ref()
            && session.is_connected()
        {
            return Ok(session.clone());
        }
        *guard = None;
        let session = self.open_session().await?;
        *guard = Some(session.clone());
        Ok(session)
    }

    async fn open_session(&self) -> Result<Session, ConnectError> {
        let known_hosts = KnownHosts::load(&self.known_hosts_path).map_err(|error| {
            ConnectError::new(
                "ssh host key",
                format!("cannot read {}: {error}", self.known_hosts_path.display()),
            )
        })?;

        let mut builder = Client::builder()
            .endpoint((self.host.as_str(), self.port))
            .username(self.username.clone())
            .known_hosts(known_hosts)
            .timeouts(Timeouts::new(
                SSH_CONNECT_TIMEOUT,
                SSH_CONNECT_TIMEOUT,
                SSH_CHANNEL_TIMEOUT,
            ))
            .keepalive(Keepalive::new(
                true,
                SSH_KEEPALIVE_INTERVAL,
                SSH_KEEPALIVE_MAX_MISSED,
            ));

        if let Some(path) = &self.private_key {
            validate_private_key_permissions(path)?;
            // `KeyFile` defers parsing to `load_secret_key`, which accepts both
            // OpenSSH and PKCS#8/PKCS#1 PEM keys. Loading it eagerly through
            // `Identity::load_openssh_file` would reject the latter.
            let identity = Identity::key_file(path.clone());
            let identity = match &self.key_passphrase {
                Some(passphrase) => identity.with_passphrase(passphrase.clone()),
                None => identity,
            };
            builder = builder.identity(identity);
        } else {
            builder = builder.password(self.password.clone());
        }

        self.log(
            LogLevel::Info,
            format!(
                "Connecting SSH session to {}:{} ({} authentication, strict known-hosts).",
                self.host,
                self.port,
                if self.private_key.is_some() {
                    "private-key"
                } else {
                    "password"
                }
            ),
        );

        let connected = timeout(SSH_CONNECT_TIMEOUT, builder.build().connect()).await;
        let session = match connected {
            Ok(Ok(session)) => session,
            Ok(Err(error)) => {
                let error = ConnectError::new("ssh handshake", error.to_string());
                self.log(
                    LogLevel::Error,
                    format!(
                        "SSH session/authentication failed for {}:{}: {error}",
                        self.host, self.port
                    ),
                );
                return Err(error);
            }
            Err(_) => {
                let error = ConnectError::new(
                    "ssh handshake",
                    format!(
                        "SSH connect timed out after {}s",
                        SSH_CONNECT_TIMEOUT.as_secs()
                    ),
                );
                self.log(
                    LogLevel::Error,
                    format!(
                        "SSH session/authentication failed for {}:{}: {error}",
                        self.host, self.port
                    ),
                );
                return Err(error);
            }
        };

        self.log(
            LogLevel::Success,
            format!(
                "SSH session authenticated to {}:{}; keepalive pings every {}s.",
                self.host,
                self.port,
                SSH_KEEPALIVE_INTERVAL.as_secs()
            ),
        );
        Ok(session)
    }

    async fn invalidate_if_closed(&self) {
        let mut guard = self.session.lock().await;
        if guard
            .as_ref()
            .is_some_and(|session| !session.is_connected())
        {
            *guard = None;
        }
    }

    fn log(&self, level: LogLevel, message: impl Into<String>) {
        if let Some(sink) = &self.log {
            sink(level, message.into());
        }
    }
}

#[async_trait]
impl OutboundConnector for SshRoute {
    async fn connect(&self, target: &Target) -> Result<BoxedStream, ConnectError> {
        let session = self.session().await?;
        self.log(
            LogLevel::Debug,
            format!(
                "Opening SSH direct-tcpip channel to {}.",
                target.authority()
            ),
        );

        let opened = timeout(
            SSH_CHANNEL_TIMEOUT,
            session
                .direct_tcp(TcpEndpoint::new(target.host.as_str(), target.port))
                .open(),
        )
        .await;
        let stream = match opened {
            Ok(Ok(stream)) => stream,
            Ok(Err(error)) => {
                let error = ConnectError::new("ssh channel", error.to_string());
                self.log(
                    LogLevel::Warn,
                    format!(
                        "SSH direct-tcpip channel to {} failed: {error}",
                        target.authority()
                    ),
                );
                self.invalidate_if_closed().await;
                return Err(error);
            }
            Err(_) => {
                let error = ConnectError::new(
                    "ssh channel",
                    format!(
                        "direct-tcpip channel to {} timed out after {}s",
                        target.authority(),
                        SSH_CHANNEL_TIMEOUT.as_secs()
                    ),
                );
                self.log(
                    LogLevel::Warn,
                    format!(
                        "SSH direct-tcpip channel to {} failed: {error}",
                        target.authority()
                    ),
                );
                self.invalidate_if_closed().await;
                return Err(error);
            }
        };

        Ok(Box::new(SshStream {
            inner: stream,
            _session: session,
            counters: Arc::clone(&self.traffic),
        }))
    }

    fn describe(&self) -> String {
        String::from("SSH direct-tcpip")
    }

    /// `SshStream` counts the decrypted payload into the shared counters, so
    /// the loopback proxy must not count the same bytes again.
    fn counts_traffic(&self) -> bool {
        true
    }

    async fn shutdown(&self) {
        let mut guard = self.session.lock().await;
        let Some(session) = guard.take() else {
            return;
        };
        self.log(LogLevel::Info, "Closing SSH session.");
        if timeout(SSH_SHUTDOWN_TIMEOUT, session.disconnect())
            .await
            .is_err()
        {
            self.log(
                LogLevel::Warn,
                format!(
                    "SSH disconnect did not finish within {}s.",
                    SSH_SHUTDOWN_TIMEOUT.as_secs()
                ),
            );
        }
    }
}

impl Drop for SshRoute {
    fn drop(&mut self) {
        // The proxy calls `shutdown()` on normal stops. This fallback covers
        // route-build failures after the preflight session was established
        // and runtime shutdown, where awaiting in `Drop` is not possible.
        //
        // Waiting for the session mutex instead of `try_lock` matters: a
        // connection can hold it across the 15 s handshake, and silently
        // giving up would leak the SSH session (and its TCP connection) for
        // the rest of the process lifetime.
        let Ok(runtime) = tokio::runtime::Handle::try_current() else {
            return;
        };
        let session = Arc::clone(&self.session);
        runtime.spawn(async move {
            let mut guard = session.lock().await;
            if let Some(session) = guard.take() {
                let _ = timeout(SSH_SHUTDOWN_TIMEOUT, session.disconnect()).await;
            }
        });
    }
}

struct SshStream {
    inner: TunnelStream,
    _session: Session,
    counters: Arc<TrafficCounters>,
}

impl AsyncRead for SshStream {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        let before = buf.filled().len();
        let result = std::pin::Pin::new(&mut self.inner).poll_read(cx, buf);
        if let std::task::Poll::Ready(Ok(())) = &result {
            let read = buf.filled().len().saturating_sub(before) as u64;
            self.counters.down.fetch_add(read, Ordering::Relaxed);
        }
        result
    }
}

impl AsyncWrite for SshStream {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        let result = std::pin::Pin::new(&mut self.inner).poll_write(cx, buf);
        if let std::task::Poll::Ready(Ok(written)) = &result {
            self.counters
                .up
                .fetch_add(*written as u64, Ordering::Relaxed);
        }
        result
    }

    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

fn first_non_empty<'a>(preferred: &'a str, fallback: &'a str) -> &'a str {
    let preferred = preferred.trim();
    if preferred.is_empty() {
        fallback.trim()
    } else {
        preferred
    }
}

#[cfg(unix)]
fn validate_private_key_permissions(path: &Path) -> Result<(), ConnectError> {
    use std::os::unix::fs::PermissionsExt;

    let metadata = std::fs::metadata(path).map_err(|error| {
        ConnectError::new(
            "ssh key",
            format!("cannot read private key {}: {error}", path.display()),
        )
    })?;
    if metadata.permissions().mode() & 0o077 != 0 {
        return Err(ConnectError::new(
            "ssh key",
            format!(
                "private key {} must not be accessible by group or others",
                path.display()
            ),
        ));
    }
    Ok(())
}

#[cfg(not(unix))]
fn validate_private_key_permissions(_path: &Path) -> Result<(), ConnectError> {
    Ok(())
}

fn expand_home(path: &str) -> PathBuf {
    if path == "~" {
        return home_dir().unwrap_or_else(|| PathBuf::from(path));
    }
    let rest = path.strip_prefix("~/").or_else(|| path.strip_prefix("~\\"));
    match (rest, home_dir()) {
        (Some(rest), Some(home)) => home.join(rest),
        _ => PathBuf::from(path),
    }
}

fn home_dir() -> Option<PathBuf> {
    let home = if cfg!(windows) {
        std::env::var_os("USERPROFILE")
    } else {
        std::env::var_os("HOME")
    }?;
    if home.is_empty() {
        None
    } else {
        Some(PathBuf::from(home))
    }
}

fn ssh_known_hosts_path() -> Option<PathBuf> {
    Some(home_dir()?.join(".ssh").join("known_hosts"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ssh_profile() -> Profile {
        let mut profile = Profile::new(1, Protocol::Ssh, "Bastion", "bastion.example.com", 22);
        profile.ssh_username = String::from("deploy");
        profile.ssh_password = String::from("secret");
        profile
    }

    #[test]
    fn rejects_missing_username_and_credentials() {
        let mut profile = ssh_profile();
        profile.ssh_username.clear();
        profile.username.clear();
        assert!(resolve_auth(&profile).is_err());

        let mut profile = ssh_profile();
        profile.ssh_password.clear();
        profile.credential.clear();
        assert!(resolve_auth(&profile).is_err());
    }

    #[test]
    fn legacy_username_and_password_are_fallbacks() {
        let mut profile = Profile::new(1, Protocol::Ssh, "Bastion", "bastion.example.com", 22);
        profile.username = String::from("deploy");
        profile.credential = String::from("secret");

        let auth = match resolve_auth(&profile) {
            Ok(auth) => auth,
            Err(error) => panic!("legacy SSH auth should resolve: {error}"),
        };
        assert_eq!(auth.username, "deploy");
        assert_eq!(auth.password, "secret");
        assert!(auth.private_key.is_none());
        assert_eq!(auth.method(), "password");
    }

    #[test]
    fn private_key_path_takes_precedence_and_keeps_passphrase() {
        let mut profile = ssh_profile();
        profile.ssh_private_key_path = String::from(" /tmp/netrust-test-key ");
        profile.ssh_key_passphrase = String::from("phrase");
        profile.ssh_password.clear();
        profile.credential.clear();

        let auth = match resolve_auth(&profile) {
            Ok(auth) => auth,
            Err(error) => panic!("key SSH auth should resolve: {error}"),
        };
        assert_eq!(auth.method(), "private-key");
        assert_eq!(
            auth.private_key.as_deref(),
            Some(std::path::Path::new("/tmp/netrust-test-key"))
        );
        assert_eq!(auth.key_passphrase.as_deref(), Some("phrase"));
    }
}
