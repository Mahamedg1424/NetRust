//! Single-instance guard.
//!
//! A second `netrust` process must not fail with `Address already in use` when
//! the first one owns the loopback listener. Startup claims an endpoint in the
//! config directory before the engine exists:
//!
//! * Unix: a Unix domain socket at `<config>/instance.sock`.
//! * Windows: a loopback TCP listener whose port is recorded in
//!   `<config>/instance.port`.
//!
//! The primary serves one line per connection: `SHOW_WINDOW` raises the window,
//! `PING` only proves liveness. A secondary process sends `SHOW_WINDOW`, waits
//! for `OK`, and exits with status 0 without touching persisted state. A stale
//! endpoint (a crashed process left the socket behind) is removed and
//! reclaimed so the user can never be locked out.

#[cfg(unix)]
use std::io::ErrorKind;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;

/// Socket file name inside the config directory (Unix only).
#[cfg(unix)]
pub const SOCKET_FILE: &str = "instance.sock";
/// Port file used on platforms without Unix domain sockets.
#[cfg(windows)]
pub const PORT_FILE: &str = "instance.port";
const SHOW_WINDOW: &str = "SHOW_WINDOW\n";
const PING: &str = "PING\n";
const REPLY: &[u8] = b"OK\n";
const MAX_REQUEST: usize = 4096;
/// Longest path accepted by the secondary → primary `OPEN` message.
const MAX_OPEN_PATH: usize = 2048;
/// Bound on queued forwarded file paths between UI polls.
const MAX_PENDING_OPEN_PATHS: usize = 32;

/// Outcome of claiming the instance endpoint.
pub enum Claim {
    /// This process is the only instance and owns the wake-up channel.
    Primary(InstanceGuard),
    /// Another live instance was signalled; this process must exit cleanly.
    Secondary,
    /// The guard is unavailable on this platform or the endpoint is unusable;
    /// the caller may continue as a best-effort primary.
    Unavailable(String),
}

/// The primary instance's endpoint and wake-up flag.
pub struct InstanceGuard {
    wake: Arc<AtomicBool>,
    shutdown: Arc<AtomicBool>,
    /// Validated `.nr`/`.png` files forwarded by a later invocation.
    open_paths: Arc<Mutex<Vec<PathBuf>>>,
    thread: Option<JoinHandle<()>>,
    path: Option<PathBuf>,
    #[cfg(windows)]
    port: Option<u16>,
}

impl InstanceGuard {
    /// True once another process (or a tray activation) asked for the window.
    pub fn take_show_window(&self) -> bool {
        self.wake.swap(false, Ordering::SeqCst)
    }

    /// Drain files forwarded by a secondary launch that opened a `.nr` or QR
    /// image. The caller imports them after raising the window.
    pub fn take_open_paths(&self) -> Vec<PathBuf> {
        let mut paths = self
            .open_paths
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        std::mem::take(&mut *paths)
    }
}

impl Drop for InstanceGuard {
    fn drop(&mut self) {
        self.shutdown.store(true, Ordering::SeqCst);
        // Wake a blocking accept so the server thread can observe the flag.
        #[cfg(unix)]
        if let Some(path) = self.path.as_ref() {
            let _ = std::os::unix::net::UnixStream::connect(path);
        }
        #[cfg(windows)]
        if let Some(port) = self.port {
            let _ = std::net::TcpStream::connect(("127.0.0.1", port));
        }
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
        if let Some(path) = self.path.as_ref() {
            let _ = std::fs::remove_file(path);
        }
    }
}

/// Claim the instance endpoint inside `dir`.
pub fn claim_in(dir: &Path) -> Claim {
    claim_in_with_file(dir, None)
}

/// Claim the instance endpoint and, when this process is secondary, ask the
/// primary to raise its window and open `open_file` (`.nr` or `.png`).
pub fn claim_in_with_file(dir: &Path, open_file: Option<&Path>) -> Claim {
    let _ = std::fs::create_dir_all(dir);
    #[cfg(unix)]
    {
        claim_unix(dir, open_file)
    }
    #[cfg(windows)]
    {
        claim_windows(dir, open_file)
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = dir;
        Claim::Unavailable(String::from(
            "single-instance guard is not implemented on this platform",
        ))
    }
}

#[cfg(unix)]
fn claim_unix(dir: &Path, open_file: Option<&Path>) -> Claim {
    use std::os::unix::net::UnixListener;

    let path = dir.join(SOCKET_FILE);
    let listener = match UnixListener::bind(&path) {
        Ok(listener) => listener,
        Err(error) if error.kind() == ErrorKind::AddrInUse => {
            if signal_unix(&path, open_file) {
                return Claim::Secondary;
            }
            // Stale socket from a crashed process: remove and reclaim.
            let _ = std::fs::remove_file(&path);
            match UnixListener::bind(&path) {
                Ok(listener) => listener,
                Err(error) => {
                    return Claim::Unavailable(format!("cannot bind {}: {error}", path.display()));
                }
            }
        }
        Err(error) => {
            return Claim::Unavailable(format!("cannot bind {}: {error}", path.display()));
        }
    };

    let wake = Arc::new(AtomicBool::new(false));
    let shutdown = Arc::new(AtomicBool::new(false));
    let open_paths = Arc::new(Mutex::new(Vec::new()));
    let thread = {
        let wake = Arc::clone(&wake);
        let shutdown = Arc::clone(&shutdown);
        let open_paths = Arc::clone(&open_paths);
        std::thread::Builder::new()
            .name(String::from("netrust-instance"))
            .spawn(move || serve_unix(listener, &wake, &shutdown, &open_paths))
            .ok()
    };
    Claim::Primary(InstanceGuard {
        wake,
        shutdown,
        open_paths,
        thread,
        path: Some(path),
        #[cfg(windows)]
        port: None,
    })
}

#[cfg(unix)]
fn signal_unix(path: &Path, open_file: Option<&Path>) -> bool {
    use std::os::unix::net::UnixStream;

    let Ok(mut stream) = UnixStream::connect(path) else {
        return false;
    };
    let _ = stream.set_write_timeout(Some(std::time::Duration::from_millis(500)));
    let _ = stream.set_read_timeout(Some(std::time::Duration::from_millis(500)));
    if stream.write_all(&request_bytes(open_file)).is_err() {
        return false;
    }
    expects_reply(&mut stream)
}

#[cfg(unix)]
fn serve_unix(
    listener: std::os::unix::net::UnixListener,
    wake: &AtomicBool,
    shutdown: &AtomicBool,
    open_paths: &Mutex<Vec<PathBuf>>,
) {
    for stream in listener.incoming() {
        if shutdown.load(Ordering::SeqCst) {
            break;
        }
        let Ok(mut stream) = stream else {
            continue;
        };
        let _ = stream.set_read_timeout(Some(std::time::Duration::from_millis(500)));
        let _ = stream.set_write_timeout(Some(std::time::Duration::from_millis(500)));
        if handle_request(&mut stream, wake, open_paths) {
            let _ = stream.write_all(REPLY);
        }
    }
}

#[cfg(windows)]
fn claim_windows(dir: &Path, open_file: Option<&Path>) -> Claim {
    use std::net::{Ipv4Addr, TcpListener};

    let path = dir.join(PORT_FILE);
    if let Some(port) = read_port(&path)
        && signal_windows(port, open_file)
    {
        return Claim::Secondary;
    }
    let _ = std::fs::remove_file(&path);

    let listener = match TcpListener::bind((Ipv4Addr::LOCALHOST, 0)) {
        Ok(listener) => listener,
        Err(error) => {
            return Claim::Unavailable(format!("cannot bind the instance port: {error}"));
        }
    };
    let port = match listener.local_addr() {
        Ok(address) => address.port(),
        Err(error) => {
            return Claim::Unavailable(format!("cannot read the instance port: {error}"));
        }
    };
    if let Err(error) = std::fs::write(&path, port.to_string()) {
        return Claim::Unavailable(format!("cannot record the instance port: {error}"));
    }

    let wake = Arc::new(AtomicBool::new(false));
    let shutdown = Arc::new(AtomicBool::new(false));
    let open_paths = Arc::new(Mutex::new(Vec::new()));
    let thread = {
        let wake = Arc::clone(&wake);
        let shutdown = Arc::clone(&shutdown);
        let open_paths = Arc::clone(&open_paths);
        std::thread::Builder::new()
            .name(String::from("netrust-instance"))
            .spawn(move || {
                for stream in listener.incoming() {
                    if shutdown.load(Ordering::SeqCst) {
                        break;
                    }
                    let Ok(mut stream) = stream else {
                        continue;
                    };
                    // Match Unix serve_unix: a silent local client must never
                    // pin the accept thread and hang InstanceGuard::drop's
                    // thread join on application exit.
                    let _ = stream.set_read_timeout(Some(std::time::Duration::from_millis(500)));
                    let _ = stream.set_write_timeout(Some(std::time::Duration::from_millis(500)));
                    if handle_request(&mut stream, &wake, &open_paths) {
                        let _ = stream.write_all(REPLY);
                    }
                }
            })
            .ok()
    };
    Claim::Primary(InstanceGuard {
        wake,
        shutdown,
        open_paths,
        thread,
        path: Some(path),
        #[cfg(windows)]
        port: Some(port),
    })
}

#[cfg(windows)]
fn read_port(path: &Path) -> Option<u16> {
    let value = std::fs::read_to_string(path).ok()?;
    value.trim().parse::<u16>().ok()
}

#[cfg(windows)]
fn signal_windows(port: u16, open_file: Option<&Path>) -> bool {
    let address = std::net::SocketAddr::from((std::net::Ipv4Addr::LOCALHOST, port));
    let Ok(mut stream) =
        std::net::TcpStream::connect_timeout(&address, std::time::Duration::from_millis(500))
    else {
        return false;
    };
    let _ = stream.set_write_timeout(Some(std::time::Duration::from_millis(500)));
    let _ = stream.set_read_timeout(Some(std::time::Duration::from_millis(500)));
    if stream.write_all(&request_bytes(open_file)).is_err() {
        return false;
    }
    expects_reply(&mut stream)
}

/// Read the request line and raise the wake flag for `SHOW_WINDOW`.
fn request_bytes(open_file: Option<&Path>) -> Vec<u8> {
    let Some(path) = open_file.and_then(forwardable_open_path) else {
        return SHOW_WINDOW.as_bytes().to_vec();
    };
    let line = format!("OPEN {}\n", path.to_string_lossy());
    if line.len() > MAX_REQUEST - 1 {
        SHOW_WINDOW.as_bytes().to_vec()
    } else {
        line.into_bytes()
    }
}

fn forwardable_open_path(path: &Path) -> Option<&Path> {
    let text = path.to_str()?;
    if text.is_empty() || text.len() > MAX_OPEN_PATH || text.contains(['\n', '\r']) {
        return None;
    }
    if is_forwardable_extension(path) {
        Some(path)
    } else {
        None
    }
}

fn is_forwardable_extension(path: &Path) -> bool {
    path.extension()
        .and_then(|extension| extension.to_str())
        .is_some_and(|extension| {
            extension.eq_ignore_ascii_case("nr") || extension.eq_ignore_ascii_case("png")
        })
}

fn handle_request(
    stream: &mut impl Read,
    wake: &AtomicBool,
    open_paths: &Mutex<Vec<PathBuf>>,
) -> bool {
    let mut request = [0u8; MAX_REQUEST];
    let Ok(read) = stream.read(&mut request) else {
        return false;
    };
    let text = String::from_utf8_lossy(&request[..read]);
    let text = text.trim();
    if text == SHOW_WINDOW.trim() {
        wake.store(true, Ordering::SeqCst);
        return true;
    }
    if let Some(path) = text.strip_prefix("OPEN ") {
        let path = PathBuf::from(path);
        if forwardable_open_path(&path).is_none() {
            return false;
        }
        let mut pending = open_paths
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if pending.len() >= MAX_PENDING_OPEN_PATHS {
            return false;
        }
        pending.push(path);
        drop(pending);
        wake.store(true, Ordering::SeqCst);
        return true;
    }
    text == PING.trim()
}

/// Whether the peer answered `OK`, proving a live primary.
fn expects_reply(stream: &mut impl Read) -> bool {
    let mut reply = [0u8; 8];
    let Ok(read) = stream.read(&mut reply) else {
        return false;
    };
    let text = String::from_utf8_lossy(&reply[..read]);
    text.trim().eq_ignore_ascii_case("OK")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    fn temp_dir(label: &str) -> PathBuf {
        let mut path = std::env::temp_dir();
        path.push(format!(
            "netrust-instance-{label}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        std::fs::create_dir_all(&path).expect("create test dir");
        path
    }

    #[cfg(unix)]
    #[test]
    fn secondary_instance_signals_the_primary_and_primary_reclaims_after_drop() {
        let dir = temp_dir("signal");
        let primary = match claim_in(&dir) {
            Claim::Primary(guard) => guard,
            _ => panic!("first claim must win"),
        };
        assert!(
            !primary.take_show_window(),
            "no wake-up before a second launch"
        );

        assert!(matches!(claim_in(&dir), Claim::Secondary));
        assert_eq!(SHOW_WINDOW, "SHOW_WINDOW\n");

        let mut woken = false;
        for _ in 0..150 {
            if primary.take_show_window() {
                woken = true;
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        assert!(woken, "the primary never received SHOW_WINDOW");

        drop(primary);
        assert!(
            !dir.join(SOCKET_FILE).exists(),
            "the guard removes its socket on drop"
        );
        assert!(
            matches!(claim_in(&dir), Claim::Primary(_)),
            "the endpoint can be reclaimed after a clean drop"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn stale_endpoint_is_reclaimed_after_a_crash() {
        let dir = temp_dir("stale");
        let path = dir.join(SOCKET_FILE);
        // Simulate a crashed process: a socket file exists with no listener.
        let listener = std::os::unix::net::UnixListener::bind(&path).expect("bind stale socket");
        drop(listener);
        assert!(path.exists(), "dropping a listener keeps the socket file");

        match claim_in(&dir) {
            Claim::Primary(_guard) => {}
            _ => panic!("a stale endpoint must be reclaimed"),
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn requests_are_parsed_and_wake_only_for_show_window() {
        let wake = AtomicBool::new(false);
        let open_paths = Mutex::new(Vec::new());
        let mut show = &b"SHOW_WINDOW\n"[..];
        assert!(handle_request(&mut show, &wake, &open_paths));
        assert!(wake.swap(false, Ordering::SeqCst));

        let mut ping = &b"PING\n"[..];
        assert!(handle_request(&mut ping, &wake, &open_paths));
        assert!(
            !wake.load(Ordering::SeqCst),
            "PING must not raise the window"
        );

        let mut unknown = &b"HELLO\n"[..];
        assert!(!handle_request(&mut unknown, &wake, &open_paths));
        assert_eq!(PING, "PING\n");
    }

    #[test]
    fn open_requests_forward_only_profile_or_png_paths() {
        let wake = AtomicBool::new(false);
        let open_paths = Mutex::new(Vec::new());
        let mut valid = &b"OPEN C:\\profiles\\trip.nr\n"[..];
        assert!(handle_request(&mut valid, &wake, &open_paths));
        assert!(wake.swap(false, Ordering::SeqCst));
        assert_eq!(
            open_paths.lock().expect("lock").as_slice(),
            &[PathBuf::from(r"C:\profiles\trip.nr")]
        );

        let mut other = &b"OPEN C:\\Windows\\System32\\cmd.exe\n"[..];
        assert!(!handle_request(&mut other, &wake, &open_paths));
        assert!(!wake.load(Ordering::SeqCst));
        assert_eq!(open_paths.lock().expect("lock").len(), 1);
        assert_eq!(
            request_bytes(Some(Path::new("scan.PNG"))),
            b"OPEN scan.PNG\n".to_vec()
        );
        assert_eq!(
            request_bytes(Some(Path::new("ignored.exe"))),
            SHOW_WINDOW.as_bytes()
        );
    }

    #[test]
    fn open_requests_bound_the_pending_path_queue() {
        let wake = AtomicBool::new(false);
        let open_paths = Mutex::new(Vec::new());
        for index in 0..(MAX_PENDING_OPEN_PATHS + 20) {
            let request = format!("OPEN C:\\drops\\file-{index}.nr\n");
            let mut reader = request.as_bytes();
            let accepted = handle_request(&mut reader, &wake, &open_paths);
            assert_eq!(accepted, index < MAX_PENDING_OPEN_PATHS);
        }
        let pending = open_paths.lock().expect("lock");
        assert_eq!(pending.len(), MAX_PENDING_OPEN_PATHS);
        assert_eq!(pending[0], PathBuf::from(r"C:\drops\file-0.nr"));
    }
}
