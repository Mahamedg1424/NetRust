# netrust - Technical Specification

| Field | Value |
|---|---|
| Status | Native engine wired for VLESS/VMess/Trojan/Shadowsocks/SSH/SOCKS5/HTTP over tcp, ws, grpc, and h2; SSH supports password and private-key auth with per-connection `direct-tcpip`; the mixed listener serves SOCKS5, HTTP CONNECT, and plain-HTTP absolute-form requests; TUN mode uses a privileged sudo worker and blackholes IPv6 on Linux and Windows; five UI pages with profile QR export, a single-instance guard, and a system tray; per-profile mux, persisted routing mode with optional auto-connect, and an end-to-end delay test; Slipstream has its profile model, DNS framing codec, URI import/export, QR support, and editor UI, while the QUIC transport is not wired into the engine yet; the separate SSH tunnel page remains a stub. |
| Spec version | 0.7 |
| Application version | 0.22.0 |
| Primary platforms | Linux and Windows 10/11 |
| Language | Rust, 2024 edition, MSRV 1.95 |
| GUI | eframe/egui with the glow (OpenGL) renderer |
| Async runtime | Tokio on one dedicated background thread |
| License | To be selected before the first public release |

## 1. Objective

netrust is a native, cross-platform desktop network client inspired by NetMod and v2rayA.
It gives a user one place to import proxy profiles, start and stop a native outbound connection,
manage SSH local-forward tunnels, optionally route traffic through a TUN device, and diagnose
connectivity with host checks, live traffic counters, and readable logs.

The product must feel like a small native utility, not a web application in a desktop shell.
It must start quickly, stay responsive while the network engine is busy, and consume almost no
CPU or GPU while idle.

### 1.1 Target users

- Users who already have VMess, VLESS, SSH, SOCKS5, or HTTP access and need a clean Linux/Windows client.
- Users who manage one or more SSH local-forward tunnels and want them started consistently.
- Users who want a desktop UI over a native, in-process outbound engine without v2rayA's browser-based control panel.

### 1.2 User outcomes

- Paste or import a supported URI and see a validated profile.
- Start a profile and get a working local SOCKS5/HTTP proxy endpoint.
- See connection state, up/down rates, totals, active connections, and recent logs.
- Start and stop SSH tunnels without using an interactive terminal.
- Enable TUN mode only when the required privilege boundary is available.
- Diagnose DNS and TCP reachability from the Tools page.

### 1.3 Native engine boundary

All first-party application code, GUI code, networking code, parsers, and persistence code are
Rust. There is no Electron, embedded browser, JavaScript UI, Python helper, shell-script glue, or
Xray sidecar process. The in-process engine uses pure-Rust protocol and transport crates
(`meow-proxy`, `meow-transport`, and `russh-extra`).

One non-Rust dependency is explicit: `meow-transport` implements TLS, uTLS ClientHello shaping,
and REALITY through BoringSSL (C/C++) via `boring-sys`. BoringSSL is compiled into the binary; it
is not a separate process or sidecar. A build host therefore needs a C/C++ toolchain, CMake, and
libclang for bindgen. This boundary must stay visible in build documentation and release notes.

Platform facilities remain outside first-party code: OpenGL drivers, the OS TCP/IP stack, SSH
cryptography through Rust crates, and the TUN driver (for example Wintun on Windows).

### 1.4 Goals

- One native window with five clear pages: Home, Profiles, Tools, Logs, Settings.
- Bounded, non-blocking communication between UI and engine.
- Event-driven repainting bounded to the animation and data cadence; idle when disconnected.
- Loopback-only listeners by default and no credential leakage in logs.
- Deterministic start/stop/rollback behavior for every managed resource.
- Build and test on Linux and Windows from the same source tree.

### 1.5 Non-goals for the first release

- Reimplementing Xray-core wire protocols from scratch; the engine composes maintained crates.
- Subscription support and SIP003 Shadowsocks plugins in the first release.
- macOS, Android, iOS, or a web UI.
- Acting as a multi-user system service.
- A full packet-filtering firewall or per-process split tunneling.
- Built-in subscription billing, accounts, telemetry, or cloud synchronization.
- Auto-update infrastructure.

## 2. Mandatory Architecture Rules

These rules are requirements, not suggestions. Any change requires a SPEC update before code.

### 2.1 Process and thread model

```text
+--------------------------------------------------------------+
| UI thread                                                    |
| eframe/egui + glow/OpenGL                                    |
| owns AppState and widget state; performs no blocking I/O     |
|                                                              |
|  EngineCommand sender ----> tokio::sync::mpsc (capacity 256)|
|  EngineEvent receiver <---- tokio::sync::mpsc (capacity 4096)|
+--------------------------------------------------------------+
                              |
                              v
+--------------------------------------------------------------+
| netrust-engine thread (std::thread, fixed name)              |
| Tokio multi-thread runtime, 2 workers, enable_all()          |
| engine supervisor + native outbound connectors + ingress     |
+--------------------------------------------------------------+
```

The GUI thread is the only thread allowed to touch egui types. The engine thread is the only
thread allowed to perform network, process, or blocking persistence work. `models` is the shared
vocabulary between them; it contains data, not behavior that performs I/O.

### 2.2 GUI framework and renderer

- Use `eframe` and `egui` for the entire interface.
- Use the **glow/OpenGL** renderer. The eframe dependency must keep `default-features = false`
  and enable `glow`; `wgpu` must not be enabled.
- Keep only the platform features needed for Linux and Windows (`x11`, `wayland`, `glow`,
  `default_fonts` in the current skeleton).
- The UI is event-driven. Do not request a 60 FPS repaint when nothing is moving.
- Avoid per-frame heap allocation in hot paths, large texture uploads, blur, and continuous
  animation. Favor flat panels, simple strokes, cached strings, and bounded lists.
- The Home profile bar and the Profiles list repaint from cached lightweight row snapshots keyed
  by the selected ID and a monotonic profile revision. A frame never clones the profile list or a
  complete `Profile` (which carries credentials, tags, and protocol options); the full profile is
  copied only when the editor opens.
- Repaint cadence: 33 ms while connecting; 50 ms on Home while connected (breathing halo and
  chart hover); 250 ms on other pages while connected; 100 ms only while a probe spinner or
  clipboard import is pending; otherwise wake at the exact toast expiry or 1 s while a
  disconnected traffic chart decays. With no toast, animation, or decaying chart, sleep idle.

### 2.3 Async engine

- `main` creates exactly one dedicated OS thread named `netrust-engine`.
- That thread builds a Tokio **multi-thread** runtime with two worker threads, `enable_all()`, and
  runs the engine supervisor. Do not put `#[tokio::main]` on the GUI entry point.
- All application async tasks (outbound handshakes, proxy listener, per-connection relays, timers)
  are spawned on that runtime.
- Blocking calls that cannot be made async must run through a bounded `spawn_blocking` section
  or a dedicated worker. Never block an async worker with file, DNS, or process waits.
- The two-worker runtime was chosen because a single worker can be held by a BoringSSL handshake
  while the listener still needs to accept and stop. Update this spec before changing it.

### 2.4 Channel contract

```text
UI  --EngineCommand-->  bounded mpsc (capacity 256)  -->  engine supervisor
UI  <--EngineEvent----  bounded mpsc (capacity 4096) <--  engine supervisor
```

- **Commands:** `tokio::sync::mpsc::Sender<EngineCommand>` on the UI side and a bounded receiver
  on the engine side. Commands cover connect, disconnect, latency probes, host checks, and probe
  cancellation. The UI uses `try_send`, never `send().await`. If the queue is full the UI reports
  backpressure and does not block the frame.
- **Live state and logs:** bounded `tokio::sync::mpsc::Sender<EngineEvent>` (capacity 4,096)
  on the engine side. The UI drains up to 512 events per frame with `try_event`, applies them
  to `AppState`, and schedules an immediate repaint when the budget is exhausted so a log
  burst cannot stall a single frame. Senders use `try_send`; they never block an engine task.
- The UI must not use `std::sync::mpsc` or a mutex around engine state.
- Lifecycle events (`Connecting`, `Connected`, `Disconnected`, `Failed`) are never coalesced.
  Byte counters are sampled every 250 ms from the outbound transport, smoothed over a one-second
  four-bucket window, and emitted as at most one `Traffic` event per sample. The UI keeps a
  1,000-entry ring; the engine keeps 512 slots of headroom for lifecycle events and drops only
  `Log`, `Traffic`, or individual `ProbeResult` events when the 4,096-slot queue is nearly full.
- Shutdown uses an explicit `watch` flag plus command-sender closure, so a full command queue
  cannot delay exit. The UI calls `EngineHandle::shutdown` from `on_exit` and joins the engine
  thread after route, TUN, and privileged-worker cleanup.

### 2.5 Live event shape

`EngineEvent` carries, at minimum:

- `Connecting`, `Connected`, `Disconnected`, and `Failed(reason)` lifecycle transitions;
- `Traffic { uploaded, downloaded, upload_kbps, download_kbps }` deltas plus engine-smoothed
  binary KiB/s rates;
- `Log { level, target, message }` entries with static modules and sanitized text;
- `ProbeResult { batch, profile_id, outcome }` and `ProbeFinished { ... }` for real TCP
  handshakes, carrying latency, timeout, or a short unreachable reason;
- `HostCheckFinished { batch, result }` for a real HTTP HEAD response or a bounded error.

`AppState` owns the rendered status, session totals, engine-smoothed rates, and bounded log ring.
The engine never sends raw credentials, UUIDs, passwords, or full URIs.

### 2.6 Ownership and state

- The UI owns `AppState`: profiles, selected IDs, editor drafts, page selection, filters, pending
  connect/disconnect requests, and the latest rendered event state.
- The engine owns all runtime resources and their state machines. It never reads widgets and
  never receives references into UI memory.
- Commands carry owned data (for example, a complete `Profile` to start). The engine keeps an
  owned copy of the active profile for the lifetime of the connection.
- Shared data crossing threads must be `Send + Sync`, immutable, or protected by a lock that is
  never held across an `.await`.

### 2.7 Dependency direction

```text
main -----> ui, core, models, parser
ui -------> core (EngineHandle/EngineEvent and SystemProxyController), models
parser ---> models
core -----> models
models ---> std, serde, serde_json
```

- `ui` uses only the engine command/event boundary from `core`; it must not call connectors or
  touch sockets directly. `core` must not depend on `egui`/`eframe`.
- `parser` is pure and has no network, process, or filesystem access.
- `models` has no dependency on the other application modules.
- Platform-specific code stays inside the relevant `core` module and behind `cfg` blocks.

### 2.8 Lifecycle

1. `main` first parses `--tun-worker --socks-port <port> --server-host <host>`. When present,
   it runs the headless TUN worker on a Tokio runtime and never initializes eframe.
2. Otherwise `main` starts eframe with the glow renderer and the UI loads persisted profiles
   and `settings.json`.
3. `NetrustApp::new` creates the command/event channels and spawns `netrust-engine`.
4. The engine waits for commands; the UI renders `Disconnected` until a profile is started.
5. `NetrustApp::on_exit` restores the desktop system proxy if this process changed it, sets the
   engine shutdown watch, closes the command sender, and joins the engine thread. The engine
   aborts startup, stops the listener `JoinSet`, sends `STOP` to a sudo TUN worker, restores
   routes/DNS, and returns. `SystemProxyGuard::drop` retries the restore if `on_exit` failed.
6. If a privileged worker misses the graceful stop, the engine kills its process group after a
   bounded wait. The worker's EOF path also restores routes and DNS before it exits.

### 2.9 Shutdown and cancellation

- Shutdown is cooperative and observable: an explicit `watch` flag wakes the supervisor even
  when the bounded command queue is full; dropping the command sender is the final signal. The
  engine aborts the startup task and the ingress `JoinSet`.
- New commands are rejected after shutdown begins.
- Resource stop order is the reverse of start order. The listener and TUN bridge stop before
  route/DNS teardown, and route commands run on `spawn_blocking`.
- Every network operation has a timeout. No proxy listener, SSH session, or relay task survives
  engine exit. TUN mode installs a route guard whose drop path removes only routes it created:
  LAN bypasses for `10.0.0.0/8`, `172.16.0.0/12`, and `192.168.0.0/16`, the two IPv4 split
  defaults, the two IPv6 `/1` blackholes (Windows and Linux), and the temporary server `/32`
  bypass. A sudo worker is stopped with `STOP\n` on stdin; after closing the lifecycle pipe,
  abnormal teardown waits up to 1,500 ms for the worker task to exit and run EOF cleanup before
  falling back to `kill_on_drop` and a Linux process-group kill.

### 2.10 Single instance

- Only one GUI process may own the loopback listener. Startup claims an instance endpoint in the
  config directory before the engine starts: `instance.sock` (Unix domain socket) on Unix and a
  loopback port recorded in `instance.port` on Windows.
- A second process that finds a live primary sends one `SHOW_WINDOW` line, receives `OK`, and
  exits with status `0`; it never binds the proxy port and never touches persisted state.
- A stale endpoint that does not answer is removed and reclaimed, so a crashed process cannot
  lock the user out.
- The primary drains the wake-up signal on the UI thread and raises the window (visible, not
  minimized, focused).

### 2.11 Error policy

- Library-like modules return typed errors or short owned messages; the engine converts them
  into one sanitized user-facing error at the command boundary.
- A failed start rolls back already-started resources in reverse order and reports one clear
  user-facing error plus sanitized details in the log.
- Runtime code must not use `unwrap`/`expect` for recoverable conditions. Panics in spawned
  tasks are reported by the supervisor and treated as operation failure.

## 3. Project Structure

```text
netrust/
|-- Cargo.toml
|-- Cargo.lock
|-- SPEC.md
|-- .gitignore
`-- src/
    |-- main.rs              process bootstrap, eframe launch
    |-- models.rs            shared profiles, settings, stats, log filters, UI state
    |-- parser.rs            pure URI parsers and canonical exporters
    |-- ui/
    |   |-- mod.rs           page routing and shared UI helpers
    |   |-- dashboard.rs     status, active profile, traffic summary
    |   |-- profiles.rs      import, edit, validation, activation
    |   |-- tools.rs         host checker, SSH tunnel, TUN controls
    |   |-- settings.rs      network, DNS, sudo, and app-behavior settings
    |   |-- tray.rs          system tray service (ksni on Linux, tray-icon on Windows)
    |   `-- logs.rs          filterable, virtualized log viewer
    `-- core/
        |-- mod.rs           engine supervisor and module exports
        |-- instance.rs      single-instance guard and SHOW_WINDOW wake-up channel
        |-- proxy_server.rs  local mixed SOCKS5/HTTP ingress and relays
        |-- ssh_tunnel.rs    async SSH session and direct-tcpip channel engine
        |-- xray_engine.rs   OutboundConnector, VLESS/VMess/SOCKS5/HTTP, engine thread
        |-- tun_mode.rs      TUN adapter, route lifecycle, sudo worker
        `-- host_checker.rs  bounded DNS/TCP checks
```

Tests live beside the code in `#[cfg(test)]` modules for unit tests. Cross-module and process
tests live in `tests/` when they need a real binary or socket. Do not create a second source
tree for prototypes; the layout above is canonical.

The repository has moved past M0. The native outbound engine, loopback ingress, engine/UI
bridge, and TUN mode are implemented; the separate SSH tunnel page remains a stub.

## 4. Shared Data Model

The exact Rust definitions belong in `src/models.rs`. The following fields and invariants are
required even if names evolve.

### 4.1 Profile

| Field | Meaning |
|---|---|
| `id` | Stable numeric ID, unique within the store. Never reused after deletion. |
| `name` | User-visible display name; may come from the URI fragment. |
| `protocol` | VMess, VLESS, SSH, SOCKS5, HTTP, Trojan, or Shadowsocks. |
| `server`, `port` | Remote endpoint; port 1-65535. |
| `credential` | Legacy VLESS/VMess id, SSH/Trojan/Shadowsocks password, or proxy password; persisted with the profile. |
| `username` | Proxy username for SOCKS5/HTTP, Shadowsocks method (for example `aes-256-gcm`), or the legacy SSH login name. |
| `mux_enabled`, `mux_concurrency` | Per-profile multiplexing switch and stream limit (`1..=128`, default `8`); both are `#[serde(default)]` so older `profiles.json` files still load. |
| `slipstream_domain`, `slipstream_resolvers`, `slipstream_congestion`, `slipstream_keep_alive_ms`, `slipstream_authoritative`, `slipstream_cert_pin` | Slipstream (DNS-over-QUIC) settings: authoritative tunnel domain, resolver `ip:port` list (empty means dial `address:port` directly), `bbr`/`cubic`, keep-alive in ms (`100..=10000`), direct-UDP authoritative mode, and an optional certificate/SPKI pin. All are `#[serde(default)]`, so existing `profiles.json` files keep loading. |
| `ssh_username`, `ssh_password` | SSH login name and password. Empty `ssh_username` falls back to `username` on old files. |
| `ssh_private_key_path`, `ssh_key_passphrase` | OpenSSH/PEM key and optional passphrase; used instead of the password when the path is set. |
| `transport` | TCP, WebSocket, gRPC, or HTTP/2 as supported by the engine. |
| `security` | None, TLS, or Reality with SNI/ALPN/fingerprint fields. |
| `allow_insecure` | Skip TLS certificate and hostname verification; defaults to `false` and applies only to TLS. |
| `protocol_options` | Protocol-specific settings such as UUID, flow, encryption, or method. |
| `tags` | User labels for filtering. |
| `source` | Import source kind and optional sanitized URI, never raw credentials. |
| `created_at`, `updated_at` | Unix timestamps for display and migration. |

Credentials are persisted with their profiles in `profiles.json` so saved VLESS, VMess, SSH,
Trojan, SOCKS5, and HTTP profiles remain ready to connect after restart. Profiles saved before
`allow_insecure` existed load with the field defaulted to `false`. SSH profiles saved before the
SSH-specific columns existed migrate `username` and `credential` into `ssh_username` and
`ssh_password` in memory. The file is user-only:
mode `0600` with a `0700` directory on Unix, and current-user ACLs where Windows allows. OS
keychain storage may replace the plaintext file as future hardening, but it is not required for
the current schema. Never write a raw password, UUID, private key, or Reality key to logs or
error strings, and never include one in an engine event.

### 4.2 SSH tunnel profile

The planned tunnel profile contains `id`, `name`, `host`, `port`, `username`, authentication mode
(password or private key with an optional passphrase), local bind address and port, remote host
and port, host-key policy, keepalive settings, and enabled/auto-start flags.
The current engine opens SSH as an outbound using the main profile's username, password or
private key, and strict known-hosts verification. The separate tunnel page is not implemented.

### 4.3 UI state

`AppState` starts with an **empty** profile list: a missing `profiles.json` is a first run, not
a reason to invent demo endpoints, and an existing file is loaded verbatim. It contains the page
enum, profile list, selected profile/tunnel IDs, editor drafts,
validation errors, persisted settings (including the optional sudo password, the loopback
listener port, the TUN DNS server, and the LAN/IPv6 routing switches), the sudo prompt draft,
pending connect/disconnect requests, live connection state, log filters, host-check
form/results, and transient banners. It does not contain sockets, child handles, or runtime
locks.

### 4.4 Engine command and event surface

Conceptual command surface:

```text
EngineCommand
  Connect(Profile, ConnectionMode, NetworkOptions, Option<String>)
  Disconnect
```

`NetworkOptions` carries the connection's network choices — the validated loopback listener
port, the TUN DNS server, `bypass_lan`, and `block_ipv6_in_tun` — snapshotted from `AppSettings`
when the UI queues the command, so a settings edit never mutates a running connection. The
optional string is the sudo password for a Linux TUN worker. It is never placed in argv,
logged, or returned in an event. `EngineEvent::SudoAuthFailed` distinguishes rejected sudo
credentials from a generic start failure. Other events carry lifecycle transitions, traffic
deltas, and sanitized log lines.

### 4.5 Persistence

Persisted JSON has a `schema_version` and is stored as two files in the platform config
directory: `profiles.json` (profiles with their credentials; schema 2 adds persisted
credentials and schema 1 still loads with empty credentials) and `settings.json` (schema 4,
holding `save_sudo_password`, the optional plaintext sudo password,
`auto_set_system_proxy`, `local_socks_port`, `tun_dns_server`, `bypass_lan`,
`block_ipv6_in_tun`, `minimize_to_tray_on_close`, `connection_mode`, and
`auto_connect_on_startup`; schemas 1-3 still load and every new field falls back to its default:
`minimize_to_tray_on_close = true`, `connection_mode = "proxy"`, and
`auto_connect_on_startup = false`).
Settings are normalized on load: `local_socks_port` must be `1024..=65535` and
`tun_dns_server` must parse as an IPv4 address, otherwise the defaults `10808` and `1.1.1.1`
are used and the corrected values are written back on the next save. Writes are atomic: write
a temporary file in the same directory, flush and sync it, then rename over the target. On Unix
both files use mode 0600 and the directory uses 0700; readers repair permissions when possible.
Windows permissions are restricted to the current user where the platform allows. A newer
unsupported schema fails closed instead of being overwritten.

Location defaults:

| Data | Linux | Windows |
|---|---|---|
| Config | `$XDG_CONFIG_HOME/netrust/` or `~/.config/netrust/` | `%APPDATA%/netrust/` |
| State/logs | `$XDG_STATE_HOME/netrust/` or `~/.local/state/netrust/` | `%LOCALAPPDATA%/netrust/` |
| Runtime state | `$XDG_STATE_HOME/netrust/` or `~/.local/state/netrust/` | `%LOCALAPPDATA%/netrust/` |

`Cargo.lock` is committed because netrust is a binary application. Schema migrations are
additive and run before the UI shows profiles; a newer unsupported schema fails closed with a
clear message instead of being overwritten.

## 5. UI Requirements

The main window defaults to 1020 x 740 logical pixels with a minimum of 1000 x 640 and scales
with DPI, so a 1024 x 700 window renders every page without a clipped widget.

Navigation is a fixed 200 px left rail: the `NetRust` brand and `PRIVATE NETWORK` subtitle at the
top, five vertical entries (`Dashboard`, `Profiles`, `Tools`, `Logs`, `Settings`) with an accent
bar and tinted surface for the active page, and a compact two-row status card pinned to the
bottom. Row one is the status dot plus the connection state (`Connected` / `Connecting` /
`Disconnected`); row two is the loopback listener (`127.0.0.1:<local_socks_port>`) on the left
with a compact `Proxy` / `TUN` pill on the right. The pill never shares a row with the state text,
so no label can overlap inside the 200 px rail. The whole card, including its bottom margin, must
stay inside a 640 px-high window; rail items use 34 px rows and 3 px spacing to leave that room. Each page owns its vertical
scrolling; the dashboard fills the remaining height exactly and the log viewer virtualizes its
own rows.

Closing the window does not kill a live tunnel by default: with `minimize_to_tray_on_close`
enabled the close request is cancelled and the window is removed from view, while **Quit** in the
tray (or explicit application shutdown) stops any active route first. Without a system tray the
close request is honoured normally so the app can never become unreachable.

The hide primitive is platform-specific because Wayland compositors ignore
`ViewportCommand::Visible(false)` for an already-mapped surface, which would leave the window
stuck on screen when the user clicks `X`. On Linux the close request therefore cancels the close
and sends `ViewportCommand::Minimized(true)`; on Windows it sends
`ViewportCommand::Visible(false)` to remove the window from the taskbar. Every restore path —
the tray icon, **Show Window** in the tray menu, and the single-instance `SHOW_WINDOW` signal —
sends `Visible(true)`, `Minimized(false)`, and `Focus` so the window is raised again in both
behaviours.

Restoring a minimized window is best-effort on Wayland, where some compositors ignore
`Minimized(false)`. The Linux path therefore re-sends that command sequence for a few frames after
a restore request and adds a non-visual nudge: `RequestUserAttention(Informational)` plus
re-applying the current inner size to force a fresh surface configure. If a compositor still
refuses programmatic un-minimize, running the app under XWayland (`WINIT_UNIX_BACKEND=x11`) is the
documented fallback, where `Minimized`/`Visible` behave as they do on X11 and Windows.

Tray actions arrive on the tray service thread, so the tray keeps a cloned `egui::Context` from
the first status update and calls `request_repaint()` as soon as a menu item or icon click is
handled. That wakes `eframe` even when the compositor throttled rendering for a minimized window,
so `SHOW_WINDOW` is applied within one frame instead of waiting for the next incidental repaint.

### 5.1 Dashboard

- Two rows. The fixed 140 px control strip holds three balanced columns:
  1. **Endpoint:** profile dropdown, protocol/transport/security badges, and a Ping button with
     a live latency readout.
  2. **Session action:** the prominent START / STOP button, `SESSION TIME` as `00:00:00`, and a
     single `host:port` subtitle.
  3. **Routing mode:** a segmented `Proxy` / `TUN` toggle plus a concise gateway, tunnel, DNS, and
     IPv6 summary.
- The analytics card fills the remaining vertical space with a `LIVE TRAFFIC` header, download
  and upload speed plus session totals, the sample interval, and a full-height chart whose
  bottom time axis and padding are always visible. No fixed chart height may overflow the card.
- In Proxy mode, a `Set System Proxy` toggle persists the preference and applies or reverts the
  desktop proxy immediately, including while connected. The desktop setting is restored on STOP
  and on application exit; the preference remains for the next connection.
- With no saved profiles the control strip is replaced by an onboarding card: a short
  explanation plus **Import from Clipboard** and **Create Profile** actions. The analytics card
  stays visible underneath so the page never looks broken.
- Destructive stop actions require confirmation only when other users may depend on the listener.
- The dashboard shows no duplicate mode badge and no repeated `host:port` label: the routing
  summary owns the mode and the session column owns the endpoint subtitle.

### 5.2 Profiles

- List, search, tag-filter, create, edit, duplicate, delete, import, and export profiles. Rows
  render from the lightweight `ProfileRow` cache in two balanced zones with 14x12 padding: the
  left zone shows the protocol pill, title, and `ACTIVE`/`SELECTED` badge on row one and
  `host:port` plus transport/security tags on row two; the right zone is right-aligned and
  vertically centred and holds an end-to-end latency pill (`-- ms`, `32 ms`, `timeout`, or
  `error`, coloured by result) followed by
  fixed 28 px actions: Ping, Copy URI, QR, Connect/Disconnect, Edit, and Delete. Long titles and
  endpoints truncate inside their zone, so a row can never widen the list or overlap its
  neighbour.
- **QR** opens a modal that renders the exported URI as a QR matrix with the profile title and
  `Copy URI` / `Close` actions. The matrix is drawn with `ui.painter()`; no image crate or
  external encoder is involved.
- The empty list shows an onboarding card with **Import from Clipboard** and **Create Profile**
  instead of a "no matches" message.
- The add/edit modal is a scrollable, sectioned form: **General** (name, protocol, address,
  port), **Authentication** (protocol-specific: UUID/flow for VLESS, the ID for VMess, password
  for Trojan, AEAD cipher dropdown plus password for Shadowsocks, username plus an auth-type
  selector and password/key path for SSH, optional credentials for SOCKS5/HTTP),
  **Transport & TLS Security** (transport, security, SNI, ALPN, fingerprint, REALITY key/short
  id, WS/gRPC/H2 host and path, allow-insecure), and **Multiplexing** (enable Mux plus a
  `1..=128` concurrency `DragValue`). The scroll area shrinks with the window so the modal fits a
  1000x640 desktop without clipping its footer.
- Import accepts one URI at a time first; multi-line import is a later enhancement.
- Validation errors appear inline next to the field and summarize the malformed URI.
- Starting a profile is an explicit action. The connected row shows **Disconnect**, never
  Connect, and Connect stays disabled on other rows until the tunnel stops.
- Editing the active profile does not hot-reload it; the UI explains that the connection must be
  restarted.
- Secrets are masked by default and never shown in list rows or error banners.

### 5.3 Tools

- Host checker: a real bounded HTTP `HEAD` (5-second deadline), TLS for `https`, direct or
  active-proxy routing, status/headers/latency, timeout, and cancellation. A `405`/`501` reply to
  the `HEAD` retries once with `GET` and shows the retried result, so hosts that reject `HEAD`
  are not reported as failures. The response is shown
  in a scrollable monospace viewer at least 150 px tall so the full status line and every header
  are readable without truncation. Profile latency badges measure the real TCP handshake, with at
  most eight concurrent Test All probes.
- Payload generator: `Keep-Alive`, `Forward Host`, `Online Host`, and `Split` share one aligned
  two-column grid, and `Copy Payload` sits next to `Apply to Selected Profile`, which writes the
  preview into the selected profile's stored payload.
- SSH tunnel: select a tunnel profile, start/stop, local endpoint, last error.
- TUN: enable/disable when the platform and privilege model support it; otherwise the control is
  disabled with an explanation rather than failing after the click.
- Outbound diagnostics: active connector description, handshake result, and listener state.

### 5.4 Logs

- Level toggles for `INFO`, `OK`, `WARN`, `ERROR`, and `DEBUG` (debug is off by default), a text
  search across message, level, and module, a visible-line count badge, a follow-tail toggle, a
  copy-visible action, and clear.
- Rows wrap long messages instead of ending them with an ellipsis. Because wrapped rows have
  variable heights, the viewer computes each row's height from the monospace glyph width and
  paints only the rows inside the scroll viewport, keeping a 1,000-entry ring at O(visible rows).
- The UI keeps its own 1,000-line bounded `VecDeque` display buffer and appends drained
  engine events, dropping the oldest entry first. Copy preallocates one string.
- Autoscroll only when the user is already at the bottom.
- No log line may reveal passwords, UUIDs, keys, tokens, or complete credential-bearing URIs.

### 5.5 Settings

- Five stacked cards inside one vertical scroll area:
  1. **Network & Ports:** the loopback SOCKS5/HTTP listener port (`local_socks_port`,
     `1024..=65535`, default `10808`), the `Bypass LAN ranges` switch (`bypass_lan`), and the
     `Block IPv6 leaks in TUN mode` switch (`block_ipv6_in_tun`).
  2. **DNS Configuration:** the TUN DNS server (`tun_dns_server`, validated IPv4, default
     `1.1.1.1`) with `1.1.1.1`, `8.8.8.8`, and `9.9.9.9` presets.
  3. **TUN Privileges & Sudo:** a save-password toggle, a masked password field, Save, Clear
     Saved Password, a `Saved` / `Not saved` badge, and the stdin-only security guidance.
  4. **App Behavior:** the `Minimize to tray when closing` switch
     (`minimize_to_tray_on_close`, default on) with a short explanation of tray **Quit** versus
     hiding the window, plus `Auto-connect to last active profile on startup`
     (`auto_connect_on_startup`, default off). The routing mode used for that automatic
     connection is the persisted `connection_mode`, and the Dashboard/tray toggles write it to
     `settings.json` immediately.
  5. **Local Storage:** the config directory path, the settings/profiles file paths, and the
     enforced `0600` file / `0700` directory permissions.
- The sudo password is persisted only in `settings.json` and never logged.
- Turning the toggle off or clearing the saved password removes the secret from memory and disk.
- Network settings apply to the next connection; the card states that a running connection keeps
  the values it started with.

When START is pressed in TUN mode on Linux as a non-root user and no password is saved, a
centered `egui::Window` titled `Administrator Authentication Required` appears. It uses a masked
single-line password field; Enter submits. A checkbox reads `Save sudo password in Settings
(don't ask again)`, and the actions are `Cancel` and `Authenticate & Start`. The prompt dims and
blocks background input. Rejected sudo credentials clear the saved password, show the exact toast
`Incorrect sudo password`, and reopen the prompt.

### 5.6 System tray

- The tray is optional infrastructure: a platform without a tray host (or a headless run) logs
  one warning and continues, and no test requires a desktop tray daemon.
- Linux uses a StatusNotifierItem over D-Bus (`ksni`), which works on KDE and on GNOME/Wayland
  with an AppIndicator host extension; Windows uses the native Win32 tray (`tray-icon`).
- The icon is generated in-process from the brand mark; the tooltip is live and reads
  `NetRust — <state>` (`Connected`, `Connecting`, `Disconnected`) plus the routing mode.
- Menu actions: **Show Window**, **Connect** / **Disconnect**, **Switch Mode (Proxy / TUN)**,
  and **Quit**. Quit stops an active route, restores the desktop proxy, and exits with status 0.
- Activating the icon (left click) shows and focuses the window, exactly like the single-instance
  `SHOW_WINDOW` signal.

### 5.7 Interaction rules

- Every command is submitted from the UI thread with `try_send` and an immediate local busy
  state. Never call `.await` or block on a channel in a widget callback.
- Long operations are represented by `Starting`, `Stopping`, and `Failed` states, not by a
  frozen frame.
- Do not run file pickers, DNS lookups, or config writes in `update()`; route them through the
  engine or perform them before the UI starts.
- Prefer keyboard-focusable controls and readable labels; animations must not gate correctness.

## 6. URI Parser (`src/parser.rs`)

The parser is a pure function over untrusted text. It performs no I/O, no DNS, no network calls,
and no logging of input. It returns a typed `ParseError` and, where canonical export is defined,
a round-trippable profile.

### 6.1 Supported schemes

| Scheme | Input shape | Notes |
|---|---|---|
| `vmess://` | Base64 of the v2rayN JSON object | URL-safe and standard base64, padded or unpadded; JSON field validation; `allowInsecure` accepts a boolean, `1`, or `"1"`/`"true"`. |
| `vless://` | URL with relaxed id user info and query parameters | TLS/Reality, TCP/WebSocket, SNI, ALPN, fingerprint, flow, and an explicit `insecure`/`allowInsecure` override. |
| `trojan://` | URL with password user info and query parameters | TLS is mandatory (the adapter always performs a TLS handshake); SNI, ALPN, `tcp`, and insecure override only when explicit. |
| `ss://` | `ss://base64(method:password)@host:port#name`, `ss://method:password@host:port#name`, or legacy `ss://base64(method:password@host:port)#name` | AEAD methods only (`aes-128-gcm`, `aes-256-gcm`, `chacha20-ietf-poly1305`, `xchacha20-ietf-poly1305`, `2022-blake3-*`); the method is stored in `username`, the password in `credential`, and SIP003 `plugin=` parameters are rejected. |
| `mux query` | `mux=1&mux_concurrency=8` on any query-bearing scheme, or `mux`/`mux_concurrency` in the VMess JSON | Round-trips through `export_uri`; omitted while mux is disabled. |
| `slipstream://` | `slipstream://[user@]host:port?domain=...&resolvers=...&cc=bbr&sni=...&alpn=...&insecure=1&keepalive=400#name` | Optional `user` is the auth token (`credential`). Query keys: `domain`, `resolvers` (comma separated), `cc` (`bbr`/`cubic`), `sni`, `alpn`, `insecure`, `keepalive` (ms), `auth`/`token`, `pin`, `authoritative`.
| `slipstream+ssh://` | `slipstream+ssh://sshuser[:password]@host:53?domain=...&...` | The QUIC+TLS outer tunnel carries an inner SSH session; the inner SSH port is fixed at `22` until the transport lands and can carry a configurable endpoint.
| `ssh://` | `ssh://user:password@host:port` or `ssh://user@host:port` | Imports an SSH outbound profile. The password is persisted with the profile; a private key path and optional passphrase are entered in the profile editor. |

Unsupported schemes fail with `UnsupportedScheme`. Unknown query keys may be ignored with a
warning, but unknown transport/security values are hard errors because silently downgrading
security is unsafe.

### 6.2 Validation rules

- Reject empty input, NUL bytes, and input longer than 16 KiB.
- Limit decoded Base64/JSON to 64 KiB before allocation; reject invalid characters and bad padding.
- Validate hostnames/IPs, port ranges, enum values, and required fields. VLESS/VMess ids are
  any non-empty string up to 30 bytes, plus canonical 32/36-character UUIDs.
- Percent-decode exactly once using the `url` crate; never hand-roll URL parsing.
- TLS certificate verification is on by default. `allowInsecure` is accepted only as an explicit
  per-profile opt-in and is surfaced as a warning in the UI.
- Reject plugin names, transport names, and executable paths that are not on the supported lists.
- Never interpolate parsed values into a shell command. The parser produces data only.
- Error messages name the failing field, not its value.

### 6.3 Tests

Required fixtures include: valid VMess JSON; padded/unpadded Base64; malformed JSON; empty and
overlong ids; IPv6 hosts; missing ports; percent-encoded passwords; unknown security; overlong input;
decompression-free Base64 size limits; and credentials that must not appear in `Debug` output.
Canonical export tests must show that non-secret fields survive a parse/export/parse round trip for
`vless://`, `vmess://`, `trojan://`, `ssh://`, `socks5://`, `http://`, and both `ss://` forms
(SIP002 and legacy Base64).

## 7. Core Modules

### 7.1 `proxy_server.rs` - local mixed proxy

The module owns a stable, loopback-only local listener for apps that do not speak the outbound
protocol.

- Auto-detect SOCKS5 and HTTP CONNECT on one port, default `127.0.0.1:10808`.
- SOCKS5: CONNECT and UDP ASSOCIATE with no-auth; BIND returns a clear unsupported-command
  error. Inbound username/password authentication is a later feature. UDP replies bind an
  ephemeral `127.0.0.1` relay port, lock the association to the first loopback client source,
  and stay alive until the controlling TCP stream closes.
- HTTP: CONNECT plus absolute-form plain-HTTP proxying (`GET http://host:port/path HTTP/1.1`).
  For an absolute-form request the listener connects to the request target through the active
  outbound, rewrites the request line to origin-form, keeps the remaining headers and any early
  body bytes, and relays the response until the upstream closes, so a browser configured with the
  mixed listener as its HTTP proxy works without a CONNECT tunnel. A non-absolute, non-CONNECT
  method still receives `405`; malformed requests receive `400` and failed or timed-out targets
  receive `502/504`.
- Preserve hostnames end-to-end so remote DNS resolution happens at the outbound, not locally.
  This is a DNS-leak requirement.
- Local-only destinations are refused before any outbound socket is opened, because forwarding
  them would push non-routable traffic to the upstream proxy. The blocked set is IPv4 multicast
  `224.0.0.0/4` (including mDNS `224.0.0.251:5353`), `255.255.255.255/32`, link-local
  `169.254.0.0/16`, and loopback `127.0.0.0/8`; IPv6 multicast `ff00::/8` (including
  `[ff02::fb]:5353`), link-local `fe80::/10`, and `::1/128`; plus the `localhost` name. SOCKS5
  answers `0x02` (not allowed by ruleset), HTTP answers `403`, and UDP associations drop the
  datagram; each rejection is logged at debug level so an mDNS burst cannot flood the Logs page.
- Relay bytes with two 64 KiB `copy_bidirectional_with_sizes` buffers per connection and
  half-close propagation. Set `TCP_NODELAY` on accepted clients and upstream sockets. Enforce a
  10 s client header timeout, a 25 s connect deadline, and a 256-connection cap. Request and
  reply heads are read in buffered chunks with a 16 KiB cap, never one byte per syscall. Idle timeout and
  an active-connection gauge are pending.
- UDP ASSOCIATE parses RFC 1928 IPv4, domain, and IPv6 headers (rejecting `FRAG != 0`), keeps at
  most 64 target sessions with bounded 8-datagram queues, drops payloads larger than 16 KiB
  before queueing them, and expires idle sessions after 60 s. Per-association
  "opened"/"closed" lifecycle lines are debug-level; only rejections and failures reach
  info/warn so the Logs page stays actionable.
  Unsupported upstreams are rejected with SOCKS5 status `0x07` and a debug log; per-target
  failures cool down for 5 s instead of spawning a handshake per datagram.
- Count bytes atomically in both directions of the outbound transport and sample them every
  250 ms. A one-second four-bucket window divides by exact `Instant` elapsed time and applies a
  `0.4 * window + 0.6 * previous` EMA; idle directions snap to zero after one second. When the
  bounded event queue rejects a sample, its bytes are folded into the next delivered sample so
  the session totals stay exact.
- The listener must be restartable without changing the configured port; if the port is taken,
  fail the start instead of silently choosing another port.
- Bind only to `127.0.0.1`. Non-loopback binding is intentionally unimplemented.

The listener terminates the local proxy handshake and relays to the active `OutboundConnector`.
It does not implement VLESS, VMess, SSH, SOCKS5-outbound, or HTTP-outbound framing; those live in
`xray_engine.rs`.

### 7.2 `xray_engine.rs` - native outbound engine

- Define a unified `OutboundConnector` trait with `connect(Target) -> BoxedStream`, optional
  `supports_udp()`/`connect_udp(Target) -> BoxedUdp`, and a sanitized `describe()` label. Every
  profile type implements the same boundary.
- VLESS, VMess, Trojan, and Shadowsocks use `meow-proxy` adapters. Trojan owns its own TLS
  handshake (SHA-224 password hash, mandatory TLS); Shadowsocks owns its AEAD cipher and takes
  the method from `username` and the password from `credential`. TLS and REALITY use
  `meow-transport` with SNI, ALPN, browser fingerprint, REALITY public key, and short ID.
  WebSocket uses the configured `Host` and decoded path, and is layered after TLS when both are
  present; gRPC uses `path` as the service name and h2 uses `path` plus `host` as the authority
  candidates, both layered after TLS.
- Non-canonical VLESS/VMess ids are mapped to RFC 4122 UUIDv5 with the Nil namespace and SHA-1,
  matching Xray's relaxed-id behavior. Canonical 32/36-character UUIDs are decoded directly.
- SSH uses `russh-extra` with password or private-key authentication and `direct-tcpip`; SOCKS5
  and HTTP CONNECT outbounds are implemented directly on Tokio sockets. Trojan and Shadowsocks
  run on the same `TcpDialer` boundary, so TUN mode still pins their sockets to the physical
  interface address. The HTTP CONNECT outbound
  reads the proxy reply head through a small buffered reader capped at 16 KiB, which keeps early
  target bytes buffered and removes the one-syscall-per-byte header read.
- UDP rides the selected VLESS/VMess adapter (`Cmd::Udp`, with Mux.Cool for VLESS Vision), the
  Trojan UDP_ASSOCIATE relay, the Shadowsocks UDP relay, or the SOCKS5 upstream UDP relay. HTTP and SSH outbounds report no UDP capability and are rejected at
  association time; a VLESS/VMess transport that cannot carry datagrams fails per target with a
  debug log instead of affecting TCP.
- Per-profile mux: VLESS, VMess, Trojan, and Shadowsocks build their adapters with the meow
  multiplexer (`MuxOptions` capped at `mux_concurrency`), so many TCP streams share one tunnel
  session. Transports that already multiplex (gRPC, HTTP/2) skip the extra layer, and protocols
  without mux support (SSH, SOCKS5, HTTP) fall back to single streams; both cases log once at
  debug level so the behaviour stays discoverable without noise. Multiplexing never changes the
  credential or TLS configuration of the underlying adapter.
- Accept `tcp`, `ws`, `grpc`, and `h2` transports for VLESS and VMess. Trojan and Shadowsocks
  only support `tcp`; a profile that pairs them with another transport is rejected with a clear
  error, and the profile editor reports the same restriction before saving. Shadowsocks does not
  use TLS, so a Shadowsocks profile with `security` other than `none` is rejected rather than
  silently downgraded. An unknown Shadowsocks method fails at connector build time with the
  adapter's own cipher error.
- Run on one named `netrust-engine` thread with a two-worker Tokio runtime. Commands arrive on a
  bounded channel; events leave on a bounded channel drained by the UI. Lifecycle events take
  priority over droppable logs and traffic samples when the queue is under pressure.
- Start order: validate profile -> build connector -> bind `127.0.0.1:<local_socks_port>`
  (default `10808`) -> run a real handshake probe to the profile's own `address:port` endpoint
  -> spawn the ingress listener -> publish `Connected`. The probe reuses the configured endpoint so no unrelated third-party host
  is contacted; a failed or timed-out probe is logged as a warning with the listener still
  starting, because the probe is advisory and real failures surface on the first proxied
  connection.
- A failed or cancelled start drops the listener and connector, emits one sanitized `Failed`
  event, and leaves no task behind.
- Stop aborts startup or the listener task and all per-connection relays. Never log credentials,
  UUIDs, passwords, or complete URIs.
- Only one route may be active. A new `Connect` stops the previous route first.

### 7.3 `ssh_tunnel.rs` - SSH forwarding

- The SSH outbound is implemented in `ssh_tunnel.rs` with `russh-extra`; no OpenSSH process is
  started.
- Password authentication and OpenSSH/PEM private-key authentication (with an optional
  passphrase) are supported. Credentials are persisted with the profile in `profiles.json` and
  never written to logs or events. The separate tunnel page remains pending.
- Host keys are verified against `~/.ssh/known_hosts` (or `%USERPROFILE%\\.ssh\\known_hosts`)
  with strict known-hosts policy. An unknown key fails closed; there is no trust-on-first-use
  prompt yet.
- Create only `direct-tcpip` channels. Do not execute remote commands, open a shell, or forward
  the SSH agent.
- One authenticated session is shared by every outbound connection; each connection opens an
  independent channel. Closing a stream closes its channel, and stopping the route disconnects
  the session.
- Apply 15 s connect and 15 s channel-open deadlines, send keepalive pings every 20 s, and count
  channel bytes into the live traffic counters. Channel caps, reconnect backoff, and connection
  counts are pending.

### 7.4 `tun_mode.rs` - TUN mode

TUN mode keeps the loopback SOCKS5/HTTP listener active and bridges L3 traffic through
`tun2proxy`. It is selected explicitly on Home; Proxy Mode does not create a TUN device or change
routes.

On Linux the GUI process stays unprivileged. It owns the loopback listener and launches the same
executable through sudo as a headless worker:

```text
sudo -S -p "" <current_exe> --tun-worker --socks-port <local_port> --server-host <pinned_ipv4> \
    --dns-server <tun_dns_server> --bypass-lan <true|false> --block-ipv6 <true|false>
```

Only non-secret routing choices travel in argv; the sudo password stays on stdin.

The password is written to the child's stdin followed by a newline; stdin then remains open as the
lifecycle pipe. The worker prints exactly `TUN_READY` on stdout once routes, tun2proxy, and
virtual DNS are active. Stdout is reserved for that protocol line; diagnostics go to stderr with a
`[TUN]` prefix. The worker waits for `STOP` or EOF on stdin, then restores routes and DNS and
exits. If the worker exits before readiness, the parent reports the failure; English sudo
rejections (`Sorry, try again`, `incorrect password`) are classified as authentication failures.
A password is never passed in argv or written to a log.

- Linux uses `tun0` on `/dev/net/tun`; Windows uses a Wintun adapter named `netrust0` and requires
  `wintun.dll` next to the executable. The default tunnel layout is `198.19.255.1/32` with the
  on-link subnet `198.19.255.0/24` and virtual peer `198.19.255.2`; Windows runs the Wintun
  subinterface at MTU 1400 while Linux keeps 1500. The `/32` tunnel address keeps the connected
  route narrow so the LAN bypasses still win.

  The default is chosen from the RFC 2544 benchmarking range (`198.18.0.0/15`), which no real
  LAN uses, so the on-link subnet cannot collide with a home router on `10.0.0.0/24`,
  `172.16.0.0/12`, or `192.168.0.0/16`. Before the device is created the worker probes the
  route table for an existing route to `198.19.255.0/24`; when another interface already owns
  it, the worker logs a warning and falls back to the legacy `10.0.0.0/24` layout
  (`10.0.0.1` tunnel address, `10.0.0.2` peer). The selected layout, the probe result, and
  every derived address are logged.
- Before changing routes, resolve the active profile server through the system resolver and pin
  the connector to that IPv4 address. The original hostname is retained for TLS SNI and the
  WebSocket Host header so certificate and virtual-host checks still use the configured name.
- Detect the physical IPv4 default gateway, its interface index, and its local source address.
  Install `<server>/32 via <gateway> dev <interface>` first (unless an exact route already
  exists), then, only while `bypass_lan` is enabled, LAN bypass routes for `10.0.0.0/8`,
  `172.16.0.0/12`, and `192.168.0.0/16` via that gateway so local services remain reachable,
  then `0.0.0.0/1` and `128.0.0.0/1` through the TUN device. With `bypass_lan` disabled the
  tunnel is a full tunnel for private ranges too, and the skipped bypasses are logged. The `/32` TUN address avoids a wider connected route shadowing the LAN
  bypasses. Never replace or delete `0.0.0.0/0`; automatic recovery must stay intact while TUN
  runs. When the sudo worker's lifecycle pipe closes, give it up to 1,500 ms to delete its
  routes before killing its process group.
- On Windows, resolve the exact Wintun interface index after the adapter is created by matching
  the `netrust0` adapter name, falling back to the assigned tunnel address. Set that
  subinterface to MTU 1400, add the on-link subnet route, and point both IPv4 split defaults at
  the selected virtual peer gateway with metric 1 using `netsh interface ipv4 add route ...
  store=active`. Also add `224.0.0.0/4` through the physical gateway so mDNS/LLMNR
  never enters Wintun. On teardown, delete the split routes, the on-link subnet, and the
  multicast bypass with `netsh interface ipv4 delete route`; bind the server `/32` and LAN
  bypasses to the physical default gateway's `IF <default_if_index>`. The resolved indices and
  every installed route are emitted to the Logs tab.
- In TUN mode, bind outbound TCP and UDP sockets to the detected physical local IPv4 address
  before connecting, including the VLESS/VMess direct dialer and the SOCKS5/HTTP proxy sockets.
  Limit simultaneous VLESS/VMess TCP+TLS+WebSocket handshakes to 16 with a Tokio semaphore so a
  large browser startup burst does not trigger upstream TLS EOF or WSAECONNRESET errors.
- While TUN is active and `block_ipv6_in_tun` is enabled (the default), install `::/1` and
  `8000::/1` through the TUN device so IPv6 traffic cannot escape through the physical adapter. Windows uses `netsh interface ipv6 add route`;
  Linux uses `ip -6 route add <prefix> dev <tun name>` through the sudo worker's privileged
  context. tun2proxy has IPv6 disabled, so the routes act as a blackhole. Both routes are
  skipped when the exact route already points at the TUN device, and are deleted on stop,
  startup failure, bridge failure, or drop; an install or delete failure is logged and the
  IPv4 tunnel keeps running.
- tun2proxy forwards non-DNS UDP (QUIC/HTTP3, WebRTC, games) through a SOCKS5 UDP ASSOCIATE per
  flow, with a 120 s idle timeout. The local relay counts only payload bytes in both directions.
- Enable tun2proxy virtual DNS (`198.18.0.0/15`) so every UDP port-53 packet that
  reaches the TUN is answered inside the bridge. The virtual DNS address is `198.18.0.1`,
  deliberately outside the `/32` TUN address and outside the on-link TUN subnet, so the query
  is routed into the device instead of delivered to a local address. After the routes and bridge
  are up, best effort resolver handoff points systemd-resolved (`resolvectl`) or the Wintun
  adapter (`netsh`) at the configured `tun_dns_server` (default `1.1.1.1`, validated as an IPv4
  address) and restores the previous resolver on teardown; the query itself travels through the
  split-default routes, so it stays inside the tunnel. If that handoff is unavailable, DNS sent to a
  loopback stub resolver or to a LAN resolver reached through a more-specific physical route
  can still bypass the TUN.
- A route guard removes only routes it added: the two IPv4 `/1` routes, the two IPv6 `/1`
  routes on Windows and Linux, the LAN bypasses, and the temporary server `/32` on STOP, startup
  failure, bridge failure, or engine drop. Pre-existing routes are preserved. Each add/remove step is logged
  with its target, interface index, and outcome.
- Windows TUN still needs Administrator; the sudo worker path is Linux-only. Linux needs either
  `CAP_NET_ADMIN` on the GUI or the sudo worker above. Starting the GUI as root bypasses the
  prompt and uses the in-process bridge. Setup errors append platform guidance when the OS reports
  EPERM or Access Denied.
- First release scope is IPv4 with full-tunnel routing. IPv6 is deliberately blackholed into the
  TUN device on both Windows and Linux while TUN is active, so dual-stack hosts cannot leak IPv6
  around the tunnel; per-application split tunneling still requires a separate acceptance test
  and a spec update. Non-DNS UDP requires an upstream protocol/flow that can
  carry datagrams; otherwise the local UDP association is refused and TCP still works.
- Logging must not expose packet contents or credentials.

### 7.5 `system_proxy.rs` - desktop proxy integration

- `SystemProxyGuard::enable(socks_port, http_port)` snapshots the platform state before changing
  it. `restore()` writes the snapshot back, and an active guard retries on `Drop`.
- `SystemProxyController` owns that guard on a dedicated worker thread. The UI queues enable or
  restore requests and drains completion events, so a slow `gsettings` or registry call never
  blocks rendering. Dropping the controller requests the final restore and then waits at most
  2 s for the worker to exit; the shutdown restore shares that single 2-second deadline across
  its `gsettings` calls (each call gets the remaining budget) instead of 5 s per call, so a hung
  desktop proxy backend can never stall application exit.
- The controller receives the validated loopback listener port from settings
  (`local_socks_port`), not a hard-coded `10808`.
- Linux uses `gsettings get/set org.gnome.system.proxy` for `mode`, SOCKS host/port, HTTP/HTTPS
  host/port, and `ignore-hosts`. It sets mode `manual`, loopback listeners, and the bypass list
  `localhost`, `127.0.0.0/8`, `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`. If
  `gsettings` or its proxy schema cannot be read, the current proxy environment variables are
  snapshotted and replaced as a process-local fallback, then restored exactly.
- Windows snapshots `HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings`
  `ProxyEnable`, `ProxyServer`, and `ProxyOverride`, preserving their registry types and raw
  bytes. It enables the HTTP listener, sets the bypass list, and calls `InternetSetOptionW` with
  `INTERNET_OPTION_SETTINGS_CHANGED` and `INTERNET_OPTION_REFRESH`.
- The guard is applied only for a connected Proxy-mode session. An enable failure disables the
  preference and reports a sanitized error; a restore failure is retried every five seconds and
  again on exit.

### 7.6 `host_checker.rs` - reachability tools

- Resolve A/AAAA records and measure DNS latency.
- **Profile delay is an end-to-end measurement, not a TCP handshake.** The engine builds the
  profile's real outbound connector (VLESS/VMess/Trojan/Shadowsocks/SSH/SOCKS5/HTTP), sends
  `GET /generate_204` with `Host: www.gstatic.com` through the tunnel, and times the response head
  under an 8-second deadline. A `204` or `200` reply reports the measured latency; a handshake
  failure, a timeout, or any other status reports `timeout`/`error` on the profile pill and logs
  the concrete reason instead of a misleading SYN time. Only the response head is read (16 KiB
  cap), so no body is downloaded. `Test All` keeps the same bounded concurrency (8) and runs each
  profile through its own connector.
- The HTTP `HEAD` probe is advisory, not a verdict: a `405 Method Not Allowed` or `501 Not
  Implemented` response triggers one automatic `GET` retry on a fresh connection. Only the
  response head is read (capped at 16 KiB) and the stream is dropped immediately, so a large body
  is never downloaded.
- Optional TLS handshake mode reports certificate subject/expiry without bypassing verification.
- Do not use raw ICMP in the first release; it needs privileges and behaves inconsistently.
- Checks are cancellable, and leaving the Tools page or starting a new batch cancels stale work.
- Validate host input and never pass it to a shell. Results are displayed per host and are not
  written to disk by default.

### 7.7 `instance.rs` - single instance and wake-up

- `claim_in(config_dir)` binds the endpoint before the engine exists: a Unix domain socket at
  `instance.sock`, or a loopback listener whose port is written to `instance.port` on Windows.
- The primary serves one line per connection and answers `OK`: `SHOW_WINDOW` raises the window,
  `PING` only proves liveness. The signal is delivered to the UI thread through an atomic flag
  that the app drains once per frame.
- A secondary process sends `SHOW_WINDOW`, waits for `OK`, never binds the proxy port, never
  writes settings or profiles, and exits with status `0`.
- A socket or port file that nobody answers is stale; the claimant removes it and continues, so
  a crashed process cannot lock the user out. Dropping the guard wakes and joins the server
  thread and removes the socket.

### 7.9 `slipstream.rs` - DNS-framed QUIC tunnel (framing landed, transport pending)

- Slipstream tunnels QUIC datagrams inside DNS queries. Outbound QUIC datagrams are encoded as
  `base64url(payload)` in one or more DNS labels, appended to the authoritative
  `slipstream_domain`, and sent as `TXT` queries to one of the configured resolvers (the future
  transport rotates them). Responses are parsed as standard DNS answers and the concatenated
  `TXT` character-strings are base64url-decoded back into QUIC datagrams. One DNS name carries at
  most ~180 payload bytes, so a full QUIC datagram needs multi-query reassembly; the codec
  rejects payloads that do not fit instead of truncating, and that reassembly is part of the
  unimplemented transport. `authoritative` mode sends
  the same packets straight to `address:port` without a recursive resolver. The wire format is
  implemented in `src/core/slipstream.rs` and covered by round-trip tests.
- **Not wired yet:** the `quinn`/`rustls` endpoint, the custom `AsyncUdpSocket` bridge, congestion
  control, certificate pinning, per-target bidirectional streams, and the SSH-over-QUIC chaining
  are specified here but not implemented. `build_connector_with` rejects both Slipstream
  protocols with an explicit `Slipstream transport is not wired into the engine yet` error
  instead of silently downgrading, and the editor still allows saving and exporting the profiles.
- TUN-mode loop prevention is a hard requirement for the transport: the UDP socket must bind the
  physical IPv4 address from `NetworkOptions` so encapsulated packets never re-enter the TUN.

### 7.8 Resource state machines

Each managed resource uses the same states: `Stopped`, `Starting`, `Running`, `Stopping`, and
`Failed(reason)`. Transitions are serialized by the engine supervisor.

Start order for a profile: validate profile -> build connector -> bind the loopback listener ->
run a real outbound handshake probe -> spawn proxy ingress -> publish `Connected`. Stop order is
the reverse. If any step fails, already-started resources are torn down and one sanitized `Failed`
event reports the first actionable error.

## 8. Security and Privacy

netrust handles credentials and listens on the user's machine. Safe defaults are mandatory.

- **Network exposure:** listeners bind to loopback by default. Non-loopback binding is opt-in,
  requires authentication, and shows a persistent warning in the UI.
- **Secrets:** profile credentials are persisted in the user-only `profiles.json`; the optional
  sudo password is persisted in the user-only `settings.json`, both described in 4.5. Redact
  known secret values before logging; do not log raw URIs, process command lines containing
  secrets, or generated config contents. OS keychain storage is optional future hardening.
- **Files:** profiles, settings, and future logs use user-only permissions. Writes are atomic;
  directories are created with mode `0700` and files with `0600` on Unix.
- **Process execution:** the native engine starts platform networking utilities (`ip`,
  `route`, `netsh`, `resolvectl`, `ipconfig`) only in TUN mode, with argument arrays and no
  shell. The app may start `gsettings` with argument arrays to apply the optional desktop proxy.
  On Linux it may start this executable through a fixed absolute sudo path as the `--tun-worker`
  child; the password travels only on stdin. The loopback proxy itself starts no other child
  process.
- **Untrusted URIs:** size limits, strict validation, no decompression bombs, no plugin commands,
  and no automatic network access during parsing.
- **TLS:** certificate validation is on by default. Insecure mode is per-profile, explicit, and
  visibly marked.
- **SSH:** host-key verification is mandatory; trust on first use requires a user action.
- **Privilege:** the Linux GUI stays unprivileged and uses the sudo worker in 7.4; it never
  changes its own effective user. Run as root (or with `CAP_NET_ADMIN`) it uses the in-process
  bridge. Windows TUN still requires an Administrator launch.
- **Privacy:** no telemetry, analytics, or remote logging. The app contacts only the configured
  endpoint and its own loopback listener; the startup handshake probe reuses that endpoint and
  never a third-party host.
- **Supply chain:** commit `Cargo.lock`, review new dependencies, and run `cargo deny` or
  `cargo audit` in release CI. BoringSSL is vendored and compiled by `boring-sys`.

## 9. Logging and Error Reporting

- Log levels: `error`, `warn`, `info`, `debug`, `trace`. Default is `info`; debug is opt-in.
- The in-memory ring keeps 1,000 entries. When full, the oldest entry is dropped.
- File logging is optional and local. Rotate at 10 MiB, keep at most three files, and never write
  secrets. A missing log directory is created with user-only permissions.
- Event publication is sampled only for byte traffic (250 ms, one-second window, EMA smoothed).
  Lifecycle transitions are prioritized; log and traffic events may be dropped when the bounded
  event queue is nearly full so the UI can always catch up.
- Default `info` output is reserved for actions and failures: route lifecycle, listener state,
  rejections, and errors. Per-association and per-datagram detail (SOCKS5 UDP ASSOCIATE
  opened/closed, datagram drops, per-target cooldowns) is debug-only.
- Errors shown to users have a short action-oriented summary. Technical details go to the log and
  an expandable details area, sanitized.
- Install a panic hook that writes a sanitized panic record before exit. Panics in engine tasks
  are caught by the supervisor and reported as task failures.
- Startup failures (bad profile, missing credential, bind conflict, failed handshake) produce a
  readable error in the Logs page and a toast, not a blank window.

## 10. Performance Budgets

Targets are measured on a release build on a modern 4-core machine; the in-process engine is
included in the app's memory accounting.

| Scenario | Target |
|---|---|
| First frame after launch | under 1.5 s from process start on SSD |
| Idle UI, engine stopped | under 1% of one CPU core; no scheduled redraws |
| Active UI, stats visible | under 3% of one CPU core at 20 Hz on Home, 4 Hz elsewhere |
| App RSS, idle | under 120 MiB |
| UI frame work | under 8 ms typical; never block on I/O |
| Proxy CPU overhead | under 10% of one core at 100 Mbps loopback relay |
| Log memory | bounded by the 1,000-entry ring and capped message sizes |
| Channels/tasks | bounded queues, bounded connection caps, no growth without limit |

Verification uses OS CPU/memory tools and a loopback throughput test. A regression that violates
a budget blocks release unless the spec is amended with evidence.

## 11. Build, Run, and Quality Gates

### 11.1 Prerequisites

- Rust stable 1.95 or newer with Cargo; `rustfmt` and `clippy` components.
- Linux: an OpenGL driver/runtime and the X11 or Wayland development libraries required by
  eframe/winit, plus `pkg-config`, CMake 3.20+, a C/C++ toolchain, and libclang for bindgen.
- Windows: the MSVC Rust toolchain, Visual Studio Build Tools with the C++ workload, CMake, and
  LLVM/libclang (the `libclang.dll` must be discoverable).
- If libclang is in a nonstandard prefix, set `LIBCLANG_PATH`; if its standard C headers are
  outside the detected sysroot, set `BINDGEN_EXTRA_CLANG_ARGS` with the include paths.

### 11.2 Commands

```bash
# Linux builds need CMake, a C++ compiler, and libclang for boring-sys.
cargo run
cargo build --release
cargo fmt --all -- --check
cargo clippy --all-targets --all-features -- -D warnings
cargo test --workspace
cargo test --doc --workspace
```

The binary is `target/debug/netrust` or `target/release/netrust` (`netrust.exe` on Windows).

### 11.3 CI gates

Run on Linux and Windows:

1. `cargo fmt --all -- --check`
2. `cargo clippy --all-targets --all-features -- -D warnings`
3. `cargo test --workspace`
4. `cargo build --release`

Release CI additionally checks dependency advisories and licenses.
No `unsafe` is allowed without a `// SAFETY:` comment and a safe abstraction at the module
boundary. Prefer `#[expect]` over `#[allow]` for any intentional lint suppression.

### 11.4 Dependency policy

The current dependency set is deliberate:

- `eframe` with glow for the native GUI.
- `tokio` with `rt-multi-thread`, `sync`, `time`, `net`, `io-util`, and `macros` features.
- `serde` and `serde_json` for typed persistence.
- `url`, `base64`, and `percent-encoding` for URI parsing.
- `meow-common`, `meow-proxy`, and `meow-transport` for VLESS/VMess/Trojan/Shadowsocks and
  TLS/WS/REALITY/gRPC/h2. `meow-proxy` is built with the `vless`, `vless-vision`, `vmess`,
  `trojan`, `ss`, and `mux` features; `meow-transport` adds `grpc` and `h2`, which pull in `h2`
  and `http`. The Shadowsocks AEAD implementation (`shadowsocks` crate) arrives transitively
  through `meow-proxy`'s `ss` feature and is not a direct dependency.
- `russh-extra` for SSH `direct-tcpip`.
- `sha1` for RFC 4122 UUIDv5 mapping of relaxed VLESS/VMess ids.
- `async-trait` for the connector boundary.
- `qrcode` with `default-features = false` for the profile QR modal: it renders a module matrix
  only, so no image codec, PNG encoder, or image crate enters the build.
- `ksni` on Linux for a StatusNotifierItem tray over D-Bus, and `tray-icon` on Windows for the
  Win32 notification area. Both are platform-target dependencies; Linux builds never compile
  `tray-icon` and Windows builds never compile `ksni`.

Do not add a second GUI toolkit, async runtime, logging framework, HTTP stack, or webview without
a spec update. BoringSSL is a transitive build dependency of `meow-transport`; changing the TLS
backend or enabling additional transports requires a spec update.

## 12. Testing Strategy

### 12.1 Unit tests

- URI parsing: valid, malformed, oversized, wrong scheme, bad Base64, invalid ports/ids, IPv6,
  percent encoding, security downgrade attempts, and redaction of secret fields.
- QR export: every supported protocol's `export_uri` output encodes into a non-empty QR matrix.
- Delay test: a local mock tunnel returning `204` reports a real end-to-end latency, while a
  `503` reply or a failed handshake reports `error` with the reason.
- Routing mode: switching to TUN persists across a settings reload, schema 1-3 files keep every
  existing value and default the new fields, and startup auto-connect reuses the restored mode.
- Mux: profile defaults (`false`/`8`), URI query round trips, and connector builds with the mux
  option applied.
- Slipstream: DNS query/response framing round trips (encode → decode returns the original QUIC
  datagram, oversized payloads split across labels, malformed responses rejected), `slipstream://`
  and `slipstream+ssh://` URI round trips, profile-field defaults from legacy JSON, editor
  validation for the domain/resolvers/SSH credentials, and a headless editor render at 1024x700.
- Single instance: the first claim wins, the second claim is detected as a secondary, and the
  primary receives the `SHOW_WINDOW` wake-up.
- First run: a missing `profiles.json` starts with an empty list and the empty-state actions are
  available; an existing file is never rewritten on load.
- Model serialization: schema round trips, missing/unknown fields, migration behavior, and
  credential/Reality-field persistence.
- Engine validation: id normalization, UUIDv5 mapping, REALITY key/short-id, target authority,
  WebSocket path, and ALPN parsing.
- Engine state machine: legal/illegal transitions, start rollback order, command rejection during
  shutdown, and queue-full behavior.
- Redaction: known secrets never appear in formatted errors, logs, or debug output.

### 12.2 Integration tests

- Start the proxy on an ephemeral loopback port and exercise SOCKS5 CONNECT and HTTP CONNECT
  against a local echo server; assert byte counts, timeouts, and unsupported-command errors.
- Test the command/event bridge: backpressure, generation-guarded startup, coalescing, and
  clean shutdown.
- Test connector handshakes against disposable local and remote fixtures; never require a real
  commercial proxy subscription in CI.
- Test config persistence with a temporary directory, including credential round trips, atomic
  replacement, and refusal to overwrite an unsupported newer schema.

### 12.3 Manual and platform tests

- Linux X11 and Wayland startup, OpenGL context creation, and window close cleanup.
- Windows 10 and 11 startup, DPI scaling, process termination, and path/permission behavior.
- SSH tunnel against a disposable test server; host-key mismatch must fail.
- TUN tests only on disposable VMs with snapshot/restore, never on a developer's primary network.
- Sleep/resume, network change, port already in use, missing libclang/CMake, and failed
  handshakes.

### 12.4 UI tests

Use egui's headless context harness for layout/state tests where practical. Do not require a GPU
in CI. Manual smoke tests cover the real glow window.

## 13. Milestones

| Milestone | Scope | Acceptance |
|---|---|---|
| M0 | Skeleton, Cargo manifest, SPEC | Tree matches Section 3; `cargo check` passes; no runtime behavior. |
| M1 | Models, channels, engine supervisor, eframe window, page shells | UI starts, sends a command, receives engine events, closes cleanly; idle has no redraw loop. |
| M2 | URI parser, profile store, import/edit/export | All parser tests pass; profiles and credentials persist atomically in a user-only file; secrets stay out of logs/events. |
| M3 | Native engine + proxy server | Start/stop VLESS/VMess/Trojan/Shadowsocks/SSH/SOCKS5/HTTP profiles; local SOCKS5/HTTP CONNECT works; rollback and no orphans. |
| M4 | Host checker | DNS/TCP results, cancellation, timeouts, bounded concurrency. |
| M5 | SSH outbound | Password and private-key auth over `direct-tcpip` with strict host-key verification and keepalive; separate tunnel page pending. |
| M6 | TUN mode | TUN bridge plus `/32` and `/1` routes on the `198.19.255.0/24` default subnet (with collision fallback); Windows routes bound to resolved interface indices; IPv6 blackholed on Windows and Linux; Linux sudo worker with `TUN_READY`/`STOP`; routes restored on stop, failure, EOF, or drop. |
| M6 | Desktop integration | Profile QR export, single-instance wake-up, system tray with Connect/Mode/Quit, minimize-to-tray on close, and clean first-run onboarding. |
| M7 | Hardening/release | CI green on Linux and Windows; performance budgets met; security review complete. |

The UI must not expose a milestone's controls as enabled before that milestone is complete.

## 14. Overall Acceptance Criteria

The first usable release is complete when:

1. A user can import a supported URI, edit it, persist it, and start/stop it.
2. The local proxy works for SOCKS5 CONNECT, HTTP CONNECT, and absolute-form plain-HTTP
   forwarding on loopback.
3. The native engine connects VLESS/VMess/Trojan/Shadowsocks/SSH/SOCKS5/HTTP profiles with
   sanitized logs and guaranteed cleanup.
4. The UI remains responsive while starting, stopping, and relaying traffic.
5. Idle CPU/GPU behavior meets the budgets in Section 10.
6. Secrets do not appear in logs, errors, engine events, or world-readable files.
7. Shutdown leaves no child processes, listeners, routes, or TUN adapters behind.
8. `cargo fmt`, `cargo clippy`, `cargo test`, and release builds pass on Linux and Windows.
9. TUN is enabled with the sudo-worker and in-process privilege paths, and rollback tests cover
   route and DNS restoration.
10. A second launch wakes the running window instead of failing on the proxy port, the tray can
    show, connect, switch mode, and quit, and a first run starts from an empty profile list.

## 15. Boundaries

### Always

- Keep the egui thread free of network, process, and blocking filesystem work.
- Use bounded channels and explicit timeouts for every operation.
- Validate untrusted input at the parser boundary and redact secrets at the logging boundary.
- Bind to loopback unless the user explicitly opts into remote exposure with authentication.
- Update this SPEC before changing the threading model, channel types, dependency policy, or
  privilege model.
- Run format, clippy, tests, and a release build before merging.

### Ask first

- Adding a runtime dependency outside the planned milestones.
- Changing the two-worker Tokio runtime or the bounded command channel.
- Binding a listener to a non-loopback interface.
- Introducing a privileged helper, service, or driver.
- Changing the persisted schema or credential-storage design.
- Replacing BoringSSL or changing the TLS/uTLS/REALITY backend.

### Never

- Run the full GUI as root or Administrator as the default mode.
- Log raw proxy URIs, passwords, UUIDs, keys, or generated config contents.
- Build shell command strings from user input or pass config through a shell.
- Use unbounded queues without a drain guarantee, infinite retries, or busy-wait loops. Engine
  events use a bounded queue; critical lifecycle events get reserved headroom, and only log and
  traffic events are dropped under pressure.
- Silently downgrade TLS, auto-accept SSH host keys, or silently bind remotely.
- Remove or skip a failing test without an approved spec change.
- Add a webview, Electron, or JavaScript UI.

## 16. Open Questions

1. **Credential hardening:** Should a later schema move credentials from `profiles.json` to an OS
   keychain, and which crate/behavior should be used on Linux (Secret Service) and Windows
   (Credential Manager) when no keyring is available?
2. **TUN privilege model:** the Linux sudo-worker path is implemented. Should Windows gain a
   service/helper equivalent, or remain an explicitly elevated app?
3. **Protocol breadth:** Trojan, Shadowsocks (AEAD only), gRPC, and HTTP/2 are implemented
   (0.4). Slipstream's model, DNS framing codec, URI layer, and editor landed in 0.22; the
   QUIC/rustls transport and SSH-over-QUIC chaining remain open (the framing is documented in
   Section 7.9). SIP003 Shadowsocks plugins, Hysteria2, and Snell are candidates for later.
4. **Configuration (resolved in 0.3):** The mixed loopback port is the `local_socks_port`
   setting (1024-65535, default 10808). Should the first-run flow prompt for it explicitly?
5. **Desktop integration:** Is tray/autostart required, and on which platforms?

Until these are resolved, the defaults in this document apply. TUN is available through the
Linux sudo worker and the in-process privileged paths described in 7.4.
