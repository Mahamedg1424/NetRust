# netrust - Technical Specification

| Field | Value |
|---|---|
| Status | Native engine wired for VLESS/VMess/Trojan/Shadowsocks/SSH/SOCKS5/HTTP over tcp, ws, grpc, and h2; SSH supports password and private-key auth with per-connection `direct-tcpip`; the mixed listener serves SOCKS5, HTTP CONNECT, and plain-HTTP absolute-form requests; TUN mode uses a privileged sudo worker, answers intercepted DNS itself (policy-filtered A/AAAA), sniffs TLS SNI/HTTP Host so domain rules match raw IP destinations, and either forwards dual-stack IPv6 or blackholes it on Linux and Windows; seven UI pages with an ordered domain/IP routing-rule engine that can pin a destination to IPv4 or IPv6, profile QR export, a single-instance guard, and a system tray; per-profile mux, persisted routing mode with optional auto-connect, and a two-phase steady-state RTT test; Slipstream (DNS-framed QUIC + TLS) and Slipstream + SSH chaining are wired into the engine and covered by loopback tests; the separate SSH tunnel page remains a stub; the mixed listener can bind `0.0.0.0:<lan_port>` with optional SOCKS5/HTTP Basic auth for rootless Wi-Fi or hotspot sharing; `crates/netrust-ffi` exposes the engine to Android over UniFFI (callback interface plus controller object), and `android/` is a Compose Material 3 shell with a foreground `VpnService`, Quick Settings tile, Gemini/private routing presets, and a cargo-ndk binding pipeline; the 0.32.0 release adds virtualized Profiles and Logs lists with cached filtered rows, a tabbed profile editor with a sticky action header, immediate Starting/Stopping feedback, a 200 ms relay abort grace period with concurrent TUN teardown, and event-driven Win32 tray callbacks with synchronous window restore; earlier work added a desktop Info page, serialized Android VPN restarts with listener address reuse, Android QUIC MTU/ECN hardening, update banners, Windows TUN upstream source binding, WebSocket path normalization, rate-limited outbound errors, the DNS QNAME-budget QUIC MTU, first-resolver RCODE logging, two-layer WS path decoding, Xray-compatible upgrade headers, IPv4-first happy-eyeballs dialing, and 64 KiB relay buffers. |
| Spec version | 0.21 |
| Application version | 0.32.1 |
| Primary platforms | Linux, Windows 10/11, Android 8.0+ (scaffold) |
| Language | Rust, 2024 edition, MSRV 1.95 |
| GUI | eframe/egui with glow (desktop), Jetpack Compose Material 3 (Android) |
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
- Build and test on Linux and Windows from the same source tree; keep the Android bridge testable on a host Linux build.
- A native Android shell (foreground `VpnService`, Quick Settings tile, five-tab Compose UI) driven by the same engine over UniFFI.

### 1.5 Non-goals for the first release

- Reimplementing Xray-core wire protocols from scratch; the engine composes maintained crates.
- Subscription support and SIP003 Shadowsocks plugins in the first release.
- macOS, iOS, or a web UI. `android/` is a development scaffold, not a store-ready release.
- Acting as a multi-user system service.
- A full packet-filtering firewall or per-process split tunneling.
- Built-in subscription billing, accounts, telemetry, or cloud synchronization.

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
| Tokio multi-thread runtime, 2 workers, 16 blocking threads,  |
| 1 MiB worker stacks, enable_all()                            |
| engine supervisor + native outbound connectors + ingress     |
+--------------------------------------------------------------+
```

The GUI thread is the only thread allowed to touch egui types. The engine thread is the only
long-lived thread allowed to perform network, process, or blocking persistence work. The bulk
tester is the one bounded exception: `core::bulk_tester` starts short-lived named worker threads
with their own Tokio runtimes for one probe batch and its per-entry exit-country lookups,
reports progress over an `std::sync::mpsc` channel, and exits when the batch ends. `models` is
the shared vocabulary between them; it contains data, not behavior that performs I/O.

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
- Repaint cadence: 33 ms while connecting or stopping; 50 ms on Home while connected (breathing
  halo and chart hover); 250 ms on other pages while connected; 100 ms only while a probe
  spinner, clipboard import, or start/stop transition is pending; otherwise wake at the exact
  toast expiry or 1 s while a disconnected traffic chart decays. With no toast, animation, or
  decaying chart, sleep idle.
- Hiding the window into the tray suspends every UI repaint and animation tick. The first
  working-set trim is deferred five seconds so a quick restore touches warm pages, then the
  hidden timer re-trims every 30 s (plus the one-shot post-connect trim); tray clicks and the
  single-instance signal still call `request_repaint()` from their own thread. A hidden frame
  still drains bounded engine events, and while a start or stop transition is settling it
  schedules a 250 ms wake so the tray badge and tooltip track the engine instead of waiting for
  the next trims. Restoring the window resumes the normal cadence and lazily reloads any purged
  textures.

### 2.3 Async engine

- `main` creates exactly one dedicated OS thread named `netrust-engine`.
- That thread builds a Tokio **multi-thread** runtime with two worker threads, `enable_all()`,
  `max_blocking_threads(16)`, and `thread_stack_size(1024 * 1024)`, and runs the engine
  supervisor. Do not put `#[tokio::main]` on the GUI entry point. The same bounded shape is used
  by the hotspot, bulk-probe, Slipstream, FFI probe, and desktop TUN-worker runtimes so no
  default 8-16 worker pool with 512 blocking slots and 2 MiB stacks is ever reserved.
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

`AppState` owns the rendered status, session totals, smoothed rates, and bounded log ring.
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
ui -------> core (EngineHandle/EngineEvent, SystemProxyController, bulk_tester workers), models
parser ---> models
core -----> models, parser
models ---> std, serde, serde_json
```

- `ui` uses the engine command/event boundary and the `bulk_tester` worker entry points from
  `core`; it must not call connectors or touch sockets directly. `core` must not depend on
  `egui`/`eframe`.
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
- Resource stop order is the reverse of start order. A disconnect publishes `Disconnected`
  before teardown so the UI and the desktop-proxy restore are not serialized behind route
  cleanup. The source-interface pin is cleared in the same step that sends the proxy shutdown
  watch, the listener aborts its relay tasks and a startup dial within a 200 ms grace period,
  and TUN route teardown runs concurrently with that drain. Route commands run on
  `spawn_blocking`.
- Bulk probe batches use an `AtomicBool` cancellation flag and a bounded
  `std::sync::mpsc::sync_channel` (512 events) from worker to UI, so a large paste applies
  backpressure instead of growing an event queue without limit. **Cancel** stops scheduling new
  probes and aborts every in-flight probe task, dropping its TCP/TLS/XHTTP stream immediately
  rather than waiting out the 5-second deadline; an exit-country lookup is skipped when
  cancellation is observed before it starts. The UI drains the queue on every frame, even while
  another page is visible, so a bounded queue can never stall the batch. A cancelled batch
  reports `cancelled` and its worker exits.
- Every network operation has a timeout. No proxy listener, SSH session, or relay task survives
  engine exit. TUN mode installs a route guard whose drop path removes only routes it created:
  LAN bypasses for `10.0.0.0/8`, `172.16.0.0/12`, and `192.168.0.0/16`, the two IPv4 split
  defaults, the two IPv6 `/1` blackholes (Windows and Linux), and every temporary `/32`
  bypass installed for the tunnel server and the Slipstream resolvers. A sudo worker is
  stopped with `STOP\n` on stdin; after closing the lifecycle pipe,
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
netrust/                       Cargo workspace, resolver = "2"
|-- Cargo.toml                 workspace members, shared [patch], build profiles
|-- Cargo.lock
|-- SPEC.md
|-- crates/
|   |-- quinn-proto/           vendored, MTU-patched QUIC protocol implementation
|   |-- netrust-core/          engine library; no GUI or desktop-shell dependency
|   |   |-- Cargo.toml
|   |   `-- src/
|   |       |-- lib.rs         public engine surface (protector hook, TUN runtime)
|   |       |-- models.rs      shared profiles, settings, stats, log filters, UI state
|   |       |-- parser.rs      pure URI parsers and canonical exporters
|   |       |-- storage.rs     atomic JSON persistence and config directory
|   |       `-- core/
|   |           |-- mod.rs           engine supervisor and module exports
|   |           |-- socket_protect.rs outbound SocketProtector hook (VpnService.protect)
|   |           |-- dns.rs           protected A/AAAA resolver with Android fallback
|   |           |-- instance.rs      single-instance guard and wake-up channel
|   |           |-- lan.rs           non-loopback IPv4 discovery for LAN/hotspot sharing
|   |           |-- proxy_server.rs  local mixed SOCKS5/HTTP ingress and relays
|   |           |-- ssh_tunnel.rs    async SSH session and direct-tcpip channels
|   |           |-- slipstream.rs    DNS-framed QUIC tunnel
|   |           |-- xray_engine.rs   OutboundConnector, VLESS/VMess/SOCKS5/HTTP engine
|   |           |-- system_proxy.rs  desktop system-proxy integration
|   |           |-- tun_mode.rs      TUN adapter, route lifecycle, sudo worker, Android fd attach
|   |           |-- hotspot.rs       secondary tun2proxy bridge for the Shizuku test network
|   |           |-- tun_dns.rs       TUN DNS-over-TCP interceptor and A/AAAA policy filter
|   |           |-- dns_cache.rs     bounded TTL cache for intercepted DNS answers
|   |           |-- tun_sniff.rs     TLS SNI / HTTP Host sniffing for raw TUN destinations
|   |           |-- bulk_tester.rs   concurrent link probing, GeoIP, country renaming
|   |           `-- host_checker.rs  bounded DNS/TCP checks
|   |-- netrust-ffi/           UniFFI bridge for Android (cdylib + lib)
|   |   |-- Cargo.toml          `cli` feature enables the binding generator
|   |   `-- src/
|   |       |-- lib.rs          host callbacks, controller object, session hand-off
|   |       `-- bin/
|   |           `-- uniffi_bindgen.rs  `uniffi-bindgen` generator entry point
|   `-- netrust-desktop/       desktop shell and the `netrust` binary
|       |-- Cargo.toml
|       |-- build.rs           generates netrust.ico and embeds the Win32 resource
|       |-- icon.png           official application icon, embedded at compile time
|       `-- src/
|           |-- main.rs        process bootstrap, eframe launch, window icon
|           `-- ui/
|               |-- mod.rs     page routing and shared UI helpers
|               |-- icon.rs    embedded PNG decode, window/tray/brand bitmaps
|               |-- dashboard.rs status, active profile, traffic summary
|               |-- profiles.rs import, edit, validation, activation
|               |-- routing.rs ordered routing rules, default strategy, presets
|               |-- tools.rs   host checker, bulk link tester, SSH tunnel, TUN controls
|               |-- settings.rs network, DNS, sudo, and app-behavior settings
|               |-- info.rs    build identity, Telegram link, and update banners
|               |-- tray.rs    system tray (ksni on Linux, tray-icon on Windows)
|               `-- logs.rs    filterable, virtualized log viewer
|-- android/                   native Android shell (Gradle Kotlin DSL)
|   |-- build-rust.sh          cargo-ndk build + Kotlin binding generation
|   |-- settings.gradle.kts    repositories and `:app`
|   `-- app/src/main/
|       |-- AndroidManifest.xml  VPN service, tile, permissions
|       |-- java/com/netrust/app/
|       |   |-- MainActivity.kt         VPN consent and start/stop intents
|       |   |-- NetRustVpnService.kt    VpnService.Builder, TUN fd, foreground notification
|       |   |-- NetRustTileService.kt   Quick Settings one-tap toggle
|       |   |-- ShizukuHotspotManager.kt  privileged test-network TUN for hotspot sharing
|       |   `-- ui/                     theme, engine holder, stores, three screens
|       `-- res/                        strings, palette, adaptive icon
`-- vendor/                    patched path dependencies (ipstack, slipstream-rust)
```

Tests live beside the code in `#[cfg(test)]` modules for unit tests. Cross-module and process
tests live in `tests/` when they need a real binary or socket. Do not create a second source
tree for prototypes; the layout above is canonical.

`netrust-core` is the mobile-ready half of the tree. It does not depend on `eframe`, `egui`,
`tray-icon`, `wintun`, `winres`, or `rfd`, and it exposes two host hooks:

- `install_socket_protector(Arc<dyn SocketProtector>)` lets a host call
  `VpnService.protect(fd)` on engine-created TCP/UDP sockets before they connect. Dials are
  guarded in the direct connector, proxy-control dials, meow transport dialer, host checker,
  the fallback DNS client, and the Slipstream QUIC socket; a rejected descriptor fails closed
  instead of looping back into the TUN. The SSH outbound is the one exception: `russh-extra`
  opens its own TCP stream and exposes no connector hook (see the bridge section below).
- `tun_mode::start_with_fd(fd, options, logs)` (compiled only for `target_os = "android"`)
  attaches tun2proxy to the descriptor from `VpnService.establish()` with no `sudo`, `wintun`,
  or route-table edits. The descriptor is owned by the bridge and closed when it stops.

### 3.1 Android bridge (`crates/netrust-ffi`)

`netrust-ffi` is a workspace member compiled as `cdylib` and `lib`. It depends on
`netrust-core`, `uniffi` (proc-macro; no `.udl` file), `serde_json`, and `thiserror`, and it
adds no dependency to the core or desktop crates. Exported surface:

- Callback interface `AndroidVpnHost` (`Send + Sync`): `protect_fd(fd) -> bool`,
  `on_log(level, tag, message)`, and `on_stats(bytes_up, bytes_down, state)`. The engine
  installs a `SocketProtector` once at construction; `protect_fd` is the only path by which
  Android can call `VpnService.protect` on engine-created sockets. A rejected descriptor fails
  closed. Because the protector is process-wide, an app must keep exactly one engine.
- Object `NetRustEngine`: `new(host)`, `start_vpn(profile_uri_or_json, routing_json, tun_fd,
  dns_server, ipv6_leak_block, block_quic_udp)`,
  `start_vpn_with_mtu(..., dns_server, dns_server_secondary, mtu, ...)`, and
  `start_vpn_with_lan(...)` (adds `allow_lan`, `lan_port`, `lan_username`, `lan_password`),
  `stop_vpn()`, `active_listener_port() -> u16`,
  `start_hotspot_tun(tun_fd, local_socks_port, primary_dns, secondary_dns)`,
  `stop_hotspot_tun()`, `parse_profile_uri(uri) -> json`,
  `test_profile_ping(profile_json) -> u32`, and `default_gemini_ipv4_rules_json()`. `start_vpn` accepts a share URI or already-normalized
  profile JSON; empty routing JSON means the default policy; rule patterns are validated
  against the core limits. `test_profile_ping` measures the profile directly through the
  protected connector, because Android's local listener answers HTTP `CONNECT` with 502.
  - Free functions for Android updates: `telegram_channel_url()`,
  `check_for_update(current_version) -> UpdateCheck`,
  `download_verified_update(url, expected_sha256, dest_path)`, and
  `download_verified_update_with_progress(..., progress)` with the UniFFI
  `DownloadProgress` callback. `UpdateCheck` carries the installed and latest
  versions, mandatory flag, changelog, HTTPS artifact URL, and expected SHA-256;
  a failed manifest, download, or checksum maps to the `Update` variant.
  Slipstream and Slipstream + SSH profiles use the same temporary connector as a VPN start
  and get DNS-over-QUIC budgets (12 s handshake, 6 s request) instead of the 3.5 s TCP
  budget. The connector opens a protected, ephemeral UDP socket, runs the QUIC handshake and
  the always-on RFC 1928 SOCKS5 `CONNECT`, then is shut down before the call returns. Probe
  start and failure are written to the Android log as `SLIPSTREAM` entries with the protocol
  label and sanitized error text; endpoints, tokens, and credentials are never logged.
- Flat error enum `FfiError` (`InvalidProfile`, `InvalidRouting`, `InvalidArgument`,
  `AlreadyRunning`, `Cancelled`, `Engine`, `Tun`, `Timeout`, `Unsupported`, `Probe`,
  `Update`). Messages
  never include profile URIs, UUIDs, keys, or passwords. Parsing runs inside `catch_unwind`, so
  malformed clipboard input becomes `InvalidProfile` rather than unwinding through the JNI frame.

Concurrency contract: `NetRustEngine` is `Send + Sync`; session publication and removal
serialize on a lifecycle mutex, and at most one `Session` exists. A session owns the event-pump
thread, the TUN watcher task, and a dedicated two-worker Tokio runtime for tun2proxy. `stop_vpn`
is idempotent and publishes its request before taking any lock: the pump is signalled, the TUN
bridge is cancelled and its task aborted, and teardown is capped well under one second so the
`tun` descriptor is closed (and the Android VPN key disappears) before a foreground service can
finish stopping. A start that is still dialing observes the same request on every 80 ms event
poll, closes its descriptor/listener, and returns `Cancelled` instead of publishing a session;
`stop_vpn` never waits on that startup, so a hung connect cannot keep the Android service from
removing its foreground notification. A start that fails before the session is published rolls
back its listener, task, and descriptor, so a retry is safe. `start_vpn` returns `Unsupported` on
non-Android hosts; the host test suite therefore covers normalization, routing validation,
protector installation, idempotent stop, and argument rejection without a real `VpnService`.

The TUN descriptor is passed to `tun_mode::start_with_fd(fd, mtu, options, logs)`, which takes
ownership and closes it on stop; hosts must pass `ParcelFileDescriptor.detachFd()` and must not
close the descriptor themselves. The MTU must match `VpnService.Builder.setMtu`, so the
Android interface, `tun` device buffer, and tun2proxy all agree (1280–1500). `start_with_fd`
wraps the raw fd in a `std::fs::File` guard before `create_as_async` can fail and configures
the `tun` crate with `close_fd_on_drop(false)`. `TunRuntime::stop` and `Drop` close that
guard first, before cancelling or waiting for tun2proxy; a wedged or aborted bridge task can no
longer keep the kernel descriptor (and the Android status-bar VPN key) alive after Disconnect.

`start_hotspot_tun` is a second, independent bridge for Shizuku's test-network descriptor. It
wraps `tun_fd` in an `OwnedFd` before any fallible work, validates the port against
`MIN_LOCAL_PORT..=65535`, and parses both DNS strings (empty means the defaults). It replaces
an already-running hotspot runtime only after the new one attaches, and it never touches the
primary session's listener or TUN. `stop_hotspot_tun` is idempotent; `stop_vpn` and
`Drop for NetRustEngine` call it too, so a host that stops only the VPN cannot leave the test
device behind. `active_listener_port` reports the live mixed-listener port (the ephemeral
loopback port when LAN sharing is off), which is what the hotspot bridge targets.

Android has no usable system resolver inside the engine process, so `core::dns::resolve` sends
protected A/AAAA queries to `1.1.1.1` and `1.0.0.1` over the installed `SocketProtector`, with
literal and non-Android system-lookup fast paths. Every core TCP/UDP dial guards its descriptor
before `connect` except the SSH outbound, whose `russh-extra` client opens its own TCP stream
without a connector hook; that dial only stays inside the physical network because the Android
app calls `addDisallowedApplication(packageName)`, so the engine's own sockets never enter its
own TUN. tun2proxy and the proxy server only dial loopback. Removing the app's self-exclusion
would therefore break SSH (and only SSH) on Android. The `tun` crate's Android
backend always constructs raw-IP devices with `packet_information(false)`, matching the
VpnService descriptor. Bindings are generated from the compiled cdylib with the `cli` feature:
`cargo run -p netrust-ffi --features cli --bin uniffi-bindgen -- generate --library <lib.so>
--language kotlin --no-format --out-dir <dir>`. `xray_engine::probe_profile_latency` is the host-facing wrapper over the engine's own RTT probe.

### 3.2 Android app (`android/`)

A Gradle Kotlin DSL project with `minSdk = 26`, `targetSdk = 35`, Compose and Material 3 (no
networking, DI, image, or analytics libraries). Package `com.netrust.app`. The checked-in Gradle
8.10.2 wrapper plus AGP 8.7.3/Kotlin 2.0.21 build the APK. Runtime dependencies are
Compose/Material 3, JNA (`net.java.dev.jna:jna:5.14.0@aar`) for UniFFI's Kotlin bindings,
Shizuku (`dev.rikka.shizuku:api:13.1.5` and `provider:13.1.5`) for the privileged hotspot
bridge, and `hiddenapibypass` to reach the hidden `android.net` test-network classes.

- `NetRustVpnService` is a foreground `VpnService`. It builds `VpnService.Builder` with
  `10.0.0.2/32`, a `0.0.0.0/0` route (or a public-address complement on Android 12 and
  older while LAN sharing is on), the persisted primary/secondary DNS and MTU (defaults
  `1.1.1.1`/`1.0.0.1`/1500), and `addDisallowedApplication(packageName)` so its own sockets
  never enter the tunnel. Persisted bypass apps are added as additional disallowed packages.
  The selected MTU and resolver pair are passed to `startVpnWithLan`, so the `tun` device
  buffer, tun2proxy MTU, and Android interface agree. With LAN sharing on it passes
  `allowLan`, `lanPort`, and the optional credentials, and keeps `10/8`, `172.16/12`, and
  `192.168/16` off `tun0`: Android 13+ adds `excludeRoute` entries, while older releases
  advertise the exact IPv4 complement of those three blocks. Client devices therefore reach
  `0.0.0.0:<lan_port>` on the physical Wi-Fi/hotspot interface. The original
  six-argument `startVpn` remains a compatibility wrapper that uses the default MTU and
  secondary resolver. When IPv6 leak blocking is disabled it adds `fd00::2/64`; it always
  adds a `::/0` route so a dual-stack app cannot bypass the tunnel over IPv6. It detaches the
  descriptor into `startVpnWithLan`, implements `AndroidVpnHost.protectFd` as
  `VpnService.protect`, forwards
  logs and stats to the UI state, and runs a one-second meter that polls the FFI cumulative
  `trafficSnapshot()`, falls back to `TrafficStats` UID counters minus a start baseline when
  the engine reports zero, applies a `0.65/0.35` EMA, and publishes live rates plus session
  totals to Home and the speed notification. The notification's Disconnect action targets the
  service directly with `FLAG_UPDATE_CURRENT or FLAG_IMMUTABLE`; `ACTION_STOP` runs one
  serialized `stopVpnAndService()` that stops the Shizuku bridge, calls `engine.stopVpn()`,
  closes and nulls any Kotlin-owned `tunInterface` in `try/catch`, resets `NetRustState`
  to Disconnected with zero speeds, then calls `stopForeground(STOP_FOREGROUND_REMOVE)`,
  cancels `NOTIFICATION_ID` explicitly, and stops the service. `onRevoke` reuses the same
  path, and `onDestroy` closes the descriptor and cancels the notification synchronously.
  It also handles `ACTION_SYNC_LAN`: when the persisted LAN share switch, port, or
  credentials differ from the live session it stops the old engine and rebuilds the session so
  the mixed listener rebinds between `127.0.0.1` and `0.0.0.0:<lan_port>` without a manual
  disconnect. Every start, stop, restart, LAN rebind, and reconnect transition is serialized
  through one `vpnMutex`; a restart always awaits `engine.stopVpn()`,
  `tunInterface?.close()`, and a 250 ms socket-release settle before calling
  `Builder.establish()` and `engine.startVpnWithLan(...)`. A 15 s startup watchdog moves
  the UI to `Disconnected` and logs the exact bind/proxy error instead of leaving it stuck on
  `Connecting`. `MainActivity` requests VPN consent, notification permission, and the
  start/stop intents. The service applies `SettingsStore` (DNS pair, MTU, bypass apps,
  auto-reconnect, and the LAN fields, read at connect time) on start.
  It also owns the optional Shizuku hotspot bridge: `shizukuHotspot` is persisted in
  `netrust_prefs` (default false), the bridge starts after `connected` when the flag is set,
  `ACTION_SYNC_HOTSPOT` starts or stops only the secondary bridge when the Settings switch
  changes, and `stopVpnAndService`, `fail`, `onRevoke`, and `onDestroy` always stop it. A reconnect
  stops the old bridge before the engine stops and starts a fresh one after the replacement
  connects, so the bridge never points at a dead listener.
  Starts are strictly single-flight: duplicate consent-result `ACTION_START` deliveries for the
  same profile and policy are ignored, `Builder.establish()` and the `ParcelFileDescriptor`
  tracking happen atomically under the service lifecycle lock, and `detachFd` transfers the
  kernel fd to Rust exactly once (the `tun` crate closes it on drop; Kotlin never closes the
  detached raw fd).
- `NetRustTileService` toggles the same service from Quick Settings. If consent is still
  missing it surfaces the prepared intent (API 34 `PendingIntent` overload, older deprecated
  intent overload below that).
- Compose UI: five tabs (Home, Profiles, Routing, Logs, Settings). Profiles supports single or
  Base64 subscription import, batch parsing, and a field/raw-JSON edit dialog. Create profile
  and Edit profile share one protocol-aware form: the same dynamic field schema renders
  protocol-specific inputs for VLESS, VMess, Trojan, Shadowsocks, SSH, SOCKS5, HTTP, Slipstream,
  and Slipstream + SSH (including XHTTP mode/extra when the transport is XHTTP), and switching
  between Fields and Raw JSON round-trips the same profile JSON without dropping hidden fields.
  The edit dialog keys its form, raw draft, and tab state strictly by `profile.id`; background
  list refreshes (latency badges, profile reloads) and recompositions never recreate or
  rehydrate the active form. Rehydration runs once when the dialog opens and only again when
  the user explicitly switches Raw JSON back to Fields. Protocol recognition folds case and
  non-alphanumerics, so `Slipstream`, `slipstream`, `SlipstreamSsh`, `Slipstream+SSH`, and
  `slipstream_ssh` all open the dedicated form instead of falling back to VLESS. The
  Slipstream fields include the tunnel domain, SNI/QUIC server name, resolver list, congestion
  control, keep-alive, authoritative mode, MTU, GSO, certificate/SPKI pin, upstream SOCKS5
  credentials, and the outer auth token; Save writes the exact serde field names Rust expects.
  Routing exposes each rule's pattern and add/edit/delete controls. Logs filters engine events
  by level and can copy or clear them. Settings persists the primary/secondary DNS pair,
  MTU (1280–1500), per-app bypass, log level, auto-reconnect, LAN sharing
  (`allowLan`, `lanPort` clamped to `1024..=65535`, `lanUsername`, `lanPassword`), and
  the Shizuku hotspot switch, plus an About & Updates card showing `NetRust`,
  `v` + `BuildConfig.VERSION_NAME`, the `@net_rust` Telegram link (opened through
  an `ACTION_VIEW` intent), and the APK actions. Directly below **Check for Updates**, a
  successful check paints a green banner (`#163828` background, `#4ADE80` border/text)
  reading `You are on the latest version (v0.32.1)`, or an amber banner (`#3A2E12`,
  `#FACC15`) reading `Update available: v<new_version> — Please update to the latest
  release` with the changelog and **Update Now**; a failed check paints a red/amber error card
  with the reason. The card never renders a repository URL. Every LAN control writes `SettingsStore` immediately on change
  (not only through Save), so leaving Settings and returning rehydrates the persisted switch
  instead of the default OFF. While a tunnel is live, changes are debounced and sent as
  `ACTION_SYNC_LAN`, which rebuilds the session so the listener moves between
  `127.0.0.1` and `0.0.0.0:<lan_port>` without a manual reconnect. The card renders detected
  Wi-Fi/hotspot IPv4 addresses with a
  one-tap `Copy IP:Port`; DNS preset chips (Cloudflare, Google, Quad9, AdGuard, Gcore)
  save immediately and default to `1.1.1.1` / `1.0.0.1`. The Shizuku card is
  binder-first: `Shizuku.pingBinder()` alone decides that a manager is installed and
  running, so Shizuku, Nightzuku, Sui, and compatible forks work without a package-name
  gate. The card shows one live status - `Requires Android 11+`, `Shizuku / Nightzuku
  Service Stopped (Start Shizuku/Nightzuku first)`, `Permission Required`, or
  `Shizuku / Nightzuku Ready`. While the binder is down, PackageManager discovery follows
  the `REQUEST_BINDER` action and the `API_V23` permission instead of one hardcoded
  package; `Open Manager` opens the discovered manager, `Re-check` repeats detection,
  and `Get Shizuku` appears only when no compatible manager is visible. Turning it on
  with missing permission keeps the switch off and calls
  `Shizuku.requestPermission(4001)`; a grant
  persists the flag and starts the bridge immediately while connected, and a denial leaves
  the switch off with a `Grant Shizuku Permission` retry. Binder-received, binder-dead, and
  permission-result listeners are registered while Settings is composed and removed in
  `onDispose`. Home shows a `LAN Sharing: <ip>:<port>` copy badge while the tunnel is
  connected with LAN sharing enabled. Home has the glowing circular power control,
  large live upload/download speed cards with tabular
  digits and a `Total: …` subtitle, active profile selector, and a ping test that works for
  Slipstream and Slipstream + SSH through the same protected temporary connector. While the
  tunnel is connected and the Shizuku bridge is active, Home adds a green
  `Hotspot Bridge: Active (No Proxy)` badge and a note that turning Wi-Fi off before
  enabling Hotspot can pause Wireless Debugging unless Shizuku was started over USB ADB.
  Profiles imports
  from the clipboard (`vless://`, `ss://`, `trojan://`, `slipstream://`,
  `slipstream+ssh://`, and the other core parser schemes), lists latency badges, and
  supports select/delete. The selected and
  last-connected profile IDs are stored under `netrust_prefs`, so a cold start or Quick
  Settings tile launch restores the last working profile, then falls back to the legacy
  selection key and finally the first row. `SavedProfile` exposes the ISO `countryCode` parsed from the saved
  profile JSON, and cards prepend the native regional-indicator flag emoji (`🇫🇮`,
  `🇦🇹`, `🇩🇪`) whenever it is present. `meow://` is rejected with guidance because it is
  the transport library, not a core profile URI.
  Routing offers the default outbound strategy, one-click Fix Gemini / Google (Force IPv4) and
  Bypass Private IPs (Direct), IPv6/QUIC toggles, and per-rule enable/delete. Profiles include
  credentials, so they stay in app-private SharedPreferences JSON and are never logged.
- Cold start never blocks the first frame on storage or JNA. `MainActivity.onCreate` and the
  initial Compose composition schedule `SharedPreferences`/profile JSON reads on
  `Dispatchers.IO`; each tab hydrates its state from a `LaunchedEffect`; the UniFFI/JNA bridge
  is pre-warmed off the main thread after the first frame; and the per-app bypass picker
  queries the package manager only when it opens. The launch theme paints the app background
  (`#0B1220`, plus `windowSplashScreenBackground` on Android 12+) so startup never flashes a
  blank canvas.
- `EngineHolder` reaches the foreground service through a `WeakReference` callback delegate
  that `NetRustVpnService.onDestroy` clears, so Rust/JNA never pins a destroyed service. The
  in-memory engine log is capped at 500 lines, and `onDestroy` drops the persisted
  profile/routing JSON (which contain credentials), cancels its service scope, and runs the
  bounded, idempotent engine stop on a detached scope so the TUN descriptor is released
  without keeping the service instance alive.
- `AndroidManifest.xml` declares `REQUEST_INSTALL_PACKAGES` and the
  `${applicationId}.fileprovider` provider backed by `res/xml/file_paths.xml`
  (`cache-path name="updates" path="updates/"`). `NetRustApp` runs
  `UpdateManager.ensureAutoCheck` once the native bridge is warm; failures stay
  silent on the automatic path and are shown as a short message on the manual
  path. The update dialog and Settings card share one `UpdateUiState`.
- `android/build-rust.sh` runs `cargo ndk --link-libcxx-shared -t arm64-v8a -t x86_64
  -o app/src/main/jniLibs build --release -p netrust-ffi`, verifies both
  `libnetrust_ffi.so` and `libc++_shared.so` per ABI, and generates the Kotlin bindings into
  `app/src/main/java/uniffi/netrust_ffi`. BoringSSL (via meow-transport's reality TLS) needs
  the NDK C++ runtime, so the shared runtime must ship next to the bridge or JNA's first
  native call fails with `dlopen`/`UnsatisfiedLinkError`. jniLibs and generated bindings are
  not committed; `./gradlew assembleDebug` builds the APK after the script (see the README for
  prerequisites).

### 3.3 Release updates and About branding

Both applications report version `0.32.1` (Android `versionCode = 3201`,
`versionName = "0.32.1"`, with `buildConfig = true`) and expose only the project name
`NetRust`, that version, and the official Telegram channel
`https://t.me/net_rust`. No repository URL is rendered in the desktop or
Android UI, update dialog, error text, or user-visible log. The channel
constant lives in `netrust-core::updater` and is exposed to Android as
`telegram_channel_url()`.

`netrust-core/src/updater.rs` is the shared update implementation:

- `LATEST_MANIFEST_URL` is the `latest.json` asset on the latest GitHub
  release. It is a network endpoint only and is never shown to the user.
- `parse_manifest` accepts the documented schema:
  `version`, `android_version_code`, `mandatory`, `changelog`,
  `linux { url, sha256 }`, `windows { url, sha256 }`, and
  `android { url, sha256 }`. Artifact URLs must use HTTPS and each digest must
  be 64 hex characters.
- `parse_version`/`is_newer_version` compare strictly numeric
  `major.minor.patch` values (one leading `v` is stripped). Equal or older
  versions report up to date; malformed or four-component versions fail closed.
- `check_for_update` selects the Linux archive on Linux desktop, the Windows
  archive on Windows desktop, and the APK on Android, returning empty artifact
  fields when no update is available.
- `download_verified_update_with_progress` streams with a
  `callback(downloaded, total)`, writes a sibling `.part` file, enforces the
  size cap, verifies SHA-256, and only then renames the accepted file into
  place. Interrupted or mismatched downloads are deleted.
- The blocking Rustls client reuses the engine's ring provider and native plus
  Mozilla root stores. It follows HTTPS redirects and never logs signed query
  strings or tokens.

Desktop checks the manifest in a named worker thread 5 seconds after startup
and every 12 hours, and offers a manual `Check for Updates` action. An
available release appears as a top banner and the About dialog/card.
`Update Now` downloads the versioned archive named by `latest.json` under
`%TEMP%\netrust_update`, verifies it, and extracts the platform executable.
Windows uses `netrust-<version>-desktop-windows-x86_64.zip` and
`Expand-Archive` for `netrust.exe`; Linux uses
`netrust-<version>-desktop-linux-x86_64.zip` and `unzip` for `netrust`.
Installation first stops the active tunnel and restores the system proxy, then
copies the new image to `netrust.new`/`netrust.exe.new`, renames the running
image to `netrust.old`/`netrust.exe.old`, moves the new image into place,
spawns it, and closes the old process. Linux marks the new image `0755` before
the rename. The next startup deletes any leftover old/new image.

Android declares `REQUEST_INSTALL_PACKAGES` and registers
`androidx.core.content.FileProvider` under
`${applicationId}.fileprovider`, exposing `cache/updates/`. A silent launch
check feeds the Settings About card and a modal; `Update Now` downloads
`netrust-update.apk`, reports 0-100% from the UniFFI callback, verifies the
SHA-256 in Rust, checks `canRequestPackageInstalls()`, and opens
`Settings.ACTION_MANAGE_UNKNOWN_APP_SOURCES` when the source is not allowed.
The verified APK is installed from `FileProvider.getUriForFile(...)` with
`FLAG_GRANT_READ_URI_PERMISSION`.

## 4. Shared Data Model

The exact Rust definitions belong in `crates/netrust-core/src/models.rs`. The following fields and invariants are
required even if names evolve.

### 4.1 Profile

| Field | Meaning |
|---|---|
| `id` | Stable numeric ID, unique within the store. Never reused after deletion. |
| `name` | User-visible display name; may come from the URI fragment. |
| `country_code` | Optional ISO 3166-1 alpha-2 exit country resolved by the Bulk Server Tester and written when working servers are imported into a group. `#[serde(default)]`, so existing `profiles.json` files load with `None`; the Profiles row paints the matching vector flag beside the title. |
| `protocol` | VMess, VLESS, SSH, SOCKS5, HTTP, Trojan, Shadowsocks, Slipstream, or Slipstream + SSH. |
| `server`, `port` | Remote endpoint; port 1-65535. |
| `credential` | Legacy VLESS/VMess id, SSH/Trojan/Shadowsocks password, proxy password, Slipstream auth token, or the optional outer auth token for Slipstream + SSH; persisted with the profile. |
| `username` | Proxy username for SOCKS5/HTTP, Shadowsocks method (for example `aes-256-gcm`), or the legacy SSH login name. |
| `mux_enabled`, `mux_concurrency` | Per-profile multiplexing switch and stream limit (`1..=128`, default `8`); both are `#[serde(default)]` so older `profiles.json` files still load. The pool reuses idle carriers for 60 s and caps a carrier at `mux_concurrency` concurrent streams. |
| `reality_public_key`, `reality_short_id`, `reality_spider_x` | REALITY X25519 server public key (base64/base64url), short ID (0-16 hex digits, zero-padded to 8 bytes), and optional `spiderX` fallback prefix; all `#[serde(default)]` for older profile files. Import and connector build both reject a missing/invalid key or an oversized or non-hex short ID, and require a non-empty SNI for `security = reality`. |
| `transport` for Slipstream | `quic` (serialized `"quic"`, badge `QUIC`). Slipstream and Slipstream + SSH always normalize to `transport = quic`, `security = none`, and `allow_insecure = true` (the QUIC handshake owns TLS internally); legacy `profiles.json` rows saved as `Transport::Tcp` / `Security::Tls` migrate on load, and the editor shows the transport locked (`quic`, or `quic + ssh`) with `none` security, a dedicated SNI/QUIC server-name field, and no separate ALPN/fingerprint/REALITY controls. |
| `slipstream_socks_username`, `slipstream_socks_password` | Optional upstream SOCKS5 credentials for the Slipstream tunnel. The RFC 1928 greeting and `CONNECT` handshake always run inside the opened QUIC stream before it is handed to the proxy/TUN layer; a non-empty username selects RFC 1929 username/password auth, otherwise the client offers no-auth. |
| `slipstream_disable_gso` | Disable UDP segmentation offload (`-gso`, default `true`), applied through `TransportConfig::enable_segmentation_offload(!disable_gso)`. |
| `slipstream_domain`, `slipstream_resolvers`, `slipstream_congestion`, `slipstream_keep_alive_ms`, `slipstream_authoritative`, `slipstream_cert_pin` | Slipstream (DNS-over-QUIC) settings: authoritative tunnel domain, resolver `ip:port` list (empty means dial `address:port` directly), `bbr`/`cubic`, keep-alive in ms (`10..=10000`), direct-UDP authoritative mode, and an optional certificate/SPKI pin. All are `#[serde(default)]`, so existing `profiles.json` files keep loading. |
| `mtu` | Optional Slipstream QUIC MTU (`512..=1400`), `#[serde(default)]` so older files load with `None`. `None` selects the 1200-byte runtime default; the transport caps the effective value at the largest datagram one DNS QNAME can carry for the tunnel domain, because each QUIC datagram must fit a single query. Invalid values are rejected by `SlipstreamConfig::from_profile` and the editor. |
| `ssh_username`, `ssh_password` | SSH login name and password. Empty `ssh_username` falls back to `username` on old files. |
| `ssh_private_key_path`, `ssh_key_passphrase` | OpenSSH/PEM key and optional passphrase; used instead of the password when the path is set. |
| `transport` | TCP, WebSocket, gRPC, HTTP/2, or XHTTP as supported by the engine. XHTTP stores `mode` (`auto`, `packet-up`, `stream-one`, `stream-up`) in `xhttp_mode` and the URL-decoded `extra=` JSON in `xhttp_extra`; both are `#[serde(default)]` so existing `profiles.json` files load unchanged. |
| `grpc_authority` | Optional gRPC HTTP/2 `:authority` (`authority=` on a VLESS URI); `#[serde(default)]`, so old files load. Empty derives it from `sni`, then `address`. Any `:port` is stripped: Xray sends the bare hostname. |
| `grpc_mode` | Xray gRPC `mode=`: empty/`gun` uses `/{serviceName}/Tun`, `multi` uses `/{serviceName}/TunMulti`; `#[serde(default)]`. |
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
listener port, the primary/secondary TUN DNS resolvers, the selected/last-connected profile IDs,
the LAN/IPv6 routing switches, and the outbound rule list with its default action), the sudo
prompt draft, the routing-rule editor draft and delete confirmation, pending connect/disconnect
requests, live connection state, log filters, host-check form/results, and transient banners. It
does not contain sockets, child handles, or runtime locks.

### 4.4 Engine command and event surface

Conceptual command surface:

```text
EngineCommand
  Connect(Profile, ConnectionMode, NetworkOptions, Arc<CompiledRoutingPolicy>, Option<String>)
  Disconnect
```

`NetworkOptions` carries the connection's network choices — the effective mixed-listener port,
whether it binds `0.0.0.0` (`allow_lan`), optional non-loopback credentials (`lan_auth`), the
primary/secondary TUN DNS resolvers, `bypass_lan`, and `block_ipv6_in_tun` — snapshotted from
`AppSettings` when the UI queues the command, so a settings edit never mutates a running
connection. When LAN sharing is enabled the effective port is the validated `lan_port`;
otherwise it is the loopback `local_socks_port`.
`CompiledRoutingPolicy` is the same snapshot for the ordered routing rules: every pattern is
pre-parsed once and the plan is shared behind an `Arc` with the queued command, the live route,
and the TUN DNS interceptor, so editing rules never changes the policy of a live route and a
connection never clones the rule vector. An empty plan with the `ProxyAuto` default is a
passthrough that installs no routing layer.
The optional string is the sudo password for a Linux TUN worker. It is never placed in argv,
logged, or returned in an event. `EngineEvent::SudoAuthFailed` distinguishes rejected sudo
credentials from a generic start failure. Other events carry lifecycle transitions, traffic
deltas, and sanitized log lines.

### 4.5 Persistence

Persisted JSON has a `schema_version` and is stored as two files in the platform config
directory: `profiles.json` (profiles with their credentials; schema 2 adds persisted
credentials and schema 1 still loads with empty credentials) and `settings.json` (schema 6,
holding `save_sudo_password`, the optional plaintext sudo password,
`auto_set_system_proxy`, `local_socks_port`, `allow_lan`, `lan_port`, optional
`lan_username`/`lan_password`, `primary_dns`, `secondary_dns`,
`selected_profile_id`, `last_connected_profile_id`, `bypass_lan`,
`block_ipv6_in_tun`, `block_quic_udp`, `minimize_to_tray_on_close`, `connection_mode`,
`auto_connect_on_startup`, `default_route_action`, and `routing_rules`; schemas 1-5 still
load and every new field falls back to its default: `minimize_to_tray_on_close = true`,
`connection_mode = "proxy"`, `auto_connect_on_startup = false`,
`default_route_action = "proxy_auto"`, an empty rule list, `block_quic_udp = true`,
`allow_lan = false`, `lan_port = 10808`, and no LAN credentials. A schema 4
`tun_dns_server` value migrates into
`primary_dns`; the secondary defaults to `1.0.0.1`. Routing keys are additive inside schema 4,
so a file written before they existed loads with no rules and keeps the dual-stack behaviour.
`normalize()` drops rules whose pattern is blank or whose CIDR cannot be parsed, so a
hand-edited typo can never widen a match. Settings are normalized on load: `local_socks_port`
and `lan_port` must be `1024..=65535`, and both resolvers must parse as IPv4 or IPv6
literals, otherwise the defaults `10808`, `10808`, `1.1.1.1`, and `1.0.0.1` are used and the
corrected values are written back on the next save. The selected/last-connected IDs are only advisory; `restore_profiles`
ignores an ID whose profile no longer exists and falls back to the last connected profile,
then the first row. Writes are atomic: write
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
with DPI, so a 1024 x 700 window renders every page without a clipped widget. The window and
executable icons both come from the embedded `icon.png`: `eframe` receives a 256x256 RGBA window
icon at startup (titlebar, Alt-Tab, and taskbar on Linux and Windows), and Windows links a
build-generated multi-size `netrust.ico` as `IDI_ICON1` so Explorer and shortcuts show the icon
before a window exists. No image file is read from disk at runtime.

Navigation is a fixed 200 px left rail: the `NetRust` brand and `PRIVATE NETWORK` subtitle at the
top (the brand mark is the embedded icon, uploaded once as an egui texture rather than drawn
procedurally), seven vertical entries (`Dashboard`, `Profiles`, `Routing`, `Tools`, `Logs`, `Settings`, `Info`) with an accent
bar and tinted surface for the active page, and a compact two-row status card pinned to the
bottom. Row one is the status dot plus the connection state (`Connected` / `Connecting` /
`Disconnected`); row two is the active listener (`127.0.0.1:<local_socks_port>`, or
`0.0.0.0:<lan_port>` while LAN sharing is on) on the left with a compact `Proxy` / `TUN`
pill on the right. The pill never shares a row with the state text,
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
clears `hidden_in_tray` first, then sends `Visible(true)`, `Minimized(false)`, and `Focus`,
and calls `request_repaint()` so the waking frame renders immediately instead of taking the
hidden-in-tray early return. On Windows the handler also resolves the main window `HWND` from
eframe's first frame and calls Win32 `ShowWindow(hwnd, SW_RESTORE)` plus
`SetForegroundWindow(hwnd)` synchronously from the tray action. The raw Win32 calls wake the
native window loop before the queued viewport commands are processed, which removes the
multi-second delay a double-click on the tray icon used to show.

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

While `hidden_in_tray` is set the app builds no widgets, runs no animation, and schedules no
foreground repaint. On the hide transition it keeps the egui GPU image cache and the cached
brand texture resident, so restoring never re-decodes the embedded icon or re-uploads a
texture; `forget_all_images` and the former `drop_brand_texture` call are deliberately gone.
It shrinks the log ring, search boxes, traffic chart, and bulk-tester buffers with
shrink_to_fit(). The first working-set trim is deferred five seconds so a quick restore touches
warm pages; after that a single timer re-trims the process every 30 s. Tray actions and the
single-instance signal still wake the UI because they call request_repaint() from their own
threads. Hidden frames drain bounded engine events, and a 250 ms wake runs while a connection
transition is settling so the tray state stays current. Restoring the window clears the flag,
resumes the normal repaint cadence, and paints with the already-resident textures.

`crates/netrust-desktop/src/memory.rs` implements `trim_process_working_set()` with direct
`extern "system"` bindings and no new dependency. On Windows it calls
`SetProcessWorkingSetSize(GetCurrentProcess(), usize::MAX, usize::MAX)` and
`K32EmptyWorkingSet`, which release residency without touching virtual memory; other platforms
use a no-op because their allocators already return idle pages. The trim runs 3 s after a
connection establishes, five seconds after hide-to-tray and every 30 s while hidden, and
500 ms after disconnect so the Disconnected frame is not blocked by the trim.

### 5.1 Dashboard

- Two rows. The fixed 148 px control strip holds three balanced columns:
  1. **Endpoint:** profile dropdown, protocol/transport/security badges, and a Ping button with
     a live latency readout.
  2. **Session action:** the prominent START / STOP button, `SESSION TIME` as `00:00:00`, and a
     single `host:port` subtitle.
  3. **Routing mode:** a segmented `Proxy` / `TUN` toggle plus a concise gateway, tunnel, DNS,
     IPv6, and privilege summary. The toggle is disabled while a route is live or a privilege
     prompt is open, and says why on hover. In TUN mode the summary names the adapter of the
     running platform (`tun0` on Linux, `netrust0` on Windows) and the privilege model (`sudo ·
     CAP_NET_ADMIN` on Linux, `Administrator (UAC)` on Windows), so no platform is ever shown the
     other platform's mechanism. The routing summary rows share one fixed label column so the
     values line up, and each value truncates with the full text on hover. While connected with
     LAN sharing enabled, a compact `LAN: <ip>:<port>` button appears below the summary; one
     click copies the address for another device.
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
  left zone shows the protocol pill, an 18x12 painted vector flag when
  `profile.country_code` is present, the title, and the `ACTIVE`/`SELECTED` badge on row
  one, and `host:port` plus transport/security tags on row two; the right zone is right-aligned and
  vertically centred and holds a steady-state RTT pill (`-- ms`, `32 ms`, `timeout`, or
  `error`, coloured by result) followed by
  fixed 28 px actions: Ping, Copy URI, QR, Connect/Disconnect, Edit, and Delete. Hovering an
  `error` latency badge shows the exact probe failure reason. Long titles and endpoints truncate
  inside their zone, so a row can never widen the list or overlap its
  neighbour. Every row is scoped by ui.push_id(profile.id), so identical action labels never
  share widget ids. The list is flattened to group-header and profile-row items and rendered with
  ScrollArea::show_rows in fixed 80 px slots; only rows intersecting the viewport are laid out.
  Latency and the probing marker are stored per profile id. **Ping** on a group
  header resets only that group's rows, and a row's **Ping** button probes that exact id and writes
  the result into its badge without touching another group. Deleting a profile or a whole group
  prunes that ID from both `PingAllState::results` and `PingAllState::probing` in the same
  transition, so a long session never accumulates latency rows for vanished profiles.
- The page heading and the action toolbar are separate rows: **New Profile**, **Import from
  Clipboard**, **Bulk Import**, and **Test All Ping** live on a wrapped toolbar with hover
  explanations, so the rightmost control can never be clipped by the heading subtitle at the
  1000 px minimum window width. Group headers shorten an over-long folder name with an ellipsis
  and keep the full name and expand/collapse affordance in the tooltip.
- **QR** opens a modal that renders the exported URI as a QR matrix with the profile title and
  `Copy URI` / `Close` actions. The matrix is drawn with `ui.painter()`; no image codec or
  external encoder is involved in the QR path.
- The empty list shows an onboarding card with **Import from Clipboard** and **Create Profile**
  instead of a "no matches" message.
- The add/edit modal has a sticky header (profile name, group, live protocol/security pills,
  **Copy URI**, **Cancel**, and primary **Save**) and four tabs: **Connection**, **Transport**,
  **Security**, and **Advanced**. The header never scrolls. **Save** validates a non-empty
  address and a port in `1..=65535` and keeps the inline error visible above the body.
  **Connection** holds the address/port grid, protocol selector, and protocol-aware
  authentication: UUID plus Flow for VLESS, the ID for VMess, password for Trojan, AEAD cipher
  dropdown plus password for Shadowsocks, username plus password for SOCKS5/HTTP, and the
  auth-type/password/private-key/passphrase block for SSH and Slipstream + SSH (including the
  optional outer Slipstream auth token). **Transport** shows host/path for WS, H2, and XHTTP,
  authority/mode for gRPC, XHTTP mode and optional `extra` JSON, and the custom CONNECT payload.
  **Security** holds the security selector, SNI, ALPN, fingerprint, allow-insecure, and the
  REALITY public key, short id, and spiderX. **Advanced** holds Mux (`1..=128` concurrency) and,
  for Slipstream profiles, tunnel domain, resolver list, authoritative mode, congestion control,
  keep-alive, MTU, certificate pin, GSO, and upstream SOCKS5 credentials. Only the active tab is
  built per frame; the body is the single scroll area, so the modal has no nested scrolling and
  fits a 1000x640 desktop.
- Clipboard import accepts one URI at a time; **Bulk Import** accepts one URI per line with an
  optional target group and reports per-line errors.
- Every modal closes on `Esc` without saving or deleting. The bulk-import and add/edit dialogs
  discard their drafts (pasted text, per-profile resolver text) on close, so reopening never
  shows stale input from a cancelled attempt. The group-rename field takes focus when the modal
  opens and commits on `Enter`.
- Starting a profile is an explicit action. The connected row shows **Disconnect**, never
  Connect, and Connect stays disabled on other rows until the tunnel stops.
- Editing the active profile does not hot-reload it; the UI explains that the connection must be
  restarted.
- Secrets are masked by default and never shown in list rows or error banners.

### 5.3 Routing

- Ordered outbound rules, reached between `Profiles` and `Tools`. The page holds three cards: the
  default outbound strategy, the quick presets, and the rule list.
- **Default outbound strategy** is a five-way segmented selector (`Proxy (auto)`,
  `Proxy (IPv4 only)`, `Proxy (IPv6 only)`, `Direct`, `Block`) with a one-line explanation of the
  active choice. It applies to every destination no rule matches.
- **Quick presets** merge rules into the list in one click. **Fix Gemini / Google (Force IPv4)**
  adds IPv4-only domain-suffix rules for `gemini.google.com`, `aistudio.google.com`,
  `generativelanguage.googleapis.com`, `bard.google.com`, `accounts.google.com`, and
  `google.com`; **Bypass Local/Private IPs (Direct)** adds `Direct` rules for RFC 1918,
  link-local, and unique-local ranges (loopback stays refused by the listener's local-only
  guard). Applying a preset twice replaces only the entries it owns,
  so it never duplicates its rules or reorders unrelated ones.
- **Rule list** rows show an enable checkbox, the rule name, a `match type · pattern` line, an
  action badge, and up/down/edit/delete controls. Rules are evaluated top to bottom and the first
  enabled match wins; the visible order is the evaluation order. Long names and patterns truncate
  inside their zone and the list scrolls inside its card, so the page fits 1000x640 without
  clipping on Linux and Windows.
- **Add/Edit** opens a modal with name, match type (`Domain suffix`, `Domain exact`,
  `Domain keyword`, `IP / CIDR`), action, and pattern. The pattern field takes focus, its hint
  follows the match type, and validation (blank pattern, malformed CIDR, non-ASCII domain)
  renders inside the modal. `Esc` cancels, `Enter` saves, and delete asks for confirmation.
- Changes apply on the next connection; the page never mutates a live route.

### 5.4 Tools

- Host checker: a real bounded HTTP `HEAD` (5-second deadline), TLS for `https`, direct or
  active-proxy routing, status/headers/latency, timeout, and cancellation. While a check is
  running the page shows a **Cancel** action next to the spinner; leaving the Tools page cancels
  the in-flight check as well, and a late completion is discarded by its batch id. A `405`/`501`
  reply to the `HEAD` retries once with `GET` and shows the retried result, so hosts that reject
  `HEAD` are not reported as failures. The response is shown
  in a scrollable monospace viewer at least 150 px tall so the full status line and every header
  are readable without truncation.
- Profile latency badges measure steady-state tunnel RTT instead of a cold start. The transport
  and protocol handshake (3.5 s cap) plus one untimed warm-up exchange are setup, and the
  displayed value is a second `generate_204` request on the same established stream (2.5 s cap).
  The profile that owns the active connected route is measured through its already-open loopback
  listener instead of a duplicate engine, and a probe instance is shut down immediately after its
  one measurement. Test All and Ping Group run at most four probes concurrently, and leaving the
  owning page, selecting another profile, or pressing Cancel aborts the in-flight batch.
- Bulk link tester: paste one share link per line, optionally deduplicate, parse, and probe
  every entry concurrently (10 in flight, 5-second deadline each) with the exact same real
  in-process tunnel `generate_204` probe Profiles uses. A failed handshake or HTTP check is
  `Dead` immediately; there is no raw TCP/TLS fallback. The card shows `tested / total` with
  working/dead counts and a **Cancel** action;
  **Sort by Ping** orders working rows fastest-first; **Clean Dead & > Max Ping** removes failed
  rows and anything slower than the editable cap (default 300 ms). **Rename by Country** writes
  a clean `Country · NN` title such as `Finland · 01`, `Austria · 01`, or `Germany · 02`
  into the profile name and its URI (fragment for URL-shaped links, `ps` for VMess). The full
  English country name is preferred, the ISO code is the fallback, sequences repeat per country,
  and no ping is ever embedded, so a re-run cannot leave a stale latency in the title.
  **Copy Working** copies only successful links and
  **Create Group** persists them into the named group, carrying each
  row's resolved `country_code` into the saved profile. The raw box is capped at 120 px with its
  own scrollbar and collapses after a successful parse (**Show Input** restores it). The results
  table is one strict single-line grid: `#` 32 px muted monospace, `COUNTRY` 138 px
  with an 18x12 painted vector flag plus `FI · Finland`, `NAME` flexible with a 140 px minimum,
  `HOST:PORT` 165 px muted monospace, `PROTO` 68 px with a centred protocol pill, `PING`
  72 px right-aligned and colour-coded, and a trailing 26 px centred `×` remove button
  separated from `PING`. All cells are `Align::Center` inside a fixed 34 px row, so header and
  body align pixel-for-pixel; zebra fills, 8 px padding, rounded corners, one separator per row,
  and hover tooltips for truncated names, endpoints, and dead-probe reasons. The table is capped
  at 260 px and uses virtual `show_rows`, so 500+ entries stay smooth. Invalid lines collapse
  into one clickable count bar that reports the exact total while retaining at most the first 200
  messages, so a paste of 10,000 malformed lines cannot bloat memory or freeze text layout.
  Flags are painted by a zero-dependency `paint_country_flag(ui, rect, code)` helper with
  rounded corners and a 1 px border: bespoke vector layouts for Nordic crosses, horizontal and
  vertical tricolors/bicolors, crosses, circles, cantons, and stars, and a deterministic
  two-tone fallback for any other ISO alpha-2 code. Names are reduced to printable ASCII so
  decorative symbols never render as replacement boxes. Parsed
  rows show `—` for country and `—` for ping until **Test All** starts; the probe then shows
  `...` per row before settling on a millisecond value or `Dead`. After a successful probe, the
  same tunnel fetches `http://1.1.1.1/cdn-cgi/trace` (3.5-second deadline) so the row shows the true
  exit country, not the entry relay's country; `loc=` is the ISO alpha-2 code and `ip=` the exit
  address. The trace request is plain HTTP inside the tunnel and stays below ip-api.com's
  45-request/minute limit during concurrent scans. If the trace fails or answers `XX`, the tunnel
  tries `http://ip-api.com/json/?fields=status,countryCode,country,query`. Only if both tunneled
  requests fail does the entry host's own IP answer through a direct `ip-api.com` fallback
  (4-second deadline).
- Payload generator: `Keep-Alive`, `Forward Host`, `Online Host`, and `Split` share one aligned
  two-column grid, and `Copy Payload` sits next to `Apply to Selected Profile`, which writes the
  preview into the selected profile's stored payload.
- SSH tunnel: select a tunnel profile, start/stop, local endpoint, last error.
- TUN: a card next to the payload generator names the adapter (`tun0` on Linux, `netrust0` on
  Windows) and the privilege model (`sudo · CAP_NET_ADMIN` on Linux, `Administrator (UAC)` on
  Windows) of the running platform, and switches the routing mode with a single action. The
  action is disabled while a tunnel is live, with the reason on hover, and the card explains the
  platform's privilege requirement instead of failing after the click.
- Outbound diagnostics: active connector description, handshake result, and listener state.

### 5.5 Logs

- Level toggles for `INFO`, `OK`, `WARN`, `ERROR`, and `DEBUG` (debug is off by default), a text
  search across message, level, and module, a visible-line count badge, a follow-tail toggle, a
  copy-visible action, and clear. `Copy Visible` and `Clear` are disabled while there is nothing
  to copy or the buffer is already empty, and each explains why on hover.
- The terminal header shows a platform-neutral live-stream indicator (`live stream · 1,000-line
  ring`): no Unix-only `tail -f` hint is shown on Windows and no log file is implied on either
  platform.
- Rows wrap long messages instead of ending them with an ellipsis. Because wrapped rows have
  variable heights, the viewer caches the filtered indices, shared prefix width, row heights, and
  cumulative offsets. The cache is keyed by a monotonic log revision, the level/search filters,
  and the text width, so a normal repaint only binary-searches the offset table and paints the
  rows inside the scroll viewport. A 1,000-entry ring stays O(visible rows) per frame.
- The UI keeps its own 1,000-line bounded `VecDeque` display buffer and appends drained
  engine events, dropping the oldest entry first. Copy preallocates one string.
- Autoscroll only when the user is already at the bottom.
- No log line may reveal passwords, UUIDs, keys, tokens, or complete credential-bearing URIs.

### 5.6 Settings

- Seven stacked cards inside one vertical scroll area:
  1. **Network & Ports:** the loopback SOCKS5/HTTP listener port (`local_socks_port`,
     `1024..=65535`, default `10808`), the `Bypass LAN ranges` switch (`bypass_lan`), the
     `Block IPv6 leaks in TUN mode` switch (`block_ipv6_in_tun`), and the
     `Block QUIC (UDP 443) over TCP tunnels` switch (`block_quic_udp`, default on).
  2. **DNS Configuration:** the TUN primary and secondary upstream resolvers (`primary_dns` /
     `secondary_dns`, validated IPv4 or IPv6, defaults `1.1.1.1` / `1.0.0.1`) with Cloudflare
     (`1.1.1.1` / `1.0.0.1`), Google (`8.8.8.8` / `8.8.4.4`), Quad9 (`9.9.9.9` /
     `149.112.112.112`), AdGuard (`94.140.14.14` / `94.140.15.15`), and Gcore
     (`95.85.95.85` / `2.56.220.2`) preset pairs. The primary and secondary fields are 164 px
     wide so every IPv4 preset, including `95.85.95.85` and `149.112.112.112`, stays fully
     visible. The OS
     resolver is pointed at the intercepted `198.18.0.1`; intercepted queries are forwarded to
     the primary over DNS-over-TCP through the tunnel, and retried against the secondary when the
     primary connection or exchange fails. This card renders above LAN sharing: the resolvers
     apply to every TUN session, while LAN sharing only changes who may reach the listener.
  3. **LAN & Hotspot Sharing:** the `Allow LAN / Hotspot connections (0.0.0.0)` switch
     (`allow_lan`), the `lan_port` input (`1024..=65535`, default `10808`), optional
     username/password fields applied as SOCKS5 RFC 1929 and HTTP Basic auth to non-loopback
     clients, and the detected non-loopback IPv4 addresses with a `Copy` button and a
     transient `Copied!` label. The card states that changes apply on the next connection.
     Discovery uses `GetAdaptersAddresses` on Windows and `getifaddrs` on Unix, filters
     loopback/link-local/multicast entries and virtual/VPN/cellular/container interface
     names (the tunnel's own `10.0.0.2` is never offered), and sorts hotspot
     (`192.168.43.*`, `192.168.137.*`) and private ranges first. The setup note reads: *On
     another device connected to the same Wi-Fi network or hotspot, set Manual Proxy (HTTP or
     SOCKS5) to the IP and Port above. No Administrator rights required.*
  4. **TUN Privileges (platform-specific):** on Linux, a save-password toggle, a masked password
     field, Save, Clear Saved Password, a `Saved` / `Not saved` badge, and the stdin-only security
     guidance; Save is disabled until the field holds a usable password and Clear is disabled
     when nothing is saved. On Windows the same card instead explains once-only UAC elevation and
     that `wintun.dll` must sit next to `netrust.exe`, and renders no password control, no save
     toggle, and no saved/not-saved badge.
  5. **App Behavior:** the `Minimize to tray when closing` switch
     (`minimize_to_tray_on_close`, default on) with a short explanation of tray **Quit** versus
     hiding the window, plus `Auto-connect to the first saved profile on startup`
     (`auto_connect_on_startup`, default off). The selected profile and the last profile that
     actually connected are persisted as `selected_profile_id` / `last_connected_profile_id`
     in `settings.json`; startup restores the selected row, then the last connected row, then
     the first profile. The routing mode used for that automatic connection is the persisted
     `connection_mode`, and the Dashboard/tray toggles write it to `settings.json` immediately.
  6. **Local Storage:** the config directory path, the settings/profiles file paths, and the
     enforced `0600` file / `0700` directory permissions on Unix. On Windows the card reports the
     per-user AppData location protected by the account ACLs instead of Unix modes. Long paths
     truncate inside the card and reveal the full path on hover.
  7. **About & Updates:** the project name `NetRust`, `Version v0.32.1` from
     `env!("CARGO_PKG_VERSION")`, the Telegram link `https://t.me/net_rust`, update status, release
     notes, download progress, and `Check for Updates` / `Update Now` /
     `Restart & Install` actions. A successful check paints a green
     `You are on the latest version (v0.32.1)` banner; a newer release paints an amber
     `Update available: v<version> — Please update to the latest release` banner with the
     changelog and `Update Now`; a failed check paints a red error card with the reason.
     No GitHub or repository URL is rendered anywhere in this card.
- The sidebar lists seven pages in this order: Home, Profiles, Routing, Tools, Logs, Settings,
  Info. **Info** sits directly below Settings with the info glyph and renders the project name
  `NetRust`, `v0.32.1` from `env!("CARGO_PKG_VERSION")`, the
  `https://t.me/net_rust` Telegram link, and the same green/yellow/red update banners and
  `Check for Updates` / `Update Now` / `Restart & Install` controls as the Settings card.
  No GitHub or repository URL appears on this page or anywhere in the UI.
- The sudo password is persisted only in `settings.json` and never logged. It is a Linux-only
  secret: the Windows build never writes one, and its startup log never mentions sudo.
- Turning the toggle off or clearing the saved password removes the secret from memory and disk.
- Network settings apply to the next connection; the card states that a running connection keeps
  the values it started with.

When START is pressed in TUN mode on Linux as a non-root user and no password is saved, a
centered `egui::Window` titled `Administrator Authentication Required` appears. It uses a masked
single-line password field; Enter submits from anywhere in the dialog and `Esc` cancels without
connecting. A checkbox reads `Save sudo password in Settings (don't ask again)`, and the actions
are `Cancel` and `Authenticate & Start`. The prompt dims and blocks background input. Rejected
sudo credentials clear the saved password, show the exact toast `Incorrect sudo password`, and
reopen the prompt. This prompt exists only on Linux: on Windows the process is elevated at launch
through UAC and the dialog is never drawn, and a prompt left over in state is cancelled instead
of trapping the UI.

### 5.7 System tray

- The tray is optional infrastructure: a platform without a tray host (or a headless run) logs
  one warning and continues, and no test requires a desktop tray daemon.
- Linux uses a StatusNotifierItem over D-Bus (`ksni`), which works on KDE and on GNOME/Wayland
  with an AppIndicator host extension; Windows uses the native Win32 tray (`tray-icon`).
- The icon is the embedded icon.png, decoded once and resized to 32x32 with a connection-state
  dot in the lower-right corner: green when Connected, amber while Starting or Stopping, and
  neutral when Disconnected, so state stays visible at a glance. Linux sends it as an ARGB
  StatusNotifierItem pixmap; Windows replaces the Win32 icon on every state transition. The
  tooltip is live and reads NetRust — <state> plus the routing mode.
- Menu actions: **Show Window**, **Connect** / **Disconnect**, **Switch Mode (Proxy / TUN)**,
  and **Quit**. Quit stops an active route, restores the desktop proxy, and exits with status 0.
- Activating the icon (left click) shows and focuses the window, exactly like the single-instance
  SHOW_WINDOW signal. Windows installs TrayIconEvent::set_event_handler and
  MenuEvent::set_event_handler at tray creation; each callback queues the action, clones the
  shared egui::Context, and calls request_repaint immediately, so no frame polling is required.
  The restore path then calls ShowWindow(hwnd, SW_RESTORE) and SetForegroundWindow(hwnd) with
  the HWND captured from eframe's first frame, sends Visible(true), Minimized(false), and Focus,
  and requests a follow-up repaint, so the native window loop wakes before egui drains its
  viewport commands.

### 5.8 Interaction rules

- Every command is submitted from the UI thread with `try_send` and an immediate local busy
  state. Never call `.await` or block on a channel in a widget callback.
- Long operations are represented by `Starting`, `Stopping`, and `Failed` states, not by a
  frozen frame.
- Do not run file pickers, DNS lookups, or config writes in `update()`; route them through the
  engine or perform them before the UI starts.
- Prefer keyboard-focusable controls and readable labels; animations must not gate correctness.

## 6. URI Parser (`crates/netrust-core/src/parser.rs`)

The parser is a pure function over untrusted text. It performs no I/O, no DNS, no network calls,
and no logging of input. It returns a typed `ParseError` and, where canonical export is defined,
a round-trippable profile.

### 6.1 Supported schemes

| Scheme | Input shape | Notes |
|---|---|---|
| `vmess://` | Base64 of the v2rayN JSON object | URL-safe and standard base64, padded or unpadded; JSON field validation; `allowInsecure` accepts a boolean, `1`, or `"1"`/`"true"`. |
| `vless://` | URL with relaxed id user info and query parameters | TLS/Reality, TCP/WebSocket/gRPC/H2/XHTTP, SNI, ALPN, fingerprint, `pbk`/`sid`/`spx` REALITY parameters, flow, and an explicit `insecure`/`allowInsecure` override. XHTTP accepts `type=xhttp`/`splithttp`, `mode`, `path` (default `/`), `host` (falling back to `sni`), and URL-decoded `extra` JSON. |
| `trojan://` | URL with password user info and query parameters | `tcp` requires TLS and the adapter always performs that handshake; `xhttp` honors explicit `security` and accepts `mode`/`path`/`host`/`extra`. SNI, ALPN, and insecure override only when explicit. |
| `ss://` | `ss://base64(method:password)@host:port#name`, `ss://method:password@host:port#name`, or legacy `ss://base64(method:password@host:port)#name` | AEAD methods only (`aes-128-gcm`, `aes-256-gcm`, `chacha20-ietf-poly1305`, `xchacha20-ietf-poly1305`, `2022-blake3-*`); the method is stored in `username`, the password in `credential`, and SIP003 `plugin=` parameters are rejected. |
| `mux query` | `mux=1&mux_concurrency=8` on any query-bearing scheme, or `mux`/`mux_concurrency` in the VMess JSON | Round-trips through `export_uri`; omitted while mux is disabled. |
| `slipstream://` | `slipstream://[user@]host:port?domain=...&resolvers=...&cc=bbr|cubic|dcubic&mtu=1300&sni=...&alpn=...&insecure=1&keepalive=400&socks_user=...&socks_pass=...&gso=0#name` | Optional `user` is the auth token (`credential`). Query keys: `domain`, `resolvers` (comma separated), `cc` (`bbr`/`cubic`), `mtu` (`512..=1400`, exported when set), `sni`, `alpn`, `insecure`, `keepalive` (ms), `auth`/`token`, `pin`, `authoritative`. | `slipstream+ssh://` | `slipstream+ssh://sshuser[:password]@host:53?domain=...&...` | The QUIC+TLS outer tunnel carries an inner SSH session; the inner SSH port is fixed at `22` until the transport lands and can carry a configurable endpoint.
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
- Split pasted text by lines first, never by whitespace. A line that contains several links is
  split only where another recognized scheme starts (`vless://`, `vmess://`, `trojan://`,
  `ss://`, `ssr://`, `socks://`, `socks5://`, `http://`, `https://`, and both
  `slipstream://` forms). A fragment remark such as `#e& By RA3D` is therefore never cut
  apart, and prose before the first link is ignored.
- Split the fragment off before `Url::parse`. Remarks are free-form text and may carry raw
  `&`, spaces, or emoji, which URL parsing would reject or absorb into the query. The remark
  string is percent-decoded once; `+` stays literal because fragments are not form data.
  Query and authority whitespace is removed first, so a link wrapped between `host:port` and
  `?query` still parses, and both `host:port/?query` and `host:port?query` are accepted.
- Normalize transport paths with up to two extra percent-decode passes (`%252f` ->
  `%2f` -> `/`) and guarantee one leading slash. Treat `flow=none` and an empty flow as no
  flow. Decode ALPN one extra layer (`http%2f1.1` -> `http/1.1`) and trim surrounding
  whitespace.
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

Tolerant-import fixtures cover both share-link spellings of the same node: a raw `#e& By RA3D`
fragment with `host:port/?query` and `path=%252f`, and an encoded `#e%26%20By%20RA3D`
fragment with `host:port?query` and `path=%2F`. Each must yield `name = "e& By RA3D"`,
`alpn = "http/1.1"`, `path = "/"`, the expected SNI, and no flow. One fixture pastes two links
on one line separated only by a space before `trojan://` and asserts both profiles survive.

## 7. Core Modules

### 7.1 `proxy_server.rs` - local mixed proxy

The module owns the stable mixed listener for apps that do not speak the outbound protocol.
It binds `127.0.0.1` by default and `0.0.0.0` only when the user enables LAN/hotspot sharing.

- Auto-detect SOCKS5 and HTTP CONNECT on one port, default `127.0.0.1:10808`; with LAN sharing
  on, the same port is bound on every interface (default `0.0.0.0:10808`). Both binds are
  ordinary unprivileged TCP sockets: no raw sockets, `iptables`, root, or Administrator.
- The listener is created with `socket2` and `set_reuse_address(true)` runs **before**
  `bind()`, on both the loopback and `0.0.0.0` binds. A rapid Android LAN-sharing restart can
  leave the old listener in `TIME_WAIT` on the same port; without `SO_REUSEADDR` the
  replacement fails with `EADDRINUSE` and the UI never leaves `Connecting`. Bind, listen,
  and registration errors keep the exact `cannot bind <addr>:<port>: <error>` text so the
  failure is visible in Android Logs.
- SOCKS5: CONNECT and UDP ASSOCIATE with no-auth by default; BIND returns a clear
  unsupported-command error. When `allow_lan` and both LAN credentials are set, a
  non-loopback client must complete RFC 1929 username/password auth; loopback clients keep
  no-auth so the host browser and tun2proxy never need the secret. UDP replies bind an
  ephemeral `127.0.0.1` relay port, lock the association to the first loopback client source,
  and stay alive until the controlling TCP stream closes.
- HTTP: CONNECT plus absolute-form plain-HTTP proxying (`GET http://host:port/path HTTP/1.1`).
  For an absolute-form request the listener connects to the request target through the active
  outbound, rewrites the request line to origin-form, keeps the remaining headers and any early
  body bytes, and relays the response until the upstream closes, so a browser configured with the
  mixed listener as its HTTP proxy works without a CONNECT tunnel. A non-absolute, non-CONNECT
  method still receives `405`; malformed requests receive `400` and failed or timed-out targets
  receive `502/504`. On LAN connections with credentials configured, the listener checks
  `Proxy-Authorization: Basic ...` before opening any outbound socket and answers `407` with
  `Proxy-Authenticate: Basic realm="NetRust LAN"` otherwise. The header is stripped from
  forwarded plain-HTTP requests.
- Preserve hostnames end-to-end so remote DNS resolution happens at the outbound, not locally.
  This is a DNS-leak requirement.
- `OutboundConnector::connect_service` dials one fixed infrastructure endpoint through the raw
  tunnel, bypassing the destination rule list. The TUN DNS upstream uses it so a `Direct` or
  `Block` rule can never loop the resolver back into the TUN.
- Local-only destinations are refused before any outbound socket is opened, because forwarding
  them would push non-routable traffic to the upstream proxy. The blocked set is IPv4 multicast
  `224.0.0.0/4` (including mDNS `224.0.0.251:5353`), `255.255.255.255/32`, link-local
  `169.254.0.0/16`, and loopback `127.0.0.0/8`; IPv6 multicast `ff00::/8` (including
  `[ff02::fb]:5353`), link-local `fe80::/10`, and `::1/128`; plus the `localhost` name. An
  IPv4-mapped IPv6 literal is judged by its IPv4 value, so `::ffff:127.0.0.1` is blocked too. SOCKS5
  answers `0x02` (not allowed by ruleset), HTTP answers `403`, and UDP associations drop the
  datagram; each rejection is logged at debug level so an mDNS burst cannot flood the Logs page.
- Relay bytes with two 64 KiB `copy_bidirectional_with_sizes` buffers per connection and
  half-close propagation. 64 KiB matches a full TCP window on high-BDP broadband, so a
  multi-hundred-Mbit relay is not split into 16 KiB userspace round trips; the 256-connection
  cap bounds worst-case buffering at 32 MiB. Set `TCP_NODELAY` on every accepted client and
  every outbound TCP socket, including happy-eyeballs dial attempts. Enforce a 10 s client header timeout,
  a 25 s connect deadline, and a 256-connection cap. Request and
  reply heads are read in buffered chunks with a 16 KiB cap, never one byte per syscall. Only the
  request line must be UTF-8; header values are forwarded as opaque bytes (RFC 9110 obs-text), so
  a Latin-1 header never turns a valid request into `400`. Idle timeout and an active-connection
  gauge are pending.
- UDP ASSOCIATE parses RFC 1928 IPv4, domain, and IPv6 headers (rejecting `FRAG != 0`), keeps at
  most 64 target sessions with bounded 8-datagram queues, drops payloads larger than 16 KiB
  before queueing them, and expires idle sessions after 60 s. Per-association
  "opened"/"closed" lifecycle lines are debug-level; only rejections and failures reach
  info/warn so the Logs page stays actionable.
  Unsupported upstreams are rejected with SOCKS5 status `0x07` and a debug log; per-target
  failures cool down for 5 s instead of spawning a handshake per datagram.
- Identical outbound error lines (for example `VLESS WS NONE ... timed out after 25s` or
  `os error 10060`) are rate-limited to one entry per 5 s. Repeats inside the window are
  counted, and the next accepted line carries `(<n> identical repeats suppressed)`, so a dead
  upstream cannot flush the 1,000-entry log ring with one line per client connection.
- Count bytes atomically in both directions of the outbound transport and sample them every
  250 ms. A one-second four-bucket window divides by exact `Instant` elapsed time and applies a
  `0.4 * window + 0.6 * previous` EMA; idle directions snap to zero after one second. When the
  bounded event queue rejects a sample, its bytes are folded into the next delivered sample so
  the session totals stay exact. The same atomics are exposed as a cumulative
  `EngineHandle::traffic_snapshot()` / FFI `trafficSnapshot()` so a host can poll totals without
  consuming every event; the desktop re-derives smoothed rates from monotonic deltas, and
  Android polls once per second with a `TrafficStats` fallback.
- The listener must be restartable without changing the configured port; if the port is taken,
  fail the start instead of silently choosing another port. Android keeps its VpnService
  listener on the loopback free-port probe unless LAN sharing is enabled, in which case it
  binds the requested `lan_port` and fails the start if another app owns it.
- Non-loopback binding is opt-in and authenticated only when both LAN credential fields are
  non-empty. A partial pair is rejected at the FFI/UI boundary instead of silently disabling
  auth. The listener logs the detected primary `<ip>:<port>` hint but never logs credentials.
- TUN mode passes a `RelayPolicy` that adds three TUN behaviours; LAN sharing adds optional
  authentication in either mode. Proxy mode otherwise keeps the default passthrough policy
  and pays nothing:
  - **DNS interception.** A SOCKS5 CONNECT to the virtual DNS address (`198.18.0.1:53`) is
    answered in-process instead of opening a tunnel. tun2proxy relays every port-53 UDP flow as
    DNS-over-TCP there, and `tun_dns.rs` either suppresses a record type or forwards the message
    to the configured primary upstream resolver over DNS-over-TCP through the tunnel, retrying
    the secondary resolver when the primary connection or exchange fails. Answers are real
    records; the fake-IP mapping that made a pinned rule dial `198.18.0.0/15` is gone. Forwarded
    answers are cached in-process in `dns_cache.rs` (`NOERROR` with answers, or `NXDOMAIN` for
    30 s): the cache is keyed by normalized `(qname, qtype, qclass)`, stores at most 2048
    entries with expired-first then LRU eviction, clamps record TTLs to 30–3600 s, replays the
    raw packet with the incoming query's transaction ID, and is flushed when the route/TUN
    session stops, the profile switches, or the engine shuts down.
  - **LAN authentication.** `RelayPolicy.auth` carries the optional credential pair; only
    non-loopback peers are challenged, so tun2proxy and the host browser stay zero-config.
  - **Destination sniffing.** When the rule list is not a passthrough and the SOCKS5 destination
    is a literal IP, the listener replies SOCKS5 success first (tun2proxy releases the client
    bytes only after that reply), peeks up to 250 ms for a TLS ClientHello SNI or an HTTP `Host`
    header, and re-targets the dial to that name so domain rules match in TUN mode. A peek that
    yields nothing keeps the literal destination. Only this path can report an error after the
    success reply, in which case the socket is closed.
  - **QUIC blocking.** With `block_quic_udp` on (default), UDP port 443 datagrams are dropped
    with one debug log while other UDP flows keep working, and a TCP-only outbound refuses the
    association with a QUIC-specific log line.

The listener terminates the local proxy handshake and relays to the active `OutboundConnector`.
It does not implement VLESS, VMess, SSH, SOCKS5-outbound, or HTTP-outbound framing; those live in
`xray_engine.rs`.

### 7.2 `xray_engine.rs` - native outbound engine

- Define a unified `OutboundConnector` trait with `connect(Target) -> BoxedStream`, optional
  `supports_udp()`/`connect_udp(Target) -> BoxedUdp`, and a sanitized `describe()` label. Every
  profile type implements the same boundary. Literal IPv4 and IPv6 targets are encoded as
  addresses (meow `Metadata::dst_ip`, SOCKS5 `ATYP 0x04`); only real domain names use the host
  form, so an IPv6 literal can never be mistaken for a domain by an upstream server.
- VLESS, VMess, Trojan, and Shadowsocks use `meow-proxy` adapters. Trojan owns its own TLS
  handshake (SHA-224 password hash, mandatory TLS); Shadowsocks owns its AEAD cipher and takes
  the method from `username` and the password from `credential`. TLS and REALITY use
  `meow-transport` with SNI, ALPN, browser fingerprint, REALITY public key, and short ID.
  WebSocket uses the configured `Host` and decoded path, and is layered after TLS when both are
  present. The upgrade `Host` defaults to `host`, then `sni`, then `address`; port 80 and 443
  are never appended, an explicit matching `:80`/`:443` is dropped, a non-standard port is kept,
  and a bare IPv6 literal is bracketed. A stored double-encoded path is decoded up to two
  layers (`%252fvless` becomes `/vless`); only the path is re-decoded on the second pass, so
  query parameters are preserved. The upgrade sends `User-Agent: Go-http-client/1.1`, matching
  Xray-core's Go dialer so ISP DPI classifies the request the same way. Xray early-data hints
  (`?ed=2048`) are stripped from the request path and early data stays disabled: CDN edges that
  reject a `Sec-WebSocket-Protocol` payload otherwise answer `101 Switching Protocols` and then
  drop the VLESS stream. Other query parameters pass through unchanged. gRPC uses `path` as the service name and h2 uses `path` plus `host` as the authority
  candidates, both layered after TLS. XHTTP (SplitHTTP) is layered after TLS/REALITY when the
  profile has either and otherwise runs plain HTTP. Its `:authority` and `Host` come from
  `host`, then `sni`, then `address`. Over HTTP/2, `mode=stream-one` sends one bidirectional
  POST; `stream-up` opens a GET downlink plus a streamed POST uplink; `packet-up` opens
  `GET {path}/{session}` and sends numbered `POST {path}/{session}/{seq}` chunks.
  `mode=auto` selects `packet-up` over h2 and `stream-one` over HTTP/1.1. HTTP/1.1 carries
  `stream-one` only, using one chunked POST for both directions. `xhttp_extra` supplies
  `xPaddingBytes`, `scMaxEachPostBytes`, and `scMinPostsIntervalMs`; every value is clamped to
  a bounded range before use. The XHTTP layer shares the h2 session between profile streams. gRPC matches Xray gun exactly: `:path` is
  `/{serviceName}/Tun` (`TunMulti` for `mode=multi`, case-sensitive, leading/trailing slashes
  normalized), `:authority` is the bare hostname from a non-empty `grpc_authority`, then `sni`,
  then `address`, with any `:port` stripped and IPv6 bracketed. A Cloudflare/CDN edge routes
  the HTTP/2 stream by `:authority`, so a port or the CDN address answers 403/521. Each write
  is a gun `Hunk` protobuf (`0x0a` field 1, varint length, payload) behind the 5-byte gRPC
  header `00 | BE32(inner_len)`, and reads strip both layers across arbitrary h2 DATA
  boundaries. Requests also send `content-type: application/grpc`, `te: trailers`, and the
  Xray-compatible `user-agent: grpc-go/1.65.0`, which the WAF accepts where a UA-less HTTP/2
  client is blocked. Each Hunk write is DATA with `end_of_stream = false`; only the local
  writer's explicit shutdown sends an empty `END_STREAM`, so streamed responses stay full-duplex.
  The HTTP/2 client follows Xray grpc-go flow control and keep-alive: 4 MiB per-stream and 16 MiB
  connection windows, 64 KiB maximum frame size, and an opaque PING every 10 s while streams are
  open (5 s timeout), so Cloudflare/reverse proxies do not reset large or idle-gapped streams.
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
- Accept `tcp`, `ws`, `grpc`, `h2`, and `xhttp` transports for VLESS and VMess. Trojan
  supports `tcp` through its meow adapter and `xhttp` through the chain-backed route, which
  writes the standard SHA-224/CRLF/SOCKS5 Trojan header after the transport chain is open.
  Shadowsocks only supports `tcp`. A profile that pairs a protocol with another transport is
  rejected with a clear error, and the profile editor reports the same restriction before saving. Shadowsocks does not
  use TLS, so a Shadowsocks profile with `security` other than `none` is rejected rather than
  silently downgraded. An unknown Shadowsocks method fails at connector build time with the
  adapter's own cipher error.
- Every TCP dial resolves the name once, removes duplicate addresses, orders IPv4 before IPv6,
  and races the candidates happy-eyeballs style: the first attempt starts immediately, each
  next one 250 ms later, and raced attempts have a 4 s budget. The only candidate, or the
  final fallback in a multi-address race, gets a 12 s budget so a single-IP server on a
  throttled ISP link is not cut off prematurely. The first success wins and the remaining
  attempts are aborted, so a blocked or throttled CDN edge (for example `172.67.69.52`)
  fails over to a healthy A record (`104.21.x.x`) instead of holding the dial for the caller's
  20-25 s timeout. TUN sessions still filter IPv6 and bind/pin IPv4, and every connected
  socket sets `TCP_NODELAY`.
- Ordered routing rules are evaluated in the outbound forwarder for every new destination, after
  the preflight probe, so a rule can never cut NetRust's own handshake to its server. Rules are
  compiled once into an `Arc<CompiledRoutingPolicy>`: suffix, exact, keyword, and CIDR patterns
  are parsed up front, and every connection shares that immutable snapshot. The plan is rebuilt
  only when a saved rule, its enabled flag, the default action, or the loaded settings change;
  the live route and the TUN DNS interceptor hold the same `Arc`, so no connection clones the
  rule vector or re-parses a CIDR. The first enabled match wins and unmatched destinations use
  `default_route_action`: `ProxyAuto` keeps the
  existing dual-stack path, `Block` rejects before any socket opens and logs one `WARN` line on
  the `ROUTING` target, `Direct` dials without the tunnel (bound to the physical interface
  address in TUN mode so the adapter cannot capture it), `ProxyIpv4Only` resolves only `A`
  answers, and `ProxyIpv6Only` only `AAAA` answers, then hands the tunnel the pinned literal. A
  literal of the other family is refused immediately, so a browser fails over instead of waiting
  for an upstream timeout. Family-pinned rules resolve the name locally, which is the deliberate
  trade-off for never letting the upstream pick the wrong family. UDP follows the same decisions
  and `Direct` opens a plain UDP socket instead of a tunnel association. A policy with no enabled
  rules and a `ProxyAuto` default installs no wrapper at all.
- Run on one named `netrust-engine` thread with a two-worker Tokio runtime capped at 16 blocking
  threads and 1 MiB worker stacks. Commands arrive on a bounded channel; events leave on a
  bounded channel drained by the UI. The DNS cache drops its entries and shrinks the map when a
  session stops, so a long-lived process does not keep peak-session buckets. Lifecycle events take
  priority over droppable logs and traffic samples when the queue is under pressure.
- Start order: validate profile -> build connector -> bind `127.0.0.1:<local_socks_port>` or
  `0.0.0.0:<lan_port>` when LAN sharing is enabled
  (default `10808`, with `SO_REUSEADDR` set before `bind`) -> run a real handshake probe to the profile's own `address:port` endpoint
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
    --bypass-ip <resolver_ipv4> [--bypass-ip <resolver_ipv4> ...] \
    --dns-server <primary_dns> --bypass-lan <true|false> --block-ipv6 <true|false> \
    --block-quic <true|false>
```

Only non-secret routing choices travel in argv; the sudo password stays on stdin.
`--dns-server` names the primary upstream resolver for the worker's log line; the worker
points the OS resolver at the intercepted `198.18.0.1`. The in-process interceptor in the
engine owns the primary/secondary pair and performs the fallback.

The password is written to the child's stdin followed by a newline; stdin then remains open as the
lifecycle pipe. The worker prints exactly `TUN_READY` on stdout once routes, tun2proxy, and the DNS
interception address are active. Stdout is reserved for that protocol line; diagnostics go to stderr with a
`[TUN]` prefix. The worker waits for `STOP` or EOF on stdin, then restores routes and DNS and
exits. If the worker exits before readiness, the parent reports the failure; English sudo
rejections (`Sorry, try again`, `incorrect password`) are classified as authentication failures.
A password is never passed in argv or written to a log.

- Linux uses `tun0` on `/dev/net/tun`; Windows uses a Wintun adapter named `netrust0` and requires
  `wintun.dll` next to the executable. The default tunnel layout is `198.19.255.1/32` with the
  on-link subnet `198.19.255.0/24` and virtual peer `198.19.255.2`; both platforms run the TUN
  interface at MTU 1400 so an inner 1500-byte segment plus TLS/WebSocket framing still fits the
  physical MTU (large responses were fragmented and closed early at 1500). The `/32` tunnel address keeps the connected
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
  Install a `/32 via <gateway> dev <interface>` host route for the pinned server and for every
  unique IPv4 address in the active Slipstream profile's `slipstream_resolvers` list (port and
  duplicate entries are ignored) before the split defaults, unless an exact route already
  exists. Then, only while `bypass_lan` is enabled, install LAN bypass routes for `10.0.0.0/8`,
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
  On Windows, store the local IPv4 together with the interface index returned by
  `GetBestInterface(server_ip)`, then bind that exact source address before setting
  `IP_UNICAST_IF` (IPv4) or `IPV6_UNICAST_IF` (IPv6) and calling `connect`. The bind is
  mandatory: `IP_UNICAST_IF` chooses the outgoing NIC but leaves Windows source-address
  selection active, and Wintun's metric-1 `198.19.255.1` can otherwise be stamped on packets
  that leave the physical NIC. The `/32` bypass route already keeps the server out of the TUN
  route table; the unicast option plus source bind close the remaining gap that produced
  `timed out after 25s` / `os error 10060` loops when the LAN gateway dropped those packets.
  Every `connect_tcp` / `connect_address` dial and every outbound UDP association recovers
  the stored source address if a caller did not thread it through explicitly. The same pin
  and source bind apply to the Slipstream DNS-framed QUIC socket and its resolvers. The pin
  is cleared when a route is prepared and when it stops or fails, so Proxy Mode never
  inherits a TUN interface and a failed start cannot leave a stale pin. Limit
  simultaneous VLESS/VMess TCP+TLS+WebSocket handshakes to 16 with a Tokio semaphore so a
  large browser startup burst does not trigger upstream TLS EOF or WSAECONNRESET errors.
- While TUN is active, always point `::/1` and `8000::/1` at the TUN device. When
  `block_ipv6_in_tun` is enabled (the default) that is the whole story: no IPv6 address is
  assigned to the interface, tun2proxy runs with IPv6 disabled, and the routes act as a
  blackhole. When the switch is disabled, assign the unique-local address `fd00::2/64` to the
  TUN interface first (the kernel refuses IPv6 sends without a global-scope source address),
  run tun2proxy with IPv6 enabled so it creates its IPv6 socket queues and forwards the flows,
  and keep both split routes. Windows uses `netsh interface ipv6 add address` / `add route`;
  Linux uses `ip -6 addr add` / `ip -6 route add <prefix> dev <tun name>` through the sudo
  worker's privileged context. Routes and the address are skipped when the exact entry already
  exists; on stop, startup failure, bridge failure, or drop the guard deletes the IPv6 routes
  then the address, and an install or delete failure is logged while the IPv4 tunnel keeps
  running. TUN mode still requires an IPv4 tunnel server, so no IPv6 server-exclusion route is
  installed (the server `/32` bypass pins it to the physical gateway).
- tun2proxy forwards non-DNS UDP (QUIC/HTTP3, WebRTC, games) through a SOCKS5 UDP ASSOCIATE per
  flow, with a 120 s idle timeout. The local relay counts only payload bytes in both directions.
- tun2proxy always dials `socks5://127.0.0.1:<socks_port>`, even when the mixed listener is
  bound to `0.0.0.0:<lan_port>` with `lanUsername`/`lanPassword` enabled. Loopback clients
  are exempt from LAN authentication, so the bridge never needs the LAN credentials and can
  never be blocked by them.
- Intercept DNS instead of faking it. tun2proxy runs with `ArgDns::OverTcp`, so every UDP
  port-53 packet that reaches the TUN becomes one DNS-over-TCP stream to `198.18.0.1:53` - the
  virtual address that stays outside the `/32` TUN address and outside the on-link subnet, so the
  query enters the device instead of being delivered locally. The local listener recognizes that
  destination (`tun_dns.rs`) and answers in-process: `AAAA` for a `ProxyIpv4Only` rule and `A`
  for a `ProxyIpv6Only` rule are answered with an empty `NOERROR` (0 answers) so the browser uses
  only the permitted family; every other query is forwarded over DNS-over-TCP to `primary_dns`
  (default `1.1.1.1`, validated as an IPv4 or IPv6 address) **through the tunnel**, retrying
  `secondary_dns` (default `1.0.0.1`) when the primary connection or exchange fails, so answers
  are real records and no lookup leaks. Under `ProxyAuto` both `A` and `AAAA` answers are relayed
  unchanged. Whether tun2proxy strips IPv6 records from relayed answers follows the leak-block
  switch: `ipv6_enabled(true)` when IPv6 is forwarded, `ipv6_enabled(false)` when it is
  blackholed. After the routes and bridge are up, best effort resolver
  handoff points systemd-resolved (`resolvectl`) or the Wintun adapter (`netsh`) at
  `198.18.0.1` and restores the previous resolver on teardown. If that handoff is unavailable,
  DNS sent to a loopback stub resolver or to a LAN resolver reached through a more-specific
  physical route can still bypass the TUN; the answers are then real records and the browser
  falls back from the blackholed IPv6 family to IPv4.
- Sniff the destination name. A TUN delivers raw IP packets, so domain rules could never match
  `142.250.x.y:443`. For a non-passthrough rule list the listener peeks the first client bytes
  (250 ms budget) for a TLS ClientHello SNI (TLS record `0x16`, server_name extension) or an HTTP
  `Host` header, and dials the sniffed name so the rule list, including `ProxyIpv4Only` family
  pinning, applies. A connection that yields no name keeps its literal destination.
- Block QUIC when it cannot work. `block_quic_udp` (default on) makes the listener drop UDP-443
  datagrams (one debug log per association) instead of relaying them, so an HTTP/3 client gives
  up on QUIC immediately and uses TLS/TCP. This matters for VLESS-WS and other TCP-only
  outbounds, which cannot carry UDP at all and used to leave the browser in
  `ERR_QUIC_PROTOCOL_ERROR`.
- A route guard removes only routes and addresses it added: the two IPv4 `/1` routes, the two
  IPv6 `/1` routes on Windows and Linux, the `fd00::2/64` TUN address when IPv6 forwarding is
  enabled, the LAN bypasses, and the temporary server `/32` on STOP, startup failure, bridge
  failure, or engine drop. Pre-existing entries are preserved. Each add/remove step is logged
  with its target, interface index, and outcome.
- Windows TUN still needs Administrator: `netrust.exe` embeds a `requireAdministrator` application
  manifest (Win32 `RT_MANIFEST` resource, linked with the icon), so Windows shows UAC at launch.
  The sudo worker path is Linux-only. Linux needs either
  `CAP_NET_ADMIN` on the GUI or the sudo worker above. Starting the GUI as root bypasses the
  prompt and uses the in-process bridge. Setup errors append platform guidance when the OS reports
  EPERM or Access Denied.
- First release scope is full-tunnel IPv4 in TUN mode, with opt-in IPv6 forwarding. With
  `block_ipv6_in_tun` enabled (the default) IPv6 stays blackholed into the TUN device on both
  Windows and Linux, so dual-stack hosts cannot leak IPv6 around the tunnel. Disabling the
  switch gives the TUN interface `fd00::2/64`, installs both IPv6 split routes, enables
  tun2proxy IPv6 forwarding, and keeps `A`/`AAAA` DNS answers intact under `ProxyAuto`;
  `ProxyIpv4Only`/`ProxyIpv6Only` still force one family. Per-application split tunneling still
  requires a separate acceptance test and a spec update. Non-DNS UDP requires an upstream
  protocol/flow that can carry datagrams; otherwise the local UDP association is refused and
  TCP still works.
- Logging must not expose packet contents or credentials.

### 7.4.1 Android Shizuku hotspot bridge (`hotspot.rs`)

Android's tethering stack can route hotspot clients through a network created by the hidden
`ITestNetworkManager` service. NetRust uses that mechanism to make the phone's hotspot exit
through the active VPN without root:

- The app registers Shizuku's provider (`${applicationId}.shizuku`,
  `multiprocess=false`, `exported=true`, `android.permission.INTERACT_ACROSS_USERS_FULL`),
  the `moe.shizuku.manager.permission.API` and `API_V23` permissions, and a `<queries>`
  section holding the official `moe.shizuku.privileged.api` package plus the
  `moe.shizuku.manager.intent.action.REQUEST_BINDER` intent. The intent query exposes
  Nightzuku, Sui, and forks on Android 11+ without hardcoding their package names. Gradle
  adds `dev.rikka.shizuku:api:13.1.5`, `dev.rikka.shizuku:provider:13.1.5`, and
  `hiddenapibypass`; the service passes `Landroid/net/` to
  `HiddenApiBypass.addHiddenApiExemptions` so the reflection blocklist does not hide the
  test-network classes.
- Detection is binder-first and never gates on a package name: a live
  `Shizuku.pingBinder()` immediately allows `checkSelfPermission()` and
  `requestPermission()`, so the running manager's own dialog opens. Only while the binder
  is dead does `findShizukuManagerPackage` query activities, services, content providers,
  and broadcast receivers for `REQUEST_BINDER`, then installed packages declaring the
  `API_V23` permission. No manager found still reports `ServiceStopped` with a Re-check
  action rather than locking the switch; `Get Shizuku` is a fallback, not a requirement.
- `ShizukuHotspotManager` wraps `ServiceManager.getService("test_network")` in
  `ShizukuBinderWrapper`, casts it through `ITestNetworkManager$Stub.asInterface`, and
  constructs `TestNetworkManager`. It calls
  `createTunInterface([LinkAddress(10.215.173.1, 30)])`, registers a
  `NetworkCallback` for `TRANSPORT_TEST` without `NET_CAPABILITY_NOT_VPN`, waits for the
  interface to appear, calls `setupTestNetwork(iface, binder)`, detaches the returned
  `ParcelFileDescriptor`, and passes the raw fd to `startHotspotTun`. The network is kept
  alive by a local `Binder` token for as long as the bridge runs.
- `stop()` is idempotent: it calls `stopHotspotTun`, unregisters the callback,
  `teardownTestNetwork`, closes any undispatched descriptor, and clears the token. Failures
  in any step are collected with `runCatching` so one bad handle cannot block the rest.
- The bridge is independent of the primary VpnService tunnel. `NetRustVpnService` starts it
  after the engine reports `connected` when `shizuku_hotspot` is persisted, reacts to the
  Settings switch through `ACTION_SYNC_HOTSPOT`, and always stops it in
  `stopVpnAndService`, `fail`,
  `onRevoke`, and `onDestroy`. A reconnect stops the bridge before the old engine stops and
  starts a fresh one only after the replacement session is connected.
- Core `hotspot::start` owns the second tun2proxy task on its own two-worker runtime. It
  forwards TCP, UDP, and DNS-over-TCP to `socks5://127.0.0.1:<active_listener_port>`, keeps
  IPv6 disabled, reports failures through the normal `HOTSPOT` log tag, and aborts within
  500 ms on stop so the kernel test device is released. The primary `tun0` bridge, routes,
  and DNS interceptor are untouched.

### 7.5 `system_proxy.rs` - desktop proxy integration

- `SystemProxyGuard::enable(socks_port, http_port)` snapshots the platform state before changing
  it. `restore()` writes the snapshot back, and an active guard retries on `Drop`.
- `SystemProxyController` owns that guard on a dedicated worker thread. The UI queues enable or
  restore requests and drains completion events, so a slow `gsettings` or registry call never
  blocks rendering. Dropping the controller requests the final restore and then waits at most
  2 s for the worker to exit; the shutdown restore shares that single 2-second deadline across
  its `gsettings` calls (each call gets the remaining budget) instead of 5 s per call, so a hung
  desktop proxy backend can never stall application exit.
- The controller receives the effective listener port from settings: the validated
  `lan_port` while LAN sharing is enabled, otherwise `local_socks_port`. It is never a
  hard-coded `10808`.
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
- **Profile latency is a steady-state tunnel RTT, not a cold start or a TCP handshake.** The
  engine establishes the profile's real outbound transport/session first (VLESS/VMess/Trojan/
  Shadowsocks/SSH/SOCKS5/HTTP), caps that handshake phase at 3.5 seconds, and performs one untimed
  warm-up `GET /generate_204` (`Host: www.gstatic.com`) over the established stream. The reported
  value is a second request on that same stream, measured under a 2.5-second shared warm-up +
  timed budget, so DNS, TCP, TLS/QUIC, protocol-header, and origin-connection setup never inflate
  the number. Only the response head is read (16 KiB cap) and a warm-up body is drained (64 KiB
  cap) so the timed request sees a clean HTTP/1.1 stream. A `204` or `200` reply reports the
  measured RTT; a handshake failure, a timeout, or any other status reports `timeout`/`error` on
  the pill and logs the concrete reason.
- **The active route is probed through its own listener.** When the probed profile is the
  connected route (`Connected` and the port the route actually bound), the engine opens one HTTP
  CONNECT through `127.0.0.1:<local_socks_port>` and times the second `generate_204` exchange; it
  never builds a second connector or repeats the upstream handshake. Disconnected profiles build
  a probe-only connector whose handshake is excluded from the reported value.
- **Probe instances are short-lived.** Slipstream measures as soon as its upstream client accepts
  a stream, and the probe connector's `shutdown()` stops the QUIC daemon (and the SSH bridge for
  Slipstream + SSH) immediately after the single measurement, within a one-second cap.
- **Probes are bounded and cancellable.** `Test All` and `Ping Group` run at most four probes
  concurrently through a semaphore; leaving the Home/Profiles page, switching the selected
  profile, or pressing Cancel sends `CancelProfileProbes`, which drops the in-flight connections
  and discards any late completion by batch id.
- The HTTP `HEAD` probe is advisory, not a verdict: a `405 Method Not Allowed` or `501 Not
  Implemented` response triggers one automatic `GET` retry on a fresh connection. Only the
  response head is read (capped at 16 KiB) and the stream is dropped immediately, so a large body
  is never downloaded.
- Optional TLS handshake mode reports certificate subject/expiry without bypassing verification.
- Do not use raw ICMP in the first release; it needs privileges and behaves inconsistently.
- Checks are cancellable from the page, and leaving the Tools page or starting a new batch
  cancels stale work. Both paths abort the batch task (dropping the in-flight connection) and
  ignore its late completion by batch id.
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

### 7.9 `slipstream.rs` - DNS-framed QUIC tunnel

- Slipstream tunnels QUIC datagrams inside DNS queries. Payloads use **RFC 4648 Base32**
  (no padding, `A-Z2-7`), matching upstream `slipstream`, split into `63`-character DNS labels;
  `max_datagram_for_domain` computes the largest datagram that still fits a 253-byte QNAME for
  the configured tunnel domain (typically ~110-145 bytes). A QUIC datagram is split into
  `128`-byte chunks; every chunk is prefixed with `[chunk_id u16][seq u8][total u8]`,
  base64url-encoded, split into `63`-character DNS labels, and appended to the authoritative
  `slipstream_domain` as a `TXT` question. Responses carry the reverse direction as `TXT`
  character-strings that are concatenated and base64url-decoded before the chunk header is
  parsed and the datagram reassembled (out-of-order chunks are accepted; incomplete datagrams
  expire after 5 s, and a datagram larger than 4 KiB is rejected).
- **Wire format (matches `anonvector/SlipNet` + `slipstream-rust`):** one raw QUIC datagram per
  DNS `TXT` query with `RD=1`, `QDCOUNT=1`, and `ARCOUNT=1`: an EDNS0 `OPT` record (root name,
  type 41, advertised UDP payload `1232`, TTL 0, empty rdata) is always appended, which is what
  lets a recursive resolver such as `8.8.8.8` relay TXT tunnels instead of answering `SERVFAIL`.
  Datagram bytes are Base32 (`A-Z2-7`, no padding) split into **57-character** labels (upstream
  `dotify`) followed by the tunnel domain. Responses are decoded back into raw datagrams. The MTU
  is computed with upstream's exact formula `((240 - domain_len) / 1.6)` (≈141 bytes for
  `t.example.com`, ≈136 for `ms.khartoshtop.qzz.io`). A profile `mtu` (`512..=1400`, `None` means the
  1200-byte client default) is passed to `slipstream-client`, which caps it at this computed framing
  budget: a larger MTU would make the DNS encoder reject every packet. A tunnel domain that leaves
  fewer than 129 bytes per query (picoquic's enforced Initial floor) is rejected with a clear
  configuration error instead of starting a tunnel that cannot pass its handshake. The vendored `quinn-proto` (below) removes the 1200-byte
  Initial floor for sessions that explicitly configure a small `initial_mtu`/`min_mtu`, so the
  handshake fits the same single-query budget.
- **ALPN / polling / streams:** ALPN is exactly `picoquic_sample`. While a tunnel is being
  established the DNS poll loop runs at 20-40 ms (upstream's fast poll) so the resolver relays the
  server's Initial+Handshake before its ~2 s SERVFAIL window; it relaxes to
  `slipstream_keep_alive_ms` afterwards. QUIC streams carry **raw bytes** — there is no custom
  destination header, because the upstream server dials its own configured target (typically the
  SOCKS5 endpoint). RFC 1929 SOCKS5 auth (`socks_user`/`socks_pass`) therefore runs end-to-end
  inside the stream, exactly as SlipNet's `khartosh:king` flow does.
- **Vendored `quinn-proto`:** `crates/quinn-proto` is the exact `0.11.19` release with local
  changes: `TransportConfig::initial_mtu`/`min_mtu` accept values down to 120 bytes (the default
  stays 1200), transport-parameter validation accepts a 120-byte advertised
  `max_udp_payload_size`, and the endpoint accepts short Initial datagrams. It is wired through
  `[patch.crates-io]`, so the whole QUIC stack stays pure Rust inside the workspace with no
  external binary; ordinary QUIC sessions keep the standard 1200-byte minimum.
- `DnsQuicSocket` implements `quinn::AsyncUdpSocket` on top of a `tokio::net::UdpSocket`. It
  sends outbound QUIC datagrams one per query, round-robin across `slipstream_resolvers` (or
  straight to `address:port` in `slipstream_authoritative` mode), decodes and reassembles inbound
  responses, and reports the real peer address to quinn. In TUN mode the UDP socket binds the
  physical IPv4 address from `NetworkOptions`, falling back to the shared Windows pin state,
  so Slipstream packets cannot loop back into the TUN device or be sourced from Wintun. On
  Android (and any host without a TUN bind) the wildcard family mirrors the
  first DNS target: IPv4 resolvers such as `1.1.1.1:53` get `0.0.0.0:0`, and only an IPv6
  first target gets `[::]:0`. Targets of the other family are filtered out of the round-robin
  list, because many Android kernels treat a wildcard IPv6 socket as IPv6-only and blackhole
  IPv4 resolver traffic.
- `SlipstreamConnector` is the native `QUIC + TLS` outbound. On Windows and other non-Linux
  targets, TLS comes from `rustls` (ring provider) with the profile SNI, the ALPN list
  (defaulting to the single upstream value `picoquic_sample`), an accept-any verifier for
  `allow_insecure`, and a
  SHA-256 leaf-certificate pin when `slipstream_cert_pin` is set (hex or base64; SPKI pins need
  an X.509 parser and are not supported yet). On non-desktop targets the socket binds an
  ephemeral local port, calls `SocketProtector::protect_fd` through `VpnService.protect`
  before the first QUIC packet, and always runs the RFC 1928 SOCKS5 greeting plus `CONNECT`
  (no-auth or RFC 1929) inside the stream under a 10-second deadline, matching the desktop
  daemon path. A rejected protect call, bind failure, or QUIC handshake failure is returned
  with the socket, protect, or handshake phase in the message. QUIC is configured with the profile's keep-alive
  interval, a 30 s idle timeout, a BBR, Cubic, or `dcubic` congestion controller (dcubic maps to
  quinn's Cubic controller, the closest available implementation), and UDP segmentation offload
  disabled by default (`slipstream_disable_gso`), controlled through
  `TransportConfig::enable_segmentation_offload`. Android always forces
  `enable_segmentation_offload(false)` regardless of the profile flag: carrier kernels commonly
  drop `sendmsg` batches carrying `UDP_SEGMENT`, and this custom `AsyncUdpSocket` maps one
  `Transmit` to one DNS query, so a GSO batch could never be decoded. Every platform,
  including Android, uses the same QNAME-budget MTU from `max_datagram_for_domain` for
  `initial_mtu` and `min_mtu` (for example 136 bytes for a long tunnel domain) and sets
  `mtu_discovery_config(None)`, so QUIC Initial and Handshake packets fit one Base32 query and
  the handshake never depends on a Path-MTU probe that the carrier silently drops. Android
  previously forced the 1200-byte IPv6 minimum, which made quinn emit packets larger than the
  QNAME budget; the encoder dropped every one locally and the handshake never left the device.
  `DnsQuicSocket` discards quinn's ECN hint and the driver sends every DNS-encoded datagram
  with a plain `send_to`; Android rejects `sendmsg` control headers such as
  `IP_TOS`/`IPV6_TCLASS`.
  The socket is protected with `VpnService.protect` immediately after `bind`, before the
  first QUIC packet, on both the VPN-start and latency-probe paths (the FFI installs one
  process-wide protector at engine construction). The handler logs the exact descriptor and
  boolean result of that protect call, the first DNS-encoded QUIC send result (including the
  resolver target), the first inbound UDP reply's byte count plus its DNS header RCODE and
  answer count (logged once per socket through an `AtomicBool`), and the first send/receive
  error.
  Bind address and target count, QNAME-budget drops, and handshake timeout/failure are written
  to the engine log as `SLIPSTREAM` entries; endpoints, tokens, and credentials are never
  logged. The
  connection is pooled per profile; each
  proxied TCP target opens one bidirectional stream and runs the RFC 1928/1929 SOCKS5 handshake
  inside it when the profile carries a `socks_user`, matching the upstream server's expectation
  that the tunnelled stream reaches a SOCKS5 endpoint. The endpoint and UDP driver are created
  lazily on the first connect, so building a connector never needs a Tokio runtime.
- Coverage: DNS framing round trips, multi-chunk fragmentation/reassembly of a 1250-byte packet,
  a real UDP loopback through `DnsQuicSocket`, and an end-to-end loopback test that completes a
  rustls/QUIC handshake against a self-signed test server and echoes payload through a
  bidirectional stream. Connector validation tests cover a missing domain, invalid resolvers,
  invalid pins, and unknown congestion control.
- `Slipstream + SSH` (`Protocol::SlipstreamSsh`) reuses the audited SSH route unchanged.
  The first connection opens one bidirectional QUIC stream through the pooled Slipstream
  connection to the server-side SSH endpoint (`127.0.0.1:22`), exposes that stream on a loopback
  TCP listener, and constructs a plain `SshRoute` (same auth, key handling, and strict
  `known_hosts` verification as `Protocol::Ssh`) pointed at the listener. Every proxied target
  then opens a `direct-tcpip` channel over the pooled SSH session, so the path is
  `DNS -> QUIC + TLS -> SSH -> target`. The loopback hop is kernel-local and only exists once per
  session; it is how the existing, already-hardened SSH machinery is reused instead of
  reimplementing `russh` authentication in the QUIC module.
- Bridge lifecycle: the listener accepts repeatedly and opens a fresh QUIC stream per accepted
  SSH connection, so the shared SSH route can reconnect after the QUIC connection or SSH session
  drops. A dead session (`SshRoute::has_live_session`) rebuilds the bridge, and a failed
  `SshRoute` construction aborts the just-spawned listener instead of leaving it behind. Dropping
  the connector shuts the bridge down and aborts its task.
- `slipstream+ssh://` exports the optional outer auth token as `auth=` when `credential` is set,
  and imports it back, so the outer tunnel token survives a round trip.
- Coverage: connector-build tests reject a missing SSH username or credential pair. An in-process
  `russh` server integration test for the full `DNS -> QUIC + TLS -> SSH -> target` path is not
  implemented yet; the SSH layer itself is exercised by the existing SSH tunnel code.

### 7.10 Slipstream interoperability status (0.27)

- **Linux and Windows run the upstream engine.** `vendor/slipstream-rust` vendors upstream
  `slipstream-client`, `slipstream-core`, and `slipstream-ffi` for both desktop targets. `Cargo.toml`
  imports the client crate as `slipstream_upstream` and enables
  `slipstream-ffi/picoquic-minimal-build`, so both binaries carry the same picoquic + picotls QUIC
  stack as SlipNet; `slipstream-core` supplies the `HostPort`/`AddressFamily`/`ResolverSpec` types
  used to map the profile's resolvers. The Windows build compiles the same crates for
  `x86_64-pc-windows-gnu` against a MinGW-built shared OpenSSL.
- **Daemon shape (worker pool).** Upstream exposes only `run_client(&ClientConfig<'_>)`, which binds
  its own TCP listener and opens one QUIC stream per accepted connection. `SlipstreamConnector`
  therefore starts one independent daemon per unique resolver (at most six), each on its own
  dedicated `netrust-slipstream-<port>` thread with a current-thread Tokio runtime and its own
  ephemeral `127.0.0.1` port obtained by binding and dropping a `TcpListener`. Every worker's
  `ClientConfig::resolvers` contains exactly its assigned resolver, so each resolver gets a
  separate picoquic connection and congestion window instead of sharing one across all resolvers
  (which reordered packets across paths and capped aggregate throughput). `connect()` picks the
  least-loaded healthy worker (an `AtomicUsize` counts open loopback streams), chooses round-robin
  order among equal workers, runs the RFC 1928/1929 SOCKS5 greeting, optional username/password
  auth, and `CONNECT` (profile `socks_user`/`socks_pass`) over the chosen worker's stream, and hands
  the stream to the proxy or TUN layer. A worker in a 2 s dial-failure cooldown, and an unhealthy
  worker between daemon restarts, are tried only after every healthy sibling, so a normal dial
  never starts on a failing port. A failed dial fails over immediately to the next worker, and
  only a rejected SOCKS5 handshake is reported without failover. The server dials the target it was
  configured with, so no destination header is added, and no child process is started. The local
  client never parses SOCKS5: it relays raw bytes, and only the server-side target can accept or
  reject the RFC 1929 credentials.
- **Shutdown and rollback.** `UpstreamTunnelPool::Drop` sets every worker's `AtomicBool` that the
  daemon polls through `ClientConfig::shutdown`, so dropping the connector stops every worker
  instead of leaving loopback listeners behind. Upstream only honored that flag on Android, so the
  vendored client now reads it on every platform. Startup waits at most 2 s per worker for its
  listener; a worker that never binds is shut down and skipped, and only a pool with no live worker
  reports one sanitized `ConnectError` (stopping the connector also stops the skipped threads).
- **Engine logs.** The engine thread installs a `tracing` subscriber scoped to itself
  (`tracing::subscriber::with_default`, a `tracing_subscriber` registry with a small layer) that
  forwards `slipstream*` and `picoquic*` INFO/WARN/ERROR events to the profile's `LogSink`, prefixed
  with the target, so resolver selection, connection state, and every per-stream reset reason appear
  in the Logs page. Events from other crates and DEBUG chatter are filtered out. picoquic's C logger
  is not wired to `tracing`, so its internal packet traces stay unavailable.
- **Resolver pacing and path recovery.** Each resolver path owns an AIMD window for poll queries
  in flight: it starts at 8, grows by one after a full window of clean responses, halves on a 2 s
  query timeout, and never leaves 2..=32. Response-triggered follow-up polls are capped by that
  window, so an active download keeps draining without bursting a recursive resolver into
  rate-limiting; when the path is idle the poll cadence falls back to the configured keep-alive.
  A path refresh must miss four consecutive times before the resolver state is marked unavailable.
  The reset schedules a re-probe after 250 ms and halves the DNS window; failed re-probes back off
  from 250 ms to 1 s and pause for 60 s after three attempts. This keeps a transient `0x433` idle
  timeout or a path promotion from discarding every live stream.
- **Resilience.** Each worker's `run_client` run owns its listener, so its engine thread wraps the
  run in `catch_unwind`, reports every `Err` or panic through the profile's UI log sink, clears its
  health flag, and starts a new run on the same port after a 1 s pause until shutdown is requested;
  the other workers keep serving traffic in the meantime. Per-datagram failures inside
  the vendored client (`picoquic_incoming_packet_ex` or `picoquic_prepare_(next_)packet_ex`
  returning negative on a closing connection or a dead path) are logged and dropped instead of
  ending the daemon. Startup waits for the listener by reading the kernel socket table rather than
  by connecting: `/proc/net/tcp` on Linux and `GetExtendedTcpTable`
  (`TCP_TABLE_OWNER_PID_LISTENER`) through the IP Helper API on Windows. Every accepted connection
  becomes a QUIC stream, so a probe that connects and immediately closes resets a fresh stream and
  must not be used.
- **Loopback stream buffering.** The dial side and the upstream daemon's accepted socket both set
  `TCP_NODELAY` and 256 KiB `SO_RCVBUF`/`SO_SNDBUF` through `socket2`; the engine relay and the
  SSH bridge copy with 16 KiB buffers, matching the mixed listener's per-stream budget. A
  download burst therefore queues in the kernel instead of making the daemon's writer fail with
  `tcp write error ... queued=...` and resetting the stream.
- **Stream failures never restart the daemon.** `connect()` keeps one tunnel and never replaces it,
  because dropping the handle stops that daemon's listener and every concurrent stream. A refused
  loopback dial is retried across the healthy pool (two passes with multiple workers, three passes
  for a single worker, 250 ms apart) while the daemon rebinds, and a SOCKS5 auth rejection is
  reported immediately. The dial and the SOCKS5 exchange have their own 3 s / 15 s deadlines: the client accepts new streams only while its
  QUIC connection is ready, so a request made during a reconnect waits in the listener backlog and
  must fail visibly instead of hanging. A stream reset therefore surfaces as one failed request with
  the engine's own reason in the log, never as `ECONNREFUSED` for the connections that follow.
- **TUN loop prevention.** `ClientConfig::physical_bind_ipv4` carries the TUN physical address into
  upstream's patched `bind_udp_socket()`, which binds that address instead of the wildcard, so
  DNS-framed QUIC packets never re-enter the virtual interface.
- **Socket family and resolver addresses.** The default UDP socket is `[::]:0` with
  `IPV6_V6ONLY=0`, where an IPv4 resolver is addressed as `::ffff:a.b.c.d`. `physical_bind_ipv4`
  wires the socket to `AF_INET` instead, and a `sockaddr_in6` sent there fails at once with
  `EAFNOSUPPORT (os error 97)` — the error that ended the daemon on the first poll when TUN mode
  met an IPv4 resolver. The vendored client now derives a `SocketFamily` from the bind address:
  IPv4 peers are mapped for the dual-stack socket, kept unmapped for the pinned socket (in resolver
  state, poll sends, and the main send loop), and endpoints are compared in canonical form so a
  response still matches its resolver. A genuinely IPv6 resolver while the socket is pinned to an
  IPv4 address is rejected with a clear error instead of failing on the first poll.
- **Resolver probe.** With more than one resolver the client measures reachability with a TXT query
  for the bare tunnel domain. The probe previously encoded an empty payload through
  `build_qname`, which produced a leading empty label, so every query failed with
  `probe: failed to encode query ... empty label`; it now encodes `<domain>.` directly and correctly
  reports the first resolver to answer.
- **Windows runs the same engine; other targets keep the pure-Rust path.** The picoquic stack is
  cross-compiled for `x86_64-pc-windows-gnu`, so `SlipstreamConnector` on Windows uses the same
  `run_client` daemon, `tracing` log forwarding, SOCKS5 bridge, and non-aggressive restart loop as
  Linux. The MinGW build links `ws2_32`, `iphlpapi`, `bcrypt`, and `crypt32`, compiles picotls'
  `wintimeofday` shim, and force-includes
  `vendor/slipstream-rust/scripts/mingw-include/wincompat.h` instead of the MSVC-oriented vendored
  header (which strips `__attribute__` and breaks MinGW's inline definitions). Targets other than
  Linux and Windows still use the in-process `quinn`/`rustls` stack with the vendored
  `crates/quinn-proto` that allows a sub-1200-byte Initial. All transports share the DNS framing,
  the `picoquic_sample` ALPN, the keep-alive and congestion settings, and the SOCKS5 handshake
  described in 7.9.
- **OpenSSL linkage (Linux and Windows).** picoquic needs OpenSSL, but the Linux host provides
  OpenSSL 4.0.3, which `openssl-sys` rejects (it accepts 1.0.2 through 3.x), and a *static*
  libcrypto would export the same symbols as the BoringSSL that `boring-sys` links into the binary.
  The workspace therefore builds OpenSSL 3.6.3 as shared libraries under
  `target/openssl3/install` for Linux and cross-compiles the same version for
  `x86_64-w64-mingw32` under `target/openssl3-win64/install`, producing `libssl-3-x64.dll`,
  `libcrypto-3-x64.dll`, and their `.dll.a` import libraries. Each prefix has a `link/` directory
  containing only the shared libraries (symlinks on Linux, import libraries on Windows), and rustc
  is pointed at that directory so `-lssl`/`-lcrypto` never bind to OpenSSL's static
  `libssl.a`/`libcrypto.a` instead of BoringSSL or the import libraries. `.cargo/config.toml` keeps
  the native `OPENSSL_*` variables for the host build and adds the
  `X86_64_PC_WINDOWS_GNU_OPENSSL_*` names that `openssl-sys` checks before the plain ones for the
  MinGW target, with `OPENSSL_STATIC=0` selecting the import libraries. The Windows distribution
  zip ships `libssl-3-x64.dll` and `libcrypto-3-x64.dll` next to `netrust.exe`.
- **Why `link/` is not `install/lib64`.** `target/openssl3/link` holds only symlinks to
  `libssl.so`/`libcrypto.so`, and `target/openssl3-win64/link` holds only the `.dll.a` import
  libraries. rustc resolves a crate's `-l static=ssl` from command-line `-L` paths before that
  crate's own build-script paths, so pointing the rustflag at an install prefix made `boring-sys`
  bundle OpenSSL's static `libssl.a`/`libcrypto.a` into its rlib, and every BoringSSL-only symbol
  (`SSL_get0_ech_retry_configs`, `sk_push`, `SSL_set_custom_verify`, ...) disappeared at link time.
  The shared-only directories satisfy picoquic on both targets without exposing the archives to
  rustc's native-library search.
- **Build prerequisites.** `target/` is git-ignored, so a clean checkout must rebuild OpenSSL 3.6.3
  before a release build: `target/openssl3/install` plus `target/openssl3/link` for Linux, and for
  the Windows cross build a MinGW build configured with
  `./Configure mingw64 --cross-compile-prefix=x86_64-w64-mingw32- shared no-tests no-docs
  --prefix=<repo>/target/openssl3-win64/install`, producing `libssl-3-x64.dll`,
  `libcrypto-3-x64.dll`, and their import libraries (only those import libraries are copied into
  `target/openssl3-win64/link`). The vendored picoquic/picotls C sources are compiled once into
  `vendor/slipstream-rust/.picoquic-build` (Linux) and `.picoquic-build-win64` (MinGW) by
  `scripts/build_picoquic.sh`.
- **Verified (2026-12-03, Fedora, rustc 1.100.0):** `cargo fmt --all -- --check`,
  `cargo clippy --all-targets --all-features -- -D warnings`, `cargo test --all-features`
  (183 passed, 2 ignored), `cargo build --release`, and
  `cargo build --release --target x86_64-pc-windows-gnu` pass.
  `ldd target/release/netrust` reports
  `libcrypto.so.3 => <repo>/target/openssl3/install/lib64/libcrypto.so.3`; `readelf -d` shows
  `NEEDED libcrypto.so.3` and `RUNPATH $ORIGIN:<repo>/target/openssl3/install/lib64`.
  `x86_64-w64-mingw32-objdump -p target/x86_64-pc-windows-gnu/release/netrust.exe` imports
  `libcrypto-3-x64.dll` and `libstdc++-6.dll` (which in turn imports `libgcc_s_seh-1.dll` and
  `libwinpthread-1.dll`). All four DLLs plus `wintun.dll`, `netrust.exe`, and `SPEC.md` are in
  `dist/netrust-0.32.1-windows-x86_64.zip`; `libssl-3-x64.dll` is bundled as well. The Windows
  auto-build path was exercised from an empty `vendor/slipstream-rust/.picoquic-build-win64`, so
  `slipstream-ffi` builds picoquic through the MinGW toolchain on demand.
- **Still unvalidated:** no slipstream server was reachable from this host, so the engines are
  covered by config-mapping unit tests plus the DNS framing/reassembly and quinn loopback tests; a
  live end-to-end tunnel run remains a manual check. The Windows executable was cross-built and
  inspected here but not run on a Windows host.
- **Known limitation:** the picoquic engine cannot enforce `slipstream_cert_pin` or `allow_insecure`,
  because upstream's `ClientConfig` exposes neither. The pin is still parsed and validated when the
  connector is built, so a malformed pin fails on every platform.

### 7.8 Resource state machines

Each managed resource uses the same states: `Stopped`, `Starting`, `Running`, `Stopping`, and
`Failed(reason)`. Transitions are serialized by the engine supervisor.

Start order for a profile: validate profile -> build connector -> bind the loopback listener ->
run a real outbound handshake probe -> spawn proxy ingress -> publish `Connected`. Stop order is
the reverse. If any step fails, already-started resources are torn down and one sanitized `Failed`
event reports the first actionable error.

### 7.11 `bulk_tester.rs` - bulk link analysis and GeoIP

- Parsing reuses `parser::parse_uri`; blank lines and `#` comments are skipped, invalid lines are
  reported by line number, and deduplication (optional, default on) keeps the first entry for the
  same protocol, address, port, credential, legacy username, SNI, path, transport, and security.
- The probe worker owns one dedicated thread with its own two-worker Tokio runtime (16 blocking
  threads, 1 MiB stacks) and a semaphore bound (default 10). Each entry runs
  `xray_engine::probe_profile_latency` with a 5-second outer deadline and reports `Working(ms)`
  or `Dead(reason)`; cancellation is an `AtomicBool` that
  stops scheduling new probes and lets in-flight probes finish. The probe is identical to a
  disconnected Profiles row: build the real outbound connector, complete the proxy handshake,
  then time one `generate_204` request over that stream. A failed handshake or HTTP check is
  `Dead(reason)` immediately, so an open TCP port cannot produce a false working ping. Results
  cross back to the UI through one `std::sync::mpsc` channel whose messages are bounded by the
  entry count; there is no GUI dependency in core.
- Exit-country lookup starts only when **Test All** runs and only for an entry that just probed
  `Working`. The lookup builds a second connector for that same profile and sends
  `GET /cdn-cgi/trace` with `Host: 1.1.1.1` through the tunnel with a 3.5-second budget, so a
  multi-hop bridge reports the country where traffic actually exits rather than the entry relay's
  IP. It reads `loc=` (ISO 3166-1 alpha-2, mapped to English from a built-in 249-entry table) plus
  `ip=`. If the trace fails or returns `XX`, the tunnel falls back to
  `GET http://ip-api.com/json/?fields=status,countryCode,country,query`. Only when both tunneled
  requests fail does the entry host's own address get a direct `ip-api.com` lookup (4-second
  deadline), and that entry IP is recorded as the exit IP. No profile URI, credential, or name is
  sent to either service.
- `sanitize_display_name` reduces pasted names to printable ASCII, dropping regional-indicator
  flags, variation selectors, emoji, replacement/box sources, and other non-Latin symbols. It
  collapses whitespace and punctuation runs; parsing substitutes `host:port` when nothing usable
  remains. The sanitized name is written back into the URI fragment/VMess `ps` and applied again
  when rendering the table.
- Renaming assigns per-country sequences (`[JP] JP-01 (90ms)`) in table order and changes only
  `Profile.name` plus the link's display name: percent-encoded `#fragment` for URL-shaped
  schemes and base64 JSON `ps` for `vmess://`. Every parsed transport, TLS, SNI, path, ALPN,
  fingerprint, mux, and legacy VMess JSON key is retained; the profile is never reparsed or
  rebuilt. Group import likewise copies the full `Profile` and changes only its allocated id and
  group. Tags stay ASCII so Windows does not render missing flag glyphs.
- Pure helpers (dedup key, sort, filter, rename) are covered by unit tests, including fragment
  round-trip, VMess `ps` round-trip, full-field preservation across rename, and group import
  changing only id/group.

### 7.12 `updater.rs` - release manifest and verified downloads

The updater is a blocking module, not a Tokio engine task. The desktop runs it
on a named worker thread and Android calls it from `Dispatchers.IO`; no HTTP
work ever runs on the egui thread or a Compose recomposition. The HTTP client
speaks HTTP/1.1 over `rustls` with the ring provider, sends
`Accept-Encoding: identity`, follows at most six HTTPS redirects, enforces
header and body limits, and handles both `Content-Length` and chunked
responses. It never adds a proxy, cookie, profile credential, or token to the
request.

The release manifest URL is the only repository URL in the product. It is
used by network code and is not rendered. `latest.json` is the only accepted
source of artifact URLs and hashes; a caller cannot substitute a URL from the
UI. SHA-256 comparison happens only after the full stream has been written to
a sibling `.part` file, and the final path is created only on success. The
Windows and Linux extractors reject archives without `netrust.exe` or
`netrust`; Android never extracts the APK, it hands the verified file to the
package installer.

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
  and no network access inside the parser. The bulk tester's exit-country lookup starts only after
  the explicit **Test All** action and runs inside that entry's own proxy tunnel, so the GeoIP
  service receives the exit address rather than the local host; no URI or credential is sent.
- **TLS:** certificate validation is on by default. Insecure mode is per-profile, explicit, and
  visibly marked.
- **SSH:** host-key verification is mandatory; trust on first use requires a user action.
- **Privilege:** the Linux GUI stays unprivileged and uses the sudo worker in 7.4; it never
  changes its own effective user. Run as root (or with `CAP_NET_ADMIN`) it uses the in-process
  bridge. Windows TUN requires an Administrator launch, enforced by the embedded
  `requireAdministrator` manifest on `netrust.exe`.
- **Updates:** `latest.json` and the artifact URLs it names must use HTTPS; artifact
  digests are validated as 64 hex characters before use. A downloaded file is written to
  `.part`, hashed while streaming, and renamed only after SHA-256 matches. The manifest
  request and explicit update checks are the only remote update traffic; automatic failure
  is silent, and no repository URL is displayed. Windows extraction runs
  `powershell.exe Expand-Archive` and Linux extraction runs `unzip`, both with fixed local
  paths, and both reject archives without their platform executable; Android passes only a
  verified `cache/updates` file to the package installer through the non-exported FileProvider.
- **Privacy:** no telemetry, analytics, or remote logging. The app contacts only the configured
  endpoint, its own loopback listener, the update manifest/artifact while checking or
  installing an explicit update, and (after the explicit **Test All** action)
  `1.1.1.1/cdn-cgi/trace` through the working tunnel plus `ip-api.com` as a tunneled fallback and
  a direct entry-IP `ip-api.com` last resort for country lookup; the startup handshake probe
  reuses the configured endpoint and never a third-party host.
- **Supply chain:** commit `Cargo.lock`, review new dependencies, and run `cargo deny` or
  `cargo audit` in release CI. BoringSSL is vendored and compiled by `boring-sys`.

## 9. Logging and Error Reporting

- Log levels: `error`, `warn`, `info`, `debug`, `trace`. Default is `info`; debug is opt-in.
- The in-memory ring keeps 1,000 entries. When full, the oldest entry is dropped. One entry
  keeps at most 2,000 characters; a longer line is truncated with an ellipsis so a hostile peer
  cannot grow the ring past its memory budget.
- File logging is optional and local. Rotate at 10 MiB, keep at most three files, and never write
  secrets. A missing log directory is created with user-only permissions.
- Event publication is sampled only for byte traffic (250 ms, one-second window, EMA smoothed).
  Lifecycle transitions are prioritized; log and traffic events may be dropped when the bounded
  event queue is nearly full so the UI can always catch up.
- Identical `error` lines from the mixed proxy are collapsed to at most one entry per 5 s with
  a suppressed-repeat count on the next accepted line. The limiter is in-process, keyed by the
  exact message, and never hides a different failure.
- Default `info` output is reserved for actions and failures: route lifecycle, listener state,
  rejections, and errors. Per-connection and per-datagram detail (SOCKS5/HTTP CONNECT
  opened/established/closed, SOCKS5 UDP ASSOCIATE opened/closed, datagram drops, per-target
  cooldowns) is debug-only, so a browser opening hundreds of connections cannot flush the ring.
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
| App RSS, window open | 55-80 MiB |
| App RSS, hidden in tray | 15-25 MiB after the deferred trim |
| Tokio footprint | 2 workers, 16 blocking threads, 1 MiB stacks per runtime |
| Relay buffers | 64 KiB per direction per connection |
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
- Windows cross builds (`x86_64-pc-windows-gnu`) additionally need the MinGW-w64 toolchain — GCC
  and binutils including `x86_64-w64-mingw32-windres` (override with the `WINDRES` environment
  variable) — plus the shared OpenSSL 3 prefix described in 7.10. `build.rs` runs windres to embed
  `IDI_ICON1`; a Windows target without a resource compiler (for example MSVC) gets a build
  warning and an icon-less executable unless `WINDRES` is set.
- If libclang is in a nonstandard prefix, set `LIBCLANG_PATH`; if its standard C headers are
  outside the detected sysroot, set `BINDGEN_EXTRA_CLANG_ARGS` with the include paths.

### 11.2 Commands

```bash
# Linux builds need CMake, a C++ compiler, and libclang for boring-sys.
cargo run -p netrust-desktop
cargo build --release -p netrust-desktop
cargo build --release -p netrust-desktop --target x86_64-pc-windows-gnu
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo test --workspace --all-features
cargo test --doc --workspace
# Android bridge (host build: no NDK needed for check/test)
cargo check -p netrust-ffi
cargo test -p netrust-ffi
# Android artifacts (needs NDK + cargo-ndk; generates jniLibs and Kotlin bindings)
./android/build-rust.sh
(cd android && ./gradlew assembleDebug)
```

The binary is `target/debug/netrust` or `target/release/netrust` (`netrust.exe` under the target
triple directory on Windows). Windows release packaging copies
`target/x86_64-pc-windows-gnu/release/netrust.exe` into `dist/netrust-0.32.1-windows-x86_64/`
next to `wintun.dll`, the MinGW/OpenSSL runtime DLLs, and `SPEC.md`, then zips that directory.

### 11.3 CI gates

Run on Linux and Windows:

1. `cargo fmt --all -- --check`
2. `cargo clippy --workspace --all-targets --all-features -- -D warnings`
3. `cargo test --workspace --all-features`
4. `cargo build --release -p netrust-desktop`

Release CI additionally checks dependency advisories and licenses.

`.github/workflows/build-desktop.yml` builds the native desktop release on pushes to `main`
(touching `crates/**`, `vendor/**`, the workspace manifests, or `release_builds/wintun.dll`) and on
manual dispatch. Both jobs remove the checkout's host-specific `.cargo/config.toml` before building.
`build-linux` installs `libdbus-1-dev` (the D-Bus backend of the Linux `ksni` tray), CMake,
libclang, and the X11/Wayland headers. It then builds OpenSSL 3.5.5 from source with
`linux-x86_64 -march=x86-64 -mtune=generic` into the cached prefix `target/portable-openssl`;
Ubuntu's system `libcrypto.so.3` is compiled for x86-64-v3 and executes BMI2 instructions that
SIGILL on pre-Haswell CPUs, so it is neither linked nor bundled. `OPENSSL_ROOT_DIR`,
`OPENSSL_DIR`, `OPENSSL_INCLUDE_DIR`, and `OPENSSL_LIB_DIR` point at that prefix, and its
`lib` directory contains only shared libraries, so `openssl-sys` and picoquic link the portable
OpenSSL while `boring-sys`' static lookup still resolves its own `libssl.a`/`libcrypto.a`. The
CI artifact `netrust-desktop-linux-x86_64` (unversioned, not a release asset) contains `netrust`, `SPEC.md`, and the portable
`libssl.so.3`/`libcrypto.so.3` that the `$ORIGIN` runpath loads. `build-windows` builds with the
MSVC toolchain, installs dynamic OpenSSL from vcpkg (its `libssl.lib`/`libcrypto.lib` names do not
collide with BoringSSL's static `ssl.lib`/`crypto.lib`), provides MinGW `windres` so the icon and
the `requireAdministrator` manifest are embedded, and locates MSYS2 at the path reported by
`msys2/setup-msys2` (it may be under `$RUNNER_TEMP` rather than `C:\msys64`) so `windres` and
`pkgconf.exe` are found. It uploads the CI artifact `netrust-desktop-windows-x86_64` with `netrust.exe`,
`wintun.dll` (resolved next to the executable by the TUN backend), the OpenSSL runtime DLLs, and
`SPEC.md`. Both desktop jobs pin the portable x86-64 baseline
(`-C target-cpu=x86-64`, and `-march=x86-64 -mtune=generic` for the C/C++ dependencies), disable
picotls' AVX2 `fusion` engine (`PTLS_WITH_FUSION=OFF`/`WITH_FUSION=OFF`), and delete stale
`.picoquic-build` directories and `target/release/build/slipstream-ffi*` so artifacts compiled
with earlier native flags cannot be reused. The release therefore runs on pre-AVX2 CPUs such as
Intel Ivy Bridge.
No `unsafe` is allowed without a `// SAFETY:` comment and a safe abstraction at the module
boundary. Prefer `#[expect]` over `#[allow]` for any intentional lint suppression.

### 11.4 Release workflow (`.github/workflows/release.yml`)

The release workflow runs on a `v*` tag push and on manual dispatch with a
`version` input. A `version` job validates the version once and exports it to
every build job. It builds:

- `netrust-<version>-desktop-linux-x86_64.zip` on `ubuntu-latest` with the
  same portable OpenSSL 3, libdbus, X11/Wayland, CMake, and libclang setup as
  the desktop CI, bundling `netrust`, `SPEC.md`, and
  `libssl.so.3`/`libcrypto.so.3`.
- `netrust-<version>-desktop-windows-x86_64.zip` on `windows-latest` with the
  same MSVC/vcpkg OpenSSL, MinGW `windres`, libclang, and picoquic setup as the
  desktop CI, bundling `netrust.exe`, `wintun.dll`, OpenSSL DLLs, and
  `SPEC.md`.
- `netrust-<version>-android-arm64.apk` on Ubuntu with JDK 17, NDK 27.2,
  cargo-ndk, and `./gradlew assembleRelease`. The release build type uses
  `ANDROID_KEYSTORE_BASE64`, `ANDROID_KEYSTORE_PASSWORD`, `ANDROID_KEY_ALIAS`,
  and `ANDROID_KEY_PASSWORD` when present; otherwise it uses the committed,
  network-free fallback key at `.github/release-fallback.keystore` so a tag
  always yields an installable, upgrade-compatible APK.

The publish job computes SHA-256 for all three artifacts, writes `latest.json`
with the exact schema above and `android_version_code` as
`major*10000 + minor*100 + patch`, and publishes `latest.json` plus the
three versioned artifacts with `softprops/action-gh-release@v2`. Version
strings are read from `GITHUB_REF_NAME` with a leading `v` stripped.

The same job checks out full history (`fetch-depth: 0`) and runs
`.github/scripts/generate_release_notes.py --output release_notes.md`.
The script lists `v*` tags with `git tag --sort=-v:refname`, compares the
current version with the next older tag, reads non-merge commit subjects in
`previous..HEAD`, skips release/version/lockfile noise, and writes two
bilingual sections (`What's New / ما الجديد` and
`What's Fixed / الإصلاحات`) plus the Telegram footer. A
`gh release view`/`gh release delete-asset` step removes every asset left
by an earlier run of the same tag before the release action uploads the four
authoritative files. The release step uses `body_path: release_notes.md`.
The fallback signing key is a CI convenience, not a store key; production
tags should set all four signing secrets.

### 11.5 Dependency policy

The current dependency set is deliberate:

- `eframe` with glow for the native GUI.
- `tokio` with `rt-multi-thread`, `sync`, `time`, `net`, `io-util`, and `macros` features.
- `serde` and `serde_json` for typed persistence.
- `url`, `base64`, and `percent-encoding` for URI parsing.
- `meow-common`, `meow-proxy`, and `meow-transport` for VLESS/VMess/Trojan/Shadowsocks and
  TLS/WS/REALITY/gRPC/h2. `meow-proxy` is built with the `vless`, `vless-vision`, `vmess`,
  `trojan`, `ss`, and `mux` features; `meow-transport` adds `grpc` and `h2`, which pull in `h2`
  and `http`. `meow-transport` is patched to the in-repo `vendor/meow-transport` copy: it is
  the unmodified 0.30.0 source (same package name, version, features, and dependencies) with
  one addition, the Xray-compatible `grpc-go/1.65.0` user agent on gRPC requests, plus its
  unused `[[test]]`/dev-dependency sections removed so the vendor tree carries no test files.
  Upstream 0.30.0 is the latest release and has no public gRPC header hook; retain the patch
  until that changes. The Shadowsocks AEAD implementation (`shadowsocks` crate) arrives
  transitively through `meow-proxy`'s `ss` feature and is not a direct dependency.
- `russh-extra` for SSH `direct-tcpip`.
- `sha1` for RFC 4122 UUIDv5 mapping of relaxed VLESS/VMess ids.
- `async-trait` for the connector boundary.
- `qrcode` with `default-features = false` for the profile QR modal: it renders a module matrix
  only, so the QR path needs no image codec or PNG encoder.
- `image` with `default-features = false, features = ["png"]` is the only image codec netrust
  enables itself, and it exists solely for the embedded application icon: the app decodes
  `icon.png` once for the window icon, the tray bitmap, and the sidebar texture; `build.rs` uses
  the same crate as a build-dependency to resize the four `netrust.ico` frames. (The crate was
  already in the graph through `eframe`, so no new package enters `Cargo.lock`.) No other image
  format is decoded by netrust.
- `ksni` on Linux for a StatusNotifierItem tray over D-Bus, and `tray-icon` on Windows for the
  Win32 notification area. Both are platform-target dependencies; Linux builds never compile
  `tray-icon` and Windows builds never compile `ksni`. `raw-window-handle` 0.6 is a
  Windows-only direct dependency used to read eframe's main-window `HWND`; it already arrives
  through `eframe`/`winit`, so no new package enters `Cargo.lock`.
- `quinn` (`runtime-tokio`, `rustls-ring`), `rustls` (0.23 with the `ring` provider only),
  `rustls-native-certs`, and `sha2` for the Slipstream fallback that targets outside Linux and
  Windows run in-process. rustls deliberately reuses the ring backend `russh` already uses, so the
  binary keeps a single cryptographic provider; `rustls-native-certs` loads the system roots and
  `sha2` implements the SHA-256 certificate pin.
- The workspace split keeps the GUI stack out of the engine: `eframe`, `egui-phosphor`, `image`
  (runtime and build), `qrcode`, `ksni`, and `tray-icon` are dependencies of `netrust-desktop`
  only, and `netrust-core` has no desktop-shell or GUI dependency. A mobile embedder builds
  `netrust-core` alone; the Android shell consumes it only through the `netrust-ffi` cdylib.
- `uniffi` 0.33 (proc-macro, no UDL) and `thiserror` are dependencies of `netrust-ffi` only.
  They generate the Kotlin API and JNI glue for Android without entering the core or desktop
  builds; host tests exercise the exported controller without a device.
- `crates/quinn-proto` is the only vendored Rust crate, wired through `[patch.crates-io]`: the
  released `0.11` floors `initial_mtu`/`min_mtu` and the advertised `max_udp_payload_size` at 1200
  bytes, which cannot fit one DNS `TXT` QNAME. The patch only lowers that floor for sessions that
  explicitly ask for it.
- `vendor/slipstream-rust` (`slipstream-client` imported as `slipstream_upstream`, plus
  `slipstream-core` and `slipstream-ffi` with `picoquic-minimal-build`) is a dependency of both
  engine targets. It compiles the vendored `picoquic`/picotls C sources through CMake and `cc`,
  caching Linux builds in `vendor/slipstream-rust/.picoquic-build` and MinGW builds in
  `vendor/slipstream-rust/.picoquic-build-win64` so the ELF and PE archives never mix. The Windows
  build needs the `x86_64-w64-mingw32` cross toolchain and the shared OpenSSL under
  `target/openssl3-win64/install`; `vendor/slipstream-rust/scripts/build_picoquic.sh` supplies its
  CMake toolchain file, case-insensitive SDK header shims, pkg-config stub, and MinGW-safe
  `wincompat.h`.
- `tracing` and `tracing-subscriber` are direct dependencies of the two engine targets, used solely
  to forward the engine's own events into the profile log sink (a `registry` + `LevelFilter` + one
  small layer). Both already arrive through `slipstream-client`, so no new crate enters the graph.
- Linux and Windows additionally link a locally built **shared OpenSSL 3.6.3** for picoquic only
  (see 7.10): `target/openssl3/install` on Linux and `target/openssl3-win64/install` for
  `x86_64-w64-mingw32`, each with a `link/` directory that exposes only shared libraries. It is not
  a second TLS backend for netrust traffic: BoringSSL (through `meow-transport`) and rustls/ring
  keep every application TLS connection, and libcrypto serves the tunnel's QUIC handshake. The host
  ships OpenSSL 4.0, which `openssl-sys` rejects, and a static libcrypto would clash with BoringSSL's
  symbols, so `.cargo/config.toml` pins the prefixes and the Windows zip bundles
  `libssl-3-x64.dll`/`libcrypto-3-x64.dll`.

Do not add a second GUI toolkit, async runtime, logging framework, HTTP stack, or webview without
a spec update. BoringSSL is a transitive build dependency of `meow-transport`, and on Linux the
picoquic engine adds the shared OpenSSL 3.6.3 builds described in 7.10; changing either TLS backend
or enabling additional transports requires a spec update.

## 12. Testing Strategy

### 12.1 Unit tests

- URI parsing: valid, malformed, oversized, wrong scheme, bad Base64, invalid ports/ids, IPv6,
  percent encoding, security downgrade attempts, and redaction of secret fields.
- QR export: every supported protocol's `export_uri` output encodes into a non-empty QR matrix.
- Bulk tester: blank/comment skipping, invalid-line numbers, endpoint deduplication across
  transport/security/SNI/path changes, stable ping sort, dead and over-cap filtering, ASCII
  country tags with per-country sequences, flag/decorative glyph sanitization with host:port
  fallback, and fragment plus VMess `ps` renaming that reparses through `parser::parse_uri`.
- Delay test: a local mock tunnel returning `204` reports a real tunnel RTT, while a
  `503` reply or a failed handshake reports `error` with the reason.
- Routing mode: switching to TUN persists across a settings reload, schema 1-3 files keep every
  existing value and default the new fields, and startup auto-connect reuses the restored mode.
- Routing rules: suffix matching stops at a domain-label boundary, exact/keyword/CIDR matchers,
  first-enabled-match precedence with a disabled rule skipped, the default fallback, preset
  idempotency that preserves user rules and renumbered ids, reorder/toggle/delete, settings
  round trip plus migration from a file without routing keys, editor validation for blank and
  malformed patterns, the page render at the minimum window with both presets applied, IPv4-only
  routes rejecting an IPv6 literal (and `::ffff` mapped literals mapping to IPv4), a name pinned
  to its `A` record, a `Direct` rule reaching a loopback listener the tunnel stub never sees, a
  `Block` rule rejecting before dialing with one warning log, and passthrough policies skipping
  the wrapper. `connect_service` reaches the raw tunnel past a `Block` policy so the TUN DNS
  upstream can never be cut off.
- TUN destination sniffing: a minimal ClientHello with a server_name extension and an HTTP
  `Host` head both parse, truncated/invalid records and heads without a host are refused, the
  peek re-targets a literal `IP:443` SOCKS5 CONNECT to the sniffed name without consuming the
  bytes, and a silent client keeps the literal destination within the 250 ms budget.
- TUN DNS interception: the question parser accepts only an uncompressed single question, an
  `AAAA` query for a `ProxyIpv4Only` rule is answered with an empty `NOERROR` (and never reaches
  the upstream resolver), an `A` query for that rule is forwarded and relayed back, `servfail`
  carries RCODE 2, and coalesced frames are decoded in order.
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
- Relay an 8 MiB payload through the listener and half-close the client direction; every byte
  must come back before EOF, proving a large response is never truncated into
  `ERR_CONNECTION_CLOSED`. With the QUIC toggle on, UDP-443 datagrams must be dropped while a
  non-443 flow on the same association still echoes.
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
- Android (device or emulator, disposable): VPN consent, foreground notification with
  Disconnect, Quick Settings tile in both directions, IPv6 leak blocking vs `fd00::2/64`,
  Quick Settings on Android 13/14, screen rotate, and process death while the service runs.

### 12.4 UI tests

Use egui's headless context harness for layout/state tests where practical. Do not require a GPU
in CI. Manual smoke tests cover the real glow window. Branding tests are headless too: they decode
the embedded PNG, assert the window icon is a 4-aligned RGBA bitmap, verify the tray badge differs
between connected/connecting/idle, check that the sidebar texture is cached, and parse the
generated ICO directory and PNG frames.

## 13. Milestones

| Milestone | Scope | Acceptance |
|---|---|---|
| M0 | Skeleton, Cargo manifest, SPEC | Tree matches Section 3; `cargo check` passes; no runtime behavior. |
| M1 | Models, channels, engine supervisor, eframe window, page shells | UI starts, sends a command, receives engine events, closes cleanly; idle has no redraw loop. |
| M2 | URI parser, profile store, import/edit/export | All parser tests pass; profiles and credentials persist atomically in a user-only file; secrets stay out of logs/events. |
| M3 | Native engine + proxy server | Start/stop VLESS/VMess/Trojan/Shadowsocks/SSH/SOCKS5/HTTP profiles; local SOCKS5/HTTP CONNECT works; rollback and no orphans. |
| M4 | Host checker | DNS/TCP results, cancellation, timeouts, bounded concurrency. |
| M5 | SSH outbound | Password and private-key auth over `direct-tcpip` with strict host-key verification and keepalive; separate tunnel page pending. |
| M6 | TUN mode | TUN bridge plus `/32` and `/1` routes on the `198.19.255.0/24` default subnet (with collision fallback); Windows routes bound to resolved interface indices; IPv6 blackholed on Windows and Linux; DNS answered by the in-process interceptor with `ProxyIpv4Only`/`ProxyIpv6Only` record filtering; TLS SNI/HTTP Host sniffing so domain rules match raw IP destinations; QUIC blocked over TCP-only outbounds; Linux sudo worker with `TUN_READY`/`STOP`; routes restored on stop, failure, EOF, or drop. |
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
4. **Configuration (resolved in 0.3):** The loopback port is the `local_socks_port` setting
   (1024-65535, default 10808). LAN/hotspot sharing uses the separately validated `lan_port`.
   Should the first-run flow prompt for either explicitly?
5. **Desktop integration:** Is tray/autostart required, and on which platforms?

Until these are resolved, the defaults in this document apply. TUN is available through the
Linux sudo worker and the in-process privileged paths described in 7.4.
