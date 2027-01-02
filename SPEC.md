# netrust - Technical Specification

| Field | Value |
|---|---|
| Status | Native engine wired for VLESS/VMess/Trojan/Shadowsocks/SSH/SOCKS5/HTTP over tcp, ws, grpc, and h2; SSH supports password and private-key auth with per-connection `direct-tcpip`; the mixed listener serves SOCKS5, HTTP CONNECT, and plain-HTTP absolute-form requests; TUN mode uses a privileged sudo worker, answers intercepted DNS itself (policy-filtered A/AAAA), sniffs TLS SNI/HTTP Host so domain rules match raw IP destinations, and either forwards dual-stack IPv6 or blackholes it on Linux and Windows; eight UI pages, including a Free Nodes country browser that merges the built-in V2Nodes source with 563 curated subscription feeds and benchmarks end-to-end HTTP 204 latency, with an ordered domain/IP routing-rule engine that can pin a destination to IPv4 or IPv6, profile QR export, a single-instance guard, and a system tray; per-profile mux, persisted routing mode with optional auto-connect, a two-phase steady-state RTT test for Profiles/Bulk, and a 2.5-second fail-fast Free Nodes Alive Check; the separate SSH tunnel page remains a stub; the mixed listener can bind `0.0.0.0:<lan_port>` with optional SOCKS5/HTTP Basic auth for rootless Wi-Fi or hotspot sharing; `crates/netrust-ffi` exposes the engine to Android over UniFFI (callback interface plus controller object), and `android/` is a Compose Material 3 shell with a foreground `VpnService`, Quick Settings tile, Gemini/private routing presets, and a cargo-ndk binding pipeline; the 0.32.0 release adds virtualized Profiles and Logs lists with cached filtered rows, a tabbed profile editor with a sticky action header, immediate Starting/Stopping feedback, a 200 ms relay abort grace period with concurrent TUN teardown, and event-driven Win32 tray callbacks with synchronous window restore; the 0.40.2 release adds a lock-free native tunnel stop that signals the engine/TUN/event pump before any join, a 1.5-second Android JNI bound with a 2.5-second repository Disconnecting watchdog, and unconditional duplicate-stop state reset; the 0.41.0 release strips regional-indicator flags, pictographs, and broken leading bracket artifacts from node/profile display names, maps Cloudflare HTTP 520-526 origin failures to named diagnostics that fail free-node pings, persists a list of secondary-proxy launch apps in settings schema 8 (migrating the single `secondary_app_path`), and closes the remaining Android stop paths that could still block on a lock or join; the 0.41.1 release fixes right-edge horizontal clipping on Home and Free Nodes by bounding every selector and toolbar row to the available column width; the 0.41.2 release hard-clamps the Home dashboard to one shared page-width budget with explicit 31/26/43 column allocations and fixed-width ellipsized profile selectors; the 0.41.3 release aligns the Home control strip and LIVE TRAFFIC card to the exact same outer width with columns summing flush to the inner budget, fills the ENDPOINT column with a compact endpoint/gateway info block, and vertically centers the SESSION orb block; the 0.41.4 release removes a ~32 px right-edge overhang on the Home control strip caused by egui item spacing stacking on explicit column gaps; the 0.42.0 release adds bounded TCP keep-alive, a stale-while-revalidate DNS cache with a 25 ms primary/secondary resolver race, a 1380-byte TUN MTU with an MSS clamp, optional 256 KiB download sampling in Free Nodes and the Bulk Tester, and automatic loopback listener port fallback for WinNAT/address-in-use failures; the 0.43.6 release cuts Free Nodes memory with a process-wide interned source table and compact `u16` source ids, 48-way/192 KiB/120-node streaming inside the same 9.5-second network and 10-second Refresh cap, a top-2,500 score-and-country retention cap, a single UI node list, lazy tab unload, and immediate working-set trims; the 0.44.0 release removes fixed 200 ms TUN/hotspot startup sleeps in favor of a first-device-poll readiness signal, runs independent route, interface-index, and DNS commands concurrently with a 1.5-second disconnect cleanup bound, tags every TUN session with a monotonic epoch so a late stop cannot clear its replacement, serializes route-table install/teardown through a lifecycle gate so a timed-out cleanup cannot race a fast restart, and caps the per-country Free Nodes source cache at 8,000 retained nodes with shrink-on-clear; the 0.44.1 release adds a Host/SNI absence filter (All Host / SNI, No Host, No SNI, No Host & No SNI), restores V2Nodes in the desktop Refresh catalog and source picker, and resets every toolbar filter with Clear Filters; the 0.44.2 release gives V2Nodes a Wave-1 4.5-second browser-UA fetch with HTML inline-URI scraping and 300 guaranteed retention slots (plus 300 for custom feeds), logs empty V2Nodes fetches to Logs, and splits the Free Nodes protocol pills onto their own wrapped toolbar row at 1000x700; the 0.44.3 release scales V2Nodes from one 25-row subscription page to 12 concurrent server-list pages plus concurrent detail-page extraction (up to 300 nodes) inside the same Refresh budget; the 0.43.4 release adds exact technical-config deduplication that ignores only the display name, a 9.5-second network/10-second total refresh pipeline over one 128-way HTTP/2 pooled client with 1.2/2.2-second timeouts, 384 KiB bodies, 200 nodes per source, priority custom/verified/REALITY ordering, ETag conditional reuse, and a live elapsed timer with Stop; the 0.43.3 release ships 563 curated HTTPS URI feeds with canonical-URL deduplication, multi-source attribution that keeps every contributing feed id so per-source counts no longer show zero, and a searchable virtualized source picker with counts and greyed zero rows; the 0.43.2 release adds a 2.5-second two-stage fail-fast Alive Check with 48 concurrent streaming/cancellable probes, Recommended heuristic liveness ranking with Hide Dead and automatic top-48 probing, and availability-aware country pickers with disabled zero-count entries and automatic empty-country fallback; the 0.43.1 release adds an instant disk snapshot for Free Nodes, bounds catalog fetches to 10 concurrent 5-second requests with 1.5 MiB bodies and 350 nodes per source, memoizes filtered/sorted rows behind a filter fingerprint, and refetches only selected sources; the 0.43.0 release replaces the desktop source list with 25 curated GitHub URI feeds, adds a multi-select source filter with quick actions and per-source counts, and adds a separate Reality-only selector plus compound Reality/TLS transport filters with a distinct REALITY badge; the 0.40.1 release added a full task/socket and memory lifecycle audit, Android session uptime on Home and Server Details, and a notification speed/teardown path that shares the service StateFlow; the 0.40.0-era Secondary Proxy Outbound work adds the bounded V2Nodes source cache, and the independent Secondary Proxy Outbound listener with a parallel-exit TUN bypass and app launcher; the 0.39.0 release adds Free Nodes source badges and toggles on both hosts and accepts non-standard VLESS ids; the 0.38.0 release hardens `ss://` parsing for every SIP002 and legacy Base64 form, keeps the supported AEAD/2022 ciphers explicit, probes Free Nodes end to end through each proxy transport, and restores Wintun DNS/routes before closing the adapter; the 0.36.0 release discovers the live country set from the V2Nodes homepage, removes the legacy 404 fallback feeds, adds automatic startup update banners on both hosts, fixes the remaining compiler deprecation warnings, and expands the Free Nodes pool with a parallel global/country fan-out, cleans leading flag emojis from remarks, exposes a full Server Details inspector on desktop and Android, and makes Save acknowledge immediately before the asynchronous profiles.json write; earlier work added a desktop Info page, serialized Android VPN restarts with listener address reuse, update banners, Windows TUN upstream source binding, WebSocket path normalization, rate-limited outbound errors, first-resolver RCODE logging, two-layer WS path decoding, Xray-compatible upgrade headers, IPv4-first happy-eyeballs dialing, and 64 KiB relay buffers; the 0.44.6 release adds a persistent sanitized `crash.log` panic hook, a 15-second session watchdog with a monotonic epoch and 2/5/15-second bounded recovery, Windows execution-state and Android wake/Wi-Fi locks, 45/30-second TCP keepalive, and automatic Android default-network session rebuilds; the 0.44.6 release stops the DNS cache from degrading a stored answer on a stale hit and releases an abandoned refresh slot so a name can be revalidated again, keeps a feed's cached Free Nodes rows when a `200 OK` arrives with an unparseable or empty body, decodes named and numeric HTML character references in feed payloads in one non-recursive left-to-right pass, and caches the wrapped log rows plus borrows the memoized Free Nodes view instead of re-wrapping or copying them on every repaint; the 0.44.7 release moves Android resume, status, stats, and log reads off the main thread onto bounded background coroutines, serves UI status from lock-free Rust atomics and watch snapshots with log tails capped at 100 lines, bounds the Rust and Android log rings, runs 60-second TUN/DNS maintenance with a 1,024-entry DNS cache cap and reusable TUN packet buffers, and restores fallback Android release signing with arm64/armv7 APK aliases; the 0.44.8 release builds Linux inside Ubuntu 22.04 with a verified GLIBC 2.35 ceiling and AppImage packaging, and adds a Windows Inno Setup installer with optional desktop shortcut and per-user scheduled-task autostart while preserving the existing ZIP updater targets. |
| Spec version | 0.30 |
| Application version | 0.50.0-nightly.1 (nightly pre-release; stable remains 0.45.6) |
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

- One native window with eight pages: Home, Profiles, Free Nodes, Routing, Tools, Logs, Settings, and Info.
- Bounded, non-blocking communication between UI and engine.
- Event-driven repainting bounded to the animation and data cadence; idle when disconnected.
- Loopback-only listeners by default and no credential leakage in logs.
- Deterministic start/stop/rollback behavior for every managed resource.
- Build and test on Linux and Windows from the same source tree; keep the Android bridge testable on a host Linux build.
- A native Android shell (foreground `VpnService`, Quick Settings tile, six-tab Compose UI) driven by the same engine over UniFFI.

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
| Tokio multi-thread runtime, 2 workers, 8 blocking threads,   |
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
  by the hotspot, bulk-probe, FFI probe, and desktop TUN-worker runtimes so no
  default 8-16 worker pool with 512 blocking slots and 2 MiB stacks is ever reserved. Free Nodes
  runs its blocking feed fetches on a dedicated desktop thread and its ping batch on a bounded
  25-thread pool; Android calls the same blocking functions from `Dispatchers.IO`.
- All application async tasks (outbound handshakes, proxy listener, per-connection relays, timers)
  are spawned on that runtime.
- Blocking calls that cannot be made async must run through a bounded `spawn_blocking` section
  or a dedicated worker. Never block an async worker with file, DNS, or process waits.
- The two-worker runtime was chosen because a single worker can be held by a BoringSSL handshake
  while the listener still needs to accept and stop. Update this spec before changing it.
- The supervisor polls the live proxy `JoinHandle` and its upstream liveness counters every
  5 seconds. If `proxy_server::serve` returns or panics before a stop was requested, it rebuilds
  only the upstream route while keeping the local listener and the Android TUN descriptor
  alive, publishes `Reconnecting { reason, detail }`, and retries with bounded backoff
  (1, 2, 4, 8, then 15 seconds). An explicit disconnect cancels the cycle; the initial start
  still fails visibly with `Failed` instead of entering an endless background retry loop.
- The upstream watchdog is idle-safe and wake-safe. It tracks monotonic RX progress, TX since
  the last RX, and upstream failure counts. A missed route-health interval (a process/Doze
  wake gap) resets the activity baselines and grants a 30-second grace window; it emits
  `Lifecycle { reason: WakeClockJumpIgnored, detail }` and never restarts on the gap itself.
  An idle route with no new TX is never restarted. A TX/no-RX stall or a new upstream failure
  only arms a candidate; the supervisor must run a bounded active health probe through the
  active loopback listener and selected upstream (a real HTTP exchange), and at least three
  consecutive probe failures are required before
  the route is declared `WatchdogStallConfirmed`/`UpstreamError` and rebuilt. A successful
  probe clears the candidate and probe failure count. Probes are bounded, aborted with the
  route, and never hold the supervisor or UI locks.
- The desktop UI watchdog checks engine/thread/listener health on a 15-second cadence and
  retains the last user-requested `ConnectionRequest` for bounded recovery. A wall-clock or
  monotonic gap caused by sleep/suspend is logged as wake grace and resets the check window;
  it is never by itself a reason to disconnect a healthy listener. Explicit STOP clears the
  retained intent, and a late `Disconnected` from a replaced route cannot cancel a retry.
  The listener liveness probe never blocks the render thread: each check starts one named
  background thread with the 150 ms loopback connect timeout, and the UI drains a bounded
  result channel with `try_recv`. Results are scoped to the session epoch and listener port,
  so a reply from a replaced route is ignored; while a probe is in flight the watchdog asks
  for a repaint 100 ms later (the shell's 250 ms repaint floor applies), and the probe is
  abandoned after 1 s without a reply.
- **Monotonic desktop session time.** `connected_since` is the user's session anchor, not the
  age of the current TCP/TLS route. `resume_connection` and duplicate `Connected` snapshots
  (soft route rebuilds or port fallback) keep the anchor and cumulative session totals; only
  a new explicit connect or an explicit stop clears them. The dashboard renders the anchor's
  duration as `HH:MM:SS`, so a multi-hour session cannot jump back to zero because a transport
  was rebuilt. Engine transitions that keep the session publish `Reconnecting` with their
  structured reason; diagnostics record that reason instead of silently resetting the timer.
- On Windows the UI thread calls `SetThreadExecutionState(ES_CONTINUOUS | ES_SYSTEM_REQUIRED)`
  when `Connected` arrives and clears it on `Disconnected`, `Failed`, or exit. The display may
  still sleep; the process and its sockets stay runnable.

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
- **Bounded native status and logs:** the Android bridge publishes its lifecycle snapshot through
  a `watch` channel and cumulative `AtomicU64` traffic counters, never by taking an engine,
  tun2proxy, or DNS lock. `NetRustEngine::status_snapshot()` returns a compact fixed-shape
  status (`state`, `rx_bytes`, `tx_bytes`, `uptime_secs`, `active_connections`) plus
  `last_error`, and `recent_logs(max_lines)` returns at most the newest 100 lines from a
  500-entry native ring. The ring drops its oldest entry on overflow and emits through
  `try_send`; a backgrounded UI therefore accumulates neither an unbounded event backlog nor a
  full-session dump that must cross JNI when it resumes.
- **Lifecycle stream and persistent forensic ring:** the FFI host implements
  `on_lifecycle(scope, reason, detail)` beside `on_log`/`on_stats`. Core route transitions
  (`Reconnecting`, wake-grace and network-ignore decisions, reconnect completion) carry a
  structured `LifecycleReason`/detail pair. Android records service lifecycle decisions,
  monotonic `session_id`, PID, wall time, monotonic elapsed time, and `uptime_ms` in a bounded
  `lifecycle_diag.log` (200 lines / 64 KiB) off the main thread, and records
  `ActivityManager.getHistoricalProcessExitReasons()` (Android 11+) on each process start.
  None of these diagnostics feeds commands back into the engine.
- **Desktop lifecycle diagnostics.** The desktop shell has its own `LifecycleDiag` writer
  thread, named `netrust-lifecycle-diag`. UI code formats short numeric records and calls
  non-blocking `try_send` on a bounded 128-slot channel; when full or when the writer is
  stalled, new records are dropped rather than delaying a frame. The writer owns a fixed
  200-line / 64 KiB ring and rewrites `lifecycle_diag.log` in the config directory
  (`%APPDATA%\netrust\lifecycle_diag.log` on Windows, `$XDG_CONFIG_HOME/netrust/` or
  `~/.config/netrust/lifecycle_diag.log` on Linux, or `NETRUST_CONFIG_DIR` when set).
  It records `connected` (new session id), `reconnected` (same anchor), `reconnecting`,
  `disconnected`, `failed`, `watchdog_recovery`, and `lifecycle` events with a stable reason
  label. While Connected it emits one `PeriodicHealth` record every 60 s containing
  `session_id`, `uptime_s`, `reconnect_count`, `protect_fail`, `bind_fail`, `dns_err`,
  `ws_ping_timeout`, `stream_timeout`, `half_open_reset`, `active_flows`,
  `dropped_flows_full`, `backoff_ms`, `mtu`, `enetunreach_count`, `direct_v6_unreach`,
  `dial_family`, `dial_stage`, and `last_err_class`. Expected direct-dial IPv6
  `ENETUNREACH` increments `direct_v6_unreach` only and never writes `last_err_class`.
  Details pass through the crash redactor and
  are length-capped; profile URIs, UUIDs, keys, and credentials are never written. Logs →
  **Copy diag** adds the same counters from a lock-free engine snapshot to the copied text.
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

- `Connecting`, `Connected`, `Disconnected`, `Failed(reason)`, and
  `Reconnecting { reason, detail }` lifecycle transitions;
- `Lifecycle { reason, detail }` for structured ignored-event/telemetry transitions (for
  example `WakeClockJumpIgnored`, `NetworkCallbackIgnored`, or `UpstreamReconnected`);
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
6. The panic hook installed before argument parsing adds an unredacted-never entry to
   `crash.log` with UTC time, version, thread name, and `file:line:column`. The active log is
   capped at 256 KiB and rotates to one `crash.log.1`; `eframe::run_native` errors and fatal TUN
   worker errors use the same sink. Panic payloads pass through URI/UUID/secret redaction, so a
   profile URI or credential is never written to disk.
7. If a privileged worker misses the graceful stop, the engine kills its process group after a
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
  bypass installed for the tunnel server. A sudo worker is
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
- On Linux, single-instance arbitration for `--ui` attachments is provided by the owner-only
  daemon socket described in section 3.2.1; a second UI receives `UiAlreadyRunning`, asks the
  existing window to show itself, and exits without binding a listener.

### 2.11 Error policy

- Library-like modules return typed errors or short owned messages; the engine converts them
  into one sanitized user-facing error at the command boundary.
- A failed start rolls back already-started resources in reverse order and reports one clear
  user-facing error plus sanitized details in the log.
- Runtime code must not use `unwrap`/`expect` for recoverable conditions. Panics in spawned
  tasks are reported by the supervisor and treated as operation failure. The desktop release
  binary installs a process panic hook before any thread starts; it appends a redacted,
  timestamped entry to `crash.log` instead of relying on a console that Windows GUI releases do
  not have. A log larger than 256 KiB rotates once, so a panic loop cannot grow without bound.

## 3. Project Structure

```text
netrust/                       Cargo workspace, resolver = "2"
|-- Cargo.toml                 workspace members, shared [patch], build profiles
|-- Cargo.lock
|-- SPEC.md
|-- crates/
|   |-- netrust-core/          engine library; no GUI or desktop-shell dependency
|   |   |-- Cargo.toml
|   |   `-- src/
|   |       |-- lib.rs         public engine surface (protector hook, TUN runtime)
|   |       |-- models.rs      shared profiles, settings, stats, log filters, UI state
|   |       |-- parser.rs      pure URI parsers and canonical exporters
|   |       |-- free_nodes.rs  V2Nodes country feeds, dedupe, and local ping
|   |       |-- http.rs        shared blocking HTTPS text fetcher
|   |       |-- storage.rs     atomic JSON persistence and config directory
|   |       `-- core/
|   |           |-- mod.rs           engine supervisor and module exports
|   |           |-- socket_protect.rs outbound SocketProtector hook (VpnService.protect)
|   |           |-- dns.rs           protected A/AAAA resolver with Android fallback
|   |           |-- instance.rs      single-instance guard and wake-up channel
|   |           |-- lan.rs           non-loopback IPv4/IPv6 discovery for LAN/hotspot sharing
|   |           |-- proxy_server.rs  local mixed SOCKS5/HTTP ingress and relays
|   |           |-- ssh_tunnel.rs    async SSH session and direct-tcpip channels
|   |           |-- xray_engine.rs   OutboundConnector, VLESS/VMess/SOCKS5/HTTP engine
|   |           |-- system_proxy.rs  desktop system-proxy integration
|   |           |-- tun_mode.rs      TUN adapter, route lifecycle, sudo worker, Android fd attach
|   |           |-- hotspot.rs       secondary Direct L3 bridge for the Shizuku test network
|   |           |-- direct_bridge.rs Direct In-Core L3 Bridge (TUN -> ipstack -> netrust-core)
|   |           |-- tun_dns.rs       TUN DNS-over-TCP interceptor and A/AAAA policy filter
|   |           |-- dns_cache.rs     bounded TTL cache for intercepted DNS answers
|   |           |-- tun_sniff.rs     TLS SNI / HTTP Host sniffing for raw TUN destinations
|   |           |-- bulk_tester.rs   concurrent link probing, GeoIP, country renaming
|   |           |-- power.rs         Windows execution-state keep-awake request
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
|           |-- main.rs        process bootstrap, panic hook, eframe launch, window icon
|           |-- crash.rs       capped, redacted crash.log writer and panic hook
|           `-- ui/
|               |-- mod.rs     page routing and shared UI helpers
|               |-- watchdog.rs 15 s session watchdog and bounded recovery
|               |-- icon.rs    embedded PNG decode, window/tray/brand bitmaps
|               |-- dashboard.rs status, active profile, traffic summary
|               |-- profiles.rs import, edit, validation, activation
|               |-- routing.rs ordered routing rules, default strategy, presets
|               |-- app_picker.rs XDG desktop-entry discovery, Exec parsing, launch argv
|               |-- native_dialog.rs kdialog/zenity picker fallback with bounded wait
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
`-- vendor/                    patched path dependencies (ipstack)
```

Tests live beside the code in `#[cfg(test)]` modules for unit tests. Cross-module and process
tests live in `tests/` when they need a real binary or socket. Do not create a second source
tree for prototypes; the layout above is canonical.

`netrust-core` is the mobile-ready half of the tree. It does not depend on `eframe`, `egui`,
`tray-icon`, `wintun`, `winres`, or `rfd`, and it exposes two host hooks:

- `install_socket_protector(Arc<dyn SocketProtector>)` lets a host call
  `VpnService.protect(fd)` on engine-created TCP/UDP sockets before they connect. Dials are
  guarded in the direct connector, proxy-control dials, meow transport dialer, host checker,
  the fallback DNS client; a rejected descriptor fails closed
  instead of looping back into the TUN. After protection the engine calls the best-effort
  `SocketProtector::bind_fd(fd)` hook so Android can pin the descriptor to the live non-VPN
  physical `Network` (`Network.bindSocket`), preventing dual-SIM/VoLTE handoffs from leaving
  protected sockets on an interface with no route; bind failure is telemetry only. The SSH outbound is the one exception: `russh-extra`
  opens its own TCP stream and exposes no connector hook (see the bridge section below).
- `tun_mode::start_with_fd(fd, options, logs)` (compiled only for `target_os = "android"`)
  attaches the Direct In-Core L3 Bridge to the descriptor from `VpnService.establish()` with
  no `sudo`, `wintun`, or route-table edits. The descriptor is owned by the bridge and closed
  when it stops.

### 3.1 Android bridge (`crates/netrust-ffi`)

`netrust-ffi` is a workspace member compiled as `cdylib` and `lib`. It depends on
`netrust-core`, `uniffi` (proc-macro; no `.udl` file), `serde_json`, and `thiserror`, and it
adds no dependency to the core or desktop crates. Exported surface:

- Callback interface `AndroidVpnHost` (`Send + Sync`): `protect_fd(fd) -> bool`, `bind_fd(fd) -> bool`,
  `on_log(level, tag, message)`, `on_stats(bytes_up, bytes_down, state)`, and
  `on_lifecycle(scope, reason, detail)` for the bounded structured lifecycle diagnostic
  stream. The engine
  installs a `SocketProtector` once at construction; `protect_fd` is the only path by which
  Android can call `VpnService.protect` on engine-created sockets, and `bind_fd` is the
  best-effort physical-network pin after protection. A rejected `protect_fd` fails closed;
  `bind_fd` returning false increments `bind_fail` without aborting the dial. Because the protector is process-wide, an app must keep exactly one engine.
- Object `NetRustEngine`: `new(host)`, `start_vpn(profile_uri_or_json, routing_json, tun_fd,
  dns_server, ipv6_leak_block, block_quic_udp)`,
  `start_vpn_with_mtu(..., dns_server, dns_server_secondary, mtu, ...)`, and
  `start_vpn_with_lan(...)` (adds `allow_lan`, `lan_port`, `lan_username`, `lan_password`),
  `start_vpn_with_lifecycle(...same fields..., reason, network_handle)`,
  `stop_vpn_with_reason(reason)`, `stop_vpn()` (compatibility wrapper), `active_listener_port() -> u16`,
  `start_hotspot_tun(tun_fd, local_socks_port, primary_dns, secondary_dns)`,
  `stop_hotspot_tun()`, `parse_profile_uri(uri) -> json`,
  `test_profile_ping(profile_json) -> u32`, and `default_gemini_ipv4_rules_json()`. `start_vpn` accepts a share URI or already-normalized
  profile JSON; empty routing JSON means the default policy; rule patterns are validated
  against the core limits. `test_profile_ping` measures the profile directly through the
  protected connector, because Android's local listener answers HTTP `CONNECT` with 502.
  `notify_network_changed_with_handle(network_handle)` (and the legacy no-handle
  `notify_network_changed()`) carries the physical-network identity so the supervisor can
  ignore duplicate callback notifications. `status_snapshot()` returns the
  lock-free lifecycle/traffic/uptime/active-connection snapshot,
  and `recent_logs(max_lines)` returns a bounded tail capped at 100 lines. Neither call waits
  on the lifecycle mutex or on locks contended by packet forwarding, Xray, tun2proxy, or DNS
  workers; both are safe to call from a background dispatcher while the tunnel is saturated.
  - Canonical configuration hashes: `tunnel_config_hashes(profile_uri_or_json, routing_json,
    primary_dns, secondary_dns, mtu, ipv6_leak_block, block_quic_udp, bypass_packages, allow_lan,
    lan_port, lan_username, lan_password) -> TunnelConfigHashes`. The record carries independent
    SHA-256 hashes for the tunnel-affecting profile fields (display `id`/`name`/`group`/
    `country_code` excluded), the effective routing policy (only enabled rules' match type,
    pattern, action, and order), settings (DNS/MTU/IPv6/QUIC, sorted/deduplicated bypass
    packages, plus LAN fields only while sharing is enabled), and a combined hash. It never
    includes timestamps or display text.
  - Free functions for Android updates: `telegram_channel_url()`,
  `check_for_update(current_version) -> UpdateCheck`,
  `download_verified_update(url, expected_sha256, dest_path)`, and
  `download_verified_update_with_progress(..., progress)` with the UniFFI
  `DownloadProgress` callback. `UpdateCheck` carries the installed and latest
  versions, mandatory flag, changelog, HTTPS artifact URL, and expected SHA-256;
  a failed manifest, download, or checksum maps to the `Update` variant.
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
finish stopping. A start that is still dialing observes the same request on each 10 ms startup
event poll, closes its descriptor/listener, and returns `Cancelled` instead of publishing a session;
`stop_vpn` never waits on that startup, so a hung connect cannot keep the Android service from
removing its foreground notification. A start that fails before the session is published rolls
back its listener, task, and descriptor, so a retry is safe. `start_vpn` returns `Unsupported` on
non-Android hosts; the host test suite therefore covers normalization, routing validation,
protector installation, idempotent stop, and argument rejection without a real `VpnService`.

The TUN descriptor is passed to `tun_mode::start_with_fd(fd, mtu, options, logs)`, which takes
ownership and closes it on stop; hosts must pass `ParcelFileDescriptor.detachFd()` and must not
close the descriptor themselves. The MTU must match `VpnService.Builder.setMtu`, so the
Android interface, `tun` device buffer, and Direct L3 Bridge all agree (1280–1500). `start_with_fd`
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

Android has no usable system resolver inside the engine process, so the Android host installs
an optional `core::host_resolver` callback (`AndroidVpnHost.resolveIpv4` ->
`Network.getAllByName` on the active non-VPN physical network) that `core::dns::resolve`
consults before the protected A/AAAA fallback queries to `1.1.1.1` and `1.0.0.1` over the
installed `SocketProtector`, with literal and non-Android system-lookup fast paths. Concurrent
identical hostname lookups are singleflight-deduplicated per normalized host, positive answers
are cached for 60 s, and failures are held in a bounded 3 s negative cache so queued flows fail
fast instead of each retrying the full resolver race. In Proxy mode on a host with a platform
resolver, `prepare_route` pre-resolves the server hostname before the listener is published so
Android pins the server IP before tun2proxy attaches while keeping the original hostname for
TLS SNI and WebSocket Host; the per-route `ServerAddressPin` is rebuilt on network changes. An
ENETUNREACH-class family error demotes that
address family for 30 s so Happy Eyeballs prefers the reachable family; if every candidate
fails with a routing-family error the host cache entry is invalidated and re-resolved once
before a bounded retry. Every core TCP/UDP dial guards its descriptor
before `connect` except the SSH outbound, whose `russh-extra` client opens its own TCP stream
without a connector hook; that dial only stays inside the physical network because the Android
app calls `addDisallowedApplication(packageName)`, so the engine's own sockets never enter its
own TUN. tun2proxy and the proxy server only dial loopback. Removing the app's self-exclusion
would therefore break SSH (and only SSH) on Android. The `tun` crate's Android
backend always constructs raw-IP devices with `packet_information(false)`, matching the
VpnService descriptor. Bindings are generated from the compiled cdylib with the `cli` feature:
`cargo run -p netrust-ffi --features cli --bin uniffi-bindgen -- generate --library <lib.so>
--language kotlin --no-format --out-dir <dir>`. `xray_engine::probe_profile_latency` is the host-facing wrapper over the engine's own RTT probe.

### 3.2 Direct In-Core L3 Bridge (v0.50.0)

v0.50.0 removes `tun2proxy` and the loopback SOCKS5 forwarding hop completely. TUN packets
flow `TUN -> vendor/ipstack -> core::direct_bridge -> OutboundConnector`; the bridge is the
only consumer of `IpStack::accept()` and never dials `127.0.0.1`. Desktop, Android
`VpnService`, and the Shizuku hotspot share one process-wide Tokio runtime (`core::runtime`);
the privileged Linux sudo worker remains a separate elevated process with its own isolated
runtime, receiving a redacted profile/routing JSON handshake on stdin (never argv).

- `vendor/ipstack` per-flow UDP queues are bounded to 64 datagrams with drop-oldest
  semantics, a per-flow drop counter, and process-wide caps of 4096 datagrams / 8 MiB.
  The accept queue is bounded to 256 streams; excess streams are dropped and counted rather
  than growing memory without bound. TCP streams support non-blocking half-close
  (`poll_shutdown` sends FIN after in-flight data is acknowledged; the peer's FIN enters
  CLOSE_WAIT until the application closes its write half or the bounded timeout fires).
- `direct_bridge` routes TCP through `OutboundConnector::connect_with_process`, UDP through
  `OutboundConnector::connect_udp_with_process` with one bounded flow per 5-tuple and a global
  active-flow cap, and DNS (`:53`) through `tun_dns` policy resolution. Process attribution
  happens inside the privileged worker for TUN mode; Direct-matched flows keep the existing
  physical-bind bypass path so they never loop back into TUN. Optional `block_quic_udp` drops
  outbound UDP:443 immediately without touching TCP:443 or other UDP ports. Optional Split
  DNS rules override the resolver for matching domains while keeping the existing resolver
  race and policy-filtered A/AAAA answers.
- `IpStackConfig` MTU is clamped to `1280..=1500` (default 1380) across Desktop and Android.
  `AppSettings` adds `#[serde(default)]` fields for QUIC blocking, per-profile WS early
  data, MTU preset, latency mode, Split DNS rules, and ordered auto-failover profiles;
  persisted schema 9 remains backward compatible.
- `core::runtime` provides a shared multi-thread Tokio runtime for engine and bridge tasks;
  stopping a route cancels its `watch` channel and waits for `IpStack::shutdown()` so device
  loops, sessions, and queue counters are released deterministically.
- Linux GNU processes cap glibc at two arenas with a 128 KiB trim threshold and call
  `malloc_trim(0)` at route stop, hot-switch, periodic maintenance, and UI hide/connect trim
  boundaries; runtime blocking pools are capped at 8 threads (bulk/free-node pools at 2
  workers) and the idle disconnected daemon loop polls at 100 ms. `/proc/self/status`
  `VmRSS`/`VmHWM`/`Threads` are covered by the bounded burst-cycle test in `core::memory`.
- Android UniFFI bindings keep API 26/27 safe via the `ReachabilityCompat` keep-alive shim
  (`android_cleaner = true`) applied by `android/build-rust.sh`.

### 3.2.1 Linux daemon and `--ui` split (v0.50.0 Phase 3)

- `netrust --daemon` runs the headless long-lived process: it owns the single `EngineHandle`,
  the StatusNotifierItem tray (`ksni`), the system-proxy controller, daemon-side startup
  auto-connect, and a bounded reconnect watchdog (2 s / 5 s / 15 s delays, three attempts per
  disconnect episode, reset on `Connected`). It never creates an eframe window or OpenGL
  context.
- `netrust` (no flag) and `netrust --ui` ensure a daemon is running (spawning a detached
  `--daemon` process if needed) and attach an eframe window over a local Unix socket at
  `$XDG_RUNTIME_DIR/netrust/daemon.sock` (fallback per-user temp directory). The runtime
  directory is mode `0700`, the socket is mode `0600`, and the daemon verifies the peer UID
  matches the directory owner before accepting a connection.
- IPC uses length-prefixed JSON frames capped at 8 MiB. `Hello { role }` distinguishes a UI
  attachment from a liveness ping; the daemon admits one UI at a time. Closing the UI window
  exits the UI process completely (no hide-to-tray, no ghost Wayland surface, no dock entry);
  the daemon and tunnel continue. A second launch asks the attached UI to show itself.
- The UI never opens sockets, TUN devices, or privileged resources in remote mode. It sends
  `Connect`, `Disconnect`, `UpdateRouting`, `Probe`, and `SetSystemProxy` commands; the daemon
  streams `Engine` events, periodic `Snapshot` frames (stability counters + traffic), log ring
  replay, and lifecycle state replay to a newly attached UI. A one-time sudo password may
  accompany a TUN `Connect` over the owner-only socket and is never logged, persisted, or
  broadcast; when omitted the daemon uses the saved password from `settings.json`.
- The UI-side client reconnects with bounded backoff if the daemon restarts, keeping a bounded
  64-command queue and clearing the cached `running` flag while disconnected. Daemon `Quit`
  (tray or command) stops the engine, restores the desktop proxy, broadcasts `Shutdown`, and
  removes the socket.
- `--start-hidden` / `--minimized` ensure the daemon is running and exit without a window;
  `--daemon` on a live daemon exits cleanly. Windows and macOS keep the single-process
  in-process engine model.

### 3.3 Android app (`android/`)

A Gradle Kotlin DSL project with `minSdk = 26`, `targetSdk = 35`, Compose and Material 3 (no
networking, DI, image, or analytics libraries). Package `com.netrust.app`. The checked-in Gradle
8.10.2 wrapper plus AGP 8.7.3/Kotlin 2.0.21 build the APK. Runtime dependencies are
Compose/Material 3, JNA (`net.java.dev.jna:jna:5.14.0@aar`) for UniFFI's Kotlin bindings,
Shizuku (`dev.rikka.shizuku:api:13.1.5` and `provider:13.1.5`) for the privileged hotspot
bridge, and `hiddenapibypass` to reach the hidden `android.net` test-network classes.

- `NetRustVpnService` is a foreground `VpnService`. It builds `VpnService.Builder` with
  `10.0.0.2/32`, a `0.0.0.0/0` route (or a public-address complement on Android 12 and
  older while LAN sharing is on), the persisted primary/secondary DNS and MTU (defaults
  `1.1.1.1`/`1.0.0.1`/1380), and `addDisallowedApplication(packageName)` so its own sockets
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
  totals to Home and the speed notification. A `connectedSinceEpochMs` plus monotonic
  `connectedSinceElapsedMs` baseline in the shared `VpnSnapshot` drives the ticking
  `HH:MM:SS` Session Uptime on Home, the active-profile card, and the Server Details sheet;
  rotation and backgrounding cannot reset it. The notification reads the same `StateFlow`
  once per second while Connected and shows `server · ↓ rate · ↑ rate · HH:MM:SS`. Its
  Disconnect/Cancel action is an explicit `PendingIntent.getService` with request code
  `1001` and `FLAG_UPDATE_CURRENT or FLAG_IMMUTABLE`. `ACTION_STOP` runs one at-most-once
  `stopVpnAndService()`: it bumps the generation, publishes `disconnecting`, cancels the
  meter, removes the foreground notification, and closes/nulls any Kotlin-owned
  `tunInterface` in `try/catch` before any native work. `engine.stopVpn()` then runs on a
  dedicated thread and is raced against `withTimeoutOrNull(1500)`; timeout can now actually
  resume the teardown coroutine because the blocking JNI call is not inline. The `finally`
  block unconditionally (for the owning generation) resets `NetRustState`, drops
  profile/routing JSON, and calls `stopSelf()`. A duplicate stop while `stopInProgress` is
  true still executes `finishStop()`, so the UI cannot remain on Disconnecting. Speed ticks
  guard on `Connected && isRunning && !stopping`, so an in-flight tick cannot re-post a
  removed notification. `onRevoke` reuses the same path. The repository also arms a
  2.5-second watchdog from every Compose/tile stop: if the service dies, the intent is
  dropped, or the flow is still Disconnecting, it clears the notification, resets the
  shared flow and session timers, and refreshes the tile. `onDestroy` closes the descriptor,
  removes the shade entry, detaches the weak callback, and starts the idempotent native
  stop on a short detached thread so ActivityManager never waits on a wedged socket.
  The service is declared `stopWithTask="false"`, returns `START_STICKY`, posts an immediate
  "Preparing the tunnel" foreground notification in `onCreate`, and runs its work under
  `SupervisorJob + CoroutineExceptionHandler` so one failed meter or callback cannot cancel
  every sibling task. While connected it holds a reference-counted `PARTIAL_WAKE_LOCK` and
  high-performance `WifiLock`, both released on stop, error, disconnect, or `onDestroy`; this
  keeps Doze from freezing a multi-hour session. The default-network callback treats a
  callback as an observation of a **physical-network identity** (handle, transports, interface
  name, sorted link addresses and DNS), not as a restart signal. `onAvailable` duplicates,
  `VALIDATED`/RSSI/capability-only changes, and duplicate link snapshots are ignored with a
  `NetworkCallbackIgnored` diagnostic unless the engine reports no pinned server address yet,
  a dial stalled in the `resolve` stage, or a non-zero `dns_err` counter; in those cases the
  same-handle callback triggers a fresh resolve/route rebuild. A real identity change is
  debounced for 800 ms and then passed to Rust as `notifyNetworkChanged(networkHandle)`; the
  supervisor ignores a handle it already applied only when the route is live and pinned, and
  otherwise clears the resolution cache and retires/rebuilds the upstream route. A DNS-server
  change on the active link also forces a pin refresh through `notifyNetworkChanged(0)`.
  Automatic boot/cold-start waits up to 4 s for a validated physical network with at least one
  DNS server before dialing, then proceeds anyway so captive or zero-rated links are never
  blocked forever; the wait runs inside the already-started foreground service and preserves
  the existing API-24/26+ guards. The host also implements `AndroidVpnHost.resolveIpv4` from the
  active physical network and `bindFd` keeps pinning protected sockets to that network.
  `onLost` waits for a 1.5 s lost-confirmation window and only reports a network loss if no
  replacement physical network appears; it never tears down a healthy route on a transient
  callback. A full service-session replacement is used only when the native supervisor has no
  committed route to receive the notification, and it carries `NetworkHandleChanged` /
  `NetworkLost` in the diagnostic record. The UI shows the reconnecting state rather than a
  false Connected while the transport is rebuilt. The TUN descriptor is not closed for a normal
  upstream route rebuild. `ACCESS_WIFI_STATE` and `WAKE_LOCK` are declared for these locks.
  Doze/sleep gaps detected by the Rust watchdog are absorbed by a wake-grace window and an
  active probe; a missed tick alone never expires a route or closes the TUN.
  Every `onStart()`/`onResume()` status read and the one-second statistics meter run on
  `Dispatchers.IO` with a 500 ms bound, apply their result through `StateFlow`, and never call
  JNI, query service state, or read logs on the main thread. Resume fetches only the compact
  status snapshot and the newest 100 log lines; the Compose log view keeps a 200-line render
  ring and drains its bounded UI channel by dropping the oldest line when the UI is
  backgrounded. `onStartCommand` is idempotent by **canonical tunnel hash**, not raw JSON:
  `tunnel_config_hashes` excludes profile display fields (`id`/`name`/`group`/`country_code`),
  rule IDs/names/disabled rows, and settings that do not affect the current listener. A duplicate
  `ACTION_START` for the same canonical configuration is acknowledged without bumping the
  generation, restarting the Rust engine, rebinding the listener, or replacing the TUN
  descriptor. Display-only profile edits therefore do not restart; a real profile/routing/settings
  change records `ConfigChanged` with a bounded `changed=...` detail and performs one deliberate
  replacement. A null/unknown intent is never treated as an implicit start: a null sticky
  delivery is classified as `IntentNullStickyRestart`; if a live owner exists its state is left
  untouched, otherwise the service removes the foreground notification and stops itself.
  Activity/Compose reopen is an observer-only path and does not send `ACTION_START`.
  `onStats("error")` is reserved for terminal engine failures; the Rust supervisor owns
  route-level recovery and reports it as `Reconnecting`/`Lifecycle`, not `error`, so only a
  terminal service/config failure invokes the explicit bounded reconnect/stop fallback.
  `onTrimMemory(level)` trims non-essential UI caches and log buffers when the process reports
  pressure (for example `TRIM_MEMORY_RUNNING_LOW`) without cancelling the active tunnel,
  meter, notification, or wake locks.
  `ACTION_SYNC_LAN` still rebuilds a live session only when the persisted LAN share switch,
  port, or credentials differ, so the mixed listener rebinds between `127.0.0.1` and
  `0.0.0.0:<lan_port>` without a manual disconnect; this explicit path records
  `LanSettingsChanged`. Start/stop/restart/LAN transitions are
  serialized through `vpnMutex` and `engineMutex`; a replacement session still closes the old
  `tunInterface` and waits the 250 ms socket-release settle before `Builder.establish()` and
  `engine.startVpnWithLan(...)`. A 15 s startup watchdog moves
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
  `MainActivity` and the service remain in one process (no `:vpn` isolation): the Activity
  never owns the engine, never calls start/stop on resume, and only reads the FFI lock-free
  snapshot; the service is the sole owner of `VpnService` and TUN, and a second process would
  add an AIDL/Messenger boundary without fixing the supervisor or network-callback fault. OS
  process kills are distinguished in the diagnostic stream by Android's process-exit history
  rather than misclassified as UI-triggered stops.
  `LifecycleDiag` writes structured JSON lines off the main thread through one
  daemon writer thread backed by a bounded 256-task queue (`DiscardOldestPolicy`,
  never blocking callers or growing an unbounded in-memory queue) to
  `filesDir/lifecycle_diag.log` (bounded to 200 lines / 64 KiB, oldest lines evicted,
  atomic rotate), covering `ProcessStart`, `ProcessExitInfo` from
  `ActivityManager.getHistoricalProcessExitReasons()` (API 30+), `ServiceCreate`, `UiAttached`,
  `UiDetached`, `DuplicateStartIgnored`, `ConfigChanged`, `LanSettingsChanged`, `NetworkHandleChanged`, `NetworkCallbackIgnored`,
  `WatchdogStallConfirmed`, `WakeClockJumpIgnored`, `UpstreamError`, `TaskRemoved`,
  `ServiceOnDestroy`, `VpnRevoked`, `ConfigHashFailed`, `ServiceActionIgnored`,
  `AutoConnectOnBoot`, `AlwaysOnVpnStart`, `BootWaitingForNetwork`, `NetworkAvailableResume`,
  and `BootConnected`.
  Each line carries a persisted monotonically increasing `session_id`, PID, wall-clock time,
  monotonic elapsed time, and `uptime_ms`. The native FFI lifecycle
  callback writes the same stream; the Logs tab's **Copy diag** action exports the tail
  off the main thread without putting file reads into a Compose frame. `onTaskRemoved` records
  `TaskRemoved` and deliberately does not stop the tunnel; `onTrimMemory` remains tunnel-safe.
- **Android boot auto-connect and Always-on VPN.** `netrust_prefs` stores the opt-in
  `auto_connect_on_boot` (default `false`), `last_connection_mode`, and
  `auto_start_suppressed` (set only by an explicit user Stop, cleared by a user start or a new
  `BOOT_COMPLETED` cycle). Only an explicitly remembered, still-existing profile is eligible;
  there is no first-row fallback. The exported receiver (`android:directBootAware="false"`)
  accepts `BOOT_COMPLETED`, `MY_PACKAGE_REPLACED` and the safe `QUICKBOOT_POWERON` aliases,
  performs no profile/store/consent work before the preference boolean, and immediately
  dispatches a minimal foreground-service intent with reason `AutoConnectOnBoot` via
  `ContextCompat.startForegroundService`. A recoverable FGS block (`SecurityException`,
  `IllegalStateException`, including `ForegroundServiceStartNotAllowedException`) holds one
  `goAsync()` result and retries on the main `Handler` after 1.5 s and 2.5 s (total <= 4 s,
  well inside the 10 s ANR budget, with an AtomicBoolean `finish()` guard and a 9 s safety
  finish) before posting the manual-open notification. All profile, consent and network
  gating happens on the service IO scope. If no internet-capable physical network exists yet,
  the service parks the automatic start with zero retries spent and resumes immediately on
  the first usable non-VPN `onAvailable`/`onCapabilitiesChanged` from a dedicated
  `NetworkRequest(INTERNET + NOT_VPN)` callback (no `NET_CAPABILITY_VALIDATED` gate, API 28+
  `NET_CAPABILITY_NOT_SUSPENDED` kept), plus a short safety recheck (`4 s` for the first
  minute, then `10 s`, never a multi-minute timer) so a missed default-network callback
  cannot strand a parked start. `hasUsablePhysicalNetwork` also scans non-default networks.
  Boot retries ramp 1 s, 2 s, 4 s (normal sessions keep 1.5 s..24 s, cap 30 s), and a
  non-fatal initial engine/TUN startup failure during the first 120 s after a boot start is
  retried through the same serialized `connect` path (canonical-hash and `commandEpoch`
  guards unchanged) rather than immediately stopping the service. Boot phases `BootReceived`,
  `NetworkWait`, `ServiceStartRequested` and `Connected` log `phase=`, `elapsed_ms` and
  `since_receiver_ms` to `LifecycleDiag` (still 512-char capped), distinguishing OS-side
  broadcast/unlock lag from app network/service latency. Settings includes an always-visible
  `Open Android VPN settings (Always-on VPN)` shortcut (`android.settings.VPN_SETTINGS` with
  wireless/app-details fallbacks guarded against `ActivityNotFoundException` and
  `SecurityException`).
  Android's framework Always-on VPN start (`VpnService.SERVICE_INTERFACE`, no extras) is
  recognized as `AlwaysOnVpnStart` and starts only with a remembered profile and without user
  Stop suppression; a null `START_STICKY` redelivery still never builds a tunnel. Direct Boot
  (`LOCKED_BOOT_COMPLETED`) is intentionally not declared: credential-encrypted profile storage
  is unavailable before first unlock and mirroring secrets into device-protected storage is
  avoided. Boot diagnostics record `boot_to_receiver_ms`, `receiver_to_service_ms`,
  `service_to_network_ms`, and `network_to_connected_ms` using monotonic elapsed time.
  Settings exposes shortcuts to Android's Always-on VPN and battery-unrestricted screens.
- `NetRustTileService` toggles the same service from Quick Settings. If consent is still
  missing it surfaces the prepared intent (API 34 `PendingIntent` overload, older deprecated
  intent overload below that).
- Compose UI: six tabs (Home, Profiles, Nodes, Routing, Logs, Settings), each label pinned to one
  line at 10 sp with ellipsis. Bottom navigation active pills, selected filter chips, and
  dropdown/tonal highlights use a cool translucent blue-slate tint (`#16304D` / primaryContainer
  accent) with light blue text/icons instead of the former amber `secondaryContainer` brown. The
  Free Nodes header uses two compact rows (country + Refresh, then Ping
  Visible / Connect Fastest / Sources), protocol chips scroll in a LazyRow (Shadowsocks labelled
  `SS` so narrow widths never clip it) with explicit blue selected colors, and cards reserve a
  fixed 58 dp latency cell with flags/country, badges, identity, and Details/Save/Connect actions.
  Details opens a ModalBottomSheet with the full parameter list and Copy URI; Save paints
  `✓ Saved` immediately and shows a Snackbar while the profile is written off the main thread. Profiles supports single or
  Base64 subscription import, batch parsing, and a field/raw-JSON edit dialog. Create profile
  and Edit profile share one protocol-aware form: the same dynamic field schema renders
  protocol-specific inputs for VLESS, VMess, Trojan, Shadowsocks, SSH, SOCKS5, and HTTP
  (including XHTTP mode/extra when the transport is XHTTP), and switching
  between Fields and Raw JSON round-trips the same profile JSON without dropping hidden fields.
  The edit dialog keys its form, raw draft, and tab state strictly by `profile.id`; background
  list refreshes (latency badges, profile reloads) and recompositions never recreate or
  rehydrate the active form. Rehydration runs once when the dialog opens and only again when
  the user explicitly switches Raw JSON back to Fields. Protocol recognition folds case and
  non-alphanumerics, so hand-edited and older spellings open the matching form instead of
  falling back to VLESS.
  Routing exposes each rule's pattern and add/edit/delete controls. Logs filters engine events
  by level and can copy or clear them. Settings persists the primary/secondary DNS pair,
  MTU (1280–1500), per-app bypass, log level, auto-reconnect, LAN sharing
  (`allowLan`, `lanPort` clamped to `1024..=65535`, `lanUsername`, `lanPassword`), and
  the Shizuku hotspot switch, plus the existing About card. The **Logs** tab is titled
  **Info & Logs** and opens with an **Info | Logs** segmented switcher. **Info** shows an App
  Identity card (`NetRust`, `v` + `BuildConfig.VERSION_NAME`, a `NIGHTLY`/`STABLE` badge, session
  status/uptime, Android version, ABIs, version code, and `diag: files/lifecycle_diag.log`), an
  Updates card (**Experimental (Nightly) updates** toggle labelled
  `تفعيل تحديثات النسخ التجريبية (Nightly)`, status text, release notes, progress, **Check for
  updates**, **Download & Install** / **Install**, **Cancel**, **Skip version**, and a **Releases**
  fallback on error), a Links card (**GitHub Repository**, **Telegram Channel** only when the
  shared constant is non-empty, **Releases**), and Shortcuts (**View Logs**, **Copy diag**). The
  **Logs** segment preserves the full severity filters, `Copy all`, `Copy diag`, `Clear`, session
  info, and bounded lazy log list. External links are validated as `https://` before `ACTION_VIEW`.
  Every LAN control writes `SettingsStore` immediately on change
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
  digits and a `Total: …` subtitle, active profile selector, and a ping test that uses the
  protected temporary connector. While the
  tunnel is connected and the Shizuku bridge is active, Home adds a green
  `Hotspot Bridge: Active (No Proxy)` badge and a note that turning Wi-Fi off before
  enabling Hotspot can pause Wireless Debugging unless Shizuku was started over USB ADB.
  Profiles above-the-fold layout is a compact header row (`Profiles` title, search toggle, and
  overflow `⋮` holding `Create profile`, `New group`, `Import .nr`, `Export .nr`,
  `Export Group .nr`), followed by one toolbar row with a neutral outlined `Group ▾` dropdown
  chip (literal caret `▾`, never a download arrow; menu includes group switching plus Rename /
  Delete group and New group), a quiet `N servers` count, an outlined `+ Create` button, and
  the single bright-blue primary `Import` button. `Import` opens a ModalBottomSheet with four
  full-width options (`Paste link / batch`, `Scan QR code`, `Import QR image`, `Import .nr
  archive`) and the caption `Supported: vless:// vmess:// trojan:// ss:// socks5://`. Clipboard
  paste remains one tap away from the batch sheet header button. The separate duplicate group
  card and stacked `Export .nr` / `Scan QR` / `QR image file` / `Supported links` rows are gone;
  the same thin section line carries `N servers` plus a compact `Export Group` icon. Server cards
  keep selection (blue border + check badge), sanitized single-line name, a tappable latency
  badge (`Ping` on tap), protocol/transport/security pills plus `host:port`, and a quick `Ping`
  icon button paired with a trailing `⋮` menu (`Show QR`, `Export .nr`, `Edit`, a divider, and
  red `Delete`); every action target is at least 48 dp. All prior actions (`CreateProfileDialog`,
  `BatchImportDialog` with Base64 support, camera `ScanContract` QR, QR image decode, `.nr`
  import/unlock/preview, `.nr` export/share with Argon2id password handling and password
  clearing, group rename/delete, profile edit fields/raw-JSON, ping, share QR PNG, delete) are
  unchanged in behavior and still run through `runFfiIo`. Cards use sanitized display names and
  never show credentials. The selected and
  last-connected profile IDs are stored under `netrust_prefs`, so a cold start or Quick
  Settings tile launch restores the last working profile, then falls back to the legacy
  selection key and finally the first row. `SavedProfile` exposes the ISO `countryCode` parsed from the saved
  profile JSON, and cards prepend the native regional-indicator flag emoji (`🇫🇮`,
  `🇦🇹`, `🇩🇪`) whenever it is present. `meow://` is rejected with guidance because it is
  the transport library, not a core profile URI.
  Routing offers the default outbound strategy, one-click Fix Gemini / Google (Force IPv4) and
  Bypass Private IPs (Direct), IPv6/QUIC toggles, and per-rule enable/delete. Profiles include
  credentials, so they stay in app-private SharedPreferences JSON and are never logged.
- **Bounded UI FFI boundaries.** Every Compose-initiated UniFFI call runs through
  `runFfiIo` on the fixed 4-thread `netrust-ui-jni` pool and is raced against a hard
  timeout. A timed-out worker is detached and its result discarded, so a wedged JNI
  call cannot pin the coroutine or mutate UI state after the caller resumes. Local
  profile parse/save/create calls use a 5-second bound, multi-line subscription
  parsing uses 15 seconds, and profile latency probes share Home's 12-second bound.
  Free Nodes saved-state lookup, details, and source read/write use 5 seconds,
  catalog load/Refresh uses 15 seconds (the 9.5-second multi-source catalog budget plus JNI
  materialization headroom), and Ping Visible uses a 60-second ceiling. Timeouts and native errors
  flow through the existing Result/error UI paths. Android Free Nodes calls the multi-source
  `fetch_free_node_catalog_report(country, forceRefresh)` bridge instead of the V2Nodes-only
  selector. A non-forced open paints `free_nodes_cache.json` immediately when present; a forced
  Refresh fetches every enabled source concurrently. Per-source failures are isolated and listed
  in a non-blocking skipped-sources banner when any nodes are available; if refresh fails while
  last-good cached rows exist, the list stays visible with `Showing cached list — refresh failed`.
  When no nodes are available, an error card shows `Couldn't load free nodes` with a concise
  human-readable cause, prominent `Retry` and `Manage Sources` buttons, and a collapsed
  `Technical details` toggle (UniFFI/Rust prefixes and raw `os error 11` text are stripped from
  the primary copy by the pure `formatFreeNodesError` formatter). The Sources dialog renders its
  list inside a height-bounded `LazyColumn` and `Reset defaults` reloads the full built-in
  default source set from Rust (`default_free_node_sources()`), not a V2Nodes-only stub.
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
  bounded, idempotent engine stop on a detached thread so the TUN descriptor is released
  without keeping the service instance alive or blocking the main thread.
- `AndroidManifest.xml` declares `REQUEST_INSTALL_PACKAGES` and the
  `${applicationId}.fileprovider` provider backed by `res/xml/file_paths.xml`
  (`cache-path name="updates" path="updates/"`). `NetRustApp` runs
  `UpdateManager.ensureAutoCheck` once the native bridge is warm and renders
  `UpdateBanner` above the tab content. Automatic failures stay silent (debug
  log only) and are shown as a short message on the manual path. The banner,
  update dialog, and Settings card share one `UpdateUiState`; the banner's
  **Later** action sets `bannerDismissed` without changing the available update.
- `android/build-rust.sh` runs `cargo ndk --link-libcxx-shared -t arm64-v8a -t armeabi-v7a
  -t x86_64 -o app/src/main/jniLibs build --release -p netrust-ffi`, verifies both
  `libnetrust_ffi.so` and `libc++_shared.so` per ABI, and generates the Kotlin bindings into
  `app/src/main/java/uniffi/netrust_ffi`. BoringSSL (via meow-transport's reality TLS) needs
  the NDK C++ runtime, so the shared runtime must ship next to the bridge or JNA's first
  native call fails with `dlopen`/`UnsatisfiedLinkError`. The release APK includes
  `arm64-v8a`, `armeabi-v7a` (32-bit ARM), and `x86_64`; the build script fails when any
  expected ABI directory lacks either shared library. jniLibs and generated bindings are
  not committed; `./gradlew assembleDebug` builds the APK after the script (see the README for
  prerequisites).

### 3.3 Release updates and About branding

Both applications report version `0.50.0-nightly.1` (Android `versionCode = 4901`,
`versionName = "0.50.0-nightly.1"`, with `buildConfig = true`). The Info screen
shows the project name `NetRust`, that version, a `NIGHTLY`/`STABLE` badge, the
GitHub repository `https://github.com/Mahamedg1424/NetRust`, the Releases page
`https://github.com/Mahamedg1424/NetRust/releases`, and the official Telegram
channel `https://t.me/net_rust`. The channel constant lives in
`netrust-core::updater` and is exposed to Android as `telegram_channel_url()`,
`github_repo_url()`, and `github_releases_url()`.

`netrust-core/src/updater.rs` is the shared dual-channel update implementation:

- **Stable channel** reads `https://github.com/Mahamedg1424/NetRust/releases/latest/download/latest.json`.
- **Nightly channel** queries `https://api.github.com/repos/Mahamedg1424/NetRust/releases?per_page=20`
  (`Accept: application/vnd.github+json`, `User-Agent: NetRust/<version>`), selects the newest
  non-draft `prerelease: true` release carrying `nightly.json`, reads that manifest, and also reads
  `latest.json`. The higher SemVer 2.0.0 release wins, so a final stable release upgrades a nightly
  seamlessly while a nightly never downgrades when the user switches back to Stable.
- ETags are cached per process for `latest.json`, the Releases API list, and `nightly.json`
  (`If-None-Match`). HTTP 403/429 returns a clear rate-limit message plus the Releases page URL.
- `parse_manifest` accepts `version`, `android_version_code`, `mandatory`, `changelog`, optional
  `channel`/`prerelease`/`tag`, and optional `linux`, `linux_appimage`, `windows`, `windows_setup`,
  `android`, and `android_armv7` `{ url, sha256 }` entries. URLs must be HTTPS on `github.com`,
  `api.github.com`, `objects.githubusercontent.com`, or `release-assets.githubusercontent.com`
  with no credentials and no non-443 port; digests must be 64 hex characters. Manifests are capped
  at 256 KiB and artifacts at 200 MiB.
- `parse_version`/`is_newer_version` implement strict SemVer 2.0.0 ordering, including numeric
  pre-release identifiers (`nightly.10 > nightly.9`), stable over same-core pre-release, and
  higher-core nightly over older stable. Equal versions on Android fall back to
  `android_version_code` as a tie-breaker.
- The receive-nightly preference is `Option<bool>` in persisted settings (`receive_nightly`):
  `None` defaults to `true` on `-nightly` builds and `false` on stable builds; every explicit
  toggle is persisted. `skipped_update_version` suppresses background prompts for that exact
  version while manual checks still report it. `last_update_check_epoch_secs` throttles background
  checks to once per six hours; manual checks always bypass the throttle.
- `download_verified_update_cancellable` streams with `callback(downloaded, total)`, writes a
  sibling `.part` file, enforces the 200 MiB cap, verifies SHA-256, and only then renames the
  accepted file into place. Cancelled, interrupted, or mismatched downloads delete both the part
  and destination files.
- The blocking Rustls client reuses the engine's ring provider and native plus Mozilla root stores.
  Redirects are restricted to the same trusted-host allow-list and never log signed query strings.

Desktop uses a named `netrust-updater` worker thread with bounded channel events and a shared cancel
flag; an active tunnel is never touched during checks or downloads. The Info page is an
**Info | Logs** segmented surface: Info carries App Identity, an Updates card (Experimental (Nightly)
updates toggle, status, Check for updates, Download & Install with progress, Cancel, release notes,
Skip this version, and Open Releases fallback), Links, and View Logs / Copy diag shortcuts; Logs
retains the complete filterable viewer with Copy Visible, Copy diag, Clear, and session info. An
available release paints a global banner and an amber dot on Info. Installation first stops any
active tunnel and restores the system proxy. Windows detects `unins000.exe` beside the executable
for the Inno Setup (`windows_setup`) flow with `/SILENT /CLOSEAPPLICATIONS /NORESTART` and a double
confirmation/restart dialog; portable Windows and Linux use the `.zip` artifacts after validating
zip central-directory names against zip-slip, absolute paths, drive prefixes, and symlinks. Linux
detects `APPIMAGE` and, when its directory is writable, downloads into that directory, marks the
file `0755`, and atomically renames it over the AppImage; a read-only folder falls back to a
verified temp file with an Open folder action. Portable replacement stages `*.new`, moves the old
image aside to `*.old`, spawns the new build, and cleans leftovers at next startup.

Android declares `REQUEST_INSTALL_PACKAGES` and registers
`androidx.core.content.FileProvider` under `${applicationId}.fileprovider`, exposing
`cache/updates/`. `UpdateManager` persists the explicit nightly toggle, skipped version, and
6-hour throttle timestamp in `netrust_update_prefs`; `UpdatePolicy` owns smart defaults, throttle,
skip suppression, ABI asset target selection, SHA-256 matching, and the install-gate state machine
(`MISSING_APK`, `NEEDS_PERMISSION`, `NOT_VERIFIED`, `READY`). A silent launch check paints a
Material 3 top banner with **Update Now** / **Later**; manual checks and channel toggles bypass
the throttle and open the Info Updates card status. Downloads stream to
`cache/updates/netrust-<version>.apk` after deleting stale APKs, report progress via the UniFFI
callback, support cancellation, verify SHA-256 in Rust and again against the file digest, and
require `canRequestPackageInstalls()` on API 26+. Missing permission opens
`Settings.ACTION_MANAGE_UNKNOWN_APP_SOURCES` and `MainActivity.onResume` retries once granted.
The verified APK is installed via `FileProvider.getUriForFile(...)` with
`FLAG_GRANT_READ_URI_PERMISSION | FLAG_ACTIVITY_NEW_TASK`.

## 4. Shared Data Model

The exact Rust definitions belong in `crates/netrust-core/src/models.rs`. The following fields and invariants are
required even if names evolve.

### 4.1 Profile

| Field | Meaning |
|---|---|
| `id` | Stable numeric ID, unique within the store. Never reused after deletion. |
| `name` | User-visible display name; may come from the URI fragment. |
| `country_code` | Optional ISO 3166-1 alpha-2 exit country resolved by the Bulk Server Tester and written when working servers are imported into a group. `#[serde(default)]`, so existing `profiles.json` files load with `None`; the Profiles row paints the matching vector flag beside the title. |
| `protocol` | VMess, VLESS, SSH, SOCKS5, HTTP, Trojan, or Shadowsocks. |
| `server`, `port` | Remote endpoint; port 1-65535. |
| `credential` | Legacy VLESS/VMess id, SSH/Trojan/Shadowsocks password, or proxy password; persisted with the profile. |
| `username` | Proxy username for SOCKS5/HTTP, Shadowsocks method (for example `aes-256-gcm`), or the legacy SSH login name. |
| `mux_enabled`, `mux_concurrency` | Per-profile multiplexing switch and stream limit (`1..=128`, default `8`); both are `#[serde(default)]` so older `profiles.json` files still load. The pool reuses idle carriers for 60 s and caps a carrier at `mux_concurrency` concurrent streams. |
| `reality_public_key`, `reality_short_id`, `reality_spider_x` | REALITY X25519 server public key (base64/base64url), short ID (0-16 hex digits, zero-padded to 8 bytes), and optional `spiderX` fallback prefix; all `#[serde(default)]` for older profile files. Import and connector build both reject a missing/invalid key or an oversized or non-hex short ID, and require a non-empty SNI for `security = reality`. |
| `ssh_username`, `ssh_password` | SSH login name and password. Empty `ssh_username` falls back to `username` on old files. |
| `ssh_private_key_path`, `ssh_key_passphrase` | OpenSSH/PEM key and optional passphrase; used instead of the password when the path is set. |
| `transport` | TCP, WebSocket, gRPC, HTTP/2, or XHTTP as supported by the engine. XHTTP stores `mode` (`auto`, `packet-up`, `stream-one`, `stream-up`) in `xhttp_mode` and the URL-decoded `extra=` JSON in `xhttp_extra`; both are `#[serde(default)]` so existing `profiles.json` files load unchanged. |
| `grpc_authority` | Optional gRPC HTTP/2 `:authority` (`authority=` on a VLESS URI); `#[serde(default)]`, so old files load. Empty derives it from `sni`, then `address`. Any `:port` is stripped: Xray sends the bare hostname. |
| `grpc_mode` | Xray gRPC `mode=`: empty/`gun` uses `/{serviceName}/Tun`, `multi` uses `/{serviceName}/TunMulti`; `#[serde(default)]`. |
| `security` | None, TLS, or Reality with SNI/ALPN/fingerprint fields. |
| `allow_insecure` | Skip both TLS certificate-chain and hostname verification; defaults to `true` and applies only to TLS. |
| `protocol_options` | Protocol-specific settings such as UUID, flow, encryption, or method. |
| `tags` | User labels for filtering. |
| `source` | Import source kind and optional sanitized URI, never raw credentials. |
| `created_at`, `updated_at` | Unix timestamps for display and migration. |

Credentials are persisted with their profiles in `profiles.json` so saved VLESS, VMess, SSH,
Trojan, SOCKS5, and HTTP profiles remain ready to connect after restart. Profiles saved before
`allow_insecure` existed load with the field defaulted to `true`. SSH profiles saved before the
SSH-specific columns existed migrate `username` and `credential` into `ssh_username` and
`ssh_password` in memory. The file is user-only:
mode `0600` with a `0700` directory on Unix, and current-user ACLs where Windows allows. OS
keychain storage may replace the plaintext file as future hardening, but it is not required for
the current schema. Never write a raw password, UUID, private key, or Reality key to logs or
error strings, and never include one in an engine event. Rows saved with the removed
`Slipstream` or `SlipstreamSsh` protocol are skipped during load: the store filters those entries
out of `profiles.json` with a warning and still loads every other profile, so an upgrade never
fails the whole file.

### 4.1.1 Profile archive (`.nr`) and QR transfer

`.nr` is a versioned exchange document generated and parsed by
`crates/netrust-core/src/core/profile_file.rs`; hosts never invent their own
wire format. The JSON envelope carries `format = "netrust-profile-file"`,
`version = 1`, a compression marker, and a base64 raw-DEFLATE payload containing
`{ "format": "netrust-profiles", "version": 1, "note": "...", "profiles": [...] }`
(`note` is optional and capped at 1024 UTF-8 bytes). Inputs are
bounded before allocation and again after inflation: 4 MiB file, 8 MiB expanded
payload, 500 profiles, 256 KiB per string field, and 1024 UTF-8 password bytes.
Malformed JSON, unknown versions, unexpected fields in the wrong mode, invalid
endpoints, and decompression bombs fail closed with a message that never echoes
profile data or a passphrase.

An empty or omitted export password writes an **unlocked** archive and no fake
ciphertext/KDF metadata. A non-empty password writes AES-256-GCM ciphertext
using a 32-byte key derived with Argon2id (19 MiB, two iterations, one lane,
16-byte random salt, 12-byte random nonce). Format, version, locked flag,
compression, KDF parameters and cipher identifier are authenticated as AAD.
Import enforces KDF bounds (8 MiB to 256 MiB, 1-10 iterations, 1-8 lanes),
rejects encryption headers on an unlocked file, requires a password for a
locked file, and reports a wrong password or tamper as one failure. Plaintext
keys and payload buffers are zeroized on drop. Archives contain credentials:
neither archive bytes nor passwords are logged.

Exports may be scoped to all profiles, one server, or one group. The core helpers
`export_single_profile` and `export_profile_group` serialize only the selected
slices; desktop profiles and group headers and Android profile cards and group
filters open a scoped modal before packing. Desktop and Android snapshot the
candidate IDs when the modal opens, preselect them, allow unchecking, show the
scope and sanitized filename, and accept an optional bounded note. Submitting a
scoped export re-checks only the selected IDs against the snapshot, so profiles
outside the scope never enter the archive. Android `.nr` save and open launches
use `CATEGORY_OPENABLE` document contracts (`OPEN_DOCUMENT` primary with
`ACTION_GET_CONTENT` `*/*` or `image/*` fallback for `.nr` and QR image imports).
Launch failures (`ActivityNotFoundException` or `SecurityException`) never dump
raw `Intent { ... }` or class names into the UI and never crash a click handler.
When `Save .nr` cannot open `CREATE_DOCUMENT` (for example a disabled DocumentsUI),
Android writes the `.nr` archive via `MediaStore.Downloads` under
`Download/NetRust/<safe>.nr` on API 29+ (`IS_PENDING` cleaned up and entry deleted
on a failed/incomplete write) or, on API 28 and below (or if MediaStore fails),
writes `getExternalFilesDir(DIRECTORY_DOWNLOADS)` verified non-empty and
immediately offers the share sheet via the existing FileProvider cache path while
retaining the manual `Share .nr` button. Password references in export/fallback
coroutines are nulled in `finally`, plaintext byte arrays are zeroized in
`finally`, and export still runs off-UI through `runFfiIo` without a VPN restart.
Every Android export path (SAF `Save .nr`, `MediaStore.Downloads` API 29+
fallback, API 26–28 app-Downloads + Share fallback, and `Share .nr`) passes
`export_profile_file_with_note` one JSON **array of profile objects**
(`[{"id":...}, ...]`) built by `ProfileExportPayload.arrayFromProfileJson`
inserting each `SavedProfile.json` object verbatim — never
`JSONArray(List<String>)`, which wraps each serialized object string in quotes
(`["{\"id\":...}"]`) and causes `serde_json::from_str::<Vec<Profile>>` to fail
with `profile export JSON must be an array of profiles`. `ProfileFileTransfer`
also re-checks the array-of-objects shape before every FFI export call. Rust's
strict array validation in `export_profile_file_with_note` is unchanged;
Desktop passes `&[Profile]` structs directly and is unaffected. `Save .nr` and
`Share .nr` failures render through `ProfilePickerPolicy.cleanExportError`,
which strips UniFFI class tokens (`uniffi.netrust_ffi.FfiException$InvalidProfile`
and bare `FfiException$InvalidProfile`), nested `invalid profile:` prefixes, and
raw `Intent { ... }` dumps while bounding output to 240 characters.

Profiles are always previewed (name, protocol, endpoint, count, lock state,
exporting version) before an explicit import confirmation. Imported profiles
receive fresh IDs and are appended without overwriting existing entries or
changing the active tunnel. Hosts write archives only to a user-selected
document destination. Android binds `ACTION_VIEW` content URIs for
`application/x-netrust-profile` and `.nr`, uses scoped-storage create/open
pickers, and reads at most 4 MiB. Explicit Android sharing writes only the
current transient archive or QR PNG under cache `profile_exports/` and grants a
read-only `FileProvider` URI to the receiving app; the cache is trimmed so old
artifacts do not accumulate.

QR codes are generated from the same canonical `parser::export_uri` output as
other share links and decoded from bounded UTF-8 text in
`crates/netrust-core/src/core/qr.rs`. Symbols use error correction M, UTF-8,
a four-module white quiet zone, and at most 2331 bytes (version-40-M byte-mode
capacity); oversized links fail with a UI-safe error and a Copy URI fallback
rather than a clipped code. Still-image decoding accepts
at most 4096 pixels per side and 16 Mi pixels and caps the scan at 8 symbols;
Android additionally decodes with power-of-two `inSampleSize` so the decoded
bitmap fits within 2048 px per side on memory-constrained devices.
Desktop accepts a picked or dropped `.png` (bounded to 16 MiB compressed);
Android uses the native camera scanner or a bounded gallery image. An image
may contain either a share URI or an unlocked `.nr` text envelope; a locked
archive requires its password. QR sheets are treated as secrets: credentials
are never logged, the Android sheet is pure black/white on white, and its
transient share PNG lives only under cache `profile_exports/` with a read-only
content-URI grant. Both hosts render with integer, nearest-neighbor modules and
keep the quiet zone square (no rounded corners) in dark themes. Android camera
scanning has a 700 ms callback debounce and opens with the embedded scanner's
torch control off; gallery QR import remains available. A QR import always
shows the preview dialog before saving.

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
  UpdateRouting(Arc<CompiledRoutingPolicy>)
  Disconnect
```

`NetworkOptions` carries the connection's network choices — the effective mixed-listener port,
whether it binds `0.0.0.0` (`allow_lan`), optional non-loopback credentials (`lan_auth`), the
primary/secondary TUN DNS resolvers, `bypass_lan`, and `block_ipv6_in_tun` — snapshotted from
`AppSettings` when the UI queues the command, so a settings edit never mutates a running
connection. When LAN sharing is enabled the effective port is the validated `lan_port`;
otherwise it is the loopback `local_socks_port`.
`CompiledRoutingPolicy` is the compiled form of the ordered routing rules: every pattern is
pre-parsed once and the plan is shared behind an `Arc` with the queued command, the live route,
and the TUN DNS interceptor, so a connection never clones the rule vector. The live route and
the TUN DNS interceptor read the current plan through a shared `RoutingPolicyHandle`; the UI
sends `UpdateRouting` whenever saved rules change while a route is active, so edits apply to
new connections and DNS queries immediately without reconnecting. An empty plan with the
`ProxyAuto` default takes the fast path: no destination sniffing is performed and every
destination uses the ordinary proxy path.
Routing rules also support case-insensitive `process_name`, `process_path`, and
`process_keyword` matchers with `#[serde(default)]`-compatible additive enum variants. Proxy
and TUN flows attribute client sockets through a bounded (256-entry, 5-second TTL) lookup
using Linux `NETLINK_SOCK_DIAG` with a `/proc/net/*` fallback or Windows extended TCP/UDP
tables plus process image names; attribution runs only when an enabled process rule exists.
In Proxy mode, `Direct` rules resolve through the configured primary/secondary or Split DNS
servers instead of the OS resolver, while `ProxyIpv4Only`/`ProxyIpv6Only` resolve through the
tunnel to the configured/Split resolver and `ProxyAuto` preserves the hostname for upstream
resolution. System-proxy environment URLs use `socks5h://` so SOCKS clients send hostnames.
The optional string is the sudo password for a Linux TUN worker. It is never placed in argv,
logged, or returned in an event. `EngineEvent::SudoAuthFailed` distinguishes rejected sudo
credentials from a generic start failure. Other events carry lifecycle transitions, traffic
deltas, and sanitized log lines.

### 4.5 Persistence

Persisted JSON has a `schema_version` and is stored as four files in the platform config
directory: `free_node_sources.json` (schema 5: the built-in V2Nodes entry, the 563 curated feeds, plus custom
entries), `free_nodes_cache.json` (schema 4: last deduplicated catalog of compact nodes with
Host/SNI flags and liveness scores, per-source counts, selected-source set, per-feed ETags, and
Unix fetch timestamp; schema 2 files carrying full profile objects and schema 3 compact rows
still load and are rewritten in the current form on the next save), `profiles.json` (profiles with their credentials; schema 2 adds
persisted credentials and schema 1 still loads with empty credentials) and `settings.json` (schema 9,
holding `save_sudo_password`, the optional plaintext sudo password,
`auto_set_system_proxy`, `local_socks_port`, `allow_lan`, `lan_port`, optional
`lan_username`/`lan_password`, `primary_dns`, `secondary_dns`,
`selected_profile_id`, `last_connected_profile_id`, `bypass_lan`,
`block_ipv6_in_tun`, `block_quic_udp` (default `false`), `tun_mtu` (default `1380`, clamped to
`1280..=1500`), `minimize_to_tray_on_close`, `connection_mode`,
`auto_connect_on_startup`, `launch_on_startup`, `default_route_action`, `routing_rules`,
`secondary_proxy_enabled`, `secondary_profile_id`, `secondary_proxy_port`, and
`secondary_apps` (a list of `{path, name}` launch entries with optional `desktop_id`,
`exec`, and `icon` desktop-entry metadata); schemas 1-8 still load and every new field falls back to its default,
including `secondary_proxy_enabled = false`, `secondary_profile_id = None`,
`secondary_proxy_port = 10809`, and an empty `secondary_apps` list. Schema 9 adds the optional
desktop-entry metadata (`desktop_id`, `exec` argv list, `icon`) to secondary launch entries;
schema 8 entries load unchanged with those fields absent and the executable path in `path`.
Schema 9 also carries the additive `launch_on_startup` boolean (default `false`), the additive
`tun_mtu` integer (default `1380`, clamped to `1280..=1500`), and a `block_quic_udp` default of
`false`: older schema 9 files without them load as disabled/default MTU, and no schema bump is
required. Profiles add optional `ws_early_data` (default `0`) and `tls_client_hello_fragment`
(default `false`); both are ignored when their transport/security does not apply.
Schema 8 replaces the
schema 7 single `secondary_app_path` string: a schema 7 file with a non-blank legacy path migrates to a one-entry list (name derived from the executable stem), and saving writes only `secondary_apps`; older defaults: `minimize_to_tray_on_close = true`,
`connection_mode = "proxy"`, `auto_connect_on_startup = false`, `launch_on_startup = false`,
`default_route_action = "proxy_auto"`, an empty rule list, `block_quic_udp = false`,
`allow_lan = false`, `lan_port = 10808`, and no LAN credentials. A schema 4
`tun_dns_server` value migrates into
`primary_dns`; the secondary defaults to `1.0.0.1`. Routing keys are additive inside schema 4,
so a file written before they existed loads with no rules and keeps the dual-stack behaviour.
`normalize()` normalizes valid rule patterns (trim surrounding whitespace, lowercase domain
patterns, strip a trailing dot, accept an `http://`/`https://` URL as its hostname for domain
match types — discarding any URL port or path — reject bare `host:port` values, and normalize
a leading `*.`/`.` prefix for suffix rules) and drops rules whose
pattern is blank, malformed, or uses a wildcard with an exact/keyword match type, so a
hand-edited typo can never widen a match. Settings are normalized on load: `local_socks_port`
and `lan_port`/`secondary_proxy_port` must be `1024..=65535`, and both resolvers must parse as
IPv4 or IPv6 literals, otherwise the defaults `10808`, `10808`, `10809`, `1.1.1.1`, and
`1.0.0.1` are used and the
corrected values are written back on the next save. The selected/last-connected IDs are only advisory; `restore_profiles`
ignores an ID whose profile no longer exists and falls back to the last connected profile,
then the first row. Writes are atomic: write
a temporary file in the same directory, flush and sync it, then rename over the target. On Unix
configuration files use mode 0600 and the directory uses 0700; readers repair permissions when possible.
Windows permissions are restricted to the current user where the platform allows. `free_node_sources.json` uses the same atomic temporary-file/sync/rename path with schema 5; a corrupt or newer file fails closed, and a missing file returns the built-in defaults. `free_nodes_cache.json` uses the same atomic private write and is best-effort: a corrupt, oversized, or newer-schema snapshot is a cache miss and is replaced by the next successful fetch. A newer unsupported schema fails closed instead of being overwritten.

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
procedurally), eight vertical entries (`Dashboard`, `Profiles`, `Free Nodes`, `Routing`, `Tools`, `Logs`, `Settings`, `Info`) with an accent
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

While `hidden_in_tray` is set, or the viewport reports `minimized`, the app takes the same
off-screen branch: it builds no widgets, runs no animation, and schedules no foreground
repaint. A minimized window therefore cannot keep a 50 ms connected dashboard loop alive.
On the hide transition it keeps the egui GPU image cache and the cached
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
  1. **Endpoint:** profile dropdown, protocol/transport/security badges, and a latency pill with
     a gauge icon while idle, a rotating arc while probing, a Wi-Fi signal glyph coloured by
     RTT on success (green below 120 ms, amber 120–300 ms, red above 300 ms), and a slashed
     signal on timeout/failure. Hover/pressed colour transitions ease over 150 ms and are only
     driven while the visible dashboard is rendered. Error tooltips are one bounded sanitized
     line; raw panic/backtrace payloads are never shown.
  2. **Session action:** the prominent START / STOP button, a dedicated fixed-height SESSION
     pill with the label on the left and the monospace `HH:MM:SS` clock right-aligned (so the
     clock cannot clip into the endpoint column at the minimum window width), and a single
     truncated `host:port` subtitle. The clock is monotonic user-session time as specified
     above, not the age of the last reconnected transport.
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
  Its header carries a state chip (`OFFLINE`, `CONNECTING`, `STREAMING`, `STOPPING`). The
  connecting orb eases hover and connected emphasis over 140–200 ms and keeps its breathing
  halo/rotating arc, so state changes feel continuous without introducing an idle loop while
  disconnected or off-screen.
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
  render from the lightweight `ProfileRow` cache in two balanced zones with 12x10 padding: the
  left zone shows the protocol pill, an 18x12 painted vector flag when
  `profile.country_code` is present, the title, and the `ACTIVE`/`SELECTED` badge on row
  one, and `host:port` plus transport/security tags on row two; the right zone is right-aligned and
  vertically centred and holds a steady-state RTT pill (`-- ms`, `32 ms`, `timeout`, or
  `error`, coloured by result) followed by
  fixed 28 px actions: Ping, Copy URI, QR, `.nr`, Connect/Disconnect, Edit, and Delete. Rows also
  carry a slim left status rail (active green, selected accent, neutral) and a hover outline
  without changing the 50 px content/action height. Hovering an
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
  external encoder is involved in the QR path. The backing square uses square corners and
  pure white so the four-module quiet zone survives dark themes. A profile row's `.nr` action
  and each group header's **Export** action open the scoped export modal for only that server
  or group; the toolbar **Export .nr** remains the all-profiles scope. The modal snapshots
  candidate IDs, shows scope/filename, lets the user uncheck candidates, accepts a bounded
  note and optional password, and warns explicitly when the archive is plaintext.
- The empty list shows an onboarding card with **Import from Clipboard** and **Create Profile**
  instead of a "no matches" message.
- The add/edit modal has a sticky header (profile name, group, live protocol/security pills,
  **Copy URI**, **Cancel**, and primary **Save**) and four tabs: **Connection**, **Transport**,
  **Security**, and **Advanced**. The header never scrolls. **Save** validates a non-empty
  address and a port in `1..=65535` and keeps the inline error visible above the body.
  **Connection** holds the address/port grid, protocol selector, and protocol-aware
  authentication: UUID plus Flow for VLESS, the ID for VMess, password for Trojan, AEAD cipher
  dropdown plus password for Shadowsocks, username plus password for SOCKS5/HTTP, and the
  auth-type/password/private-key/passphrase block for SSH. **Transport** shows host/path for WS,
  H2, and XHTTP,
  authority/mode for gRPC, XHTTP mode and optional `extra` JSON, and the custom CONNECT payload.
  **Security** holds the security selector, SNI, ALPN, fingerprint, allow-insecure, and the
  REALITY public key, short id, and spiderX. **Advanced** holds Mux (`1..=128` concurrency).
  Only the active tab is built per frame; the body is the single scroll area, so the modal has no nested scrolling and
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
- Both desktop and Android editors render protocol-adaptive fields: switching protocol, transport,
  or security clears stale protocol/transport/TLS fields, irrelevant combinations never reach the
  engine, and the insecure toggle is shown only for TLS with the default enabled. TLS connectors
  and latency probes share the same transport builder; insecure mode disables both certificate-chain
  and hostname verification. Android Home session totals are monotonic, and Home/Tab animations run
  only while connected/busy and resumed, with system zero-animation-scale disabling motion. The
  Android Logs/Info tab shows build/session diagnostics, severity filters, bounded logs, and copy
  actions including a diagnostic lifecycle log.
- Secrets are masked by default and never shown in list rows or error banners.

### 5.3 Routing

- Ordered outbound rules, reached between `Profiles` and `Tools`. The page holds four cards:
  Secondary Proxy Outbound, the default outbound strategy, the quick presets, and the rule list.
- **Secondary Proxy Outbound (Parallel Exit)** starts an independent loopback SOCKS5/HTTP
  listener with its own profile and port (`10809` by default). It shows an Active/Standby badge,
  a hot-reloading profile selector, an editable port, a copyable `127.0.0.1:<port>` pill, and
  Start/Stop. The Launch App row stores either a desktop-entry launch spec (`desktop_id`,
  parsed `exec` argv, `icon`, plus the executable `path` for compatibility) or a plain
  executable path, and starts the listener if needed before spawning the app with
  `ALL_PROXY=socks5h://...`, `HTTP_PROXY`/`HTTPS_PROXY`/`NO_PROXY` (and lowercase variants).
  On Linux, **Add App…** opens an in-app searchable picker backed by a worker-thread scan of
  XDG `.desktop` entries from `$XDG_DATA_HOME/applications`, `$XDG_DATA_DIRS/applications`, and
  Flatpak/Snap export directories. Entries are parsed per the Desktop Entry Specification
  (`Type=Application`, `Name`, `Exec`, `Icon`, `NoDisplay`, `Hidden`, `TryExec`, `Terminal`,
  `Path`), hidden/non-application entries are skipped, and duplicates resolve in favour of the
  higher-precedence user directory. The list shows the app name with a PNG icon when cheaply
  available (monogram fallback otherwise) and supports "Browse for executable…" and manual
  path input; picking installed apps needs no external dialog tool on KDE Wayland or the
  AppImage. `Exec` quoting/escaping and field-code stripping follow the freedesktop rules
  (`%%` becomes `%`; unused `%f`, `%F`, `%u`, `%U`, `%i`, `%c`, `%k` and deprecated codes are
  removed). Chromium/Electron apps are detected by desktop ID or executable basename prefixes
  (`google-chrome*`, `chromium*`, `brave*`, `msedge*`, `microsoft-edge*`, `code`, `cursor`,
  `discord`, `slack`, `notion`, `vivaldi*`, `opera*`, `electron`) and receive
  `--proxy-server`/`--host-resolver-rules` flags; for `flatpak run <app-id>` the flags are
  placed after the app ID. `Terminal=true` entries are launched through a terminal emulator.
  The executable-browse fallback and the import/export pickers share a native-dialog helper
  that tries `kdialog` then `zenity` with a bounded process timeout, treats exit code `1` as
  cancel on `zenity` and exit `5` as timeout, and surfaces stderr in a visible toast for real
  failures. Home shows a compact `2nd Proxy` pill while active. It is available whether the
  primary is in Proxy mode, TUN mode, or disconnected.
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
- Changes apply immediately to the active connection without reconnecting (and to the next
  connection when disconnected); the page sends the updated compiled policy to the engine.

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
  variable heights, the viewer caches the filtered indices, shared prefix width, row heights,
  cumulative offsets, and each row's wrapped line chunks. The cache is keyed by a monotonic log
  revision, the level/search filters, and the text width, so a normal repaint binary-searches the
  offset table and paints only the wrapped chunks of the rows inside the scroll viewport — it
  never re-wraps a visible message. A 1,000-entry ring stays O(visible rows) per frame.
- The UI keeps its own 1,000-line bounded `VecDeque` display buffer and appends drained
  engine events, dropping the oldest entry first. Copy preallocates one string.
- Autoscroll only when the user is already at the bottom.
- No log line may reveal passwords, UUIDs, keys, tokens, or complete credential-bearing URIs.

### 5.6 Settings

- Seven stacked cards inside one vertical scroll area:
  1. **Network & Ports:** the loopback SOCKS5/HTTP listener port (`local_socks_port`,
     `1024..=65535`, default `10808`), the `Bypass LAN ranges` switch (`bypass_lan`), the
     `Block IPv6 leaks in TUN mode` switch (`block_ipv6_in_tun`), and the
     `Block QUIC (UDP 443) over TCP tunnels` switch (`block_quic_udp`, default off; WebRTC and
     cloud-gaming UDP 443 flows should leave it off), plus TUN MTU preset buttons
     (`1280`, `1350`, `1380`, `1420`, `1500`; default `1380`).
  2. **DNS Configuration:** the TUN primary and secondary upstream resolvers (`primary_dns` /
     `secondary_dns`, validated IPv4 or IPv6, defaults `1.1.1.1` / `1.0.0.1`) with Cloudflare
     (`1.1.1.1` / `1.0.0.1`), Google (`8.8.8.8` / `8.8.4.4`), Quad9 (`9.9.9.9` /
     `149.112.112.112`), AdGuard (`94.140.14.14` / `94.140.15.15`), and Gcore
     (`95.85.95.85` / `2.56.220.2`) preset pairs. The primary and secondary fields are 164 px
     wide so every IPv4 preset, including `95.85.95.85` and `149.112.112.112`, stays fully
     visible. The OS
     resolver is pointed at the intercepted `198.18.0.1`; intercepted queries are forwarded to
     the primary over DNS-over-TCP through the tunnel for proxy actions (or over the physical
     direct service for `Direct` actions), and retried against the secondary when the primary
     connection or exchange fails. This card renders above LAN sharing: the resolvers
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
     (`auto_connect_on_startup`, default off) and `Launch on system startup`
     (`launch_on_startup`, default off). The launch toggle is reconciled with the real OS
     registration (Linux `$XDG_CONFIG_HOME/autostart/netrust.desktop` or
     `~/.config/autostart/netrust.desktop` with `Exec` pointing at `$APPIMAGE` when set and
     otherwise the current executable, paths quoted; Windows
     `HKCU\Software\Microsoft\Windows\CurrentVersion\Run` value `NetRust` with a quoted
     executable path). Read/write failures keep the checkbox on the actual OS state, show an
     inline error, and log it without silently claiming success. Startup auto-connect retries
     a bounded number of times (1, 2, 3, 5, 8 seconds) when the initial attempt fails before a
     session becomes ready. The selected profile and the last profile that
     actually connected are persisted as `selected_profile_id` / `last_connected_profile_id`
     in `settings.json`; startup restores the selected row, then the last connected row, then
     the first profile. The routing mode used for that automatic connection is the persisted
     `connection_mode`, and the Dashboard/tray toggles write it to `settings.json` immediately.
  6. **Local Storage:** the config directory path, the settings/profiles file paths, and the
     enforced `0600` file / `0700` directory permissions on Unix. On Windows the card reports the
     per-user AppData location protected by the account ACLs instead of Unix modes. Long paths
     truncate inside the card and reveal the full path on hover.
  7. **About card (Settings):** the project name `NetRust`, `v0.50.0-nightly.1` from
     `env!("CARGO_PKG_VERSION")`, a `NIGHTLY`/`STABLE` badge, and the shared update status card
     (`Check for updates` / `Download & Install` / `Cancel` / `Skip this version` /
     `Restart & Install`, progress, release notes, and red error card with the reason).
- The sidebar lists eight pages in this order: Home, Profiles, Free Nodes, Routing, Tools, Logs, Settings,
  Info. **Info** sits directly below Settings with the info glyph and opens with an **Info | Logs**
  segmented switcher. **Info** contains an App Identity card (`NetRust`, `v0.50.0-nightly.1`,
  `NIGHTLY`/`STABLE` badge, session status/uptime, platform/architecture), an Updates card
  (**Experimental (Nightly) updates** toggle, status, Check for updates, Download & Install with
  progress, Cancel, release notes preview, Skip this version, Open Releases fallback), a Links card
  (**GitHub Repository** `https://github.com/Mahamedg1424/NetRust`, **Telegram Channel**
  `https://t.me/net_rust` when non-empty, **Releases**
  `https://github.com/Mahamedg1424/NetRust/releases` — all opened only after HTTPS validation), and
  a Shortcuts card (**View Logs**, **Copy diag**). The **Logs** segment reuses the complete Logs
  surface: level filters, search, Copy Visible, Copy diag, Clear, session info, and virtualized rows.
  Hidden segments and minimized windows schedule no idle repaint timers.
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
- On Linux the tray is owned by the `--daemon` process; the UI does not create a tray icon or
  depend on a compositor tray. Menu **Show Window** asks the attached UI to show itself or
  spawns `--ui` when none is attached; **Quit** shuts the daemon down cleanly.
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

### 5.9 Free Nodes page

The Free Nodes page sits directly below Profiles in the rail. Its top bar holds a country
selector (vector flag, English name, current node count), a multi-select source popup
(**All Sources** by default; empty selection means every enabled source), **Refresh**,
**Ping**, **Connect Fastest**, **Hide Dead**, and **Sources**. The source popup provides the quick
actions **All Sources**, **Custom Only**, and **Clear**, lists every built-in and custom source
with its current node count, and truncates long labels. Its summary renders `All Sources`,
`Custom (3)`, or `N Sources selected`. The filter bar holds protocol pills
(All/VLESS/VMess/Trojan/Shadowsocks), a separate security selector
(All Security/Reality only), a compound transport selector
(All Transports, Reality + TCP, Reality + gRPC, TLS + TCP, TLS + WS, TLS + gRPC, TLS + XHTTP,
TCP (Plain), WS (Plain), Other), a sort selector
(Recommended/Lowest Ping/Fastest Speed/Protocol/Country), and a search field over the name,
host, port, and country. Both toolbar rows use
`horizontal_wrapped` inside the card width, so at the minimum 1000x700 window controls wrap
instead of widening the central panel.

On first open, the page reads `free_nodes_cache.json` on a worker thread and paints the last
deduplicated nodes immediately, with no network request. A missing or invalid snapshot falls
back to `fetch_free_node_catalog_selected(None, selected_sources)`, which loads every enabled raw HTTPS
feed (or only the selected source names) from `free_node_sources.json` through one shared
HTTP/2 client with 48-way concurrency, a 1.8-second connect timeout, a 3.5-second request
timeout, a 9.5-second network budget inside a 10-second total Refresh cap, a 192 KiB body cap cut
at the last complete newline, and at most 120 parsed nodes per source. Custom and high-signal
feeds run first, ETags are sent with `If-None-Match` and reused from the snapshot on `304`, and
rows deduplicate by every technical profile field except the display name while recording every
contributing source id. Progress streams `Fetching X / Y feeds · Z nodes · 3.4s / 10s max` to a
toolbar row with **Stop**, which cancels in-flight requests and returns the partial catalog. The
deduplicated catalog is capped to 2,500 rows. Up to 300 highest-scoring V2Nodes rows and up to
300 user-custom rows hold guaranteed slots before one best row per country and the remaining
heuristic score/consensus order fill the cap; per-source counts, selected-source set, per-feed ETags,
heuristic liveness scores, and Unix fetch timestamp are written back to `free_nodes_cache.json`
atomically (schema 4 compact rows; schema 2 and 3 snapshots upgrade on load). Rows are retained
as compact summaries (boxed URI/name/address, enum tags, `[u8; 2]` country, Host/SNI flags,
boxed source indices),
so filtering, searching (allocation-free ASCII case-insensitive match over name/address/port/
country), sorting, country counts, and virtualized cards read compact fields directly; a full
profile is materialized only for the inspector, **Save**, or **Connect**, and **Copy URI** copies
the retained URI. Leaving the page clears the in-memory node vector and process node cache, reloads
lazily from disk on return, and trims the Windows working set after fetch, ping, cache load, and
tab leave. **Refresh** clears the UI and engine
caches and re-fetches all enabled feeds when the selection is empty, or only the selected
sources otherwise. Country selection, source set, protocol, security, transport, search, and
sort, and the Host/SNI absence filter (`All Host / SNI`, `No Host`, `No SNI`, `No Host & No
SNI`) are applied through one memoized `Vec<usize>` plus a country-count map keyed by a filter
fingerprint (nodes/data revision, search, protocol/security/transport/Host-SNI filters, country,
selected sources, hide-dead, and sort). A repaint that does not change the fingerprint borrows
that index list for the whole frame instead of copying it, and each visible card renders from the
retained node by reference; **Clear Filters** resets those controls, and the list
renders through `ScrollArea::show_rows`, so only visible cards are laid out.
`free_node_countries()` returns the live V2Nodes country set unioned with every country
represented in the node cache, and `free_node_country_catalog()` provides the full ISO set
supported by inference; the page adds `All Countries`. The protocol pills occupy their own
wrapped row, and transport, security, Host/SNI, sort, Clear Filters, and search share a second
wrapped row so every pill and the full Host/SNI label stay visible at 1000x700. The country popover computes counts
with every filter except country, sorts non-zero countries by count descending, and
renders zero-count countries below a divider as dimmed, disabled rows. Changing any filter or
source set that drops the selected country to zero resets the page to `All Countries`. The core
node cache is bounded at 20,000 rows, and each per-source/per-country cache is bounded at
8,000 retained rows in total; both caches shrink their bucket capacity when cleared.

An Alive Check probes up to 48 nodes concurrently through 48 tokio tasks behind a
`Semaphore::new(48)`, streams each Alive/Dead result into the live `Tested X / Y · Z Alive`
row, and offers **Stop** backed by an `AtomicBool` cancel flag. A fresh successful catalog
fetch automatically checks the top 48 heuristic scores; cache-only opens never start network
work. Confirmed Dead nodes render `Dead`, sink below untested/alive rows, and are removed by
**Hide Dead**. The normal path never downloads the optional 256 KiB speed sample.

`fetch_free_nodes(country, source_filter)` remains the Android/legacy selector API and accepts
`v2nodes` or `all` (empty defaults to V2Nodes). V2Nodes uses a strict 10-second deadline. Its
exact per-source cache remains separate from the desktop catalog cache and is cleared by
**Refresh**. Android's `FreeNodesScreen` uses `fetch_free_node_catalog_report` (core
`fetch_free_node_catalog_report`) backed by the multi-source catalog; transient feed errors
(`WouldBlock`/`TimedOut`/`Interrupted`, connection reset, HTTP `502`/`503`/`504`) are retried
once per feed after a 250 ms backoff inside the 9.5-second budget. A feed that still fails
falls back to its last-good cached rows from `free_nodes_cache.json`, and one source failing
never aborts other enabled sources. The blocking `crates/netrust-core/src/http.rs` helper sends
`HTTP/1.1`, `Accept-Encoding: identity`, and `Connection: close`; wraps its TCP socket in a
deadline-aware `TimedTcpStream` that refreshes `SO_RCVTIMEO`/`SO_SNDTIMEO` per syscall to
`min(io_timeout, remaining deadline).max(1ms)` (never a zero/infinite timeout); retries
`ErrorKind::Interrupted`; and normalizes `WouldBlock`/`TimedOut`/errno 11 (`EAGAIN` surfaced by
Linux/Android `recv()` on socket timeout) to `request timed out while reading feed` instead of
leaking `Try again (os error 11)`. Content-Length and chunked readers return immediately at
their framing boundary (0-chunk or exact byte count) rather than reading past body completion
until socket timeout; EOF-delimited bodies that time out after receiving complete lines salvage
those lines at the last newline.

Cards render the exit vector flag and country name, protocol, transport, and security badges
(REALITY uses its own accent color and label), the profile name and `host:port`, a color-coded latency badge (`< 120 ms` green, `120-250 ms` amber,
`> 250 ms` or timeout red, `-- ms` untested), **Details**, **Save**, and **Connect**. Clicking the
profile name or **Details** opens a scrollable Server Details modal with every parsed parameter
(protocol, server, port, credential, method, flow, encryption, security, SNI, ALPN, network,
fingerprint, header type, Reality public key/short id, path, host header, service name, mode,
remark, and share URI) in monospace rows, plus **Copy URI**, **Ping Server**, **Save**, and
**Connect**. The list uses `ScrollArea::show_rows` with an 88 px row so a multi-thousand-row
directory never builds off-screen cards; cards keep an 8 px gap.

**Save** inserts the node id into the page's saved-state set on the same frame, paints the button
`✓ Saved` in green, and raises the `Saved to Profiles → Free Nodes` toast before cloning the
profile list to a worker thread for the `profiles.json` write. The saved set is prepopulated from
every existing `Free Nodes` profile, so imported or previously saved nodes never look unsaved. A
pending write is coalesced into one follow-up write rather than racing two snapshots.

Selecting a country filters the already-fetched catalog locally; **Refresh** clears the UI and
catalog caches and re-fetches every enabled feed. **Ping Visible** measures every filtered row
through the background worker pool. **Connect Fastest** chooses the lowest-latency filtered row,
saves it under the `Free Nodes` group, and starts the normal connection flow; when nothing is
measured yet it pings first and connects the winner. **Save** and **Connect** deduplicate by
protocol/address/port/credential inside the `Free Nodes` group. **Sources** opens a modal listing
the built-in V2Nodes entry, the 563 curated feeds, and every custom entry, with toggles,
multi-URL add, remove, reset, and Save;
multiple newline-separated HTTPS URLs are accepted, and labels are generated from GitHub
owner/repo paths unless a custom name is supplied for a single URL.

### 5.10 Unified v0.50.0 UI primitives, dashboard, and lazy logs

- Desktop and Android share the same dark slate palette and card/badge/row grammar:
  `ui/theme.rs` exposes `card`, `status_badge`, `stat_tile`, `setting_row`, `toggle_row`, and
  `pill_button` primitives with fixed spacing/radii instead of per-widget manual geometry;
  Android `Components.kt` provides matching `NetRustCard`, `StatusPill`, `StatTile`,
  `SettingToggleRow`, and `SectionHeader`.
- Home exposes live Ping, Jitter, Loss %, Speed, Uptime, and TUN backend (`Direct L3
  (ipstack)` with active UDP flows/cap and drop counters) plus quick controls for latency mode,
  Auto-Failover, Block QUIC, and selected-profile Mux/TLS ClientHello Fragment. With no saved
  profile, Android Home shows a GET STARTED card with an **Add Profile** action that opens
  the Profiles tab.
- Desktop log entries store structured `time_secs`, `target`, and `message` fields; timestamp
  and target formatting is lazy and the Logs page wraps only visible rows instead of caching
  every wrapped row. `app_picker` keeps a 64-entry LRU cache for decoded app-icon textures.
- Settings on both hosts expose Split DNS rules, ordered Auto-Failover candidates, latency
  mode, Block QUIC, MTU presets (1280/1350/1380/1420/1500, clamped to 1280..=1500), and
  per-profile Mux, WS Early Data, and TLS ClientHello Fragment options with safe defaults.

## 6. URI Parser (`crates/netrust-core/src/parser.rs`)

The parser is a pure function over untrusted text. It performs no I/O, no DNS, no network calls,
and no logging of input. It returns a typed `ParseError` and, where canonical export is defined,
a round-trippable profile.

### 6.1 Supported schemes

| Scheme | Input shape | Notes |
|---|---|---|
| `vmess://` | Base64 of the v2rayN JSON object | URL-safe and standard base64, padded or unpadded; JSON field validation; `allowInsecure` accepts a boolean, `1`, or `"1"`/`"true"`; omitted defaults to `true`, explicit `false`/`0` stays off, and export always writes it. |
| `vless://` | URL with relaxed id user info and query parameters | TLS/Reality, TCP/WebSocket/gRPC/H2/XHTTP, SNI, ALPN, fingerprint, `pbk`/`sid`/`spx` REALITY parameters, flow, and `insecure`/`allowInsecure` (default `true` when omitted, explicit false/0 honored, exported explicitly). XHTTP accepts `type=xhttp`/`splithttp`, `mode`, `path` (default `/`), `host` (falling back to `sni`), and URL-decoded `extra` JSON. |
| `trojan://` | URL with password user info and query parameters | `tcp` requires TLS and the adapter always performs that handshake; `ws` and `xhttp` use the shared chain-backed route and honor explicit `security` (plain or TLS), `host`, `path` (including `?ed=` query), and `alpn`; xhttp also accepts `mode`/`extra`. Insecure defaults to `true` when omitted, honors explicit false/0, and is exported explicitly. |
| `ss://` | `ss://base64(method:password)@host:port#name`, `ss://method:password@host:port#name`, or legacy `ss://base64(method:password@host:port)#name` | SIP002 userinfo and legacy bodies accept standard or URL-safe Base64, padded or unpadded, including percent-encoded and double-encoded padding; `?outline=1` is ignored. AEAD methods only (`aes-128-gcm`, `aes-256-gcm`, `chacha20-ietf-poly1305`, `xchacha20-ietf-poly1305`, all three `2022-blake3-*` ciphers); the method is stored in `username`, the password in `credential`, and an unknown cipher or SIP003 `plugin=` is rejected with a clear error. |
| `mux query` | `mux=1&mux_concurrency=8` on any query-bearing scheme, or `mux`/`mux_concurrency` in the VMess JSON | Round-trips through `export_uri`; omitted while mux is disabled. |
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
  `ss://`, `ssr://`, `socks://`, `socks5://`, `http://`, and `https://`). A fragment remark
  such as `#e& By RA3D` is therefore never cut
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

- Auto-detect SOCKS5 and HTTP CONNECT on one port, default loopback `127.0.0.1:10808` (plus
  `[::1]:10808` when IPv6 loopback is available); with LAN sharing on, the same port is bound
  on every interface through a dual-stack `[::]:10808` socket with `IPV6_V6ONLY = false`,
  falling back to `0.0.0.0:10808` when IPv6 is unavailable. IPv4 peers accepted on a dual-stack
  socket appear as IPv4-mapped IPv6 addresses and are canonicalized with `IpAddr::to_canonical()`
  before loopback/auth checks or SOCKS5 `BND.ADDR` construction. Both binds are ordinary
  unprivileged TCP sockets: no raw sockets, `iptables`, root, or Administrator.
- The listener is created with `socket2` and `set_reuse_address(true)` runs **before**
  `bind()`, on every loopback/LAN listener socket. A rapid Android LAN-sharing restart can
  leave the old listener in `TIME_WAIT` on the same port; without `SO_REUSEADDR` the
  replacement fails with `EADDRINUSE` and the UI never leaves `Connecting`. Bind, listen,
  and registration errors keep the exact `cannot bind <addr>:<port>: <error>` text so the
  failure is visible in Android Logs.
- SOCKS5: CONNECT and UDP ASSOCIATE with no-auth by default; BIND returns a clear
  unsupported-command error. When `allow_lan` and both LAN credentials are set, a
  non-loopback client must complete RFC 1929 username/password auth; loopback clients keep
  no-auth so the host browser and tun2proxy never need the secret. Loopback is judged after
  `IpAddr::to_canonical()`, so `::ffff:127.0.0.1` is never treated as a LAN client. For UDP
  ASSOCIATE the relay binds an ephemeral socket on a client-reachable address matching the
  canonicalized `stream.local_addr()` (loopback stays `127.0.0.1` or `::1`, LAN clients get the
  local address they connected to, and IPv6 local addresses get an IPv6 relay). The SOCKS5
  reply carries the matching `ATYP` (`0x01` IPv4 or `0x04` IPv6) and the relay port. The
  association is pinned to the canonical source IP of the established TCP control connection:
  the first valid datagram from that IP learns the client's ephemeral UDP port (a request hint
  is honoured only when it names the same canonical IP and a non-zero port), datagrams from
  any other IP or port are rejected, and the association tears down when the controlling TCP
  stream closes. On Unix the relay socket passes through `guard_socket` so an Android
  `VpnService` never routes it back into the TUN. The existing 64-target, 8-datagram,
  16 KiB, and 45-second bounds remain unchanged.
- HTTP: CONNECT plus absolute-form plain-HTTP proxying (`GET http://host:port/path HTTP/1.1`).
  For an absolute-form request the listener connects to the request target through the active
  outbound, rewrites the request line to origin-form, and runs a duplex HTTP/1.1 streaming
  forwarder: request-body bytes flow client-to-origin concurrently with the origin's response,
  with backpressure, so a request body is never held until response headers arrive. It handles
  `Content-Length`, `Transfer-Encoding: chunked` (including trailer sections), proper half-close
  propagation, `Expect: 100-continue` with interim `1xx` responses forwarded before the final
  response, and `101 Switching Protocols`, which switches to a raw bidirectional tunnel for
  `ws://` upgrades. Every hop-by-hop header (including those nominated by `Connection`) is
  stripped except `Transfer-Encoding`/`Content-Length`, which must stay intact while raw body
  framing is relayed, and `Connection: Upgrade` plus `Upgrade`, which are preserved for upgrade
  handshakes. Timeouts are split into a request-head timeout, an origin-response-header timeout
  (30 s), and a per-read/write body-idle timeout (120 s); there is no total exchange deadline,
  so slow origins and long active downloads or streams stay open. Oversized request heads
  answer `431`, a declared request body above the documented cap answers `413`, malformed
  requests receive `400`, failed targets or origin header failures answer `502`, and timed-out
  connects or origin headers answer `504`. A non-absolute, non-CONNECT method still receives
  `405`. On LAN connections with credentials configured, the listener checks
  `Proxy-Authorization: Basic ...` before opening any outbound socket and answers `407` with
  `Proxy-Authenticate: Basic realm="NetRust LAN"` otherwise. The header is stripped from
  forwarded plain-HTTP requests.
- Preserve hostnames end-to-end so remote DNS resolution happens at the outbound, not locally.
  This is a DNS-leak requirement.
- `OutboundConnector::connect_service` dials one fixed infrastructure endpoint through the raw
  tunnel, bypassing the destination rule list. `OutboundConnector::connect_direct_service`
  dials a fixed endpoint on the physical network (bound to the physical interface when TUN is
  active, except loopback endpoints, which skip physical binding and pinning). The TUN DNS
  upstream uses the direct path for `Direct` rules and the tunnel path for
  proxy rules, so a `Direct` or `Block` rule can never loop the resolver back into the TUN.
- Local-only destinations are refused before any outbound socket is opened, because forwarding
  them would push non-routable traffic to the upstream proxy. The blocked set is IPv4 multicast
  `224.0.0.0/4` (including mDNS `224.0.0.251:5353`), `255.255.255.255/32`, link-local
  `169.254.0.0/16`, and loopback `127.0.0.0/8`; IPv6 multicast `ff00::/8` (including
  `[ff02::fb]:5353`), link-local `fe80::/10`, and `::1/128`; plus the `localhost` name. An
  IPv4-mapped IPv6 literal is judged by its IPv4 value, so `::ffff:127.0.0.1` is blocked too. SOCKS5
  answers `0x02` (not allowed by ruleset), HTTP answers `403`, and UDP associations drop the
  datagram; each rejection is logged at debug level so an mDNS burst cannot flood the Logs page.
- Relay bytes with two 64 KiB `copy_bidirectional_with_sizes` buffers per connection and
  half-close propagation (the HTTP forwarder uses 64 KiB per-direction pump buffers with
  per-operation idle timeouts and byte counting). 64 KiB matches a full TCP window on high-BDP
  broadband, so a multi-hundred-Mbit relay is not split into 16 KiB userspace round trips; the
  256-connection cap bounds worst-case buffering at 32 MiB. Set `TCP_NODELAY` on every accepted client and
  every outbound TCP socket, including happy-eyeballs dial attempts. Apply a bounded TCP
  keep-alive (30 s idle, 10 s interval, 4 probes where supported) to accepted clients and
  outbound proxy sockets; Windows applies the idle/interval pair through `SIO_KEEPALIVE_VALS`
  and falls back to the platform retry count if `TCP_KEEPCNT` is refused, while
  `TCP_NODELAY` remains required. Enforce a 10 s
  client header timeout, a 25 s connect deadline, and a 256-connection cap split into fair
  per-class budgets (loopback clients are capped at 192 and non-loopback LAN clients at 128,
  so neither class can starve the other). When either the total cap or a class cap is reached,
  the listener answers explicitly instead of dropping the client: HTTP receives
  `503 Service Unavailable` and SOCKS5 receives a method-selection error reply. Handshake
  concurrency is a separate semaphore from active relay slots; a connection's wait for a
  handshake permit is bounded by the same connect deadline as the dial itself, so queued
  handshakes cannot outlive the listener's connect wait. Request and
  reply heads are read in buffered chunks with a 16 KiB cap, never one byte per syscall. Only the
  request line must be UTF-8; header values are forwarded as opaque bytes (RFC 9110 obs-text), so
  a Latin-1 header never turns a valid request into `400`. Every accepted client holds an RAII
  guard that increments/decrements an atomic active-connection gauge, including early aborts,
  and the FFI status snapshot exposes the gauge without waiting on relay state.
- UDP ASSOCIATE parses RFC 1928 IPv4, domain, and IPv6 headers (rejecting `FRAG != 0`), keeps at
  most 64 target sessions with bounded 8-datagram queues, drops payloads larger than 16 KiB
  before queueing them, and expires idle sessions after 45 s. Each association owns a dedicated
  `upstream.recv` worker that is never cancelled by the idle timer or client sends, so a
  stream-framed datagram (VLESS/VMess/Trojan/SOCKS5 framing) cannot lose bytes mid-frame. Per-association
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
- The listener must be restartable without changing the configured port when it is available.
  If binding fails with `AddrInUse` or `PermissionDenied` (including Windows WinNAT/Hyper-V
  excluded ranges, os error 10013), try up to 32 nearby high ports and then an OS-assigned
  ephemeral port instead of failing the connection. The actual bound port is passed to the TUN
  bridge, system-proxy setter, Android host, and status/log output; the configured port remains
  the persisted setting. Unrelated bind errors still fail startup. A dual-stack LAN bind that
  cannot create or bind `[::]` falls back to IPv4 `0.0.0.0` on the same candidate port before
  the fallback-port loop treats the candidate as unavailable; loopback binds `127.0.0.1` and
  adds `[::1]` on the same port when available. Android keeps its VpnService listener on the
  loopback free-port probe unless LAN sharing is enabled, in which case it binds the requested
  `lan_port` and falls back by the same rule.
- Non-loopback binding is opt-in and authenticated only when both LAN credential fields are
  non-empty. A partial pair is rejected at the FFI/UI boundary instead of silently disabling
  auth. The listener logs the detected primary `<ip>:<port>` hint but never logs credentials.
- TUN mode passes a `RelayPolicy` that adds three TUN behaviours; LAN sharing adds optional
  authentication in either mode. Proxy mode otherwise keeps the default passthrough policy
  and pays nothing:
  - **DNS interception.** A SOCKS5 CONNECT to the virtual DNS address (`198.18.0.1:53`) is
    answered in-process instead of opening a tunnel. tun2proxy relays every port-53 UDP flow as
    DNS-over-TCP there, and `tun_dns.rs` either suppresses a record type or races the configured
    primary and secondary upstream resolvers over DNS-over-TCP. Proxy actions use the tunnel
    service; `Direct` queries use the physical direct service (bound to the physical interface
    when TUN is active) and are not shared with tunnel upstream pool connections. The primary
    starts immediately; the secondary starts after a 25 ms stagger; the fastest valid response
    wins and the losing stream is discarded. Answers are real records; the fake-IP mapping that
    made a pinned rule dial `198.18.0.0/15` is gone. Forwarded answers are cached in-process in
    `dns_cache.rs` (`NOERROR` with answers, or `NXDOMAIN` for 30 s): the cache is keyed by
    normalized `(qname, qtype, qclass)`, stores at most 2048 entries with expired-first then LRU
    eviction, clamps record TTLs to 30–300 s, and replays the raw packet with the incoming query's
    transaction ID. Entries are revalidated in the background up to 30 s before expiry; an expired
    entry may be served for at most 30 s with answer TTLs rewritten to 1 s while a single-flight
    refresh runs. Refresh tasks are bounded to eight, retry after 2 s, and carry a cache generation
    so a stopped or switched session cannot be repopulated. A stale reply is rewritten on a copy,
    so the one-second TTLs a client is shown can never degrade the packet retained for later fresh
    hits, and a refresh that claimed the single-flight slot but never released it (a relay aborted
    mid-refresh) frees that slot after 8 s so the name is revalidated again instead of serving
    stale answers until the entry expires. The cache is flushed when the route/TUN
    session stops, the profile switches, the routing policy updates, or the engine
    shuts down.
  - **LAN authentication.** `RelayPolicy.auth` carries the optional credential pair; only
    non-loopback peers are challenged, so tun2proxy and the host browser stay zero-config.
  - **Destination sniffing.** When the current shared rule list needs domain matching and the
    SOCKS5 destination is a literal IP, the listener replies SOCKS5 success first (tun2proxy releases the client
    bytes only after that reply), peeks up to 250 ms for a TLS ClientHello SNI or an HTTP `Host`
    header, and re-targets the dial to that name so domain rules match in TUN mode. A peek that
  yields nothing keeps the literal destination. Only this path can report an error after the
  success reply, in which case the socket is closed. Because the policy handle is live, adding
  the first domain rule while connected enables sniffing for new connections immediately.
  - **QUIC blocking.** With `block_quic_udp` enabled (default off), UDP port 443 datagrams are dropped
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
  Trojan `tcp` owns its adapter TLS; Trojan `ws` and `xhttp` use the same chain-backed route.
  WebSocket uses the configured `Host` and once-decoded path, and is layered after TLS when both are
  present. The upgrade `Host` defaults to `host`, then `sni`, then `address`; port 80 and 443
  are never appended, an explicit matching `:80`/`:443` is dropped, a non-standard port is kept,
  and a bare IPv6 literal is bracketed. The path is decoded once; the query string is never
  decoded or stripped, so Xray hints such as `?ed=2048` stay in the request target. WS over
  TLS/REALITY always offers only `http/1.1` ALPN (never `h2`), sends one Host header, and keeps
  early data disabled unless the profile's additive `ws_early_data` field is nonzero (parsed
  from `?ed=<bytes>` and clamped to `0..=4096`, then to the transport's 2048-byte ceiling).
  The upgrade sends `User-Agent: Go-http-client/1.1`, matching
  Xray-core's Go dialer so ISP DPI classifies the request the same way. Early-data hints
  stay in the path while no `Sec-WebSocket-Protocol` early-data payload is sent, because CDN
  edges that reject that header answer `101 Switching Protocols` and then drop the stream.
  Non-101 upgrade errors carry status, `host_header`, a redacted path (only safe `ed` values
  retained), ALPN, response `Server`, and `cf-ray` presence; credential/query secrets are
  never included. HTTP 502 maps to an actionable WS Host/Path/server hint.
  Connected WebSockets send an RFC 6455 Ping every 20 s while the transport is polled; any
  inbound frame (including the peer's Pong) resets the timer. The read path polls for an
  inbound frame before consulting the deadline, so a Pong or active Binary frame already
  buffered during a CPU spike or scheduler stall wins over an expired timer. A Ping with no
  inbound frame for 20 s fails the stream with `TimedOut`/`pong timeout` so the relay and
  watchdog can recover a half-open LTE socket. Write-only relays arm the Ping and enforce the
  deadline only while the socket cannot make write progress. Server Pings are answered with
  Pong and flushed on the read path too.
  gRPC uses `path` as the service name and h2 uses `path` plus `host` as the authority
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
  supports `tcp` through its meow adapter and `ws`/`xhttp` through the shared chain-backed
  route, which writes the standard SHA-224/CRLF/SOCKS5 Trojan header after TLS/REALITY and
  the HTTP transport layer are open. Trojan WS may be plaintext or TLS; TCP remains TLS-only.
  Shadowsocks only supports `tcp`. A profile that pairs a protocol with another transport is
  rejected with a clear error, and the profile editor reports the same restriction before saving. Shadowsocks does not
  use TLS, so a Shadowsocks profile with `security` other than `none` is rejected rather than
  silently downgraded. An unknown Shadowsocks method fails at connector build time with the
  adapter's own cipher error.
- TLS handshakes reuse BoringSSL client sessions per SNI through the process-wide shared
  `SSL_CTX`: up to 64 tickets are held in a FIFO, TLS 1.3 tickets are single-use, and a ticket
  rejected by the peer invalidates the remaining tickets for that SNI. REALITY has no compatible
  session-ticket path and continues with its own handshake. No second per-SNI store is permitted
  because a ticket must be offered to the same `SSL_CTX` that minted it.
- Every TCP dial resolves the name once, removes duplicate addresses, orders IPv4 before IPv6,
  and races the candidates happy-eyeballs style: the first attempt starts immediately, each
  next one 250 ms later, and raced attempts have a 4 s budget. The only candidate, or the
  final fallback in a multi-address race, gets a 12 s budget so a single-IP server on a
  throttled ISP link is not cut off prematurely. The first success wins and the remaining
  attempts are aborted, so a blocked or throttled CDN edge (for example `172.67.69.52`)
  fails over to a healthy A record (`104.21.x.x`) instead of holding the dial for the caller's
  20-25 s timeout. TUN sessions still filter IPv6 and bind/pin IPv4 (on Linux also with
  `SO_BINDTODEVICE`), except loopback destinations, and every connected
  socket sets `TCP_NODELAY`. Proxy endpoint lookups use a bounded 2,048-entry in-memory cache
  with a 30-second TTL for successful address sets, capped at 16 addresses per hostname. Cache
  locks cover only map operations and never span DNS or socket awaits. Android's explicit
  fallback resolver races A and AAAA queries against both configured public resolver addresses
  and uses the first non-empty answer set; failed or empty answers do not block other candidates.
  The resolver cache is cleared when a route starts, stops, switches profiles, or the engine
  shuts down.
- Ordered routing rules are evaluated in the outbound forwarder for every new destination. The
  advisory startup probe uses the raw connector before ingress routing is applied, so a rule can
  never cut NetRust's own handshake to its server. Rules are
  compiled into an `Arc<CompiledRoutingPolicy>`: suffix, exact, keyword, and CIDR patterns are
  normalized and parsed up front, and every connection reads the shared `RoutingPolicyHandle`.
  The plan is rebuilt when a saved rule, its enabled flag, the default action, or the loaded
  settings change; while connected the UI sends `UpdateRouting` and the live route and TUN DNS
  interceptor switch to the new plan without reconnecting, so no connection clones the rule
  vector or re-parses a CIDR. Domain patterns accept surrounding whitespace, mixed case, a
  trailing dot, and an `http://`/`https://` URL (reduced to its hostname, dropping any URL
  port/path); bare `host:port` values are rejected, and a leading `*.` is
  accepted only for suffix rules and normalized away. The first enabled match wins and unmatched destinations use
  `default_route_action`: `ProxyAuto` keeps the
  existing dual-stack path, `Block` rejects before any socket opens and logs one `WARN` line on
  the `ROUTING` target, `Direct` dials without the tunnel (bound to the physical interface
  address and, on Linux, pinned with `SO_BINDTODEVICE` in TUN mode so the adapter cannot
  capture it), `ProxyIpv4Only` resolves only `A`
  answers, and `ProxyIpv6Only` only `AAAA` answers, then hands the tunnel the pinned literal. A
  literal of the other family is refused immediately, so a browser fails over instead of waiting
  for an upstream timeout. Family-pinned rules resolve the name locally, which is the deliberate
  trade-off for never letting the upstream pick the wrong family. In TUN mode `Direct` is
  IPv4-only and `tun_dns` suppresses `AAAA` for Direct queries so clients do not send IPv6
  traffic into the TUN blackhole. UDP follows the same decisions and `Direct` opens a plain UDP
  socket instead of a tunnel association. The routing layer is always installed around the
  connector so a live policy update can enable rules without rebuilding the route; an empty
  `ProxyAuto` plan still skips destination sniffing and takes the proxy fast path.
- Run on one named `netrust-engine` thread with a two-worker Tokio runtime capped at 16 blocking
  threads and 1 MiB worker stacks. Commands arrive on a bounded channel; events leave on a
  bounded channel drained by the UI. The DNS cache drops its entries and shrinks the map when a
  session stops, so a long-lived process does not keep peak-session buckets. Lifecycle events take
  priority over droppable logs and traffic samples when the queue is under pressure.
- Start order: validate profile -> build connector -> bind `127.0.0.1:<local_socks_port>` or
  `0.0.0.0:<lan_port>` when LAN sharing is enabled
  (default `10808`, with `SO_REUSEADDR` set before `bind`) -> finish required TUN setup when
  TUN mode is selected -> spawn the ingress listener -> publish `Connected`. Proxy mode skips
  TUN creation and route setup entirely. `Connected` means the local listener is bound and
  accepting, not that an upstream server has passed a health check. The core targets local
  readiness below 200 ms on an available port; TUN setup is outside that budget. After publishing
  `Connected`, a tracked background task performs a bounded handshake probe to the profile's own
  `address:port` endpoint and logs its result. It contacts no unrelated third-party host, never
  delays local readiness, and is aborted when the route stops or changes.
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

While a secondary listener is running, its server IPv4 is registered with the engine. A new TUN
session adds that address to the `/32` bypass list alongside the primary server. If TUN is already
active when the secondary starts (or hot switches), the secondary path resolves the server,
detects the physical default route, adds its own `/32` via the physical gateway, binds the
physical source, and removes the route when stopped. This is independent of the primary server
and prevents the secondary transport from entering `netrust0` or chaining through the primary
tunnel. On Android the engine's socket protector is used instead of desktop routes.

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

The password is written to the child's stdin followed by a newline. When sudo requires
authentication it consumes that line; the parent then writes a marked bridge-config line
(`NETRUST_BRIDGE_CONFIG_V1 <json>`) followed by a newline, and stdin remains open as the lifecycle
pipe. When sudo's timestamp cache is valid, sudo does not prompt and leaves the password line for
the child, so the worker skips at most one leading unmarked line before requiring the marked
config line. Neither line is logged or echoed. The worker prints exactly `TUN_READY` on stdout
once the Direct L3 Bridge, routes, and the DNS interception address are active. Stdout is reserved
for that protocol line; diagnostics go to stderr with a `[TUN]` prefix. The worker waits for `STOP`
or EOF on stdin, then restores routes and DNS and exits. If the worker exits before readiness, the
parent reports the failure; English sudo rejections (`Sorry, try again`, `incorrect password`) are
classified as authentication failures. A password is never passed in argv or written to a log.

- Startup is readiness-driven, not sleep-driven. The TUN device is already up when
  `tun::create_as_async` returns, and a thin `ReadyDevice` wrapper signals a `oneshot` on
  tun2proxy's first device poll. The engine waits for that edge (bounded at 3 s for a wedged
  stack) instead of a fixed 200 ms sleep, so DNS and Connected publish as soon as the
  userspace stack is actually reading packets. Independent route and DNS subprocesses run
  concurrently within their required ordering (server/LAN bypasses before split defaults, DNS
  restore before device teardown), and Wintun interface discovery starts at 5 ms and backs off
  to 50 ms instead of polling at a fixed 100 ms. Every direct and sudo TUN session carries a
  monotonic `AtomicU64` epoch; a stop or `Drop` from an old session can only clear the global
  active flag when it still owns the newest epoch. Disconnect cancels tun2proxy, aborts its
  task, restores DNS, then deletes the owned routes as one concurrent batch under a 1.5 s
  ceiling. These changes add no fixed startup delay and no new dependency.
- Linux uses `tun0` on `/dev/net/tun`; Windows uses a Wintun adapter named `netrust0` and requires
  `wintun.dll` next to the executable. The default tunnel layout is `198.19.255.1/32` with the
  on-link subnet `198.19.255.0/24` and virtual peer `198.19.255.2`; both platforms run the TUN
  interface at MTU 1380 by default (configurable through the `tun_mtu` preset `1280..=1500`) so
  the outer TLS/WebSocket framing fits PPPoE, mobile-hotspot, and Wi-Fi links. tun2proxy
  advertises an MSS clamp of `MTU - 40` for IPv4-only TUN and `MTU - 60` when
  IPv6 is enabled, preventing the inner TCP stack from creating segments that fragment after
  encapsulation. The `/32` tunnel address keeps the connected route narrow so the LAN bypasses
  still win.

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
  Install a `/32 via <gateway> dev <interface>` host route for the pinned server before the
  split defaults, unless an exact route already exists. Then, only while `bypass_lan` is enabled, install LAN bypass routes for `10.0.0.0/8`,
  `172.16.0.0/12`, and `192.168.0.0/16` via that gateway so local services remain reachable,
  then `0.0.0.0/1` and `128.0.0.0/1` through the TUN device. With `bypass_lan` disabled the
  tunnel is a full tunnel for private ranges too, and the skipped bypasses are logged. The `/32` TUN address avoids a wider connected route shadowing the LAN
  bypasses. Never replace or delete `0.0.0.0/0`; automatic recovery must stay intact while TUN
  runs. When the sudo worker's lifecycle pipe closes, give it up to 2,000 ms to delete its
  routes before killing its process group.
- On Windows, resolve the exact Wintun interface index after the adapter is created by matching
  the `netrust0` adapter name, falling back to the assigned tunnel address. Set that
  subinterface to MTU 1380, add the on-link subnet route, and point both IPv4 split defaults at
  the selected virtual peer gateway with metric 1 using `netsh interface ipv4 add route ...
  store=active`. Also add `224.0.0.0/4` through the physical gateway so mDNS/LLMNR
  never enters Wintun. On teardown, restore the Wintun DNS to DHCP first, then delete the
  IPv4/IPv6 split routes, the on-link subnet, the IPv6 address, and the multicast bypass as one
  concurrent batch while the adapter is still open; only then drop the device handle. A closed adapter makes
  `netsh` fail with `ERROR_INVALID_NAME` (`The filename, directory name, or volume label
  syntax is incorrect`), so already-gone interfaces and that error are treated as benign
  debug lines instead of warnings. Bind the server `/32` and LAN bypasses to the physical
  default gateway's `IF <default_if_index>`. The resolved indices and every installed route
  are emitted to the Logs tab.
- In TUN mode, bind outbound TCP and UDP sockets to the detected physical local IPv4 address
  before connecting, including the VLESS/VMess direct dialer and the SOCKS5/HTTP proxy sockets.
  Loopback destinations (`127.0.0.0/8`, `::1`, and IPv4-mapped loopback) skip both the physical
  source bind and interface pinning, so loopback DNS resolvers and upstream proxies are never
  forced onto the physical NIC. On Linux also set `SO_BINDTODEVICE` to the detected physical
  default-route interface for non-loopback sockets (including `Direct` TCP/UDP and `Direct` DNS).
  If the kernel denies the
  `SO_BINDTODEVICE` probe, log a warning and fall back to source-address binding; a per-socket
  denial is logged once and does not fail the connection.
  On Windows, store the local IPv4 together with the interface index returned by
  `GetBestInterface(server_ip)`, then bind that exact source address before setting
  `IP_UNICAST_IF` (IPv4) or `IPV6_UNICAST_IF` (IPv6) and calling `connect`. The bind is
  mandatory: `IP_UNICAST_IF` chooses the outgoing NIC but leaves Windows source-address
  selection active, and Wintun's metric-1 `198.19.255.1` can otherwise be stamped on packets
  that leave the physical NIC. The `/32` bypass route already keeps the server out of the TUN
  route table; the unicast option plus source bind close the remaining gap that produced
  `timed out after 25s` / `os error 10060` loops when the LAN gateway dropped those packets.
  Every `connect_tcp` / `connect_address` dial and every outbound UDP association recovers
  the stored source address if a caller did not thread it through explicitly. The pin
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
  flow, with a 60 s UDP idle timeout and a 180 s TCP timeout (bounded in the bridge options
  instead of the crate defaults), so a silently broken flow is reaped instead of pinning a
  dead bridge for ten minutes. The local relay counts only payload bytes in both directions.
  While a route is active, the engine runs a skipped-missed-tick maintenance sweep every 60 s:
  it retains only live tun2proxy/ipstack flow senders, shrinks oversized flow tables, removes
  expired route-scoped DNS answers, and releases excess DNS map capacity. The vendored ipstack
  reuses one pre-allocated upstream write buffer per device instead of allocating a fresh
  packet buffer for every packet, reducing fragmentation on `armeabi-v7a` and `arm64-v8a`.
- tun2proxy always dials `socks5://127.0.0.1:<socks_port>`, even when the mixed listener is
  bound to `0.0.0.0:<lan_port>` with `lanUsername`/`lanPassword` enabled. Loopback clients
  are exempt from LAN authentication, so the bridge never needs the LAN credentials and can
  never be blocked by them.
- Intercept DNS instead of faking it. tun2proxy runs with `ArgDns::OverTcp`, so every UDP
  port-53 packet that reaches the TUN becomes one DNS-over-TCP stream to `198.18.0.1:53` - the
  virtual address that stays outside the `/32` TUN address and outside the on-link subnet, so the
  query enters the device instead of being delivered locally. The local listener recognizes that
  destination (`tun_dns.rs`) and answers in-process: `AAAA` for a `ProxyIpv4Only` rule or a
  `Direct` action (Direct is IPv4-only in TUN mode) and `A` for a `ProxyIpv6Only` rule are
  answered with an empty `NOERROR` (0 answers) so the browser uses only the permitted family;
  every other query is forwarded over DNS-over-TCP to `primary_dns` (default `1.1.1.1`,
  validated as an IPv4 or IPv6 address) through the tunnel for proxy actions and over the
  physical direct service for `Direct` actions (loopback resolvers skip physical binding and
  pinning), retrying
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
  `142.250.x.y:443`. When the current shared policy needs domain sniffing the listener peeks the first client bytes
  (250 ms budget) for a TLS ClientHello SNI (TLS record `0x16`, server_name extension) or an HTTP
  `Host` header, and dials the sniffed name so the rule list, including `ProxyIpv4Only` family
  pinning, applies. A connection that yields no name keeps its literal destination.
- Block QUIC when it cannot work. `block_quic_udp` (default off) makes the listener drop UDP-443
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
- **Optional throughput sampling.** Free Nodes and the Bulk Tester can opt into one 256 KiB
  download from `http://speed.cloudflare.com/__down?bytes=262144` after a successful latency
  probe. The body is read for at most 4 s, at least 32 KiB must arrive, and the result is
  reported in KiB/s (`MB/s` above 1024). A blocked endpoint, non-200/206 response, short body,
  timeout, or cancellation leaves the latency result intact and reports no speed.
- **Probe instances are short-lived.** The probe connector's `shutdown()` closes its upstream
  session immediately after the single measurement, within a one-second cap.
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

### 7.8 Resource state machines

Each managed resource uses the same states: `Stopped`, `Starting`, `Running`, `Stopping`, and
`Failed(reason)`. Transitions are serialized by the engine supervisor.

Start order for a profile: validate profile -> build connector -> bind the loopback listener ->
perform required TUN setup when selected -> spawn proxy ingress -> publish `Connected` -> run the
tracked advisory handshake probe in the background. Proxy mode does not create a TUN interface
or change device routes. Stop order is the reverse, including cancelling the probe. If a required
step fails, already-started resources are torn down and one sanitized `Failed` event reports the
first actionable error.

### 7.9 `bulk_tester.rs` - bulk link analysis and GeoIP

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

### 7.10 `updater.rs` - release manifest and verified downloads

The updater is a blocking module, not a Tokio engine task. The desktop runs it
on a named worker thread and Android calls it from `Dispatchers.IO`; no HTTP
work ever runs on the egui thread or a Compose recomposition. The HTTP client
speaks HTTP/1.1 over `rustls` with the ring provider, sends
`Accept-Encoding: identity`, follows at most six HTTPS redirects, enforces
header and body limits, and handles both `Content-Length` and chunked
responses. It never adds a proxy, cookie, profile credential, or token to the
request.

`latest.json` (stable) and the newest non-draft pre-release `nightly.json`
(nightly, plus `latest.json` for stable-upgrade arbitration) are the only
accepted sources of artifact URLs and hashes; a caller cannot substitute a URL
from the UI. Every URL must be HTTPS on the trusted GitHub host allow-list.
SHA-256 comparison happens only after the full stream has been written to a
sibling `.part` file, and the final path is created only on success; failures
delete temporary files. The Windows and Linux ZIP extractors validate central
directory entry names (rejecting zip-slip, absolute paths, drive prefixes, and
symlinks) and reject archives without `netrust.exe` or `netrust`; Android never
extracts the APK, it re-checks the file SHA-256 and hands the verified file to
the package installer.

### 7.11 `free_nodes.rs` - multi-country directory and local benchmark

- **Desktop curated catalog.** `fetch_free_node_catalog_selected(country_code, selected_sources)` reads
  every enabled raw feed from `free_node_sources.json`, or only the named sources when the
  selection is non-empty. The network phase runs on a current-thread Tokio runtime inside
  `tokio::time::timeout(9_500 ms, ...)` over one shared `reqwest::Client`
  (`pool_max_idle_per_host(64)`, `tcp_nodelay`, 1.2-second connect and 2.2-second request
  timeouts) with `buffer_unordered(48)`, a 192 KiB body cap cut at the last complete newline,
  and at most 120 parsed valid nodes per source. Custom feeds and verified/REALITY high-signal
  feeds sort first. `ETag` values persist per URL and are sent as `If-None-Match`; a `304`
  reuses that feed's cached nodes, and a `200` whose body parses to zero rows (a maintenance
  page, a truncated transfer, or a feed that emitted only comments) also falls back to that
  URL's cached rows, so one bad response cannot silently drop every node a feed contributed
  until the next full refresh. The default catalog is the checked-in `free_nodes_feeds.txt`
  asset: 563 deduplicated verified mixed, Reality-focused, TLS/WS, and protocol-specific GitHub
  feeds loaded with `include_str!`. Each job tags parsed rows with the persisted display name and
  a source id, and deduplication unions every contributing id, so the desktop multi-select
  filters locally and counts do not drop to zero for duplicates. Retention keeps 2,500 rows:
  up to 300 highest-scoring V2Nodes rows and 300 custom-source rows are reserved first, then one
  best row per represented country, then the remaining score/consensus order. A `Stop` click
  sets the `Arc<AtomicBool>` abort flag, cancels the remaining futures, and returns the partial
  catalog. The streaming variant sends
  `FreeNodeFetchProgress { completed, total, unique_nodes }` after every feed. The built-in
  V2Nodes source starts in Wave 1 beside the curated feeds on its own bounded worker and joins
  the merged result inside the same 9.5-second network budget, so Refresh fetches it without
  letting a slow key lookup or priority queue block it. Its requests use the desktop browser
  `User-Agent` and a dedicated 4.5-second timeout. Server-list pages `1..=12` and up to 300
  detail pages are fetched concurrently under the same abort flag and 512 KiB per-page cap,
  deduplicated, and retained with the existing 300-row V2Nodes quota. Failures return a
  `V2Nodes fetch returned 0 nodes: <reason>` warning that the desktop writes to Logs.
- **Compact node representation.** Retained rows are `CompactFreeNode` summaries (`FreeNode` is
  a compatibility alias), never full `Profile` objects: boxed `raw_uri`, `name`, and `address`
  slices with no spare capacity, a `u16` port, one-byte `Protocol`/`Security`/`Transport` enum
  tags, a fixed `[u8; 2]` ISO country code (`UN`/`--` when unknown), `has_host`/`has_sni`
  booleans derived from the parsed profile, a `u8` liveness score, and `Box<[u16]>` source
  indices into the shared intern table, plus the 16-hex id and optional latency. The full profile is materialized lazily by `to_profile()` (parse the retained URI,
  then keep the compact remark) only on Connect/Import-to-Profiles, in the inspector, or inside
  one Stage-2 probe worker, and is dropped immediately after that single use. **Copy URI**
  copies `raw_uri` directly without serializing a profile. Feed parsing compacts each row right
  after `parse_uri`; deduplication scores one materialized profile at a time and drops it.
  The type's `Debug` output redacts `raw_uri` so a credential can never reach logs via `{:?}`.
- **Disk snapshot.** `load_free_node_catalog_cache()` reads `free_nodes_cache.json` from the
  platform config directory without any network wait; the desktop paints it on open. The schema
  4 document contains a schema version, Unix fetch timestamp, deduplicated compact nodes (each
  with `raw_uri`, name, address, port, protocol/security/transport tags, two-letter `country`,
  `has_host`/`has_sni`, liveness score, and source names for its indices), post-dedup
  per-source counts, the selected-source set, and a per-URL ETag map. Deserialization is
  backward compatible: schema 2 rows carrying a full `profile` object (plus duplicated
  country/source strings) convert to compact nodes on load — the URI is re-exported from the
  legacy profile, the country code is truncated to two bytes, and the primary source name is
  interned into the index set — while schema 3 compact rows recompute a missing
  `has_host`/`has_sni` from `raw_uri` (defaulting both to true when the URI cannot be parsed)
  so an old cache can never produce a false absence match; the next save writes schema 4. The catalog fetch path writes it atomically
  after a successful fetch (best effort; a cache write failure never fails the fetch), and
  `clear_free_node_catalog_cache()` removes it when sources are saved. Cache files over 16 MiB,
  malformed JSON, and newer schemas fail open to a network fetch. Loading a snapshot also
  repopulates the bounded process node cache for pings and country discovery.
- **Fast dedup and parsing.** `parse_payload_limited` stops after the per-source node limit and
  interns the feed name once per payload. Node ids remain the first 16 hex characters of the
  length-prefixed SHA-256 over the full technical profile, computed once at parse time;
  `deduplicate` and fetch progress reuse those id bytes as an `[u8; 8]` key instead of
  resurrecting a profile or recomputing the digest per candidate. Only the display name and group
  are excluded; any technical difference keeps both rows.
- **Source naming.** `free_node_source_label(url)` derives labels from GitHub owner/repo paths
  plus the final path segment, for example `noahclanman/free-xray-gcp · tcp_reality.txt`.
  The segment disambiguates multiple feeds from one repository. Non-GitHub URLs use
  `host · last-segment`, labels are capped at 80 characters, and persisted duplicate names get
  a numeric suffix so the multi-select never merges two feeds.
- **Legacy V2Nodes selector.** `fetch_free_nodes(country, source_filter)` keeps the Android
  API: empty, `v2nodes`, and `all` all select the only built-in source, V2Nodes. The V2Nodes
  homepage and subscription requests use a desktop browser `User-Agent` and a dedicated
  4.5-second timeout; the first dynamic
  `https://www.v2nodes.com/subscriptions/country/...?key=...` key is extracted and cached for
  ten minutes. The global feed uses `/subscriptions/country/all/?key={key}`; a selected country
  uses `/subscriptions/country/{iso_lower}/?key={key}`. In parallel, the fetcher reads the
  server-list pages `1..=12` (12-way concurrency, 512 KiB per page, browser headers), extracts
  every `/servers/{id}/` link, and fetches those detail pages with 48-way concurrency and the
  same 512 KiB cap. Detail pages are parsed with the same inline-URI extractor, all pages are
  deduplicated, and the bounded result is capped to 300 V2Nodes rows. The per-country/`ALL`
  source cache reuses exact results until `clear_free_node_cache()` runs from Refresh.
- **Legacy country merge.** A country request through `fetch_free_nodes` keeps the selected
  feed result and adds matching source-filtered rows with that ISO code from earlier fetches.
  The merged list is deduplicated and cached again. The desktop catalog instead fetches the
  global list once and filters it locally.
- **Decoding and validation.** A payload is used verbatim when it contains `://`;
  otherwise standard, unpadded, and URL-safe Base64 are tried before giving up.
  Newline-separated `vless://`, `vmess://`, `trojan://`, and `ss://` rows, Base64
  blocks, and the same URIs wrapped in HTML anchors/textareas (HTML entities
  decoded) go through `parser::parse_uri`; malformed rows and every other
  protocol are skipped. Entity decoding is one non-recursive left-to-right pass
  over the named references the feeds actually emit (`&amp;`, `&lt;`, `&gt;`,
  `&quot;`, `&apos;`, `&nbsp;`) and their decimal/hex numeric forms, so a literal
  `&amp;lt;` stays `&lt;` instead of collapsing to `<`; an unknown reference, a
  control code point, or a plain `&name=value` query separator is emitted
  unchanged. ShadowSocks includes the Outline `ss://base64@host:port` form.
  VLESS accepts any non-empty user id up to 30 bytes as well as standard
  32/36-character UUID forms, so non-UUID ids are not rejected by strict UUID
  validation.
- **Live country discovery.** The homepage HTML is scanned for `/country/{slug}/` and
  `/countries/{slug}/` links. A two-letter slug becomes an ISO code, the visible pill label
  supplies a name for codes outside the static table, and duplicates keep the first occurrence.
  The cached list lives with the ten-minute subscription key and is exposed through
  `free_node_countries()`; the hosts add the `All Countries` bucket themselves.
- **Country inference and remarks.** Global and fallback rows are tagged from a
  flag emoji (regional-indicator pair), an English country name, or an ISO token
  in the profile remark, with `UN`/`Global` as the fallback. Country inference
  runs on the raw remark, then leading regional-indicator flags, separators, and
  whitespace are stripped for display; an all-flag remark falls back unchanged.
- **Source compatibility.** `default_free_node_sources()` returns the built-in V2Nodes entry
  followed by the 563 curated HTTPS feeds, all enabled, after canonical-URL deduplication
  (fragments and trailing slashes ignored). Older schema-1 and schema-2 files are migrated on
  load: the former 404 feeds and retired defaults (old Barry and Mahdibland) are dropped, the
  current defaults are added, every user-added source is preserved, and a stale retired URL
  is discarded. Saving writes schema 5. Schema-3 files from the 25-feed release and schema-4
  files from before V2Nodes was restored are expanded to the full catalog: matching feeds
  keep their enabled/disabled flag, new feeds including V2Nodes start enabled, and custom
  entries are appended; schema 5 preserves deliberate removals on later loads.
  `get_free_node_sources`/`save_free_node_sources` keep the standard atomic user-only writer.
  The desktop Sources modal accepts one or more newline-separated HTTPS URLs, auto-labels them
  from GitHub paths unless a custom name is supplied for a single URL, and supports add,
  remove, enable/disable, reset, and save as before. The source picker adds a search box over
  names and URLs, is virtualized with `ScrollArea::show_rows`, sorts custom sources first, then active
  sources by node count, and greys zero-count rows without clipping the right edge.
- **Deduplication and ids.** Rows deduplicate by a length-prefixed SHA-256 over every technical
  profile field: protocol, normalized address, port, credential, security, transport, host,
  percent-decoded path, SNI, fingerprint, ALPN list, flow, REALITY public key/short id/spiderX,
  custom payload, gRPC mode/authority, XHTTP mode/extra, SSH credentials/key, insecure and mux
  settings. The display name and group are excluded. A duplicate keeps the cleaner non-empty
  name and unions every contributing source id; any differing technical field keeps both rows.
  Source names live once in a process-wide intern table, while each retained row stores only
  boxed `u16` source indices; cache JSON (schema 4) still writes the names next to those indices
  so the snapshot stays portable between processes whose intern tables differ, and schema 2
  legacy rows (full profile objects plus name strings) upgrade to compact rows on load. The node id is
  the first 16 hex characters of that digest, so ids and logs never contain a credential.
  Fetched rows are capped to 2,500 with 300-row guaranteed V2Nodes/custom quotas and kept in a
  bounded process cache used by the pinger.
- **Inspector.** `FreeNodeDetails::from_profile` derives every displayable field
  from a parsed profile, including the method/encryption split, transport mode
  and service name, and `parser::export_uri` for the share URI. `free_node_id`
  exposes the 16-hex identity for prepopulating saved state. The FFI mirrors
  both as `FreeNodeDetailsInfo`, `free_node_details(profile_json)`, and
  `free_node_id(profile_json)`.
- **Liveness score and ranking.** `deduplicate()` tracks the independent feed
  names that supplied each protocol/address/port/credential digest and assigns a
  0..=100 `liveness_score`: multi-feed consensus, verified fast-feed names
  (`verified/configs.txt`, `reachable-fast.txt`, `alive-stable`,
  `HighSpeed.txt`, `fast/configs.txt`, `all_valid_proxies.txt`), custom-source
  participation, non-bogon endpoints, CDN ports (443, 8443, 2053, 2083, 2087,
  2096), valid SNI, and complete VLESS Reality, VLESS TLS+WS, or Trojan TLS
  configurations all contribute. `Recommended (Likely Working)` is the default
  desktop sort: confirmed Alive nodes come first by lowest latency, unknown
  nodes follow by score, and confirmed Dead nodes sink to the bottom. **Hide
  Dead** removes failed nodes from the list and from country counts. After a
  fresh catalog fetch the UI automatically probes the top 48 scores in the
  background.
- **Fail-fast benchmark.** `ping_free_nodes` resolves cached ids and uses a
  two-stage liveness probe through each node's actual proxy transport. Stage
  one opens the endpoint TCP socket with `TCP_NODELAY` and a 1.5-second connect
  budget; stage two performs the proxy handshake plus a single HTTP/1.1
  `GET /generate_204` to `www.gstatic.com:80` within the remaining 2.5-second
  total, with no warm-up request. A node that accepts raw TCP but resets or
  refuses the proxied stream is reported as Dead (`latency_ms = None`). The
  desktop passes an `AtomicBool` cancel flag and consumes streamed results;
  `ping_free_nodes_streaming` runs up to 48 tokio tasks behind
  `Semaphore::new(48)`, sends each result immediately, and stops in-flight
  futures on the UI **Stop** button. Workers carry only the compact raw URI across the cache
  boundary; each task parses one temporary profile for its Stage-2 probe (the optional 256 KiB
  speed sample included) and drops it as soon as that node's probe completes. Unknown ids return `None`. Shadowsocks
  resets/refusals carry a concise cipher/password-or-expired-node diagnostic.
  An opt-in 256 KiB sample from `speed.cloudflare.com` runs after a successful
  latency check and never clears the latency; normal Ping and auto-probes pass
  `false`. Fetches and pings remain blocking for host workers; the desktop page
  and the Android host call them from dedicated threads/coroutines.
- **HTTP helper.** The internal `http` module reuses the Rustls/ring backend and
  system + webpki root store already linked for updates, follows at most six
  HTTPS redirects, decodes chunked bodies, enforces header/body limits, and
  rejects non-HTTPS URLs. It adds no HTTP crate to the graph.

### 7.12 `secondary_proxy.rs` - independent parallel-exit listener

- **Lifecycle.** `start_secondary_proxy(profile_id_or_json, port)` accepts a persisted profile
  id or full profile JSON (Android uses its own store), stops any previous listener, resolves
  the server to IPv4 when possible, builds an independent connector through the same protocol
  builders, and binds `127.0.0.1:<port>` (default `10809`, range `1024..=65535`). The listener
  owns its own Tokio current-thread runtime, shutdown watch, traffic counters, and connector, so
  it runs in Proxy mode, TUN mode, or while disconnected. `stop_secondary_proxy()` is idempotent.
  `get_secondary_proxy_status()` returns `active`, `port`, `profile_id`, `profile_name`, and
  `error` for both hosts.
- **Remote DNS.** The listener reuses `proxy_server::serve`; SOCKS5 `ATYP=0x03` domain targets and
  HTTP CONNECT hostnames are passed unchanged to the secondary connector. The exit server's
  protocol resolves the name, so the local host never emits that DNS query.
- **Parallel exit / anti-loop.** The selected profile is pinned to the resolved IPv4 with its SNI
  and Host preserved. Upstream sockets bind the physical IPv4 and, on Windows with TUN, inherit
  `IP_UNICAST_IF` through the engine pin. If TUN is active at start, a `/32` host route through the
  physical default gateway is installed and removed on stop/switch; if TUN starts later, the
  registered secondary address is included in the TUN bypass list. The connector is never routed
  through the primary listener.
- **Launcher.** Desktop **Launch App** auto-starts the listener when needed and spawns the chosen
  executable with `ALL_PROXY`, `HTTP_PROXY`, `HTTPS_PROXY`, and `NO_PROXY`. Chromium/Electron
  names additionally receive `--proxy-server="socks5://127.0.0.1:<port>"` and
  `--host-resolver-rules="MAP * ~NOTFOUND , EXCLUDE 127.0.0.1"`. The path is persisted in
  `settings.json`; no profile credential enters the child process arguments.

### 7.13 Lifecycle, task, and memory budget (0.40.2 audit)

- **Engine ownership.** Every engine route is an `ActiveRoute` holding the proxy
  `JoinHandle`, shutdown watch, TUN session, and DNS cache. `ActiveRoute::stop`
  publishes shutdown, drains the proxy under `PROXY_STOP_GRACE`, then aborts it
  under `PROXY_ABORT_GRACE`, stops the TUN bridge concurrently, clears the source
  pin, and clears DNS entries. `EngineHandle::shutdown` closes the command
  sender, signals the stop watch, and joins the engine thread; `Drop` repeats the
  idempotent path.
- **Proxy and probe bounds.** `proxy_server::serve` caps concurrent clients at
  256, aborts the whole `JoinSet` on shutdown, and then calls
  `connector.shutdown()`. Probe batches own a cancel watch and an abort handle;
  a replacement profile or disconnect stops them before starting another.
- **Upstream liveness and reconnect.** `TrafficCounters` records monotonic TX/RX activity
  timestamps and upstream transport failures. The supervisor's watchdog samples them every
  5 seconds. A route with no new TX is idle and is never touched. A TX-with-no-RX candidate
  is armed only after 15 seconds; a new upstream failure is also only a candidate. Neither
  candidate restarts immediately: the supervisor must run a bounded active health probe
  through the raw upstream connector and require three consecutive probe failures spaced at
  least 8 seconds apart (`WatchdogStallConfirmed` / `UpstreamError`) before rebuilding, so a
  probe that times out while the worker or link is briefly congested does not tear down every
  relay. A probe success or RX progress
  clears the candidate. A route-health tick gap larger than 12 seconds is a process/Doze wake
  gap: activity baselines are reset, a 30-second wake-grace window is armed, and no restart is
  allowed on the gap alone. Reconnects use 1, 2, 4, 8, then 15 second backoff, keep a fixed
  listener port and Android TUN descriptor, and publish `Reconnecting { reason, detail }` until
  a prepared route is ready. Physical-network notifications carry a network handle and only a
  new handle triggers this rebuild. The initial startup failure remains a visible `Failed`
  event.
- **Transport and resource bounds.** TCP dials set `TCP_NODELAY`, 30 s keepalive idle,
  10 s keepalive interval, 4 probes, and (Linux/Android, best-effort) a 30 s
  `TCP_USER_TIMEOUT`. Dial attempts allow 4 s per address and 12 s for the final attempt inside
  a 20 s connect deadline so congested LTE handshakes are not aborted prematurely. The TUN MTU
  remains 1380 with MSS clamping. SOCKS5 UDP associations are capped at 64 targets; when full,
  the oldest-idle association is evicted (never a freshly active one) and
  `dropped_flows_full` increments. UDP session teardown checks a generation id so an evicted
  task can never remove its replacement. The native `stability_snapshot` exposes only
  non-secret counters: `protect_fail`, `bind_fail`, `dns_err`, `ws_ping_timeout`, `stream_timeout`,
  `half_open_reset`, `active_flows`, `dropped_flows_full`, `reconnect_count`, `backoff_ms`,
  `mtu`, `enetunreach_count`, `dial_family`, and `dial_stage`; Android appends a `PeriodicHealth` line to `lifecycle_diag.log` every 30 s and
  the desktop writer every 60 s while connected, and both include the counters in **Copy diag**.
  The snapshot also includes `direct_v6_unreach` (direct IPv6 `ENETUNREACH` count, exposed in
  Android `PeriodicHealth` and desktop `PeriodicHealth`/`Copy diag`); direct dials (both IPv4 and
  IPv6) never overwrite `last_err_class` (or proxy `ENETUNREACH_COUNT`), which stays reserved
  for unexpected proxy, DNS timeout, and TUN write errors. Android's physical `hasIpv6` hint
  (`set_physical_ipv6_available`) is true only for a non-link-local, non-ULA (`fc00::/7`),
  non-loopback, non-multicast, non-unspecified IPv6 address, and when `LinkProperties` exposes a
  non-empty route table at least one IPv6 route (`::/0` or covering prefix) must cover it.
- **Lifecycle diagnostics and ownership.** Android's `LifecycleDiag` is a bounded, off-main
  persistent JSON-lines ring (`filesDir/lifecycle_diag.log`, 200 lines / 64 KiB) with a
  persisted monotonic `session_id`, PID, wall time, monotonic elapsed time, and `uptime_ms`. It records
  process starts/exits (API 30+ historical exit reasons), every service-level start/stop/
  replacement with an explicit reason, and FFI lifecycle callbacks. The Activity/Compose UI is
  read-only: `onStart`/`onResume` only refresh lock-free status and the newest 100 log lines,
  and never call start/stop. `NetRustVpnService` is the sole owner of the TUN, WakeLock, and
  native engine; no `:vpn` process is used. The `onStats("error")` callback is reserved for
  terminal engine failures; healthy upstream route recovery stays inside Rust as `Reconnecting`.
  `onTrimMemory` trims only UI log/cache state.
  `onTaskRemoved` is diagnostic-only. The 60-second maintenance sweep only bounds DNS caches
  (1,024 entries each); it never evicts a live route or flow.
- **TUN and FFI bounds.** `tun2proxy` runs under a `CancellationToken`; the
  sudo worker is killed as a process group if it misses the startup or teardown
  deadline. The FFI bridges both the VpnService descriptor and the Shizuku test
  descriptor in RAII owners, caps TUN teardown at 900 ms, rejects overlapping
  starts with `starting`, and publishes `stop_requested` before any lock. `stop_vpn`
  signals the engine stop watch, pump flag, and TUN oneshot, resets the host-visible
  counters/state, and returns before the blocking session join. The removed
  `Session` and hotspot runtime then run their bounded teardown on the detached
  `netrust-stop-vpn` worker. Android races the JNI call on its own thread with
  `withTimeoutOrNull(1500)` and runs `finishStop()` from `finally`.
- **Secondary listener.** `secondary_proxy` owns its current-thread runtime,
  shutdown watch, traffic counters, TUN bypass lease, and join handle. A start
  hot-switches only after the old listener thread and route are released; the
  status poll reaps a finished thread and publishes one error instead of
  resurrecting it. Its listener binds `127.0.0.1` and adds `[::1]` on the same
  port when available. Its event channel is sized above the droppable-event
  headroom and a dedicated drain task records bounded log lines and the latest
  traffic sample, so traffic monitoring commits and proxy errors are retained
  instead of being silently rejected by a dropped receiver.
- **Fixed memory caps.** Logs are a 1,000-entry `VecDeque` on desktop, a 500-entry native
  ring behind Android's UniFFI bridge, and a 200-line rendered ring in the Compose UI; traffic
  history is 60 samples; DNS is capped at
  1,024 entries with a 4 KiB response ceiling; Free Nodes retains at most 2,500 rows per snapshot
  and keeps 128 cached country/source lists per built-in source, 512 UI source
  lists, and 20,000 desktop latency rows; bulk-test error details stop at 200.
  Every hard-refresh path clears the node, source, and homepage caches.
- **Disconnecting escape hatch.** The Android repository arms a 2.5 s watchdog
  whenever Compose or the Quick Settings tile starts a stop. If the service was
  killed, the stop intent was dropped, or the shared state is still
  `disconnecting`, it removes the notification, clears `isRunning`, resets the
  session timers/rates, and refreshes the tile. A duplicate `ACTION_STOP` while
  `stopInProgress` is true calls `finishStop()` instead of returning silently.
- **UI repaint budget.** Idle desktop frames schedule no repaint unless a
  connected tunnel, a running operation, a toast/update deadline, a hidden
  window trim, or a retry timer needs one. Android's meter and notification
  share one 1-second `StateFlow` tick rather than independent timers.
- **0.41.0 stop-path closure.** `stop_vpn` publishes every cancellation signal
  (engine stop watch, TUN stop watch, event-pump flag) from a cloneable signals
  hub before acquiring any session lock; the blocking session/hotspot teardown
  still runs on the detached worker, and the event-pump join inside it is itself
  bounded. A startup cancelled by `stop_requested` hands its `EngineHandle` to a
  detached `netrust-engine-stop` thread instead of joining the engine thread on
  the JNI start thread. The Android `fail()` path arms the same 2.5 s repository
  watchdog (which now fires only from `disconnecting`/`error`, never from a newer
  session's `connecting`/`connected`) and guarantees its reset from `finally`.
  Cloudflare HTTP 520-526 answers seen during WebSocket/TLS setup or the
  end-to-end probe map to named origin-failure diagnostics and always count as
  probe failures. HTTP 502 upgrades from a WS/CDN front retain the safe upgrade
  context in logs and map to `Server/proxy returned 502 Bad Gateway — check WS Host/Path or server status`.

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
- **Updates:** `latest.json`, the Releases API list, `nightly.json`, redirects, and every
  artifact URL must use HTTPS on the trusted GitHub host allow-list; manifests are bounded at
  256 KiB, artifacts at 200 MiB, and digests are validated as 64 hex characters before use.
  A downloaded file is written to `.part`, hashed while streaming, and renamed only after
  SHA-256 matches; failures and cancellations delete temporary files. Background checks are
  throttled to once per 6 hours and stay silent on failure; manual checks and explicit channel
  toggles bypass the throttle and surface errors, and HTTP 403/429 explains the GitHub rate limit
  with a Releases page link. Outbound update requests carry no profile credential. Windows
  extraction runs `powershell.exe Expand-Archive` and Linux extraction runs `unzip` only after
  central-directory validation rejects zip-slip, absolute/drive paths, and symlinks; both reject
  archives without their platform executable. Inno Setup installers run with
  `/SILENT /CLOSEAPPLICATIONS /NORESTART` after confirmation, and writable AppImages are replaced
  atomically in place with mode `0755`. Android re-checks the file SHA-256, deletes stale APKs,
  routes missing unknown-sources permission through settings, and passes only a verified
  `cache/updates` file to the package installer through the non-exported FileProvider.
- **Privacy:** no telemetry, analytics, or remote logging. The app contacts only the configured
  endpoint, its own loopback listener, the update manifest/artifact while checking or
  installing an explicit update, and, when the user opens or refreshes Free Nodes,
  `www.v2nodes.com`. The update
  manifest/artifact request and Free Nodes fetches carry no profile credential or
  subscription key beyond the public V2Nodes
  key, and (after the explicit **Test All** action)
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
  variable). `build.rs` runs windres to embed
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

The binary is `target/debug/netrust` or `target/release/netrust`
(`netrust.exe` on Windows). Release packaging stages `target/release/netrust`
with `SPEC.md` and, on Windows, `release_builds/wintun.dll`. Linux packaging
produces `netrust-<version>-desktop-linux-x86_64.zip` and an AppImage with
`packaging/linux/build_appimage.sh`; Windows produces the matching ZIP and
`netrust-<version>-desktop-windows-x86_64-setup.exe` with
`packaging/windows/build_installer.ps1`. Linux builds run
`packaging/linux/verify_glibc.sh <binary> GLIBC_2.35` before either package is
created. The installer helper requires Inno Setup 6 (`ISCC.exe`), or can install
it with Chocolatey when running on a Windows build host.

### 11.3 CI gates

Run on Linux and Windows:

1. `cargo fmt --all -- --check`
2. `cargo clippy --workspace --all-targets --all-features -- -D warnings`
3. `cargo test --workspace --all-features`
4. `cargo build --release -p netrust-desktop`

Release CI additionally checks dependency advisories and licenses.

`.github/workflows/android-apk.yml` builds the Android debug/release APK on pushes to `main`
and manual dispatch with the NDK and `cargo-ndk`, installs the `arm64-v8a`,
`armeabi-v7a`, and `x86_64` Rust targets, verifies that each ABI directory has both
`libnetrust_ffi.so` and `libc++_shared.so`, and uploads the APK artifact.
`.github/workflows/build-desktop.yml` builds the native desktop release on pushes to `main`
(touching `crates/**`, `packaging/**`, `vendor/**`, the workspace manifests, or
`release_builds/wintun.dll`) and on manual dispatch. `build-linux` runs inside
`ubuntu:22.04` so its build environment pins the GLIBC baseline. It installs
`build-essential`, CMake, Clang/libclang, NASM, OpenSSL headers,
`libdbus-1-dev` (the backend of the Linux `ksni` tray), X11/Wayland/GL headers,
and packaging tools (`file`, binutils, desktop-file-utils, zip/unzip, xz, curl),
then builds the release binary, runs
`packaging/linux/verify_glibc.sh target/release/netrust GLIBC_2.35`, and runs
`cargo test --workspace --all-features --locked` so the lock-free status,
DNS-cache, and bounded ring-buffer tests execute in CI even on Windows
development hosts without a C toolchain. It stages `netrust` plus `SPEC.md` into
the ZIP and builds an AppImage with `packaging/linux/build_appimage.sh`; the
helper downloads linuxdeploy/appimagetool, excludes base system libraries,
extracts the finished AppImage to confirm the payload, and checks the embedded
binary's GLIBC ceiling. `build-windows` builds with the MSVC toolchain, provides
MinGW `windres` so the icon and the `requireAdministrator` manifest are embedded,
and locates MSYS2 at the path reported by `msys2/setup-msys2` (it may be under
`$RUNNER_TEMP` rather than `C:\msys64`) so `windres` and `pkgconf.exe` are found.
It packages both the ZIP and the Inno Setup installer through
`packaging/windows/build_installer.ps1`, so installer compilation is exercised
on every desktop build. Both desktop jobs pin the baseline x86-64 target
(`-C target-cpu=x86-64`, and `-march=x86-64 -mtune=generic` for C/C++
dependencies), so the release runs on pre-AVX2 CPUs such as Intel Ivy Bridge.
No `unsafe` is allowed without a `// SAFETY:` comment and a safe abstraction at the module
boundary. Prefer `#[expect]` over `#[allow]` for any intentional lint suppression.

### 11.4 Release and nightly workflows (`.github/workflows/release.yml`, `.github/workflows/nightly.yml`)

`.github/workflows/release.yml` is both the stable release entry point and the
reusable build/publish pipeline:

- Direct pushes of `v*` tags run stable releases; `v*-nightly*` is excluded and
  routed through `nightly.yml`.
- Direct `workflow_dispatch` accepts optional `version` (default
   `0.45.6`) and `ref` (branch, tag, or commit SHA) inputs.
- `workflow_call` accepts optional `version` and `ref` inputs, a boolean
  `nightly` gate (default `false`), and optional Android signing secrets;
  `nightly.yml` calls it with `nightly: true` and `secrets: inherit`.

`.github/workflows/nightly.yml` triggers on pushes of tags matching
`v*-nightly*` and on manual `workflow_dispatch` with optional `version` and
`ref` inputs. A blank version reads the workspace `Cargo.toml` at the selected
ref; a blank ref uses the selected workflow ref. It has `contents: write`
permission and reuses every build, package, and publish job from `release.yml`
without copying build steps.

The `version` job checks out the requested ref (or the triggering commit) and
resolves the version in this order: on tag-push events, the tag ref with a
leading `v` stripped; otherwise the explicit `version` input; otherwise workspace
`Cargo.toml`. An `X.Y.Z` version resolves to `channel=stable` and
`nightly=false`; a semantic pre-release of the form `X.Y.Z-...nightly...`
resolves to `channel=nightly` and `nightly=true`; every other value fails the
run. When the `nightly` workflow gate is `true`, a resolved stable version is
rejected before any build or publish. It outputs `version`, `channel`,
`nightly`, and the resolved `commit`; every build job and the publish job
checks out that exact commit. All artifact names use the full resolved version,
including any pre-release suffix:

- `netrust-<version>-desktop-linux-x86_64.zip` and
  `netrust-<version>-desktop-linux-x86_64.AppImage` on an `ubuntu:22.04`
  container with the same dependencies as the desktop CI. The job verifies
  `GLIBC_2.35` on the release binary, bundles `netrust` and `SPEC.md` in the
  ZIP, and builds the AppImage through `packaging/linux/build_appimage.sh`,
  which excludes base libraries and rechecks extraction and GLIBC.
- `netrust-<version>-desktop-windows-x86_64.zip` and
  `netrust-<version>-desktop-windows-x86_64-setup.exe` on `windows-latest` with
  the same MSVC, MinGW `windres`, and libclang setup as the desktop CI. Both
  packages contain `netrust.exe`, `wintun.dll`, and `SPEC.md`; the setup
  installer is compiled by `packaging/windows/build_installer.ps1` with Inno
  Setup 6 (installed through Chocolatey when it is absent).
- `netrust-<version>-android-arm64.apk` on Ubuntu with JDK 17, NDK 27.2,
  cargo-ndk, and `./gradlew assembleRelease`. The file name is retained for
  update compatibility, but the APK contains `arm64-v8a`, `armeabi-v7a`
  (32-bit ARM), and `x86_64` native libraries, and the job verifies that each
  ABI has both `libnetrust_ffi.so` and `libc++_shared.so`. The same universal
  APK is also staged as `netrust-<version>-android-armv7.apk` so both ARM
  download names are always present. The release build type uses
  `ANDROID_KEYSTORE_BASE64`, `ANDROID_KEYSTORE_PASSWORD`, `ANDROID_KEY_ALIAS`,
  and `ANDROID_KEY_PASSWORD` when all four GitHub Secrets are configured. If
  any is absent, the workflow leaves the signing environment unset and Gradle
  signs with the repository's tracked fallback keystore, so the ARM64 and
  ARMv7 APK assets still build and publish without failing the pipeline. When
  provided, the secret keystore is decoded into the runner's temporary
  directory with mode `0600`; secrets are never written to tracked files.
  The release signing config sets `enableV1Signing = true` alongside
  `enableV2Signing = true` and `enableV3Signing = true` (`enableV4Signing = false`),
  and CI explicitly re-signs the built release APK in place with `apksigner sign
  --v1-signing-enabled true --v2-signing-enabled true --v3-signing-enabled true
  --v4-signing-enabled false --min-sdk-version 26` using the same keystore/credentials
  before staging. Note that `apksigner verify` (apksig) intentionally skips JAR
  verification and prints `Verified using v1 scheme (JAR signing): false` whenever
  the effective minSdk is >= 24 and v2 verifies — even when `META-INF/*.SF` and
  `*.RSA` JAR signature entries are present (confirmed by a CI probe on build-tools
  35.0.0). Therefore CI verifies v1 cryptographically with
  `apksigner verify --verbose --min-sdk-version 21` (asserting v1 `true`) in
  addition to default `apksigner verify --verbose` (asserting v2/v3 `true`).
  `minSdk` stays `26` (Android 8.0 Oreo) and `targetSdk`/`compileSdk` stay `35`;
  `packaging.jniLibs.useLegacyPackaging` stays `false` because API 26+ supports
  uncompressed aligned native libraries natively and re-enabling it would only
  bloat APKs without helping API < 26 boxes that are already rejected by minSdk.
  `AndroidManifest.xml` declares `android.hardware.touchscreen`,
  `android.hardware.camera`, `android.hardware.camera.autofocus`,
  `android.hardware.camera.flash`, `android.hardware.microphone`,
  `android.hardware.bluetooth` and `android.software.leanback` all with
  `required="false"` (the bare `CAMERA` permission otherwise implies required
  camera/autofocus features), plus a separate `MAIN` + `LEANBACK_LAUNCHER`
  intent-filter on `MainActivity` that does not affect phone `LAUNCHER`
  resolution. CI also runs `aapt dump badging` and `aapt dump xmltree`
  (asserting `sdkVersion:'26'`, `targetSdkVersion:'35'`, and non-required
  touchscreen/camera features). Lowering `minSdk` to API 21–25 for
  older Holo/TV boxes would require a separately built and hardware-tested
  legacy flavor rather than a blind version change.

Pre-release version handling:

- Gradle uses `versionName` `0.50.0-nightly.1` with numeric `versionCode` `4901`
  (above stable `0.45.6`'s `4525` and below final stable `0.50.0`'s planned `5000`; core formula
  `major*10000 + minor*100 + patch` is only a base, so pre-release codes bump
  independently). The publish job reads the actual
  `versionCode` from `android/app/build.gradle.kts` for `nightly.json` and
  `latest.json`, so release APKs and manifests never disagree.
- The Windows installer helper accepts `X.Y.Z` and `X.Y.Z-prerelease`.
  `packaging/windows/netrust.iss` receives the full `AppVersion` for the
  installer filename, `AppVerName`, and uninstall/display metadata, and a
  numeric `NumericVersion` core for `VersionInfoVersion` (`X.Y.Z.0`) and
  `VersionInfoProductVersion` (`X.Y.Z`) so Inno's fixed PE version resources
  stay valid.
- Linux and Windows ZIP names and the AppImage filename use
  `netrust-<full version>-...`; `packaging/linux/build_appimage.sh` has no
  stable-only version restriction.

Channel isolation in the `publish` job:

- **Stable** (`nightly != true`): computes SHA-256 for all six artifacts,
  writes `latest.json` with `version`, `channel: "stable"`, `prerelease: false`,
  `tag: "v<VERSION>"`, `android_version_code`, `mandatory: false`, `changelog`,
  and the six artifact entries (`linux`, `linux_appimage`, `windows`,
  `windows_setup`, `android`, `android_armv7`), uses curated release notes from
  `docs/releases/v<VERSION>.md` when present (falling back to
  `.github/scripts/generate_release_notes.py --version`), prunes stale
  assets on `v<VERSION>`, and publishes a non-prerelease release with
  `make_latest: true` and `target_commitish` set to the resolved commit.
- **Nightly** (`nightly == true`): computes the same six artifact URL/SHA-256
  entries and writes only `nightly.json`, with `version`, `channel: "nightly"`,
  `prerelease: true`, `tag: "v<VERSION>"`, `android_version_code`,
  `mandatory: false`, `changelog`, and the six artifact entries (`linux`,
  `linux_appimage`, `windows`, `windows_setup`, `android`, `android_armv7`).
  No `latest.json` is generated, uploaded, or listed for upload by a nightly
  run. The release is published with `prerelease: true`, `make_latest: false`,
  a channel-specific nightly release note, and the six artifacts plus
  `nightly.json`. Pruning targets only the nightly tag and explicitly refuses
  to delete an asset named `latest.json` from a nightly run. Stable
  `latest.json` is therefore never touched, and GitHub's latest release stays
  on the stable channel.

Stable release notes use the curated `docs/releases/v<VERSION>.md` changelog
document when present (as for `v0.45.6`); otherwise
`.github/scripts/generate_release_notes.py` lists stable `v*` tags, compares the
current version with the next older stable tag, skips release/version/lockfile
noise, and writes the `What's New / ما الجديد` and
`What's Fixed / الإصلاحات` sections plus the Telegram footer. Pruning removes
stale assets left on the target tag by an earlier attempt before the release
action uploads the seven authoritative files. The fallback signing key in
`android/app/build.gradle.kts` is also used by release builds when GitHub
Secrets are absent; publishing production releases should set all four signing
secrets, but their absence no longer fails the workflow.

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
- `rustls` (0.23 with the `ring` provider only), `rustls-native-certs`, and `webpki-roots` back
  the updater's HTTPS manifest/artifact downloads through the internal `http` helper, while
  `reqwest` 0.12 (`default-features = false`, `rustls-tls`, `http2`, `stream`, `gzip`) backs the
  Free Nodes catalog with one pooled client and `futures` drives its `buffer_unordered(128)`
  pipeline. reqwest is configured for rustls with the ring provider only and never enables
  native-tls/OpenSSL. rustls deliberately reuses the ring backend `russh` already uses, so the
  binary keeps a single cryptographic provider; `rustls-native-certs` loads the system roots and
  `webpki-roots` supplies the Android fallback. `sha2` provides SHA-224/SHA-256 hashing for the
  native engine and update verification.
- The workspace split keeps the GUI stack out of the engine: `eframe`, `egui-phosphor`, `image`
  (runtime and build), `qrcode`, `ksni`, and `tray-icon` are dependencies of `netrust-desktop`
  only, and `netrust-core` has no desktop-shell or GUI dependency. A mobile embedder builds
  `netrust-core` alone; the Android shell consumes it only through the `netrust-ffi` cdylib.
- `uniffi` 0.33 (proc-macro, no UDL) and `thiserror` are dependencies of `netrust-ffi` only.
  They generate the Kotlin API and JNI glue for Android without entering the core or desktop
  builds; host tests exercise the exported controller without a device.
Do not add a second GUI toolkit, async runtime, logging framework, HTTP stack, or webview without
a spec update; the approved catalog stack is `reqwest` plus `futures` on the existing Tokio runtime. BoringSSL is a transitive build dependency of `meow-transport`; changing that TLS
backend or enabling additional transports requires a spec update.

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
- Free Nodes: V2Nodes key extraction, pagination/server-link discovery, live country-pill parsing, plain/Base64/HTML-wrapped feed decoding, malformed-row skipping, flag/name/ISO country inference, remark flag cleaning, details/share-URI export, legacy-source migration, identity deduplication, V2Nodes/custom retention quotas, default sources, protocol-priority ordering, and an end-to-end proxy probe batch.
- HTTP feed helper: `Connection: close` request header, `Interrupted` retry, loopback mock TCP
  timeout mapping to the exact `request timed out while reading feed` string without `os error 11`,
  and Content-Length/chunked completion before a keep-alive peer closes. Free Nodes resilience:
  Source A returning `502` twice still returns Source B nodes after retrying once, transient `503`
  retries once and succeeds, and an uncached stalled feed fails with clean timeout copy.
- Android pure unit policies (`android/app/src/test`): `formatFreeNodesError` strips
  `uniffi.netrust_ffi.FfiException$FreeNodes:` and nested `free nodes error:` prefixes, maps
  `os error 11`/`Try again`/timeouts to clean timeout copy and HTTP 502/503/504 to temporary
  feed-unavailable copy; profile card/group display helpers sanitize names/endpoints, format
  `Group ▾` labels, and enumerate every profile/import action without dropping features.
- Shadowsocks: SIP002/legacy Base64 variants, percent-encoded padding, Outline query handling, 2022 cipher keys, unsupported-cipher rejection, and export round-trips.
- Windows TUN: teardown restores DNS and removes routes before the adapter handle drops; `ERROR_INVALID_NAME` is benign.
- Updates: manifest parsing, version ordering, platform asset selection, silent-check failure handling, SHA-256 verification, and archive naming.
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
- Restart-trap regression suite: canonical tunnel hashes ignore display-only profile fields,
  rule IDs/names/disabled rules, and irrelevant LAN fields; repeated UI/start/network
  observations with the same canonical identity cause zero session transitions; network
  callback spam is ignored; idle and/or clock-jump wake periods never confirm a stall; a
  confirmed stall requires consecutive failed active probes and records
  `WatchdogStallConfirmed`; a genuine network/config change records exactly one
  `NetworkHandleChanged`/`ConfigChanged`; maintenance never cancels a live route; log/status
  channels remain bounded while the tunnel session is unaffected. FFI tests also exercise
  lock-free status snapshots under concurrent writer activity and the bounded 500-entry /
  100-line native log ring. Android JVM tests cover the physical-network tracker and the
  canonical duplicate-start decision; the persistent Android lifecycle ring is exercised by the
  diagnostics export path rather than a UI render loop.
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
- Desktop launch-at-login on Linux (XDG autostart file, including an AppImage `$APPIMAGE`
  path) and Windows (HKCU Run value), toggling it off removes the entry, and a failed write
  shows an inline error instead of reporting success.
- Linux AppImage launch on Ubuntu 22.04 (or another GLIBC 2.35 baseline host)
  with FUSE, and with `APPIMAGE_EXTRACT_AND_RUN=1` when FUSE is unavailable.
- Windows 10 and 11 startup, DPI scaling, process termination, and path/permission behavior.
- Windows setup installer on a disposable VM: optional desktop shortcut and
  autostart tasks, the `NetRust` ONLOGON/RL HIGHEST Scheduled Task, launch at
  logon, and removal of the task on uninstall.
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
   (0.4). SIP003 Shadowsocks plugins, Hysteria2, and Snell are candidates for later.
4. **Configuration (resolved in 0.3):** The loopback port is the `local_socks_port` setting
   (1024-65535, default 10808). LAN/hotspot sharing uses the separately validated `lan_port`.
   Should the first-run flow prompt for either explicitly?
5. **Desktop integration:** Is tray/autostart required, and on which platforms?

Until these are resolved, the defaults in this document apply. TUN is available through the
Linux sudo worker and the in-process privileged paths described in 7.4.

## 17. v0.50.0 Phase 1 contract (nightly)

- **Bounded ipstack UDP queues.** `vendor/ipstack` keeps each UDP flow's upstream queue bounded at
  64 datagrams. The device-read path uses non-blocking `try_send` and drops the newest datagram
  on overflow, incrementing both a per-flow `IpStackUdpStream::dropped_datagrams()` counter and
  the process-wide `ipstack::udp_dropped_datagrams()` counter. TCP queues and protocol framing are
  unchanged; this is the first step toward the Phase 2 Direct In-Core L3 Bridge.
- **Opt-in QUIC blocking.** `block_quic_udp` defaults to `false` everywhere (Desktop, Android,
  persisted schema 9 fallback, TUN worker). When enabled it drops only outbound UDP port 443
  datagrams; TCP port 443 and non-443 UDP (including game/WebRTC traffic) are untouched.
- **Opt-in WebSocket early data.** `?ed=<bytes>` in a WebSocket path is parsed into the additive
  `Profile.ws_early_data` field, clamped to `0..=4096` (malformed/missing -> `0`) and forwarded
  to `meow-transport`'s `WsConfig.max_early_data` only when nonzero; the transport's 2048-byte
  ceiling still applies. Existing profiles without the field keep early data disabled.
- **Opt-in TLS ClientHello fragmentation.** `Profile.tls_client_hello_fragment` (default `false`)
  wraps only the raw TCP stream handed to an outer TLS/REALITY handshake in
  `core::tls_fragment::ClientHelloFragmentStream`. It splits only the first TLS handshake record
  (`0x16 0x03 ...`) into 16-byte chunks with 1 ms bounded pacing, caps paced bytes at 4096 per
  connection, and forwards non-TLS or later writes unchanged. Certificate verification, SNI,
  ALPN, and normal paths are untouched.
- **Configurable TUN MTU.** Desktop and Android expose the presets `1280`, `1350`, `1380`, `1420`,
  `1500`; every path clamps to `1280..=1500` and keeps `1380` as the default. The chosen MTU
  flows through `NetworkOptions.tun_mtu`, `TunOptions.mtu`, the Linux sudo worker's `--mtu`
  argument, Windows `platform_set_tun_mtu`, and `run_bridge`'s MSS clamp.
- **Long-running guards.** Intercepted resolver races acquire a process-wide 32-permit semaphore
  with a 5-second queue timeout, so a burst of browser lookups cannot fan out unbounded upstream
  DNS-over-TCP dials. Desktop's `app_icon_texture` cache is bounded to 64 textures with
  least-recently-used eviction. `v0.45.6` stays intact as the stable safety net; `tun2proxy`
  removal, the Direct L3 Bridge, single runtime, and UI redesign remain Phase 2/3 work.

## 18. Direct L3 Bridge hardening and live profile switching (nightly.4)

- **Bridge flow semantics.** UDP receive futures are independent of TUN sends and are never
  cancelled mid-frame. SNI/HTTP Host sniffing and retargeting run only when the active routing
  policy requires domain names. The bridge TCP idle timeout is 180 seconds, IPv6 flows are
  dropped when leak blocking is enabled, and failed TCP dials emit RST/ACK through the ipstack
  stream reset helper. Port 53 interception covers both UDP and TCP DNS flows.
- **Privileged worker protocol.** After `TUN_READY`, worker stdout carries sanitized
  `NETRUST_WORKER_LOG_V1 <level>\t<message>` lines forwarded to the UI log sink. Stdin accepts
  `NETRUST_BRIDGE_UPDATE_V1 <json>` handshakes in addition to `STOP`; an update rebuilds the
  worker's DirectBridge context, swaps the active context for new flows, and adds a physical
  `/32` bypass for a changed server address without recreating the TUN interface or routes.
- **Live connector swap.** The loopback listener and Direct L3 Bridge hold a `LiveConnector`
  whose inner routed connector is replaced atomically on a profile hot switch. Existing
  connections drain on their already-dialed upstream streams; new connections use the new
  profile. Health probes, watchdog state, route counters, and the pinned outbound bind are
  refreshed without dropping the TUN, VpnService descriptor, or loopback listener.
- **Desktop Ctrl+V import.** With no text field focused and no editor/modal open, Ctrl+V
  (Cmd+V on macOS) requests one clipboard paste for profile import; repeated shortcuts while
  pending are ignored, and focused text inputs keep their normal paste behavior.
