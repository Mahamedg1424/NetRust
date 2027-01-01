# NetRust

**Cross-platform Rust proxy and VPN client: one protocol engine, a native egui desktop app for Windows and Linux, and a Kotlin / Jetpack Compose Android app.**

![Stable](https://img.shields.io/badge/stable-v0.45.6-2ea44f?style=flat-square)
![Nightly](https://img.shields.io/badge/nightly-v0.50.0--nightly.8-f59e0b?style=flat-square)
![Platforms](https://img.shields.io/badge/platforms-Windows%20%7C%20Linux%20%7C%20Android-3b82f6?style=flat-square)
![Core](https://img.shields.io/badge/core-Rust-EA580C?style=flat-square)
![Android UI](https://img.shields.io/badge/Android%20UI-Kotlin%20%2F%20Jetpack%20Compose-7F52FF?style=flat-square)
[![Community](https://img.shields.io/badge/Telegram-%40net__rust-26A5E4?style=flat-square&logo=telegram&logoColor=white)](https://t.me/net_rust)

## Overview

NetRust is a split-architecture proxy client. The shared Rust engine in `crates/netrust-core` owns parsing, protocol handshakes, TUN bridging, routing, DNS, and update verification. The desktop binary and the Android app are thin hosts that render state and forward user commands. Android reaches the engine through a UniFFI bridge while Kotlin keeps ownership of the `VpnService` lifecycle.

The client can run in three modes:

- **Local proxy:** a mixed SOCKS5 / HTTP listener on loopback for browsers, apps, or another device on the LAN.
- **System TUN:** a full L3 tunnel created by the in-core Direct L3 Bridge (`TUN -> vendor/ipstack -> netrust-core`), with policy-filtered DNS and route cleanup on shutdown.
- **Android VPN:** a `VpnService` TUN where every engine-created socket is protected before it dials.

Long sessions are supervised rather than assumed healthy. The desktop app keeps a capped, redacted `crash.log`, requests Windows `ES_SYSTEM_REQUIRED` while connected, probes the local listener every 15 seconds, and rebuilds a stalled or post-sleep route with bounded 2/5/15-second backoff. The Android service is sticky, holds reference-counted CPU/Wi-Fi locks while connected, and rebuilds after a physical network switch.

The stable channel remains **v0.45.6** on `main` and `/releases/latest` (GitHub release ID `504186036`). The current Nightly build is **v0.50.0-nightly.8** (`android_version_code = 4908`) from `dev/v0.50.0`, published as a GitHub prerelease with `nightly.json` and without moving the stable latest release. See [Release channels and nightly builds](#release-channels-and-nightly-builds) for the channel rules and download links.

### Channels and Downloads

| Channel | Version | Source ref | GitHub release | Notes |
|---|---|---|---|---|
| **Stable** | **v0.45.6** | `main` | [`/releases/latest`](https://github.com/Mahamedg1424/NetRust/releases/latest) | The current stable release and the only channel published as GitHub “Latest”. Android `versionCode = 4525`. |
| **Nightly** | **v0.50.0-nightly.8** | `dev/v0.50.0` | [`v0.50.0-nightly.8`](https://github.com/Mahamedg1424/NetRust/releases/tag/v0.50.0-nightly.8) | GitHub **prerelease** (`prerelease: true`, `make_latest: false`), `nightly.json` manifest, `android_version_code = 4908`. Not stable and not `/releases/latest`. |

`v0.50.0` is **not** stable yet: it is the nightly development line on `dev/v0.50.0`, and `v0.45.6` remains the stable safety net.

## Supported Protocols

| Protocol or transport | Details |
|---|---|
| **VLESS**, **VMess**, **Trojan**, **Shadowsocks** | TCP, WebSocket, gRPC, and HTTP/2, with TLS / REALITY and transport settings applied when the profile carries them. |
| **XHTTP / SplitHTTP** | Xray-compatible transport selected with `type=xhttp` or `type=splithttp`. |
| **SSH** | Password and private-key authentication with per-connection `direct-tcpip` forwarding. |
| **SOCKS5** and **HTTP** | Upstream proxy profiles and the local mixed listener, including HTTP CONNECT and plain-HTTP absolute-form requests. |
| **Subscriptions and sharing** | VLESS / VMess / Trojan / Shadowsocks / SSH / SOCKS5 / HTTP URI import, batch paste, Android Base64 subscription decoding, and QR export. |

## Key Features

### Core engine (`netrust-core`)

- **System-wide L3 TUN** through the in-core Direct L3 Bridge (no loopback SOCKS5 hop): `TUN -> vendor/ipstack -> netrust-core`. The default interface/bridge **MTU is `1380`** (`TUN_MTU` in `crates/netrust-core/src/core/tun_mode.rs:86`, clamped to `1280..=1500`), with a matching TCP MSS clamp. DNS is intercepted at `198.18.0.1:53` inside the reserved `198.18.0.0/15` pool, relayed as DNS-over-TCP, and answered by the policy-aware local interceptor, so domain rules see every query. **Block QUIC** drops UDP/443 over TCP tunnels, **IPv6 leak protection** blocks IPv6 when enabled, and the privileged TUN worker reports byte/flow/error deltas to the parent over stdin/stdout IPC (`NETRUST_WORKER_STATS_V1` every 500 ms). Linux uses a privileged sudo worker unless the process already runs as root; Windows runs the same bridge in an elevated process.
- **Mixed local proxy** serving SOCKS5, HTTP CONNECT, and plain-HTTP absolute-form requests from one listener.
- **App-lifetime traffic accumulator:** the core/daemon tracks cumulative RX/TX bytes and per-profile usage with reset-safe delta sampling on the existing telemetry tick, so disconnect, reconnect, live hot-switch, and closing the UI to the tray never reset the `TOTAL` tile; only a full process exit starts from zero.
- **IPv4-first Happy Eyeballs dialing:** resolve once, deduplicate, order IPv4 before IPv6, and stagger attempts by 250 ms. Raced attempts use a 4 s budget; the only candidate or final fallback gets 12 s, so blocked CDN edges fail over quickly without cutting off single-IP servers.
- **High-throughput relay:** 64 KiB `copy_bidirectional_with_sizes` buffers per direction, `TCP_NODELAY`, and a bounded 75 s/20 s TCP keep-alive on accepted clients and outbound proxy sockets.
- **Ordered routing rules** for domains, IPs, and desktop apps/processes with `proxy`, `direct`, and `block` actions, optional IPv4/IPv6 pinning, policy-filtered DNS answers, and **Split DNS** per-domain resolver overrides for corporate and private zones.
- **Proxy-mode configured / Split DNS routing:** Direct-matched names resolve through the configured local resolver pair or matching Split DNS rule, while proxy-matched names resolve remotely through the tunnel over DNS-over-TCP; raw UDP `:53` from apps that ignore the system proxy still requires **TUN**.
- **Desktop App / Process routing rules:** match `App` (process name), `Path`, or `Keyword` alongside domain/IP rules, with Linux `NETLINK_SOCK_DIAG` + `/proc` lookup, Windows extended socket tables, and an on-demand **Pick running app** dropdown in the rule editor.
- **Secondary Proxy Outbound (parallel dual exit):** an independent `127.0.0.1:10809` SOCKS5/HTTP listener with its own profile, remote DNS through that exit, a physical bypass route and source bind during TUN, and a one-click app launcher that injects proxy environment variables and Chromium/Electron proxy flags.
- **Fast, bounded TUN lifecycle:** readiness comes from the Direct L3 Bridge's first device poll instead of a fixed 200 ms sleep, independent route and DNS commands run concurrently, and every TUN session carries a monotonic epoch so a late stop cannot clear its replacement. A route-table lifecycle gate serializes install/cleanup, so a timed-out teardown cannot race a fast restart. Disconnect restores DNS and deletes the owned route batch under a 1.5 s ceiling while the UI stays responsive.
- **Lifecycle and memory audit:** every engine listener, TUN bridge, probe batch, secondary listener, and Android service task is shut down through its own generation/cancellation guard; logs, DNS answers, traffic history, node caches, latency rows, and UI result maps have fixed caps. Android clears credentials after teardown and never joins a native stop on the main thread.
- **Permanent Disconnecting fix:** `stop_vpn` now signals the core engine, TUN bridge, and event pump before any blocking join and returns immediately; blocking cleanup runs on a detached worker. Android bounds the JNI call to 1.5 s, closes the TUN descriptor first, and arms a 2.5 s repository watchdog that removes the notification and forces `Disconnected` even if the service was killed or the stop intent was dropped.
- **TLS SNI and HTTP Host sniffing** so domain rules still match connections that arrive as raw IP destinations in TUN mode.
- **Real-time log stream** with bounded retention and 5-second duplicate suppression for repeated proxy errors.
- **Latency probing** with a two-phase steady-state RTT measurement for Profiles and the Bulk Tester, shared Desktop/Android 8-sample JITTER window and failure-based LOSS semantics (Android resets cleanly on profile/session/hot-switch changes), and a fail-fast Free Nodes Alive Check that uses a 1.5-second TCP reachability gate plus one single-shot `generate_204` exchange inside a 2.5-second overall budget. The optional 256 KiB download sample remains strictly opt-in.
- **Adaptive HTTP/2 flow-control windows:** `LatencyMode` selects **Balanced** (`INITIAL_STREAM_WINDOW = 4 * 1024 * 1024`, 4 MiB per stream / `INITIAL_CONNECTION_WINDOW = 16 * 1024 * 1024`, 16 MiB per connection) or **Low Latency** (`LOW_LATENCY_STREAM_WINDOW = 512 * 1024`, 512 KiB per stream / `LOW_LATENCY_CONNECTION_WINDOW = 2 * 1024 * 1024`, 2 MiB per connection) for new h2 clients in `vendor/meow-transport/src/h2_common.rs:63-84`. These windows primarily benefit HTTP/2-based transports (gRPC, H2, and XHTTP), where smaller Low Latency windows keep interactive streams from queueing behind bulk downloads on a shared connection; plain TCP/WebSocket transports are unaffected. Configurable from Desktop Quick Controls/Settings and Android.
- **Live / Hot Server Switching (make-before-break):** switching from the Desktop Profiles/Free Nodes rows or Android Profiles/Free Nodes rows keeps the TUN device, VpnService descriptor, and listeners alive. `hot_switch_upstream` resolves and preflights the replacement upstream before committing, rolls back the physical-NIC pin and any added bypass route when preflight or install fails, and on success calls `direct_bridge::notify_flow_reset()` so established flows are reset and reconnect immediately through the new upstream while the old upstream drains.
- **Free Nodes directory:** paints the last deduplicated snapshot from `free_nodes_cache.json` immediately and only starts network work when no snapshot exists or **Refresh** is pressed. The built-in V2Nodes source starts concurrently in Wave 1 with a browser User-Agent, a dedicated 4.5-second timeout, 12 concurrent server-list pages with a 512 KiB per-page cap, and 48-way detail-page extraction for up to 300 nodes, while the 563 curated HTTPS GitHub feeds (plus custom entries) fetch through one shared HTTP/2 client with 48-way concurrency, a 1.2-second connect timeout, a 2.2-second request timeout, a 9.5-second network budget inside a 10-second total **Refresh** cap, a 192 KiB response cap cut at the last complete line, and 120 parsed nodes per source. After exact technical deduplication 2,500 nodes are retained with up to 300 guaranteed V2Nodes slots and 300 guaranteed custom-source slots, then one best row per country, then heuristic score/consensus, source attribution uses compact `u16` indices into one interned name table, retained rows are compact summaries (boxed raw URI/name/address, enum protocol/security/transport tags, a fixed two-byte country code, and boxed source indices) with a full profile materialized lazily only for Details, Save, Connect, or one probe at a time, and the UI keeps a single node list instead of a duplicate clone. Custom and verified/REALITY feeds are ordered first, ETags persist in `free_nodes_cache.json` for conditional reuse, and a live `Fetching X / Y feeds · Z nodes · 3.4s / 10s max` toolbar row includes a **Stop** button that returns the partial catalog. The desktop source filter is multi-select: empty selection means **All Sources**, quick actions provide **All Sources**, **Custom Only**, and **Clear**, every source row shows its node count after merging all contributing feeds, zero-count rows are greyed, and the picker is searchable and virtualized with `show_rows`; a custom feed can be pasted as one or more newline-separated HTTPS URLs with labels generated from GitHub owner/repo paths, and **Refresh** downloads only the selected sources. Filtered/sorted row indices and country counts are memoized behind a filter fingerprint that includes the Host/SNI absence selector; cards render through virtualized `show_rows` with no right-edge overflow. Results deduplicate by every technical profile field (protocol, address, port, credential, security, transport, SNI, host, normalized path, fingerprint, ALPN, flow, REALITY keys, payload, service/mode, SSH and mux settings) and ignore only the display name; a duplicate keeps the cleaner non-empty name and unions its source ids, while any technical difference keeps both rows. Country inference uses remark flags/names/tags plus conservative endpoint ccTLD and hostname hints, and each node scores 0-100 using source consensus, verified fast-feed membership, endpoint validity, CDN ports, SNI, and complete Reality/TLS configuration quality. **Recommended (Likely Working)** is the default sort; confirmed Alive nodes float to the top by lowest latency, Dead nodes sink and can be hidden with **Hide Dead**. After a fresh fetch the top 48 heuristic candidates are auto-probed; all bulk probes run as 48 concurrent Tokio tasks and stream each Alive/Dead result into `Tested X / Y · Z Alive` progress with a **Stop** button. The country picker unions the full ISO inference catalog with live V2Nodes countries, shows filtered per-country counts, sorts available countries by count, and greys out zero-node countries below a divider; an empty selected country auto-falls back to **All Countries**. Protocol pills occupy their own wrapped toolbar row, and compound **Reality + TCP/gRPC** / **TLS + TCP/WS/gRPC/XHTTP** transports, plain TCP/WS, Other, a separate Reality-only filter, the full-width **Host / SNI** selector (**All Host / SNI**, **No Host**, **No SNI**, **No Host & No SNI**), **Clear Filters**, and search share the next wrapped row so nothing clips at 1000×700. An empty V2Nodes fetch writes `[FreeNodes] V2Nodes fetch returned 0 nodes: <reason>` to Logs. Every node opens a full Server Details inspector with a truncated source badge and share URI. Leaving Free Nodes drops the heavy node vector and process cache; returning lazily reloads the disk snapshot, and Windows working-set trims run after fetch, ping, cache load, and tab leave so Task Manager reclaims freed pages immediately. Legacy 404 and retired default feeds are removed automatically, and non-standard VLESS ids such as `N` are accepted.
- **Automatic listener fallback:** a configured loopback/LAN port blocked by WinNAT (Windows os error 10013) or already in use falls back to nearby high ports and then an OS ephemeral port; the actual port is passed to TUN, system proxy, Android, and status output. Listeners stay loopback-only unless LAN sharing is explicitly enabled.
- **LAN / hotspot sharing:** the mixed listener can bind `0.0.0.0:<lan_port>` with optional SOCKS5 and HTTP Basic auth.
- **Shadowsocks URI import:** SIP002 and legacy Base64 forms, standard/URL-safe and padded/unpadded alphabets, percent-encoded padding, Outline links, and the supported AEAD/2022 cipher set; unknown ciphers are rejected instead of falling back.
- **Profile import and export:** URI paste, batch import, Android Base64 subscription decoding, and versioned `.nr` archives (unlocked or Argon2id + AES-256-GCM locked) with redacted previews and fresh IDs. Desktop profile cards/group headers and Android profile cards/group filters open a scoped export modal for one server, one group, or all profiles, with candidate checkboxes, sanitized filenames, optional notes, password confirmation, and an explicit plaintext warning. `.nr` sharing never touches the running tunnel.
- **QR sharing:** canonical profile QR sheets on desktop and Android, camera scan plus gallery import on Android, bounded PNG/JPEG/WebP still-image decoding, a four-module quiet zone that stays pure white in dark themes, nearest-neighbor integer module rendering, a Copy URI fallback when a profile exceeds QR capacity, and Android camera callback debounce.
- **Persistent profiles and settings** in JSON with atomic writes, fail-closed schema handling, and user-only permissions on Unix.

### Desktop app (`netrust-desktop`)

- Native **eframe / egui** interface with eight pages: Home, Profiles, Free Nodes, Routing, Tools, Logs, Settings, and Info, using the **Matte Obsidian + Emerald** visual language.
- **Single-page Home (Matte Obsidian + Emerald):** one above-the-fold dashboard with a balanced Hero Card (PROFILE selector, unified `Proxy | TUN` segmented control with equal inset segments, and a minimal single-circle `START / STOP` orb with centered icon+label and Standby/uptime underneath), four standalone `52 px` KPI tiles (PING with painted header probe icon, JITTER, LOSS, and app-lifetime **TOTAL** with a per-profile hover tooltip) directly on the canvas, a single-row Quick Controls bar (Balanced / Low Latency / **Auto-Failover** / Block QUIC / read-only Mux and TLS Fragment / Settings), and a clean `LIVE TRAFFIC` header showing only live rates and status chips above a chart sized to the remaining height. Tunnel details live in a centered **Details** modal (tunnel, DNS, privilege, backend, listener, direct L3, **Desktop System Proxy** mode, and 2nd Proxy controls) instead of below-the-fold cards.
- **Virtualized, cached lists:** the Profiles and Logs pages render only visible rows, reuse filtered indices and wrapped-row geometry, and avoid per-frame profile clones.
- **Free Nodes browser:** country selector, multi-select source popup with quick actions and per-source counts, a Reality-only security selector, compound security/transport filters, protocol pills, fastest/protocol/country sorting, virtualized cards, color-coded local ping badges, a truncated source badge plus a distinct REALITY badge on every card, and instant `✓ Saved` feedback with asynchronous `profiles.json` persistence.
- **Secondary Proxy Outbound** on Desktop lives in the Home **Details** modal (2ND PROXY block with status, profile picker, Configure, and Start/Stop) and keeps the full Routing controls: live Active/Standby badge, profile dropdown with hot reload, editable port, copyable `127.0.0.1:10809` SOCKS5/HTTP pill, Start/Stop, native executable picker, and **Launch App** with `ALL_PROXY`, `HTTP(S)_PROXY`, `NO_PROXY`, and Chromium/Electron remote-DNS flags.
- **Tabbed profile editor:** sticky header with live protocol/security pills, Copy URI, Cancel, and Save; Connection, Transport, Security, and Advanced tabs with protocol-aware fields and no nested scroll.
- **Immediate lifecycle feedback:** Start and Stop publish Starting / Stopping on the next frame; disconnect clears the source pin and aborts relays within a 200 ms grace period while TUN and system-proxy teardown run concurrently.
- **Linux `--daemon` / `--ui` split:** on Linux the process runs as a background daemon with a `ksni` StatusNotifierItem tray and one or more attachable `--ui` windows over a peer-credential-checked Unix socket; closing the window with `X` hides to tray and keeps the daemon (and any tunnel) alive, while tray/UI **Quit** sends a clean shutdown that wakes the UI, exits the daemon immediately, and tears down the tunnel. `--start-hidden` / `--minimized` attach without showing a window, and a second launch forwards a show request to the existing window. Windows keeps the single-process model with the native Win32 notification area, where tray and menu events call the shared egui context directly so icon clicks wake the UI immediately.
- **Windows physical-NIC pinning** with `IP_UNICAST_IF` / `IPV6_UNICAST_IF` and an explicit bind to the physical LAN IPv4, preventing Wintun's metric-1 `198.19.255.1` from being selected as the source for upstream packets.
- **Clean Windows TUN teardown:** DNS and split routes are removed while the Wintun adapter is still open, and already-gone-interface `netsh` errors are benign debug lines instead of warnings.
- **Single-instance guard**, optional system-proxy control, QR export/import, scoped `.nr` export, profile editor, and a live traffic chart.
- **Quick Config Import:** on the Desktop **Profiles** page, `Ctrl+V` (or a Wayland compositor's native paste event) reads a share URI from the clipboard and opens the import flow immediately; when a Wayland/COSMIC compositor does not deliver `Event::Paste`, a bounded fallback reads the clipboard with `wl-paste --no-newline` (then `xclip` / `xsel`, and `Get-Clipboard -Raw` on Windows).
- **Row-level Switch:** while connected, inactive rows in Profiles and Free Nodes show a `Switch` action that queues the existing live hot-switch path instead of reconnecting from scratch; unsaved Free Nodes are saved first, and the previous upstream is kept if the switch fails.
- **Dual-channel update banner:** background checks run shortly after launch and at most once every 6 hours (manual checks bypass the throttle). Stable reads `latest.json`; nightlies also check the newest `nightly.json` pre-release and upgrade seamlessly to a newer final stable without ever downgrading. A newer release paints a global top bar with **Update Now**, plus an amber dot beside Info in the sidebar. The Info page switches between **Info** and **Logs**, with app identity, the nightly toggle, update status/progress/cancel/skip, and GitHub/Telegram/Releases links.
- **Multi-hour session supervision:** a 15-second engine watchdog checks the engine thread and loopback listener, while an active probe plus bounded route-health handler tolerates suspend/wake gaps without restarting on desktop wall-clock jumps. Stalled connections rebuild with 2/5/15-second backoff while preserving the user's connect intent; a capped redacted `crash.log` records panics and `run_native` failures. Windows holds `ES_SYSTEM_REQUIRED` only while Connected, and every engine TCP stream uses a 45 s idle / 30 s keepalive interval.
- **Idle working-set trimming** while the window sits in the tray, deferred five seconds after hiding so a quick restore stays warm and then re-trimmed every 30 seconds.

### Android app (`android/`)

- **Jetpack Compose** interface with Material 3 styling, responsive status crossfades, animated selected-profile cards, a foreground VPN service, a Quick Settings tile, and six single-line bottom navigation labels (`Home`, `Profiles`, `Nodes`, `Routing`, `Logs`, `Settings`). Android also has scoped `.nr` export from profile cards and group filters, QR display/share, and bounded gallery/camera import.
- **`VpnService` L3 TUN** with per-socket `protect(fd)` callbacks into the Rust engine, so proxy traffic cannot loop back into the tunnel.
- **Binder-first Shizuku / Nightzuku integration** for the Android 11+ hidden test-network hotspot bridge; standard VPN use needs no root or Shizuku.
- **Free Nodes screen** backed by the built-in V2Nodes source and per-country cache, a two-row control header, protocol chips, source badges, local ping, Connect Fastest, one-tap Save, and a ModalBottomSheet Server Details inspector. Refresh clears both the UI and engine caches; the Sources dialog manages enabled feeds and custom entries.
- **Secondary Proxy Outbound card** on Routing with a profile selector, live Active/Standby state, copyable `127.0.0.1:10809` SOCKS5/HTTP endpoint, and a Start/Stop toggle wired to the same engine listener as desktop.
- **Row-level Switch:** while connected, inactive rows in Profiles and Free Nodes show a `Switch` action (`Switching...` while busy) that calls the live `switchProfileLive` FFI path; the active row stays hidden, unsaved Free Nodes are saved before switching, and a failed switch keeps the previous upstream live and reports the failure through the shared status feedback.
- **Session uptime and synchronized notification:** Home and the Server Details sheet tick `HH:MM:SS` from a monotonic connected-since baseline, while the foreground notification publishes the same `StateFlow` speeds, server name, and session duration once per second. Disconnect/Cancel removes the shade entry first, closes the TUN descriptor, and bounds native teardown on `Dispatchers.IO`.
- **Long-session survival:** the service is sticky across task removal, posts its foreground notification immediately, holds reference-counted partial CPU and high-performance Wi-Fi locks while connected, isolates background failures with `SupervisorJob`, and rebuilds the route when Android switches the default physical network.
- **Automatic update banner:** a throttled launch check paints a top banner above every tab with **Update Now** and **Later**; manual checks still open the detailed update dialog. The Info & Logs tab has an **Info | Logs** segmented switcher with app identity, nightly toggle, update status/progress/cancel/skip, GitHub/Telegram/Releases links, and the full logs surface.
- **Base64 subscription import**, routing editor, severity-filtered logs with Copy diag, profile archive/QR sharing, and in-app APK updates with ABI-aware asset selection, SHA-256 re-checks, and the unknown-sources permission flow.

### Built-in updater

- Stable builds read `latest.json` from GitHub Releases; nightly builds also query the Releases API for the newest non-draft pre-release carrying `nightly.json`, then compare it against `latest.json` using strict SemVer 2.0.0 (numeric pre-release identifiers, stable over same-core pre-release, no downgrade when switching back to Stable).
- The nightly preference is persisted: it defaults to on for `-nightly` builds and off for stable builds until the user toggles it. ETags are cached for `latest.json`, the Releases API, and `nightly.json`; HTTP 403/429 surfaces a concise rate-limit message with the Releases page fallback. Background checks are throttled to once per 6 hours; manual checks bypass the throttle.
- Manifest and artifact URLs must be HTTPS on `github.com`, `api.github.com`, `objects.githubusercontent.com`, or `release-assets.githubusercontent.com`; manifests are capped at 256 KiB and artifacts at 200 MiB. Downloads stream off the UI thread with progress and cancel support, and are accepted only after a matching SHA-256; failures delete temporary files.
- Desktop installs through the Inno Setup `-setup.exe` when `unins000.exe` sits beside the executable, atomically replaces a writable `APPIMAGE`, or safely extracts the portable `.zip` (rejecting zip-slip, absolute/drive paths, and symlinks). Android selects the ABI-matching APK, verifies SHA-256 again against the file, deletes stale APKs, and routes missing unknown-sources permission through `ACTION_MANAGE_UNKNOWN_APP_SOURCES` before launching the `FileProvider` install intent.
- Active tunnels are never touched while checking or downloading; install stops the tunnel and restores the system proxy first.

### Release channels and nightly builds

- **Stable channel:** tags and manual releases that resolve to a stable `X.Y.Z` version publish the six platform artifacts plus `latest.json`. Stable-mode updaters read only `latest.json`, nightly-mode updaters compare `latest.json` against the newest `nightly.json` and choose the newer SemVer, and stable releases remain eligible to become GitHub's latest release.
- **Nightly pre-releases:** `.github/workflows/nightly.yml` runs on tags matching `v*-nightly*` (for example `v0.50.0-nightly.8`) and on manual `workflow_dispatch` with optional `version` and `ref` inputs. It calls the shared `.github/workflows/release.yml` pipeline through `workflow_call` with `nightly: true`, so version resolution, builds, packaging, signing fallback, and publishing are not duplicated. A stable version supplied to the Nightly workflow is rejected before any build or publish.
- Nightly runs publish with `prerelease: true` and `make_latest: false`. They upload the six versioned Linux, Windows, and Android artifacts plus a separate `nightly.json` containing `channel: "nightly"`, `prerelease: true`, `tag`, `android_version_code`, and the same URL/SHA-256 artifact entries as the stable manifest. Nightly runs never generate, upload, or delete `latest.json`, and the stable release line is never touched.
- To publish a nightly manually, open **Actions → Nightly pre-release → Run workflow** and optionally provide a `version` (without the leading `v`) and a `ref` (branch, tag, or commit SHA). A blank `version` reads the workspace version from `Cargo.toml` at the selected ref; a blank `ref` builds the workflow ref. A nightly tag push such as `v0.50.0-nightly.8` uses the same pipeline automatically.

#### Upcoming in v0.50.0-nightly.9 (not yet published)

**NetRust Legacy** for Android 7.0+ (API 24) is prepared on `dev/v0.50.0` but is **not part of `v0.50.0-nightly.8`** (that release remains unchanged with its 7 assets) and is never published to the stable channel. When the next Nightly is approved, the pipeline will build and sign two Legacy split APKs, `netrust-legacy-<version>-android-arm64-v8a.apk` and `netrust-legacy-<version>-android-armeabi-v7a.apk`, for the separate `com.netrust.app.legacy` package (manual updates only, no in-app `latest.json`/`nightly.json` checks). Standard Nightly assets and existing manifest keys remain unchanged; `nightly.json` will add only optional `android_legacy` and `android_legacy_version_code` metadata. Legacy `versionCode` uses a separate +100000 namespace (`standard + 100000`: PR #5 baseline 4525 → 104525, nightly.8 4908 → 104908) so existing Legacy test builds upgrade cleanly.

### Android background, boot, and diagnostics

- **Auto-connect on boot** (Settings, default off) dispatches a foreground service immediately from the boot receiver; profile loading, VPN consent, and network waits happen off the main thread. If Wi-Fi/cellular is not ready yet, the service waits for the first `onAvailable` and connects with zero retries spent. Boot retries ramp 1 s → 2 s → 4 s and reset when a network appears.
- **Always-on VPN:** enable Android's system Always-on VPN for NetRust, or use the Settings shortcut. The framework `VpnService.SERVICE_INTERFACE` start is handled as `AlwaysOnVpnStart` with the remembered profile and honors an explicit in-app Stop. Direct Boot before first unlock is intentionally unsupported because profiles live in credential-encrypted storage. Use the **Unrestricted battery** shortcut to exempt NetRust from OEM background limits.
- **Transport health:** TCP uses 30 s keepalive idle / 10 s interval / 4 probes and a 30 s `TCP_USER_TIMEOUT` where supported; WebSockets send a Ping every 20 s and fail a half-open stream after 10 s without a Pong or other inbound frame. Idle tunnels are never restarted by the wake-safe watchdog, and dial attempts allow 4 s per address (12 s final) inside a 20 s connect deadline for congested LTE.
- **Diagnostics:** Logs → **Copy diag** exports the bounded `filesDir/lifecycle_diag.log` tail. Boot lines include `boot_to_receiver_ms`, `receiver_to_service_ms`, `service_to_network_ms`, and `network_to_connected_ms`. A `PeriodicHealth` line every 30 s while connected carries only non-secret counters: `protect_fail`, `dns_err`, `ws_ping_timeout`, `stream_timeout`, `half_open_reset`, `active_flows`, `dropped_flows_full`, `reconnect_count`, `backoff_ms`, `mtu`, `enetunreach_count`, and `direct_v6_unreach` (direct IPv6 `101` never overwrites `last_err_class`).

## Project Architecture

| Path | Package or role | Responsibility |
|---|---|---|
| `crates/netrust-core` | `netrust-core` | Engine library: URI parser, models, storage, protocol clients, mixed proxy, TUN bridge, DNS, routing, traffic counters, update manifest, and the Free Nodes resolver. |
| `crates/netrust-desktop` | `netrust-desktop` | The `netrust` binary: eframe / egui UI, tray integration, system proxy, desktop updater, Windows icon and UAC manifest. |
| `crates/netrust-ffi` | `netrust-ffi` | UniFFI bridge exposing `NetRustEngine` and the `AndroidVpnHost` callback interface. A thin adapter over `netrust-core` with no Android types in Rust. |
| `android/` | `com.netrust.app` | Kotlin / Compose UI, `VpnService`, Quick Settings tile, Shizuku / Nightzuku hotspot bridge, Gradle build. |
| `vendor/meow-transport` | Patched dependency | Transport stack used by the VLESS / VMess / Trojan clients. |
| `vendor/ipstack` | Patched dependency | TUN userspace stack with the upstream Wintun packaging issue worked around. |
| `release_builds/` | Build assets | `wintun.dll` for Windows TUN, plus local release artifacts. |
| `packaging/` | Release packaging | Linux AppImage metadata and build/GLIBC scripts, plus the Windows Inno Setup script and installer build helper. |
| `.github/workflows/` | CI | Desktop builds, Android debug APK, reusable release pipeline, nightly pre-releases, and `latest.json`/`nightly.json` generation. |
| `SPEC.md` | Contract | Detailed architecture, security boundaries, protocol behavior, and test expectations. |

The workspace is Rust 2024, pinned to Rust 1.95 or newer, with three members. Vendored and patched crates are path dependencies behind the root `[patch]` table, not workspace members. `Cargo.lock` is committed.

## Platform Support

| Platform | Requirements | Distribution |
|---|---|---|
| **Windows** | Windows 10 or 11, x86-64. The installer and executable request Administrator for TUN route changes. | `netrust-<version>-desktop-windows-x86_64-setup.exe` (recommended) or `netrust-<version>-desktop-windows-x86_64.zip` from GitHub Releases. |
| **Linux** | x86-64, Ubuntu 22.04 / GLIBC 2.35 baseline or newer, X11 or Wayland desktop libraries; optional `wl-clipboard` (`wl-paste`) for the Wayland Ctrl+V import fallback. TUN mode uses a sudo worker unless the process already runs as root. | `netrust-<version>-desktop-linux-x86_64.AppImage` or `netrust-<version>-desktop-linux-x86_64.zip` from GitHub Releases. |
| **Android** | Android 8.0+ (API 26), arm64-v8a, armeabi-v7a (32-bit ARM), or x86_64. Android 11+ for the Shizuku hotspot bridge. | `netrust-<version>-android-arm64.apk` or `netrust-<version>-android-armv7.apk` from GitHub Releases (both are the universal APK containing all three ABIs). |

Current versions: stable channel **NetRust v0.45.6** (Android `versionCode = 4525`); development nightly **v0.50.0-nightly.8** on `dev/v0.50.0` (Android `versionCode = 4908`). Spec version **0.30**.

## Installation and First Run

### Windows desktop

The setup installer is the recommended option:

1. Download `netrust-<version>-desktop-windows-x86_64-setup.exe` from the latest GitHub Release and run it. Windows shows a UAC prompt because the installer and the installed executable request Administrator for TUN route changes.
2. The installer bundles `netrust.exe`, `wintun.dll`, and `SPEC.md`. Choose the optional **Create a desktop shortcut** and **Launch NetRust automatically when Windows starts** tasks as desired. Autostart registers a per-user Scheduled Task named `NetRust` that runs at logon with the highest available privileges instead of writing to the `Run` registry key.
3. Open **Profiles**, paste one or more share URIs, then connect from **Home**.

Alternatively, download `netrust-<version>-desktop-windows-x86_64.zip`, extract the whole archive while keeping `netrust.exe` and `wintun.dll` together, and run `netrust.exe`.

### Android

1. Download `netrust-<version>-android-arm64.apk` (or `netrust-<version>-android-armv7.apk`, an equivalent universal APK alias) from the latest GitHub Release and replace `<version>` with the release version.
2. Allow installation from the browser or file manager, then open the APK.
3. Grant the VPN consent prompt and the notification permission used by the foreground service.
4. Import a profile by URI, batch paste, or Base64 subscription, then connect.
5. For hotspot sharing on Android 11+, install and start Shizuku or a compatible Nightzuku build, authorize NetRust, and enable the hotspot bridge in Settings. Standard VPN use does not require Shizuku.

### Linux desktop

Download `netrust-<version>-desktop-linux-x86_64.AppImage` from the latest GitHub Release, make it executable (`chmod +x <file>`), and run it. If FUSE is unavailable, launch it with `APPIMAGE_EXTRACT_AND_RUN=1 ./netrust-<version>-desktop-linux-x86_64.AppImage`. Release AppImages are assembled on Ubuntu 22.04 and verified to require no GLIBC symbol newer than 2.35; the host still needs a compatible X11 or Wayland desktop environment.

Alternatively, download `netrust-<version>-desktop-linux-x86_64.zip`. The archive contains `netrust` and `SPEC.md`; extract it and run `./netrust`. TUN mode starts a sudo worker; the local proxy mode does not.

### Updates

- **Desktop:** open **Info → Check for updates**. Toggle **Experimental (Nightly) updates** in the same card; background checks run after startup and at most once every 6 hours.
- **Android:** open **Logs (Info & Logs) → Info** and choose **Check for updates**; the same segmented page keeps the full **Logs** viewer with `Copy diag`.
- A newer release shows its changelog first. **Skip this version** suppresses background prompts for that exact version while manual checks still report it. The download is streamed with progress and cancel support and SHA-256 verified before installation; an interrupted or tampered download is rejected and deleted.
- Desktop installs via Inno Setup (`-setup.exe`), atomic AppImage replacement, or the portable ZIP (safe extraction). Android installs the verified APK through `FileProvider` after checking unknown-sources permission.

Nightly testers can download the matching assets from the [`v0.50.0-nightly.8` prerelease](https://github.com/Mahamedg1424/NetRust/releases/tag/v0.50.0-nightly.8); stable users should stay on [`v0.45.6`](https://github.com/Mahamedg1424/NetRust/releases/latest).

## Building from Source

### Common prerequisites

- Rust stable **1.95+** with `rustfmt` and `clippy`.
- CMake and a C/C++ toolchain.
- libclang for `bindgen`. Set `LIBCLANG_PATH` when it is outside the default search path.

Repository quality gates:

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo test --workspace --all-features
cargo build --release -p netrust-desktop --locked
```

Most tests are inline `#[cfg(test)]` modules, so a filtered run works with `cargo test <filter>`.

### Windows (MSVC + NASM)

Run the build from an **x64 Native Tools Command Prompt for VS 2022** (or after running `vcvars64.bat`) so `cl.exe`, `link.exe`, and the Windows SDK are on `PATH`.

Install:

- Visual Studio 2022 Build Tools with the **Desktop development with C++** workload (MSVC and Windows SDK).
- LLVM, for `libclang.dll`.
- NASM, on `PATH`.
- CMake.
- MSYS2 with `mingw-w64-x86_64-binutils` for `windres` and `mingw-w64-x86_64-pkgconf` for `pkgconf`.

```powershell
$env:LIBCLANG_PATH = "C:\Program Files\LLVM\bin"
$env:WINDRES = "C:\msys64\mingw64\bin\windres.exe"
$env:RC = $env:WINDRES

cargo build --release -p netrust-desktop --locked
```

The binary is `target\release\netrust.exe`. Windows TUN resolves `wintun.dll` next to the executable:

```powershell
New-Item -ItemType Directory -Force staging | Out-Null
Copy-Item target\release\netrust.exe staging\
Copy-Item SPEC.md staging\
Copy-Item release_builds\wintun.dll staging\
$version = "0.50.0-nightly.8"
Compress-Archive -Path staging\* -DestinationPath "netrust-$version-desktop-windows-x86_64.zip" -Force
powershell -ExecutionPolicy Bypass -File packaging\windows\build_installer.ps1 `
  -Version $version `
  -SourceDir (Resolve-Path staging).Path `
  -OutputDir (Get-Location).Path
```

Building the installer requires Inno Setup 6 (`ISCC.exe` on `PATH`); `build_installer.ps1` also looks in the standard install directory and tries Chocolatey when it is absent. Pre-release versions such as `0.45.6-nightly.1` stay intact in the installer filename and display strings, while the helper passes only the numeric core to Inno's fixed PE version fields. The release workflow builds with `RUSTFLAGS="-C target-cpu=x86-64"` so the binary runs on pre-AVX2 CPUs.

### Linux

Install the native desktop dependencies:

```bash
sudo apt-get update
sudo apt-get install -y --no-install-recommends \
  build-essential pkg-config libdbus-1-dev cmake clang libclang-dev \
  libglib2.0-dev libgtk-3-dev \
  libssl-dev perl nasm file binutils desktop-file-utils xz-utils unzip zip curl \
  squashfs-tools patchelf libfuse2 \
  libx11-dev libxcursor-dev libxrandr-dev libxi-dev \
  libxinerama-dev libxkbcommon-dev libwayland-dev \
  libgl1-mesa-dev libegl1-mesa-dev libgles2-mesa-dev

cargo build --release -p netrust-desktop --locked

version="$(awk -F'"' '/^version = "/ { print $2; exit }' Cargo.toml)"
bash packaging/linux/verify_glibc.sh target/release/netrust GLIBC_2.35
bash packaging/linux/build_appimage.sh "$version" target/release/netrust .
```

For redistributable Linux binaries and AppImages, the CI workflow builds inside the Ubuntu 22.04 container with `-march=x86-64 -mtune=generic` so the result runs on pre-AVX2 CPUs, and rejects any GLIBC symbol newer than 2.35. The AppImage helper downloads its `linuxdeploy` and `appimagetool` tools on first use.

### Android (cargo-ndk + Gradle)

Install:

- JDK 17.
- Android SDK platform 35 and build-tools 35.0.0.
- Android NDK **27.2.12479018**.
- Rust targets `aarch64-linux-android`, `armv7-linux-androideabi`, and `x86_64-linux-android`.
- `cargo-ndk` 4.1 or newer, for `--link-libcxx-shared`.

```bash
rustup target add aarch64-linux-android armv7-linux-androideabi x86_64-linux-android
cargo install cargo-ndk

export ANDROID_HOME="$HOME/Android/Sdk"
export ANDROID_NDK_HOME="$ANDROID_HOME/ndk/27.2.12479018"

cd android
./build-rust.sh
./gradlew assembleRelease
```

`build-rust.sh` builds `libnetrust_ffi.so` for arm64-v8a, armeabi-v7a, and x86_64 (default API level 26), copies `libc++_shared.so` for each ABI, and generates the Kotlin UniFFI bindings. The standard release APK is `android/app/build/outputs/apk/standard/release/app-standard-release.apk`; use `./gradlew assembleStandardDebug` for a standard debug build. For the upcoming Legacy flavor (API 24, two ARM ABIs, manual updates only), run `./build-rust.sh --api-level 24 --jni-dir app/src/legacy/jniLibs`, then `./gradlew testLegacyDebugUnitTest` and `./gradlew assembleLegacyRelease -PlegacyAbi=armeabi-v7a` (or `arm64-v8a`).

Release signing reads `ANDROID_KEYSTORE_PATH`, `ANDROID_KEYSTORE_PASSWORD`, `ANDROID_KEY_ALIAS`, and `ANDROID_KEY_PASSWORD`. The release workflow maps those from repository secrets and falls back to the checked-in CI key when they are absent.

## Configuration and Security

- Profiles and settings are stored as JSON in the platform user configuration directory. Free Nodes sources live in `free_node_sources.json`; the last deduplicated catalog, per-source counts, selected source set, per-feed ETags, heuristic liveness scores, Host/SNI flags, and Unix fetch timestamp live in `free_nodes_cache.json` (schema 4 compact nodes; schema 2 snapshots with full profile objects and schema 3 compact rows still load and upgrade on the next save). Both are written atomically with user-only permissions; source schemas 1-4 are migrated on load: legacy 404 and retired default entries are removed, schema-3 files are expanded with the 563 curated feeds and each existing feed keeps its enabled flag, schema-4 files receive the built-in V2Nodes entry without re-adding removed feeds, custom entries are preserved, and schema 5 preserves deliberate removals. `settings.json` is schema 9: schema 7 added the secondary proxy enable flag, profile id, port, and launcher path; schema 8 stores the secondary-app list; schema 9 adds optional desktop-entry metadata (`desktop_id`, parsed `exec` argv, and icon). Set `NETRUST_CONFIG_DIR` to isolate a test instance.
- Writes are atomic and schema handling is fail-closed. Unix configuration files are user-only.
- The mixed listener binds loopback by default. Binding `0.0.0.0:<lan_port>` is opt-in and should use the optional SOCKS5 / HTTP Basic auth on untrusted networks.
- TUN mode changes OS routes and requires privileges. NetRust removes its routes on shutdown, but route tests belong in a disposable VM, never on a primary network.
- Credentials, raw profile URIs, UUIDs, keys, and sudo passwords are never written to logs or passed through process arguments.
- Update downloads are accepted only after the manifest's SHA-256 digest matches.

## Community and Support

- **Telegram:** [https://t.me/net_rust](https://t.me/net_rust) for release announcements, configurations, and feedback.
- **Technical specification:** [`SPEC.md`](SPEC.md) documents the architecture, security boundaries, protocol behavior, and test expectations.
- **Release notes:** shown in the in-app update card before an update is installed.

## Version

| Component | Value |
|---|---|
| Stable release (GitHub `/releases/latest`) | v0.45.6 |
| Stable Android `versionCode` / `versionName` | 4525 / `0.45.6` |
| Development nightly (`dev/v0.50.0`) | 0.50.0-nightly.8 |
| Nightly Android `versionCode` / `versionName` | 4908 / `0.50.0-nightly.8` |
| Spec version | 0.30 |
| Rust edition / minimum toolchain | 2024 / 1.95 |
| Android min / target SDK | 26 / 35 |
