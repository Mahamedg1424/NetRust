# NetRust restart-on-resume forensic audit

Baseline: `0791d90` (`v0.44.8`), before the lifecycle refactor.

This table is the Phase 1 record required before changing lifecycle code. It
lists every production path that can start, stop, replace, reconnect, rebuild,
or drop a NetRust tunnel/route, plus the paths that look suspicious but were
proved not to trigger a restart.

## Confirmed root causes

### RC-1: the Rust watchdog treats a delayed wake tick as a confirmed stall

- `crates/netrust-core/src/core/xray_engine.rs:501-521` — `UpstreamWatchdog::check`
  immediately rebuilds on the first new upstream handshake failure, and declares
  a stall after `tx > tx_at_last_rx` plus 15 seconds without RX. There is no
  sleep/Doze gap detection, no wake grace window, no active health probe, and no
  consecutive-failure confirmation.
- `crates/netrust-core/src/core/xray_engine.rs:2090-2113` — the 5 s route-health
  tick calls that check with `Instant::now()`. Obtaining a delayed tick after a
  screen-off/Doze period sees a large elapsed delta and therefore retires the
  route even when no packet was actually lost.
- `crates/netrust-core/src/core/xray_engine.rs:1033-1066` — `retire_active_route`
  stops the entire proxy listener/relay and sends `EngineEvent::Reconnecting`.
  `ActiveRoute::stop` (`:935-967`) cancels every relay and clears DNS state;
  existing client connections are reset.
- `crates/netrust-core/src/core/xray_engine.rs:2123-2145` — the supervisor then
  rebuilds the upstream transport on a reconnect timer.
- `crates/netrust-ffi/src/lib.rs:1669-1672` — `EngineEvent::Reconnecting` is
  forwarded as `on_stats("reconnecting")`; `NetRustVpnService.onStats` at
  `android/.../NetRustVpnService.kt:1603-1608` only changes the notification.
  So the TUN can remain visible while the proxy route is silently torn down and
  rebuilt, which is exactly the "active connection restarts when I open the app"
  symptom.

The same false-positive path also fires on a single `upstream_failures` increase,
so a transient handshake error can churn the whole upstream route.

### RC-2: Android reports capability/RSSI noise as a physical network change

- `android/app/src/main/java/com/netrust/app/NetRustVpnService.kt:329-351` —
  `registerDefaultNetworkCallback` calls `onPhysicalNetworkChanged()` from
  `onAvailable` and from *every* non-VPN `onCapabilitiesChanged` that still has
  `NET_CAPABILITY_INTERNET`. It does not compare a network handle, transport,
  interface, link addresses, or DNS servers. Screen wake, `VALIDATED` flips,
  RSSI changes, and duplicate `onAvailable` callbacks are all indistinguishable
  from a real Wi-Fi/cellular handoff.
- `android/.../NetRustVpnService.kt:908-967` — after only a 5 s debounce, the
  callback asks Rust to retire and rebuild the active route, or—if Rust has no
  committed route—tears down the service session (`isRunning = false`, releases
  locks, stops the engine at `:953`) and calls `connect` again at `:957`. A
  capability callback therefore produces either an upstream route reset or a
  full TUN/engine replacement.
- `onLost` at `:348-350` only logs; there is no "lost and still lost"
  confirmation and no network-identity state machine.

### RC-3: the service's idempotency isn't canonical and null stickies start tunnels

- `android/.../NetRustVpnService.kt:407-468` — `when (intent?.action)` handles
  STOP/SYNC_HOTSPOT/SYNC_LAN, then falls through for `ACTION_START`, `null`, and
  unknown actions. A null `START_STICKY` replay is therefore a fresh start.
- `:447-468` — the fast duplicate check compares only profile/routing IPv6/QUIC
  extras. It misses DNS, MTU, bypass packages, and all LAN settings.
- `:540-585` — the serialized duplicate check compares raw profile JSON (which
  includes display-only `id`, `name`, `group`, and `country_code`), raw routing
  JSON (including rule IDs/names/disabled rows), and only some settings. It has
  no canonical hash of tunnel-affecting fields. A display-only profile edit or
  an irrelevant disabled routing rule can therefore be treated as a new
  configuration and trigger a full replace.
- `:557-585` — on a non-duplicate START the old reconnect/connect jobs are
  cancelled and the generation is bumped before any replacement has been
  validated. `connect` at `:612-838` then tears down the previous TUN and engine
  (`:629-647`) before establishing a new one.

### RC-4: service-level error recovery can turn a transient upstream error into a full TUN restart

- `android/.../NetRustVpnService.kt:1574-1684` — `onStats("error")` stops the
  engine, cancels the connect job, and after 1.5-30 s calls `stopEngine` and
  `connect` again (`:1623-1655`), or after 1.5 s calls `stopVpnAndService`
  (`:1664-1673`). This replaces the VpnService TUN and increments the session
  even when only the upstream transport failed. It also has no explicit
  structured restart reason.
- `:1277-1332` — LAN setting changes intentionally rebind the listener, but
  `syncLanSettings` also performs a full session replacement. It is only called
  from explicit Settings edits (checked below), not from app resume.

### RC-5 (shared desktop): sleep/wake wall-clock gap is an unconditional restart

- `crates/netrust-desktop/src/ui/watchdog.rs:174-229` — a `SystemTime` gap
  >=45 s, or `SIGSTOP`/wake, forces `begin_recovery` and `engine.disconnect()`
  at `:211-228` even when the listener/engine is healthy. Desktop UI/tray show
  paths themselves only change visibility.

## Paths proven innocent for app resume

- `android/.../MainActivity.kt:91-101` — `onStart` and `onResume` only call
  `refreshEngineSnapshot` (background compact status + tail logs). They do not
  call `startTunnel`, `stopTunnel`, `connect`, `startService`, or
  `startForegroundService`.
- `MainActivity.kt:103-108,245-252` — `onStop`/`onDestroy` only cancel the UI
  refresh job and clear UI state; no service or engine is stopped.
- `MainActivity.kt:53-64,125-230` — all start/consent/stop paths are explicit
  user actions (launcher power button, Free Nodes connect, notification STOP
  action, VPN consent result). The notification content PendingIntent at
  `NetRustVpnService.kt:1764-1769` has no START action and only opens the
  activity.
- `NetRustTileService.kt:37-66,68-115` — tile listening only refreshes its
  label; only an explicit tile tap starts/stops the service.
- `ui/NetRustApp.kt:57-64` — the Compose startup effect warms the FFI singleton
  and checks updates off-main; it does not connect or stop a tunnel.
- `ui/HomeScreen.kt:82-105,387-399`, `ui/SettingsScreen.kt:109-192,295-301`,
  `ui/ProfilesScreen.kt:110`, `ui/RoutingScreen.kt:104`,
  `ui/FreeNodesScreen.kt:443` — effects only load profiles/status, measure
  uptime, detect LAN addresses, or start directory/ping helpers. No VPN start.
- `ui/SettingsScreen.kt:170,198,242,249` — service sync intents are emitted only
  from explicit Shizuku/LAN controls. `persistLan` is only called from edit
  callbacks at `:471,486,499,510`; the `LaunchedEffect` at `:295-301` only
  refreshes detected LAN addresses.
- `ui/State.kt:130-457` — `EngineHolder` is one process-wide singleton. The
  activity never constructs/replaces/drops a native engine; `NetRustState`
  channels are bounded and only feed UI state. `armDisconnectWatchdog` only
  runs after an explicit stop/error state; it calls `forceStopped`
  (`NetRustVpnService.kt:198-208`) after 2.5 s, not on resume.
- `NetRustVpnService.kt:380-385` — `onTrimMemory` only trims UI log state; the
  tunnel, wake locks, meter, and engine are untouched.
- `xray_engine.rs:2117-2122` — the 60 s maintenance tick only runs DNS cache
  maintenance. DNS caches have hard caps (`dns_cache.rs: DNS_CACHE_CAPACITY =
  1_024`; `dns.rs: address cache cap 1_024`). No live NAT/UDP/TCP flow map is
  swept by this tick; tun2proxy's TCP/UDP idle timeouts do not evict an active
  relay. `dns.rs` maintenance never cancels a route.
- `crates/netrust-ffi/src/lib.rs:455-486,627-656,1636-1707` — native logs are a
  bounded 500-entry ring; traffic/log events are lossy only when the queue is
  near full, while lifecycle events have reserved headroom. No UI channel
  error propagates into the engine runtime.
- Android manifest `android/app/src/main/AndroidManifest.xml:52-61` —
  `stopWithTask="false"`, one process, no exported service, no auto-stop on
  task removal. Activity destruction does not stop the service. Process death
  (OOM/ANR/OEM kill) is distinct from an in-process restart and will be
  recorded from `ActivityManager.getHistoricalProcessExitReasons` in Phase 2.

## Restart call-graph table

All paths use repository-relative paths. Line numbers are at the baseline
commit. "No-op" means no tunnel/engine effect.

### Android Activity, Application, Compose, tile, and settings

| Call site | Caller / trigger | Condition | Effect |
|---|---|---|---|
| `MainActivity.kt:70-88` (`onCreate`) | Activity creation | always | Loads settings off-main, requests notification permission, sets Compose. No VPN start/stop. |
| `MainActivity.kt:91-101` (`onStart`, `onResume`) | UI foreground | always | `setUiForeground(true)` and `refreshEngineSnapshot`; status/log reads only. **No restart.** |
| `MainActivity.kt:103-108` (`onStop`) | UI background | always | UI foreground false; cancels refresh job. **No service action.** |
| `MainActivity.kt:245-252` (`onDestroy`) | Activity destruction | always | Cancel refresh/UI callbacks. **No service/engine action.** |
| `MainActivity.kt:125-142` (`toggleVpn`) | explicit power tap | snapshot active or service `isRunning` | `NetRustState.stats("disconnecting")`, arms UI watchdog, calls `stopTunnel` → `ACTION_STOP`. No start. |
| `MainActivity.kt:195-224` (`startTunnel`, `:218`) | explicit connect / consent result | user requested start | Builds `startIntent`, `startForegroundService`. Only explicit path. |
| `MainActivity.kt:226-230` (`stopTunnel`, `:229`) | explicit disconnect tap | user requested stop | `startService(ACTION_STOP)`. Only explicit path. |
| `MainActivity.kt:53-64` consent callback → `startTunnel` | system VPN consent result OK | user had requested connect | Same explicit start path.
| `MainActivity.kt:163-193` (`connectSelectedProfile`, `requestVpnConsent`) | Free Nodes connect / consent needed | explicit action | Consent then start; no automatic path. |
| `NetRustTileService.kt:37-40` (`onStartListening`) | tile visible | always | Refreshes label only. No tunnel action. |
| `NetRustTileService.kt:42-66` (`onClick`) | explicit tile tap | snapshot active/service running | If active: Disconnecting state + `startService(ACTION_STOP)`. If inactive: resolves profile, then consent/start path. |
| `NetRustTileService.kt:68-115` (`requestStart`, `:108`) | explicit tile tap | consent already granted | `startForegroundService(ACTION_START)`. |
| `NetRustTileService.kt:164-168` (`onDestroy`) | tile destroyed | always | Cancel refresh handler/scope only. No VPN action. |
| `SettingsScreen.kt:151-192` (`DisposableEffect`) | Settings composition / Shizuku binder listener | binder/permission callback | Updates status; when permission granted and connected, sends hotspot sync at `:170`. No main VPN start/stop. |
| `SettingsScreen.kt:195-201` (`syncHotspotBridge`, `:198`) | explicit hotspot toggle/permission | snapshot.connected | `startService(ACTION_SYNC_HOTSPOT)`, bridge only; main tunnel untouched. |
| `SettingsScreen.kt:211-253` (`persistLan`, `:242/:249`) | explicit LAN field edits | live tunnel + valid auth | Saves settings, sends `ACTION_SYNC_LAN` immediately/700 ms later. This causes service session rebind at `NetRustVpnService.kt:1277-1332`, but only on user edit, not recomposition/resume. |
| `SettingsScreen.kt:255-293` (`enableHotspot`/`disableHotspot`) | explicit Shizuku toggle | explicit action | Updates hotspot store and sends hotspot sync; no main VPN replacement. |
| `NetRustApp.kt:57-64` (`LaunchedEffect(Unit)`) | first composition | once per process/UI | Warms FFI singleton off-main, starts update checker. No tunnel start/stop. |
| `HomeScreen.kt:82-105,387-399` | composition/state change | snapshot due | Loads profiles/LAN or ticks uptime. No service calls. |
| `ProfilesScreen.kt:110`, `RoutingScreen.kt:104`, `FreeNodesScreen.kt:443` | composition effects | once | Loaders/ping controllers only. No VPN tunnel calls. |
| `State.kt:46-63` (`runEngineIo`) + `EngineHolder.engine()` | UI background read/warm-up | engine not yet created | Creates the singleton engine once; never starts a tunnel. |
| `State.kt:307-321` (`armDisconnectWatchdog`) → `NetRustVpnService.forceStopped` | explicit stop/error path | UI stuck in Disconnecting/Error for 2.5 s | `forceStopped` (`NetRustVpnService.kt:198-208`) clears `isRunning`, cancels notification, calls `stopService` at `:204`. Not on resume. |
| `AndroidManifest.xml:52-61` | manifest | service declaration | `stopWithTask=false`, single process, `foregroundServiceType=systemExempted`. No alternative start entry. |
| `NetRustVpnService.kt:1764-1769` (`buildNotification`) | notification content tap | explicit tap | Activity PendingIntent with no service action; only opens activity. Notification STOP action at `:1758-1763` is explicit user stop. |

### Android VPN service

| Call site | Caller / trigger | Condition | Effect |
|---|---|---|---|
| `NetRustVpnService.kt:353-378` (`onCreate`) | Android creates service | first instance | `startForeground(Preparing)`, registers network callback, attaches host; no engine start. |
| `:407-418` (`ACTION_STOP`) | explicit STOP intent | always | Increments epoch, cancels command job, calls `stopVpnAndService`. |
| `:419-434` (`ACTION_SYNC_HOTSPOT`) | explicit hotspot sync | live session | Starts/stops hotspot bridge only. |
| `:435-444` (`ACTION_SYNC_LAN`) | explicit LAN sync | live session | Calls `syncLanSettings` (full replacement) only when changed. |
| `:447-468` (fallthrough START/null/unknown) | service intent | any fallthrough | Fast duplicate check (`:451-463`) then `launchCommand(handleStartCommand)`; **null/unknown currently enters start path**. |
| `:471-480` (`launchCommand`) | START/STOP command | new command | Increments `commandEpoch`, cancels prior `commandJob`, serializes via `commandMutex`. A cancel can abort an in-flight config/read/start. |
| `:501-593` (`handleStartCommand`) | service IO command | after store reads | Compares config at `:541-585`. Duplicate (`:553-589`) logs and returns; changed config bumps `generation`, cancels connect/reconnect, clears `isRunning`, calls `startForeground(Connecting)` and `connect` at `:592`. |
| `:612-838` (`connect`) | accepted start / LAN sync / network fallback / error reconnect | under `vpnMutex` and token current | If previous session (`:629-647`): release locks, `stopVpn` at `:640`, `stopEngine` at `:643`, close TUN, 250 ms delay. Then `establishSingleFlight` (`:685`) → `Builder.establish()` at `:1468`; start Rust engine at `:747`; startup watchdog at `:735`; on success `isRunning=true` and meter/locks. **Full TUN/engine replacement.** |
| `:1277-1332` (`syncLanSettings`) | explicit LAN settings edit | settings differ and service live | Bumps generation, sets connecting, cancels jobs, stops bridge/meter, calls `connect` at `:1323`. Full session replacement. |
| `:908-967` (`onPhysicalNetworkChanged`) | network callback from `:336/:345` | live and 5 s debounce passes | Calls FFI `notifyNetworkChanged` at `:920`; if accepted, Rust retires/rebuilds route. If not accepted: sets `isRunning=false` (`:939`), release locks (`:949`), stops engine (`:953`), delays 250 ms (`:955`), and calls `connect` (`:957`) — full replacement. No identity check. |
| `:329-351` (network callbacks) | Android connectivity events | non-VPN callbacks | `onAvailable` and `onCapabilitiesChanged` call `onPhysicalNetworkChanged`; `onLost` only logs. No handle/signature comparison. |
| `:978-1010` (`startMeter`) | connected state / timer | connected and token current | Polls engine status/UID traffic; no engine start/stop. |
| `:1147-1215` (`stopVpnAndService`) | STOP intent/tile/activity, revocation, error fallback, UI watchdog `forceStopped` stopService | any stop | Increments generation, sets stopping, closes TUN at `:1174`, cancels jobs, stops meter/bridge, arms UI watchdog, calls bounded native `stopVpn` at `:1195`, closes again, then `finishStop` (`:1241-1255`) resets UI, clears credentials, `stopSelf`. Duplicate stop calls `finishStop` at `:1156-1158`. |
| `:1401-1409` (`onRevoke`) | Android revokes VPN | always | Logs and calls `stopVpnAndService`. |
| `:1416-1419` (`stopEngine`) | `connect` replacement, `fail`, error reconnect | caller holds engine mutex (or reconnect job) | `engineStarted=false`; FFI `stopVpn` at `:1418`. |
| `:1504-1553` (`onDestroy`) | Android destroys service | always | Increments generation, stops UI state, closes TUN, unregisters callback, releases locks, cancels jobs/scope, detaches host, calls `stopVpn` on worker at `:1544`, `stopSelf`. No `onTaskRemoved` override exists. |
| `:1574-1684` (`onStats`) | Rust FFI callback | service live | `connected`: meter/locks (`:1595-1601`). `reconnecting`: notification only (`:1603-1608`). `error`: release locks, stop bridge, cancel connect, then schedule full `connect` replacement (`:1623-1655`) or `stopVpnAndService` (`:1664-1673`). This is an extra churn path on upstream errors. |
| `:198-208` (`forceStopped`) | UI disconnect watchdog only | after 2.5 s stuck stop/error | Sets `isRunning=false`, cancels notification, calls `stopService` at `:204`. |
| `:1468` (`establishSingleFlight`) | `connect` only | under lifecycle lock/token current | Closes old TUN (`:1466`), `Builder.establish()`, publishes descriptor or closes it on stale token. |

### FFI bridge (`crates/netrust-ffi/src/lib.rs`)

| Call site | Caller / trigger | Condition | Effect |
|---|---|---|---|
| `648-677` (`NetRustEngine::new`) | first UI/service attach | process first engine | Installs socket protector and creates singleton runtime/status/log state. No session. |
| `728-736` (`notify_network_changed`) | Android network callback at service `:920` | active stop_signals present | `EngineControl::notify_network_changed()` try-sends `NotifyNetworkChanged`. No handle identity/dedupe today. |
| `858-913` (`start_vpn`, `start_vpn_with_mtu`) | callers; service uses `start_vpn_with_lan` | validates/forwards | Delegates to `start_vpn_with_lan`; no idempotency layer. |
| `926-1021` (`start_vpn_with_lan`) | service `connect` at `:747` | no concurrent start / no committed session | Validates args, wraps TUN fd, begins new session at `:1008`. |
| `1342-1549` (`begin_session`) | `start_vpn_with_lan` only | Android build and engine accepts profile | Spawns engine (`:1373`), connects (`:1385`), waits for connected (`:1398`), spawns event pump (`:1414`), creates TUN runtime (`:1447`), attaches TUN (`:1473`), commits session (`:1503-1527`), reports connected (`:1546-1547`). |
| `1034-1129` (`stop_vpn`) | service at `:640,:1225,:1418,:1544` | always | Sets stop_requested, signals stop hub (`:1049`), takes session under lifecycle lock (`:1051-1082`), takes hotspot, resets traffic/status, calls `host.on_stats(disconnected)` (`:1097`), spawns `netrust-stop-vpn` worker (`:1110-1122`) to run `Session::shut_down` (`:599-635`). |
| `1552-1567` (`Drop for NetRustEngine`) | engine object dropped | session present | Signals stop; no join. Activity never drops the singleton today. |
| `1576-1585` (`StartingGuard::drop`) | startup errors/cancellation | always | Clears `starting` flag; no route side effect. |
| `1592-1632` (`await_connected`) | startup | stop requested / Failed / timeout | Calls `engine.shutdown_in_background` / `shutdown`; returns error. |
| `1636-1651` (`pump_events`) | startup | until pump stop | Drains engine events via `forward_event`; then `engine.shutdown()` (`:1649`). UI callbacks do not flow back into engine controls. |
| `1658-1707` (`forward_event`) | pump/await connected | event | `Connecting`/`Reconnecting`/`Connected`/`Disconnected`/`Failed` update status and `on_stats`; logs/ traffic forwarded. `Reconnecting` currently only sets state (`:1669-1672`). |
| `1712-1735` (`attach_tun`) | `begin_session` | Android | Calls `tun_mode::start_with_fd` (`:1721`); watches TUN failure bridge and calls `tun.stop` at `:1732`. |
| `1755-1765` (`wait_for_bridge_failure`) | attach_tun | failure watch | Resolves failure string; no direct restart. |

### Core engine and routes (`crates/netrust-core/src/core/xray_engine.rs` unless noted)

| Call site | Caller / trigger | Condition | Effect |
|---|---|---|---|
| `706-759` (`EngineHandle::spawn_with_traffic`) | desktop state engine creation / FFI `begin_session` | init | Spawns `netrust-engine` thread and Tokio runtime (`:719-741`), channel capacities 256/4096; no route yet. |
| `774-795` (`EngineHandle::connect`) | desktop `dispatch_pending` at `ui/mod.rs:688` | command queue has room | try-sends `Connect`; replaces active route inside supervisor. |
| `809-813` (`EngineHandle::disconnect`) | desktop explicit stop / watchdog at `ui/mod.rs:675,253,280` | queue has room | try-sends `Disconnect`. |
| `842-847` (`signal_stop`) | FFI stop/shutdown, `EngineHandle::shutdown` | always | watch stop signal + best-effort Disconnect. |
| `854-867` (`EngineHandle::shutdown`) | desktop shutdown, FFI `Session::shut_down` via engine drop | always | clears DNS caches, signals stop, joins engine thread. |
| `873-885` (`shutdown_in_background`) | FFI cancellation/timeout paths | on error/timeout | spawns detached `netrust-engine-stop` worker calling shutdown. |
| `888-892` (`Drop for EngineHandle`) | handle dropped | always | calls `shutdown`. |
| `1936-1955` (`run_engine` setup) | engine thread | init | Creates 5 s route health, 60 s maintenance, optional watchdog/reconnect state. |
| `1962-2013` (`EngineCommand::Connect`) | FFI/desktop start; also desktop replacement after watchdog retry | queued | Cancels probes, clears DNS, stops active route at `:1980-1983`, stops startup, sets model, sends Connecting, spawns `spawn_prepare` at `:2003-2011`. |
| `2014-2036` (`EngineCommand::Disconnect`) | FFI/desktop explicit stop | queued | Posts Disconnected, cancels probes/startup, stops active route, clears DNS. |
| `2037-2065` (`NotifyNetworkChanged`) | FFI `notify_network_changed` | active spec; active or reconnect state | If active: `retire_active_route` at `:2044-2053` with immediate reconnect. If reconnect pending: advances timer. **No network identity dedupe today.** |
| `2066-2087` (probe commands) | FFI/desktop test/probe requests | queued | Profile/host probes; no main tunnel replacement. |
| `2090-2116` (route health tick) | 5 s interval | active route | Checks task finished (`:2091-2094`) or `watchdog.check` (`:2095-2101`). Any returned reason calls `retire_active_route` at `:2105-2114`. **Primary false-restart trigger.** |
| `2117-2122` (maintenance tick) | 60 s interval | active route | Only DNS cache maintenance; does not evict live flows/routes. |
| `2123-2146` (reconnect timer) | `reconnect.next_at` | no active route / startup | Spawns `spawn_prepare` at `:2143`. |
| `2147-2256` (`ready_rx`) | startup/reconnect result | generation matches | On success spawns `proxy_server::serve` at `:2177-2186`, installs `ActiveRoute` at `:2188-2194`, sets `Connected` at `:2207`, spawns preflight probe `:2209-2214`. On failure: reconnect retry at `:2231-2249`, or `Failed` at `:2252`. |
| `2257-2283` (TUN failure) | `tun_failure` watch | active spec | Retires active route with failure reason at `:2264-2273`; otherwise stops startup/active and sends Failed at `:2275-2282`. |
| `2288-2293` (`run_engine` exit) | stop/commands closed | loop end | Cancels probes/startup, stops active route, clears DNS. |
| `1033-1066` (`retire_active_route`) | watchdog/network/TUN-failure paths | active route | Stops startup and active route, clears watchdog, arms reconnect (`:1052-1056`), sends `EngineEvent::Reconnecting` at `:1057`, logs. |
| `935-967` (`ActiveRoute::stop`) | retire/Disconnect/exit | route exists | Signals shutdown, clears iface pin, stops TUN and proxy task, aborts preflight probe, clears DNS. Cancels live relays. |
| `970-982` (`Drop for ActiveRoute`) | supervisor/route replacement | not explicitly stopped | Signals shutdown, aborts task/probe, drops TUN/pin/DNS. |
| `2394-2779` (`prepare_route`) | `spawn_prepare` via Connect/reconnect | route build | Clears pins, resolves/validates, builds connector (`:2580`), probe target (`:2582`), binds listener (`:2628-2633`), starts TUN (`:2711-2755`), returns PreparedRoute (`:2765-2779`). |
| `1008-1030` (`spawn_prepare`) | Connect/reconnect | supervisor | Spawns prepare task and sends ReadyRoute. |
| `2296-2305` (`stop_startup`) | Connect/Disconnect/retire/exit | startup handle present | Aborts and awaits startup task; cancels dial. |
| `2329-2381` (`spawn_preflight_probe`) | active route ready | route active | One-shot handshake probe; logs only, does **not** restart. |
| `xray_engine.rs:458-521` (`UpstreamWatchdog`) | route health tick | active | `check` returns immediate handshake failure or 15 s TX/no-RX stall. **No wake/probe/multi-failure guard.** |
| `xray_engine.rs:985-1006` (`SessionSpec`, `ReconnectState`) | Connect/reconnect | stored in supervisor | Replacement route state; no session ID or reason payload. |
| `crates/netrust-core/src/core/tun_mode.rs:875/1345/2214/2252` (`TunRuntime` stop/abort) | ActiveRoute stop/exit, TUN failure | route/TUN teardown | Aborts tun2proxy tasks and closes owned TUN descriptor; no 60 s flow sweep exists. |
| `crates/netrust-core/src/core/dns.rs` / `dns_cache.rs` maintenance | 60 s tick; route stop | cache entries | Bounded 1,024-entry caches; only expired-cache cleanup, not live tunnels. |

### Desktop UI / tray / watchdog

| Call site | Caller / trigger | Condition | Effect |
|---|---|---|---|
| `crates/netrust-desktop/src/ui/mod.rs:561-664` (`drain_engine_events`) | UI frame | events available | Applies state; `Disconnected`/`Failed` can call watchdog `on_disconnected`/`on_route_failed` (`:611-612,:628-629`); `Reconnecting` calls `on_route_rebuilding` (`:581-592`). |
| `ui/mod.rs:670-700` (`dispatch_pending`) | user/tray request queued | pending stop/connect/probe | `engine.disconnect()` at `:675`; `engine.connect()` at `:688`; watchdog records request at `:695`. Only explicit UI/tray or watchdog retry. |
| `ui/mod.rs:356-376` (`apply_tray_action`) | tray click | explicit action | ToggleConnection/SetProxyMode/SetTunMode/ShowWindow/Quit; only explicit toggle connects/stops. |
| `ui/mod.rs:935` (`App::ui`) | every frame | armed session | Calls `watchdog.tick`. |
| `ui/watchdog.rs:68-89` (`record_request`/`on_connected`) | explicit connect result | engine accepted/live | Advances `SESSION_EPOCH`, arms checks. |
| `ui/watchdog.rs:139-171` (`on_disconnected`/`on_route_failed`) | engine event | session intent armed and no user stop | `begin_recovery` and `engine.disconnect()` at `:170`; recovery `connect` happens later at `:319`. |
| `ui/watchdog.rs:174-229` (`tick`) | UI timer | armed connected | `wall_gap >= 45s` or dead listener/engine triggers `begin_recovery` and `engine.disconnect()` at `:211-217`. **Sleep/wake false restart.** |
| `ui/watchdog.rs:244-320` (`service_recovery`) | recovery tick | state disconnected/backoff elapsed | `engine.disconnect()` at `:253/:280`; after backoff calls `state.resume_connection` at `:319`. |
| `ui/routing.rs:406-410` and `ui/dashboard.rs:812-825` | explicit secondary profile/port change or toggle | secondary proxy active | Secondary proxy `spawn_start` only; not the primary VPN tunnel. |
| `ui/routing.rs:295-303`, `ui/dashboard.rs:700-826` | explicit settings | explicit user edit | Saves secondary proxy settings; no Auto re-connect on window resume. |
| `crates/netrust-desktop/src/updater.rs:153,174-189` | update check/download | explicit/auto update | App update message/download; not tunnel lifecycle. |

## Architectural conclusion used for Phase 3

The Android UI is already a read-only observer: no Activity, Compose effect,
tile refresh, or notification content PendingIntent starts or stops the tunnel.
The actual restart is caused inside the supervisor (RC-1), amplified by the
Android network callback (RC-2), service/config churn (RC-3/RC-4), and the
desktop wall-gap watchdog (RC-5). Therefore:

- Keep `MainActivity` and `NetRustVpnService` in one process. The service is
  the sole owner of `VpnService.Builder`, the TUN descriptor, and the FFI
  engine; a second `:vpn` process would require a new Binder/AIDL contract
  without removing the proven supervisor/network-callback fault. Single
  process is safe after eliminating all UI-triggered lifecycle calls and adding
  process-exit telemetry to distinguish OS kills.
- Make `NetRustVpnService` the sole Android tunnel owner; expose the native
  engine only through it. The Activity only reads lock-free snapshots.
- Replace raw JSON equality with a canonical SHA-256 tunnel-configuration hash
  computed from tunnel-affecting fields only.
- Treat Android network callbacks as observations of a physical-network
  identity, debounce real identity changes, and ignore capability-only noise.
- Add wake-grace, active probe, and consecutive-failure confirmation to the
  Rust watchdog; do not rebuild on a single failure or an idle/doze gap.
- Record every start/stop/replacement and core route decision in a bounded
  persistent lifecycle ring, including Android 11+ process exit reasons.

## Post-fix implementation record

The architecture above is implemented in the current working tree:

- **Supervisor (RC-1):** `UpstreamWatchdog` now requires an armed candidate
  plus consecutive failed active probes through the loopback listener
  (`measure_listener_rtt`/`spawn_health_probe`). A wake/Doze tick gap of 12 s resets
  baselines and grants 30 s grace (`WakeClockJumpIgnored`). The supervisor
  exports `EngineEvent::Reconnecting { reason, detail }` and
  `EngineEvent::Lifecycle { reason, detail }`. Active health probes are owned
  by `ActiveRoute` and aborted/awaited on stop or replacement.
- **Network callbacks (RC-2):** `NetworkChangeTracker` compares physical
  network handles and requires 800 ms settle for a new handle and 1.5 s
  confirmation for a lost handle. `onCapabilitiesChanged` and
  `onLinkPropertiesChanged` are observations only while the handle is
  unchanged; a same-handle recovery cancels a pending loss. Rust also ignores
  a repeated nonzero handle.
- **Canonical idempotency (RC-3):** `core::config_fingerprint` and FFI
  `tunnel_config_hashes` hash only tunnel-affecting profile/routing/settings
  fields. The service computes the hashes off-main, serializes duplicate
  starts under `commandMutex` without bumping `commandEpoch`, and uses
  `TunnelSessionPolicy` for the strict no-op decision. Allocates a persisted
  monotonic `session_id` only for a real replacement. A null `START_STICKY`
  intent records `IntentNullStickyRestart` and never starts a listener.
- **Service recovery (RC-4):** route-level recovery stays inside Rust and is
  reported as `Reconnecting`/`Lifecycle`, never a full TUN replacement. A
  terminal TUN/config failure enters the existing bounded full-session
  fallback with an explicit `UpstreamError`/`FatalCrash` reason and a new
  session id. LAN sharing is the sole settings-triggered listener replacement
  and is reachable only from explicit Settings edits (`LanSettingsChanged`).
- **Stale-callback fence:** the FFI controller carries a monotonic callback
  epoch. Stop and every new start increment it; the pre-commit wait and event
  pump stop forwarding once their epoch is stale. A late `Connected`, `Error`,
  or log event from a retired session therefore cannot republish status or
  trigger Android's error fallback against its replacement.
- **Desktop (RC-5):** `ui/watchdog.rs` no longer treats a wall-clock sleep gap
  as a disconnect. It recovers only on a dead engine/thread/listener and
  leaves upstream liveness, wake grace, and probes to the core supervisor.
- **Process boundary decision:** UI and VPN service remain in one Android
  process. The audit found no UI lifecycle path that invokes start/reload/
  applyConfig; moving only the service to `:vpn` would split `VpnService`
  `protect(fd)`/TUN ownership from the engine and require an AIDL/Messenger
  bridge for every socket-protect callback without removing the supervisor or
  network-callback faults. Process death (OOM/ANR/OEM kill) is recorded from
  `ActivityManager.getHistoricalProcessExitReasons()` so it is distinguishable
  from an in-process restart.

## Diagnostics and verification

- On-device, open **Logs → Copy diag**; the action reads the last 120
  lifecycle lines off-main and appends the visible engine log ring. The
  persistent file is app-private:
  `/data/user/0/com.netrust.app/files/lifecycle_diag.log`.
- On a debuggable build, `adb shell run-as com.netrust.app cat
  files/lifecycle_diag.log`; on a release build use **Copy diag** (or a rooted
  shell) because release APK debuggability is off.
- Each JSON line contains `wall_ms`, `elapsed_ms`, `pid`, `session_id`,
  `uptime_ms`, `scope`, `reason`, and a bounded `detail`. `ProcessStart`
  contributes `pid`; Android 11+ `ProcessExitInfo` lines include
  `reason`, `status`, `importance`, `pss`, `rss`, and timestamp.
- Regression coverage: canonical hash/profile/routing/settings tests in
  `core::config_fingerprint`; watchdog probe/wake/idle/event-headroom tests in
  `xray_engine`; FFI lifecycle-reason and concurrent lock-free status tests;
  Android JVM tests for `NetworkChangeTracker` and `TunnelSessionPolicy`.
  Android CI runs `testStandardDebugUnitTest` before building the release APK
  (and `testLegacyDebugUnitTest` for the Android 7.0+ legacy flavor).
