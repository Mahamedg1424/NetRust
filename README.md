# NetRust

**Cross-platform Rust proxy and VPN client: one protocol engine, a native egui desktop app for Windows and Linux, and a Kotlin / Jetpack Compose Android app.**

![Version](https://img.shields.io/badge/version-v0.32.2-2ea44f?style=flat-square)
![Platforms](https://img.shields.io/badge/platforms-Windows%20%7C%20Linux%20%7C%20Android-3b82f6?style=flat-square)
![Core](https://img.shields.io/badge/core-Rust-EA580C?style=flat-square)
![Android UI](https://img.shields.io/badge/Android%20UI-Kotlin%20%2F%20Jetpack%20Compose-7F52FF?style=flat-square)
[![Community](https://img.shields.io/badge/Telegram-%40net__rust-26A5E4?style=flat-square&logo=telegram&logoColor=white)](https://t.me/net_rust)

## Overview

NetRust is a split-architecture proxy client. The shared Rust engine in `crates/netrust-core` owns parsing, protocol handshakes, TUN bridging, routing, DNS, and update verification. The desktop binary and the Android app are thin hosts that render state and forward user commands. Android reaches the engine through a UniFFI bridge while Kotlin keeps ownership of the `VpnService` lifecycle.

The client can run in three modes:

- **Local proxy:** a mixed SOCKS5 / HTTP listener on loopback for browsers, apps, or another device on the LAN.
- **System TUN:** a full L3 tunnel created with `tun2proxy`, with policy-filtered DNS and route cleanup on shutdown.
- **Android VPN:** a `VpnService` TUN where every engine-created socket is protected before it dials.

## Supported Protocols

| Protocol or transport | Details |
|---|---|
| **VLESS**, **VMess**, **Trojan**, **Shadowsocks** | TCP, WebSocket, gRPC, and HTTP/2, with TLS / REALITY and transport settings applied when the profile carries them. |
| **XHTTP / SplitHTTP** | Xray-compatible transport selected with `type=xhttp` or `type=splithttp`. |
| **SSH** | Password and private-key authentication with per-connection `direct-tcpip` forwarding. |
| **SOCKS5** and **HTTP** | Upstream proxy profiles and the local mixed listener, including HTTP CONNECT and plain-HTTP absolute-form requests. |
| **Slipstream** | QUIC over DNS, plus **Slipstream + SSH** chaining. Android uses the same DNS QNAME-budget MTU as desktop. |
| **Subscriptions and sharing** | VLESS / VMess / Trojan / Shadowsocks / SSH / SOCKS5 / HTTP URI import, batch paste, Android Base64 subscription decoding, and QR export. |

## Key Features

### Core engine (`netrust-core`)

- **System-wide L3 TUN** through `tun2proxy`, with a privileged sudo worker on Linux (unless the process already runs as root) and an elevated process on Windows.
- **Mixed local proxy** serving SOCKS5, HTTP CONNECT, and plain-HTTP absolute-form requests from one listener.
- **IPv4-first Happy Eyeballs dialing:** resolve once, deduplicate, order IPv4 before IPv6, and stagger attempts by 250 ms. Raced attempts use a 4 s budget; the only candidate or final fallback gets 12 s, so blocked CDN edges fail over quickly without cutting off single-IP servers.
- **High-throughput relay:** 64 KiB `copy_bidirectional_with_sizes` buffers per direction and `TCP_NODELAY` on accepted clients and every outbound TCP socket.
- **Ordered routing rules** for domains and IPs with `proxy`, `direct`, and `block` actions, optional IPv4/IPv6 pinning, and policy-filtered DNS answers.
- **TLS SNI and HTTP Host sniffing** so domain rules still match connections that arrive as raw IP destinations in TUN mode.
- **Real-time log stream** with bounded retention and 5-second duplicate suppression for repeated proxy errors.
- **Latency probing** with a two-phase steady-state RTT measurement.
- **LAN / hotspot sharing:** the mixed listener can bind `0.0.0.0:<lan_port>` with optional SOCKS5 and HTTP Basic auth.
- **Profile import and export:** URI paste, batch import, Android Base64 subscription decoding, and desktop QR export.
- **Persistent profiles and settings** in JSON with atomic writes, fail-closed schema handling, and user-only permissions on Unix.

### Desktop app (`netrust-desktop`)

- Native **eframe / egui** interface with seven pages: Home, Profiles, Routing, Tools, Logs, Settings, and Info.
- **Virtualized, cached lists:** the Profiles and Logs pages render only visible rows, reuse filtered indices and wrapped-row geometry, and avoid per-frame profile clones.
- **Tabbed profile editor:** sticky header with live protocol/security pills, Copy URI, Cancel, and Save; Connection, Transport, Security, and Advanced tabs with protocol-aware fields and no nested scroll.
- **Immediate lifecycle feedback:** Start and Stop publish Starting / Stopping on the next frame; disconnect clears the source pin and aborts relays within a 200 ms grace period while TUN and system-proxy teardown run concurrently.
- **System tray** quick-hide and restore: native Win32 notification area on Windows, StatusNotifierItem over D-Bus on Linux. Windows tray and menu events call the shared egui context directly, so icon clicks wake the UI immediately.
- **Windows physical-NIC pinning** with `IP_UNICAST_IF` / `IPV6_UNICAST_IF` and an explicit bind to the physical LAN IPv4, preventing Wintun's metric-1 `198.19.255.1` from being selected as the source for upstream packets.
- **Single-instance guard**, optional system-proxy control, QR export, profile editor, and a live traffic chart.
- **Idle working-set trimming** while the window sits in the tray, deferred five seconds after hiding so a quick restore stays warm and then re-trimmed every 30 seconds.

### Android app (`android/`)

- **Jetpack Compose** interface with Material 3 styling, a foreground VPN service, and a Quick Settings tile.
- **`VpnService` L3 TUN** with per-socket `protect(fd)` callbacks into the Rust engine, so proxy traffic cannot loop back into the tunnel.
- **Binder-first Shizuku / Nightzuku integration** for the Android 11+ hidden test-network hotspot bridge; standard VPN use needs no root or Shizuku.
- **QNAME-budgeted Slipstream** QUIC-over-DNS with segmentation offload disabled on Android and the DNS QNAME MTU enforced before QUIC starts.
- **Base64 subscription import**, routing editor, live logs, and in-app APK updates.

### Built-in updater

- Both apps read the same `latest.json` release manifest from GitHub Releases.
- The manifest carries the release version, Android `versionCode`, mandatory flag, changelog, and Linux, Windows, and Android URLs plus SHA-256 digests.
- Downloads are hashed before use. Windows and Linux desktop builds replace their executable after the tunnel and system proxy stop; Android hands the verified APK to the system package installer.
- Desktop checks shortly after the first frame and every 12 hours; both apps also expose a manual **Check for Updates** action.

## Project Architecture

| Path | Package or role | Responsibility |
|---|---|---|
| `crates/netrust-core` | `netrust-core` | Engine library: URI parser, models, storage, protocol clients, mixed proxy, TUN bridge, DNS, routing, traffic counters, update manifest, Slipstream support. |
| `crates/netrust-desktop` | `netrust-desktop` | The `netrust` binary: eframe / egui UI, tray integration, system proxy, desktop updater, Windows icon and UAC manifest. |
| `crates/netrust-ffi` | `netrust-ffi` | UniFFI bridge exposing `NetRustEngine` and the `AndroidVpnHost` callback interface. A thin adapter over `netrust-core` with no Android types in Rust. |
| `android/` | `com.netrust.app` | Kotlin / Compose UI, `VpnService`, Quick Settings tile, Shizuku / Nightzuku hotspot bridge, Gradle build. |
| `crates/quinn-proto` | Patched dependency | QUIC fork with an MTU floor that allows the sub-1200 initial and minimum MTU required by DNS-framed Slipstream. |
| `vendor/meow-transport` | Patched dependency | Transport stack used by the VLESS / VMess / Trojan clients. |
| `vendor/slipstream-rust` | Patched dependency | Slipstream QUIC-over-DNS client and picoquic build. |
| `vendor/ipstack` | Patched dependency | TUN userspace stack with the upstream Wintun packaging issue worked around. |
| `release_builds/` | Build assets | `wintun.dll` for Windows TUN, plus local release artifacts. |
| `.github/workflows/` | CI | Desktop builds, Android debug APK, tagged releases, and `latest.json` generation. |
| `SPEC.md` | Contract | Detailed architecture, security boundaries, protocol behavior, and test expectations. |

The workspace is Rust 2024, pinned to Rust 1.95 or newer, with three members. Vendored and patched crates are path dependencies behind the root `[patch]` table, not workspace members. `Cargo.lock` is committed.

## Platform Support

| Platform | Requirements | Distribution |
|---|---|---|
| **Windows** | Windows 10 or 11, x86-64. The executable requests Administrator at launch for TUN route changes. | `netrust-<version>-desktop-windows-x86_64.zip` from GitHub Releases. |
| **Linux** | x86-64, X11 or Wayland desktop libraries. TUN mode uses a sudo worker unless the process already runs as root. | `netrust-<version>-desktop-linux-x86_64.zip` from GitHub Releases. |
| **Android** | Android 8.0+ (API 26), arm64-v8a or x86_64. Android 11+ for the Shizuku hotspot bridge. | `netrust-<version>-android-arm64.apk` from GitHub Releases. |

Current release: **NetRust 0.32.2**, Android `versionCode = 3202`, spec version **0.21**.

## Installation and First Run

### Windows desktop

1. Download `netrust-<version>-desktop-windows-x86_64.zip` from the latest GitHub Release and replace `<version>` with the release version.
2. Extract the whole archive. Keep `netrust.exe`, `wintun.dll`, and the bundled OpenSSL DLLs in the same folder.
3. Run `netrust.exe`. Windows shows the UAC prompt because the embedded manifest requests Administrator for TUN route changes.
4. Open **Profiles**, paste one or more share URIs, then connect from **Home**.

### Android

1. Download `netrust-<version>-android-arm64.apk` from the latest GitHub Release and replace `<version>` with the release version.
2. Allow installation from the browser or file manager, then open the APK.
3. Grant the VPN consent prompt and the notification permission used by the foreground service.
4. Import a profile by URI, batch paste, or Base64 subscription, then connect.
5. For hotspot sharing on Android 11+, install and start Shizuku or a compatible Nightzuku build, authorize NetRust, and enable the hotspot bridge in Settings. Standard VPN use does not require Shizuku.

### Linux desktop

Download `netrust-<version>-desktop-linux-x86_64.zip` from the latest GitHub Release and replace `<version>` with the release version. The archive contains `netrust`, `SPEC.md`, and the portable OpenSSL 3 shared libraries. Extract the whole archive, keep `libssl.so.3` and `libcrypto.so.3` next to the binary, then run `./netrust`. Alternatively, build from source as described below. TUN mode starts a sudo worker; the local proxy mode does not.

### Updates

- **Desktop:** open **Info** and choose **Check for Updates**. The app also checks after startup and every 12 hours.
- **Android:** open **Settings** and choose **Check for Updates**.
- A newer release shows its changelog first. The download is SHA-256 verified before installation; an interrupted or tampered download is rejected.

## Building from Source

### Common prerequisites

- Rust stable **1.95+** with `rustfmt` and `clippy`.
- CMake and a C/C++ toolchain.
- libclang for `bindgen`. Set `LIBCLANG_PATH` when it is outside the default search path.
- OpenSSL 3 development files, or the platform-specific setup below.

Repository quality gates:

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo test --workspace --all-features
cargo build --release -p netrust-desktop --locked
```

Most tests are inline `#[cfg(test)]` modules, so a filtered run works with `cargo test <filter>`.

### Windows (MSVC + vcpkg + NASM)

Run the build from an **x64 Native Tools Command Prompt for VS 2022** (or after running `vcvars64.bat`) so `cl.exe`, `link.exe`, and the Windows SDK are on `PATH`.

Install:

- Visual Studio 2022 Build Tools with the **Desktop development with C++** workload (MSVC and Windows SDK).
- LLVM, for `libclang.dll`.
- NASM, on `PATH`.
- CMake.
- MSYS2 with `mingw-w64-x86_64-binutils` for `windres` and `mingw-w64-x86_64-pkgconf` for `pkgconf`.
- vcpkg with `openssl:x64-windows`.

```powershell
vcpkg install openssl:x64-windows

$env:OPENSSL_ROOT_DIR = "C:\vcpkg\installed\x64-windows"
$env:OPENSSL_DIR = $env:OPENSSL_ROOT_DIR
$env:OPENSSL_INCLUDE_DIR = "$env:OPENSSL_ROOT_DIR\include"
$env:OPENSSL_LIB_DIR = "$env:OPENSSL_ROOT_DIR\lib"
$env:OPENSSL_STATIC = "0"
$env:OPENSSL_NO_VENDOR = "1"
$env:PKG_CONFIG_PATH = "$env:OPENSSL_ROOT_DIR\lib\pkgconfig"
$env:PKG_CONFIG_LIBDIR = $env:PKG_CONFIG_PATH
$env:LIBCLANG_PATH = "C:\Program Files\LLVM\bin"
$env:WINDRES = "C:\msys64\mingw64\bin\windres.exe"
$env:RC = $env:WINDRES

cargo build --release -p netrust-desktop --locked
```

The binary is `target\release\netrust.exe`. Windows TUN resolves `wintun.dll` next to the executable:

```powershell
New-Item -ItemType Directory -Force staging | Out-Null
Copy-Item target\release\netrust.exe staging\
Copy-Item release_builds\wintun.dll staging\
Copy-Item "$env:OPENSSL_ROOT_DIR\bin\*.dll" staging\
$version = "0.32.2"
Compress-Archive -Path staging\* -DestinationPath "netrust-$version-desktop-windows-x86_64.zip" -Force
```

The release workflow builds with `RUSTFLAGS="-C target-cpu=x86-64"` so the binary runs on pre-AVX2 CPUs.

### Linux

Install the native desktop dependencies and OpenSSL 3 development files:

```bash
sudo apt-get update
sudo apt-get install -y --no-install-recommends \
  pkg-config libdbus-1-dev cmake clang libclang-dev libssl-dev \
  libx11-dev libxcursor-dev libxrandr-dev libxi-dev \
  libxinerama-dev libxkbcommon-dev libwayland-dev

cargo build --release -p netrust-desktop --locked
```

For a redistributable binary, the CI workflow builds OpenSSL 3.5.5 from source with a baseline x86-64 ISA, then bundles `libssl.so.3` and `libcrypto.so.3` next to `netrust`. The binary uses an `$ORIGIN` runtime search path, so the libraries must stay in the same directory.

### Android (cargo-ndk + Gradle)

Install:

- JDK 17.
- Android SDK platform 35 and build-tools 35.0.0.
- Android NDK **27.2.12479018**.
- Rust targets `aarch64-linux-android` and `x86_64-linux-android`.
- `cargo-ndk` 4.1 or newer, for `--link-libcxx-shared`.

```bash
rustup target add aarch64-linux-android x86_64-linux-android
cargo install cargo-ndk

export ANDROID_HOME="$HOME/Android/Sdk"
export ANDROID_NDK_HOME="$ANDROID_HOME/ndk/27.2.12479018"

cd android
./build-rust.sh
./gradlew assembleRelease
```

`build-rust.sh` builds `libnetrust_ffi.so` for arm64-v8a and x86_64, copies `libc++_shared.so`, and generates the Kotlin UniFFI bindings. The release APK is `android/app/build/outputs/apk/release/app-release.apk`; use `./gradlew assembleDebug` for a debug build.

Release signing reads `ANDROID_KEYSTORE_PATH`, `ANDROID_KEYSTORE_PASSWORD`, `ANDROID_KEY_ALIAS`, and `ANDROID_KEY_PASSWORD`. The release workflow maps those from repository secrets and falls back to the checked-in CI key when they are absent.

## Configuration and Security

- Profiles and settings are stored as JSON in the platform user configuration directory. Set `NETRUST_CONFIG_DIR` to isolate a test instance.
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
| NetRust application and workspace | 0.32.2 |
| Android `versionCode` / `versionName` | 3202 / `0.32.2` |
| Spec version | 0.21 |
| Rust edition / minimum toolchain | 2024 / 1.95 |
| Android min / target SDK | 26 / 35 |
