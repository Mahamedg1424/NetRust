# NetRust v0.45.0-nightly.4 full audit

Date: 2026-12-20
Baseline: `7f905ec` (`v0.45.0-nightly.3`) plus scoped-export commit `e831e3b`
Target: `0.45.0-nightly.4`, Android `versionCode = 4503`

## Scope and method

This audit covered the profile archive/QR path end to end (Rust core, UniFFI
bridge, desktop shell, Android Compose shell), the nightly release pipeline and
its isolation from the stable channel, manifest/version references, and the
existing lifecycle/lock-free status constraints. Findings below are limited to
issues verified from source or CI diagnostics; no issue is marked fixed merely
because a code path exists. Local Windows verification intentionally did not
compile `boring-sys`/`ring`; full compilation and tests run in GitHub Actions.

## Findings

| ID | Severity | File:line | Issue / risk | Status |
|---|---|---|---|---|
| F01 | High | `crates/netrust-desktop/src/ui/mod.rs:1041-1060` | Only `hidden_in_tray` took the off-screen branch. A connected but minimized window stayed in the visible render path and scheduled 50 ms (Home) or 250 ms (other pages) repaint timers indefinitely. | **Fixed** — derive `viewport().minimized`, route it through `should_suspend_ui_rendering(hidden, minimized)`, and add a pure regression test at `mod.rs:1881-1885`. |
| F02 | High | `crates/netrust-desktop/src/ui/profiles.rs:2409` | The QR backing square was painted with `CornerRadius::same(4)`. In a dark theme the rounded corners cut white pixels out of the four-module quiet zone, risking scanner misreads. | **Fixed** — paint with `CornerRadius::ZERO`; modules are direct black rects with no filtering. |
| F03 | High | `android/app/src/main/java/com/netrust/app/ui/ProfilesScreen.kt:1206-1255` | Android QR used Compose `Canvas` with fractional cells and `cell + 0.5f` overlap, and offered no transfer route when a profile was too dense for a QR symbol. | **Fixed** — render an integer-pixel, nearest-neighbor ARGB bitmap off the UI thread (`QrCodec.kt:98-108`), display it with `FilterQuality.None`, and always keep a **Copy URI** fallback when URI export succeeds. |
| F04 | Medium | `crates/netrust-core/src/core/qr.rs:17`, `android/.../QrCodec.kt:31` | The advertised 2,953-byte QR limit exceeds the version-40-M byte-mode capacity of 2,331 bytes. A long credential-bearing URI could fail inside the encoder after being told it was under the limit. | **Fixed** — both host boundaries use the conservative 2,331-byte bound and fail before encoding with a UI-safe message; core boundary tests updated. |
| F05 | Medium | `android/app/src/main/java/com/netrust/app/ui/QrCodec.kt:127-137` | Gallery decoding accepted images up to 4096 px per side and decoded a full ARGB bitmap plus a full `IntArray` luminance copy, potentially allocating far more memory than needed on low-RAM devices. | **Fixed** — original dimensions remain bounded, then `inSampleSize` power-of-two subsampling caps the decoded side at 2048 px before allocation. |
| F06 | Medium | `android/app/src/main/java/com/netrust/app/ui/ProfilesScreen.kt:412-420` | Camera scanner result callbacks could arrive more than once for the same decoded frame and race to launch duplicate archive/QR imports. | **Fixed** — a monotonic 700 ms timestamp gate coalesces duplicate callbacks before starting an import coroutine. Torch is explicitly off at launch (`ProfilesScreen.kt:622`) and remains controlled by the embedded ZXing scanner. |
| F07 | Medium | `crates/netrust-core/src/core/profile_file.rs:566-572` | For an unlocked `.nr`, the base64-decoded compressed payload contains credentials but was held in a plain `Vec<u8>` until the function returned. | **Fixed** — decoded payload now lives in `Zeroizing<Vec<u8>>`, matching the inflated plaintext and key handling. |
| F08 | Low | `crates/netrust-core/src/core/profile_file.rs:632-638` | A payload with a wrong `format` but version 1 was reported as `UnsupportedVersion(1)` instead of invalid data, obscuring diagnostics. | **Fixed** — format identifier and payload version are validated separately; wrong format returns `InvalidData`. |
| F09 | Low | `crates/netrust-desktop/src/ui/files.rs:296-307` | On successful scoped export the modal closed but the candidate-name snapshot and selected ID set stayed in the app until the next export. | **Fixed** — clear note, selection, and candidate snapshots immediately on success; passwords were already cleared. |
| F10 | Low | `crates/netrust-desktop/src/ui/profiles.rs:722-740` | Profile cards had no persistent visual distinction beyond a border tint and no row-level hover target; active/selected rows were harder to scan in long lists. | **Fixed** — added a slim left status rail (active/selected/neutral) and an inside accent outline on hover without changing the fixed row height or action width. |
| F11 | Low | `crates/netrust-desktop/src/ui/dashboard.rs:466-510`, `dashboard.rs:937-953` | Connect orb hover/connected emphasis snapped instantly and the traffic card had no at-a-glance connection-state pill. | **Fixed** — hover and connected emphasis now use 140–200 ms `animate_value_with_time` interpolation; the traffic header shows OFFLINE / CONNECTING / STREAMING / STOPPING. The breathing halo remains only on visible frames while connected. |
| F12 | Low | `android/.../HomeScreen.kt:126-148` | Home status title, hint, and color swapped abruptly on lifecycle state changes. | **Fixed** — reduced-motion-aware 220 ms `Crossfade`; existing pulse loop remains gated by `resumed && active && (connected || busy)`. |
| F13 | Low | `android/.../ProfilesScreen.kt:2291-2308` | Profile selection background/border changed abruptly while cards carried a fixed selection border shape. | **Fixed** — 160 ms color transitions and `animateContentSize`, both driven through `motionDurationMs` so reduced-motion hosts get zero-duration transitions. |
| F14 | Low | `SPEC.md:887-935`, `SPEC.md:1130-1180` | SPEC drift: QR capacity, FileProvider statement, profile row padding, and UI behavior no longer matched implementation after scoped export/sharing. | **Fixed** — SPEC now documents scoped export scope snapshots/notes, transient cache sharing, 2,331-byte QR limit, nearest-neighbor rendering, quiet zone corners, camera debounce/torch behavior, and off-screen minimized suspension. |
| F15 | Low | `.github/workflows/release.yml:15` | Manual Release dispatch default was stale at `0.45.0-nightly.2` after two version bumps. | **Fixed** — default updated to `0.45.0-nightly.4`; blank inputs still resolve the selected ref's `Cargo.toml`. Nightly continues through `nightly.yml` with `prerelease: true`, `make_latest: false`, and only `nightly.json`. |
| F16 | Medium | `android/.../ProfilesScreen.kt:195,245,267,294` | Several profile parse/ping calls run off the main thread in `Dispatchers.IO`, but do not use `runFfiIo` and therefore have no app-level hard timeout around the native call. UI is not blocked, but a wedged native call can keep a coroutine alive until the engine itself returns. | **Fixed** — batch parse, edit/create parse, and latency probe now run through `runFfiIo` with bounded 5 s / 15 s / 12 s ceilings; `Result<T>?.orTimeout` normalizes timeouts and `FfiTimeoutPolicyTest` covers the policy. |
| F17 | Medium | `android/.../FreeNodesScreen.kt:166,233,305,338,383` | Free Nodes details, refresh, ping, and source persistence call FFI on `Dispatchers.IO` without the unified `runFfiIo` timeout wrapper. Internal network budgets exist for some paths but not as a single strict UI boundary. | **Fixed** — details, saved-state lookup, refresh, ping, and source read/write now use `runFfiIo` (5 s local, 15 s refresh, 60 s ping) and apply results on the main coroutine; `SPEC.md` records the UI FFI boundary contract. |
| F18 | Low | `android/.../ProfilesScreen.kt:560-573` | Share-export clears password/confirmation state before the export coroutine finishes; on failure the user must re-enter the password. A Kotlin `String` also cannot be reliably zeroized on the JVM. | **Open / deferred** — UX favors not retaining secrets on failure; a future rewrite should use a char/byte secret holder cleared in `finally`. |
| F19 | Low | `android/.../QrCodec.kt`, `android/.../ProfilesScreen.kt` | Camera torch toggling and physical camera-frame behavior have no emulator instrumentation test; JVM tests cover scope/filename/transport policy only. | **Open / deferred** — hardware QA item; CI compiles the Android app and runs JVM unit tests, not camera hardware tests. |
| F20 | Low | `crates/netrust-desktop/src/ui/dashboard.rs:466` | Desktop animation interpolation does not consult an OS reduced-motion preference (egui exposes no portable preference API here); transitions are short and off-screen frames are suspended. | **Open / deferred** — documented limitation; no continuous loop was added while disconnected or off-screen. |

## Verified release protections

- Nightly and stable paths remain isolated in `.github/workflows/release.yml`:
  nightly publishes `prerelease: true` and `make_latest: false`, uploads only the
  six artifacts plus `nightly.json`, and never creates/attaches `latest.json`.
- The stable `latest.json` and the `v0.44.9` release are verified after the
  nightly run; the existing asset ID, size, and SHA-256 are compared against
  the recorded baseline.
- Android fallback signing remains intact (`app/build.gradle.kts` selects
  repository fallback when any of the four signing secrets is absent).
- Ubuntu 22.04 / GLIBC 2.35 Linux packaging and Inno Setup Windows packaging
  are unchanged; the workflow defaults and version strings are the only
  release-pipeline text changed in this iteration.

## Local verification performed

- `cargo fmt --all -- --check`
- `cargo metadata --locked --no-deps --format-version 1`
- `git diff --check`
- Python YAML parse of every `.github/workflows/*.yml`
- Android manifest XML parse and `gradlew` presence check (no local Android SDK)

Full cross-compilation and workspace/Android unit tests are executed by the
pushed GitHub Actions workflows; their run IDs and results are reported in the
delivery summary.
