# Repository guidance

## Mandatory session rules

1. **Local build constraints.** This Windows machine does NOT have `NASM` or
   `vcpkg` installed (GitHub Actions CI compiles `boring-sys`). Never run a
   full `cargo build` or `cargo test` command that compiles `boring-sys`.
   Always verify changes with `cargo fmt --all -- --check`,
   `cargo metadata --locked --no-deps`, and `git diff --check`.
2. **Automatic git commit, push, and release tagging.** After every completed
   task, once verification passes, automatically run `git status -s`,
   `git add -A`, `git commit -m "<clear descriptive summary>"`, and
   `git push` without waiting for the user to run git commands manually.
   Whenever a task bumps the project version to `<VERSION>` (for example
   `0.32.1`), also run `git tag -f v<VERSION>` and
   `git push -f origin v<VERSION>` automatically. Never write or log
   credentials/tokens into any tracked file.

## Commands
- Requires Rust stable 1.95+, `rustfmt`, and `clippy`; native builds also need CMake, a C/C++ toolchain, and libclang for BoringSSL/bindgen. Linux additionally needs the eframe X11/Wayland development libraries. Set `LIBCLANG_PATH` (and, if needed, `BINDGEN_EXTRA_CLANG_ARGS`) when libclang or headers are outside detected paths.
- Quality gates, in order: `cargo fmt --all -- --check` → `cargo clippy --workspace --all-targets --all-features -- -D warnings` → `cargo test --workspace --all-features` → `cargo build --release -p netrust-desktop`. Run one test with `cargo test <filter>`; tests are mostly inline `#[cfg(test)]` modules.
- Run the GUI with `cargo run -p netrust-desktop`. Do not run TUN route tests or experiments on a primary network; use a disposable VM.

## Architecture and constraints
- This is a Rust 2024 Cargo workspace (`resolver = "2"`) with three members. `crates/netrust-desktop` is the desktop shell: `src/main.rs` launches eframe with glow, the egui UI owns state on the main thread, and `build.rs`/`icon.png` embed the Win32 icon. `crates/netrust-core` is the engine library and must keep zero GUI or desktop-shell dependencies: `src/core/` owns networking and system operations on the dedicated Tokio engine thread, `src/models.rs` is shared data only, `src/parser.rs` parses URIs without I/O, and `src/storage.rs` handles JSON persistence. `crates/netrust-ffi` is the Android UniFFI bridge (`AndroidVpnHost`, `NetRustEngine`) and must stay a thin adapter over `netrust-core`. Do not import `eframe`/`egui`/`tray-icon`/`winres`/`rfd` into `netrust-core`.
- Keep UI callbacks non-blocking. Preserve bounded engine channels, timeouts, cancellation, and resource rollback. Never log credentials, raw profile URIs, UUIDs, keys, or sudo passwords; do not pass secrets in process arguments.
- Listeners stay loopback-only. TUN mode changes OS routes and requires privileges (Linux sudo worker or elevated process; Windows Administrator); preserve route cleanup and test only in disposable environments.
- Before changing threading/channel/privilege/dependency policy, persisted schema, listener exposure, or TLS backend, update `SPEC.md` first. `SPEC.md` is the detailed architecture and security contract; follow its boundaries and test expectations.

## Repository-specific details
- `Cargo.lock` is committed. The root `Cargo.toml` holds the `[workspace]`, shared `[patch]`, and profiles; members keep their own dependency tables. It patches `ipstack` to `vendor/ipstack` because upstream's build script attempts an example-only Wintun copy requiring a crate absent from the dependency graph; retain this patch unless that upstream issue is resolved and verified.
- Android readiness lives in `netrust-core`: `core::socket_protect` installs a host `SocketProtector` (wired into engine-created TCP/UDP dials) and `core::tun_mode::start_with_fd` (Android only) attaches tun2proxy to a `VpnService.establish()` descriptor without sudo, wintun, or route edits. Keep both free of JNI and desktop assumptions.
- Persistence stores profiles (including credentials) and settings in JSON. Preserve atomic writes, schema compatibility/fail-closed behavior, and Unix user-only permissions; `NETRUST_CONFIG_DIR` overrides the config directory itself and is useful for isolated testing.

## Concurrency & Execution Rules
- NEVER spawn background subagents or invoke the `task` / `Explore Task` tool; the API account enforces a strict limit of 2 concurrent requests in flight.
- Always read files and run searches sequentially inside the main agent thread.
