# Repository guidance

## Commands
- Requires Rust stable 1.95+, `rustfmt`, and `clippy`; native builds also need CMake, a C/C++ toolchain, and libclang for BoringSSL/bindgen. Linux additionally needs the eframe X11/Wayland development libraries. Set `LIBCLANG_PATH` (and, if needed, `BINDGEN_EXTRA_CLANG_ARGS`) when libclang or headers are outside detected paths.
- Quality gates, in order: `cargo fmt --all -- --check` → `cargo clippy --all-targets --all-features -- -D warnings` → `cargo test --workspace` → `cargo build --release`. Run one test with `cargo test <filter>`; tests are mostly inline `#[cfg(test)]` modules.
- Run the GUI with `cargo run`. Do not run TUN route tests or experiments on a primary network; use a disposable VM.

## Architecture and constraints
- This is a single Rust 2024 binary, not a workspace. `src/main.rs` launches eframe with glow; the egui UI owns state on the main thread. `src/core/` owns networking and system operations on the dedicated Tokio engine thread. `src/models.rs` is shared data only; `src/parser.rs` parses URIs without I/O; `src/storage.rs` handles JSON persistence.
- Keep UI callbacks non-blocking. Preserve bounded engine channels, timeouts, cancellation, and resource rollback. Never log credentials, raw profile URIs, UUIDs, keys, or sudo passwords; do not pass secrets in process arguments.
- Listeners stay loopback-only. TUN mode changes OS routes and requires privileges (Linux sudo worker or elevated process; Windows Administrator); preserve route cleanup and test only in disposable environments.
- Before changing threading/channel/privilege/dependency policy, persisted schema, listener exposure, or TLS backend, update `SPEC.md` first. `SPEC.md` is the detailed architecture and security contract; follow its boundaries and test expectations.

## Repository-specific details
- `Cargo.lock` is committed. `Cargo.toml` patches `ipstack` to `vendor/ipstack` because upstream's build script attempts an example-only Wintun copy requiring a crate absent from the dependency graph; retain this patch unless that upstream issue is resolved and verified.
- Persistence stores profiles (including credentials) and settings in JSON. Preserve atomic writes, schema compatibility/fail-closed behavior, and Unix user-only permissions; `NETRUST_CONFIG_DIR` overrides the config directory itself and is useful for isolated testing.

## Concurrency & Execution Rules
- NEVER spawn background subagents or invoke the `task` / `Explore Task` tool; the API account enforces a strict limit of 2 concurrent requests in flight.
- Always read files and run searches sequentially inside the main agent thread.
