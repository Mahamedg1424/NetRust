//! Binding generator used by `android/build-rust.sh`.
//!
//! Run it with the `cli` feature enabled:
//! `cargo run -p netrust-ffi --features cli --bin uniffi-bindgen -- generate ...`

fn main() {
    uniffi::uniffi_bindgen_main()
}
