#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
APP="$ROOT/android/app"
JNI_DIR="$APP/src/main/jniLibs"
BINDINGS_DIR="$APP/src/main/java"

if ! command -v cargo-ndk >/dev/null 2>&1; then
    echo "error: cargo-ndk is not installed (cargo install cargo-ndk)" >&2
    exit 1
fi
if [[ -z "${ANDROID_NDK_HOME:-}${ANDROID_NDK_ROOT:-}" && -z "${ANDROID_HOME:-}" ]]; then
    echo "error: set ANDROID_NDK_HOME/ANDROID_NDK_ROOT or ANDROID_HOME" >&2
    exit 1
fi

cd "$ROOT"

# 1. Build release Android native libraries (stripped/optimized for APK size)
cargo ndk -t arm64-v8a -t x86_64 -o "$JNI_DIR" build --release -p netrust-ffi

# 2. Build unstripped debug host cdylib to extract UniFFI metadata cleanly
cargo build -p netrust-ffi --lib
HOST_LIB="$ROOT/target/debug/libnetrust_ffi.so"
if [[ ! -f "$HOST_LIB" ]]; then
    echo "error: expected $HOST_LIB for UniFFI metadata extraction" >&2
    exit 1
fi

rm -rf "$BINDINGS_DIR/uniffi"
mkdir -p "$BINDINGS_DIR"
cargo run -p netrust-ffi --features cli --bin uniffi-bindgen -- \
    generate --library "$HOST_LIB" --language kotlin --no-format --out-dir "$BINDINGS_DIR"

echo "Built libnetrust_ffi.so for arm64-v8a and x86_64, and generated Kotlin bindings."
