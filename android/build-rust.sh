#!/usr/bin/env bash
# Cross-compile the NetRust FFI bridge for Android and generate the Kotlin
# UniFFI bindings consumed by app/src/main/java.
#
# Prerequisites:
#   rustup target add aarch64-linux-android x86_64-linux-android
#   cargo install cargo-ndk
#   ANDROID_NDK_HOME (or ANDROID_NDK_ROOT) pointing at NDK r26+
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

# 1. Rust libraries for the two ABIs declared in app/build.gradle.kts.
cargo ndk -t arm64-v8a -t x86_64 -o "$JNI_DIR" build --release -p netrust-ffi

# 2. Kotlin bindings generated from the arm64 library's embedded UniFFI metadata.
LIB="$JNI_DIR/arm64-v8a/libnetrust_ffi.so"
if [[ ! -f "$LIB" ]]; then
    echo "error: expected $LIB after cargo ndk" >&2
    exit 1
fi
rm -rf "$BINDINGS_DIR/uniffi"
mkdir -p "$BINDINGS_DIR"
cargo run -p netrust-ffi --features cli --bin uniffi-bindgen -- \
    generate --library "$LIB" --language kotlin --no-format --out-dir "$BINDINGS_DIR"

echo "Built libnetrust_ffi.so for arm64-v8a and x86_64, and generated Kotlin bindings."
