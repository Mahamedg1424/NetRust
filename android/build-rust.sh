#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
APP="$ROOT/android/app"
JNI_DIR="$APP/src/main/jniLibs"
BINDINGS_DIR="$APP/src/main/java"

PROFILE="${NETRUST_ANDROID_PROFILE:-release}"
SKIP_ABIS="${NETRUST_ANDROID_SKIP_ABIS:-0}"
SKIP_BINDGEN="${NETRUST_ANDROID_SKIP_BINDGEN:-0}"
if [[ -n "${NETRUST_ANDROID_ABI:-}" ]]; then
    ABIS=("$NETRUST_ANDROID_ABI")
else
    ABIS=(armeabi-v7a arm64-v8a x86_64)
fi

if [[ "$SKIP_ABIS" != "1" ]]; then
    if ! command -v cargo-ndk >/dev/null 2>&1; then
        echo "error: cargo-ndk is not installed (cargo install cargo-ndk)" >&2
        exit 1
    fi
    if [[ -z "${ANDROID_NDK_HOME:-}${ANDROID_NDK_ROOT:-}" && -z "${ANDROID_HOME:-}" ]]; then
        echo "error: set ANDROID_NDK_HOME/ANDROID_NDK_ROOT or ANDROID_HOME" >&2
        exit 1
    fi
fi

cd "$ROOT"

# 1. Build Android native libraries (release by default, or a CI profile).
#
# BoringSSL (pulled in by meow-transport's reality TLS) is built against the
# NDK's shared C++ runtime. `--link-libcxx-shared` also copies the matching
# `libc++_shared.so` into every ABI directory; without it `dlopen` fails with
# "library libc++_shared.so not found" the first time JNA loads the bridge.
if [[ "$SKIP_ABIS" != "1" ]]; then
    ndk_targets=()
    for abi in "${ABIS[@]}"; do
        ndk_targets+=(-t "$abi")
    done
    if [[ "$PROFILE" == "release" ]]; then
        cargo ndk --link-libcxx-shared \
            "${ndk_targets[@]}" \
            -o "$JNI_DIR" build --release -p netrust-ffi
    else
        cargo ndk --link-libcxx-shared \
            "${ndk_targets[@]}" \
            -o "$JNI_DIR" build --profile "$PROFILE" -p netrust-ffi
    fi

    for abi in "${ABIS[@]}"; do
        if [[ ! -f "$JNI_DIR/$abi/libnetrust_ffi.so" ]]; then
            echo "error: cargo-ndk did not produce $JNI_DIR/$abi/libnetrust_ffi.so" >&2
            exit 1
        fi
        if [[ ! -f "$JNI_DIR/$abi/libc++_shared.so" ]]; then
            echo "error: cargo-ndk did not bundle libc++_shared.so for $abi (requires cargo-ndk >= 4.1)" >&2
            exit 1
        fi
    done
fi

# 2. Build unstripped debug host cdylib to extract UniFFI metadata cleanly
if [[ "$SKIP_BINDGEN" != "1" ]]; then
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
fi

if [[ "$SKIP_ABIS" == "1" ]]; then
    echo "Generated Kotlin bindings."
elif [[ "$SKIP_BINDGEN" == "1" ]]; then
    echo "Built libnetrust_ffi.so for ${ABIS[*]} (profile $PROFILE)."
else
    echo "Built libnetrust_ffi.so for ${ABIS[*]} (profile $PROFILE), and generated Kotlin bindings."
fi
