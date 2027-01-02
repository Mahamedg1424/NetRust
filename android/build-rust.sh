#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
APP="$ROOT/android/app"
BINDINGS_DIR="$APP/src/main/java"

PROFILE="${NETRUST_ANDROID_PROFILE:-release}"
SKIP_ABIS="${NETRUST_ANDROID_SKIP_ABIS:-0}"
SKIP_BINDGEN="${NETRUST_ANDROID_SKIP_BINDGEN:-0}"
API_LEVEL="${NETRUST_ANDROID_API_LEVEL:-26}"
JNI_DIR="${NETRUST_ANDROID_JNI_DIR:-$APP/src/main/jniLibs}"

while [[ $# -gt 0 ]]; do
    case "$1" in
        --api-level)
            if [[ $# -lt 2 ]]; then
                echo "error: --api-level requires a value" >&2
                exit 2
            fi
            API_LEVEL="$2"
            shift 2
            ;;
        --jni-dir)
            if [[ $# -lt 2 ]]; then
                echo "error: --jni-dir requires a value" >&2
                exit 2
            fi
            JNI_DIR="$2"
            shift 2
            ;;
        *)
            echo "error: unknown argument: $1" >&2
            exit 2
            ;;
    esac
done

if ! [[ "$API_LEVEL" =~ ^[0-9]+$ ]] || (( API_LEVEL < 21 || API_LEVEL > 35 )); then
    echo "error: invalid Android API level: $API_LEVEL (expected 21..35)" >&2
    exit 1
fi
if [[ "$JNI_DIR" != /* ]]; then
    JNI_DIR="$ROOT/android/$JNI_DIR"
fi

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
        cargo ndk -P "$API_LEVEL" --link-libcxx-shared \
            "${ndk_targets[@]}" \
            -o "$JNI_DIR" build --release -p netrust-ffi
    else
        cargo ndk -P "$API_LEVEL" --link-libcxx-shared \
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

    # UniFFI emits java.lang.ref.Reference.reachabilityFence(this) in every
    # generated object's uniffiCloneHandle(). That method only exists on
    # Android API 28+; route it through the API-guarded helper instead.
    python3 - "$BINDINGS_DIR/uniffi" <<'PY'
import pathlib
import re
import sys

root = pathlib.Path(sys.argv[1])
if not root.is_dir():
    raise SystemExit(f"error: generated UniFFI directory not found: {root}")
files = sorted(root.rglob("*.kt"))
if not files:
    raise SystemExit(f"error: no generated UniFFI Kotlin files under {root}")

pattern = re.compile(r"(?:java\.lang\.ref\.)?Reference\.reachabilityFence\(")
replacement = "com.netrust.app.ReachabilityCompat.keepAlive("
total = 0
for path in files:
    text = path.read_text(encoding="utf-8")
    updated, count = pattern.subn(replacement, text)
    if count:
        path.write_text(updated, encoding="utf-8")
        total += count
        print(f"Patched {count} reachabilityFence call(s) in {path}")

if total == 0:
    raise SystemExit(
        "error: generated UniFFI bindings contained no reachabilityFence call; "
        "update the compatibility patch in android/build-rust.sh for this UniFFI version"
    )

unpatched = []
for path in files:
    for lineno, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        if "reachabilityFence" in line and replacement not in line:
            unpatched.append(f"{path}:{lineno}:{line.strip()}")
if unpatched:
    raise SystemExit(
        "error: unpatched reachabilityFence reference(s) remain:\n" + "\n".join(unpatched)
    )
print(f"UNIFFI_REACHABILITY_PATCH_OK calls={total} files={len(files)}")
PY
fi

if [[ "$SKIP_ABIS" == "1" ]]; then
    echo "Generated Kotlin bindings."
elif [[ "$SKIP_BINDGEN" == "1" ]]; then
    echo "Built libnetrust_ffi.so for ${ABIS[*]} (profile $PROFILE, API $API_LEVEL, output $JNI_DIR)."
else
    echo "Built libnetrust_ffi.so for ${ABIS[*]} (profile $PROFILE, API $API_LEVEL, output $JNI_DIR), and generated Kotlin bindings."
fi
