#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PICOQUIC_DIR="${PICOQUIC_DIR:-"${ROOT_DIR}/vendor/picoquic"}"
BUILD_DIR="${PICOQUIC_BUILD_DIR:-"${ROOT_DIR}/.picoquic-build"}"
BUILD_TYPE="${BUILD_TYPE:-Release}"
FETCH_PTLS="${PICOQUIC_FETCH_PTLS:-ON}"

HOST_UNAME="$(uname -s 2>/dev/null || echo unknown)"
HOST_ARCH="$(uname -m 2>/dev/null || echo unknown)"
IS_WINDOWS_HOST=""
if [[ "${OS:-}" == "Windows_NT" ]] || [[ "${HOST_UNAME}" == MINGW* || "${HOST_UNAME}" == MSYS* || "${HOST_UNAME}" == CYGWIN* ]]; then
  IS_WINDOWS_HOST=1
fi
IS_WINDOWS_TARGET=""
if [[ -n "${PICOQUIC_TARGET:-}" && "${PICOQUIC_TARGET}" == *windows* ]]; then
  IS_WINDOWS_TARGET=1
fi
CROSS_WINDOWS=""
if [[ -n "${IS_WINDOWS_TARGET}" && -z "${IS_WINDOWS_HOST}" ]]; then
  CROSS_WINDOWS=1
fi

# A cross build needs the picotls sources before CMake runs. Reuse the Linux
# checkout's fetched sources when present so the build works without network.
if [[ -n "${CROSS_WINDOWS}" && ! -d "${BUILD_DIR}/_deps/picotls-src" ]]; then
  if [[ -d "${ROOT_DIR}/.picoquic-build/_deps/picotls-src" ]]; then
    mkdir -p "${BUILD_DIR}"
    cp -a "${ROOT_DIR}/.picoquic-build/_deps" "${BUILD_DIR}/"
  fi
fi
# The copied tree can contain host-arch archives for targets disabled on
# Windows (fusion). Never let those leak into the MinGW static library list.
rm -f "${BUILD_DIR}/_deps/picotls-build/libpicotls-fusion.a"
# Stale AVX2 fusion archives must not survive a reconfigure: the FFI resolver
# links whatever it finds in the build tree, which would reintroduce SIGILL.
rm -f "${BUILD_DIR}/libpicotls-fusion.a"

if [[ ! -d "${PICOQUIC_DIR}" ]]; then
  echo "picoquic not found at ${PICOQUIC_DIR}. Run: git submodule update --init --recursive" >&2
  exit 1
fi

CMAKE_ARGS=(
  "-DCMAKE_BUILD_TYPE=${BUILD_TYPE}"
  "-DPICOQUIC_FETCH_PTLS=${FETCH_PTLS}"
  "-DCMAKE_POSITION_INDEPENDENT_CODE=ON"
  "-DCMAKE_POLICY_VERSION_MINIMUM=3.5"
  # picotls' DTrace probe target is unusable with CMake 4.x ("target
  # generate-picotls-probes does not exist"); USDT probes are optional.
  "-DWITH_DTRACE=OFF"
  # Fusion compiles its AES-GCM engine with -mavx2/-mvaes and crashes with
  # SIGILL on pre-AVX2 x86-64 CPUs (e.g. Intel Ivy Bridge). The OpenSSL
  # provider is the portable engine, so never build or select fusion.
  "-DPTLS_WITH_FUSION=OFF"
  "-DWITH_FUSION=OFF"
)
# Seed the zlib discovery for hosts where FindZLIB cannot resolve it. A
# MinGW cross build must never see the host's ELF zlib.
if [[ -z "${CROSS_WINDOWS}" ]]; then
  CMAKE_ARGS+=(
    "-DZLIB_LIBRARY=${ZLIB_LIBRARY:-/usr/lib64/libz.so}"
    "-DZLIB_INCLUDE_DIR=${ZLIB_INCLUDE_DIR:-/usr/include}"
  )
fi

BUILD_TARGET=()
if [[ -n "${CARGO_FEATURE_PICOQUIC_MINIMAL_BUILD:-}" ]]; then
  case "$(echo "${CARGO_FEATURE_PICOQUIC_MINIMAL_BUILD}" | tr '[:upper:]' '[:lower:]')" in
    1|true|yes|on)
      CMAKE_ARGS+=(
        "-DBUILD_DEMO=OFF"
        "-DBUILD_HTTP=OFF"
        "-DBUILD_LOGLIB=OFF"
        "-DBUILD_LOGREADER=OFF"
        "-Dpicoquic_BUILD_TESTS=OFF"
      )
      BUILD_TARGET=(--target picoquic-core)
      ;;
  esac
fi

ANDROID_REQUESTED=""
if [[ -n "${PICOQUIC_ANDROID:-}" ]]; then
  ANDROID_REQUESTED=1
elif [[ -n "${PICOQUIC_TARGET:-}" && "${PICOQUIC_TARGET}" == *android* ]]; then
  ANDROID_REQUESTED=1
elif [[ -n "${TARGET:-}" && "${TARGET}" == *android* ]]; then
  ANDROID_REQUESTED=1
fi

if [[ -n "${ANDROID_REQUESTED}" ]]; then
  if [[ -z "${ANDROID_NDK_HOME:-}" ]]; then
    echo "ANDROID_NDK_HOME must be set when building for Android." >&2
    exit 1
  fi
  TOOLCHAIN_FILE="${ANDROID_NDK_HOME}/build/cmake/android.toolchain.cmake"
  if [[ ! -f "${TOOLCHAIN_FILE}" ]]; then
    echo "Android NDK toolchain file not found at ${TOOLCHAIN_FILE}" >&2
    exit 1
  fi
  CMAKE_ARGS+=("-DCMAKE_TOOLCHAIN_FILE=${TOOLCHAIN_FILE}")
  CMAKE_ARGS+=("-DPTLS_WITH_FUSION=OFF")
  CMAKE_ARGS+=("-DWITH_FUSION=OFF")
  if [[ -n "${ANDROID_ABI:-}" ]]; then
    CMAKE_ARGS+=("-DANDROID_ABI=${ANDROID_ABI}")
  fi
  if [[ -n "${ANDROID_PLATFORM:-}" ]]; then
    CMAKE_ARGS+=("-DANDROID_PLATFORM=${ANDROID_PLATFORM}")
  fi
fi

# macOS cross-compilation (e.g. x86_64 on ARM64 runner)
if [[ -n "${CMAKE_OSX_ARCHITECTURES:-}" ]]; then
  CMAKE_ARGS+=("-DCMAKE_OSX_ARCHITECTURES=${CMAKE_OSX_ARCHITECTURES}")
fi

# Windows: force-include wincompat.h (provides ssize_t, Winsock2.h) and
# ws2tcpip.h (provides sockaddr_in6, inet_pton) before any source file.
# This ensures all picoquic and picotls headers see these definitions.
# The /I entry is required because picotls.h does `#include "wincompat.h"`
# from its own include directory; a force-include alone does not satisfy a
# quoted include in a different directory.
if [[ -n "${IS_WINDOWS_HOST}" ]]; then
  WINCOMPAT_DIR="${PICOQUIC_DIR}/picoquic"
  WINCOMPAT_H="${WINCOMPAT_DIR}/wincompat.h"
  if command -v cygpath &>/dev/null; then
    WINCOMPAT_DIR="$(cygpath -w "${WINCOMPAT_DIR}")"
    WINCOMPAT_H="$(cygpath -w "${WINCOMPAT_H}")"
  fi
  WINCOMPAT_FLAGS="/I\"${WINCOMPAT_DIR}\" /FI\"${WINCOMPAT_H}\" /FI\"ws2tcpip.h\""
  CMAKE_ARGS+=("-DCMAKE_C_FLAGS_INIT=${WINCOMPAT_FLAGS}")
  CMAKE_ARGS+=("-DCMAKE_CXX_FLAGS_INIT=${WINCOMPAT_FLAGS}")
fi

# MinGW cross-compilation from a case-sensitive POSIX host.
if [[ -n "${CROSS_WINDOWS}" ]]; then
  if ! command -v x86_64-w64-mingw32-gcc >/dev/null 2>&1; then
    echo "x86_64-w64-mingw32-gcc is required to build picoquic for ${PICOQUIC_TARGET}." >&2
    exit 1
  fi

  MINGW_INCLUDE=""
  for candidate in \
    "${MINGW_INCLUDE_DIR:-}" \
    /usr/x86_64-w64-mingw32/include \
    /usr/x86_64-w64-mingw32/sys-root/mingw/include; do
    if [[ -n "${candidate}" && -f "${candidate}/winsock2.h" ]]; then
      MINGW_INCLUDE="${candidate}"
      break
    fi
  done
  if [[ -z "${MINGW_INCLUDE}" ]]; then
    echo "Could not locate the MinGW-w64 headers (winsock2.h) for the Windows cross build." >&2
    exit 1
  fi

  # The Windows SDK headers use mixed capitalization (<Winsock2.h>,
  # <Windows.h>). The cross toolchain lives on a case-sensitive filesystem, so
  # provide exact-name symlinks on an extra include path.
  SHIM_DIR="${BUILD_DIR}/case-include"
  mkdir -p "${SHIM_DIR}"
  for pair in Windows:windows Winsock2:winsock2 WinSock2:winsock2 WS2tcpip:ws2tcpip Ws2def:ws2def Mswsock:mswsock; do
    ln -sf "${MINGW_INCLUDE}/${pair#*:}.h" "${SHIM_DIR}/${pair%%:*}.h"
  done

  # picotls requires pkg-config at configure time. Host packages (zlib,
  # brotli) must not leak into the MinGW build, so answer every query with
  # "not found" while still behaving like pkg-config.
  PKG_CONFIG_STUB="${BUILD_DIR}/pkg-config-stub.sh"
  cat > "${PKG_CONFIG_STUB}" <<'PKG_CONFIG_STUB_EOF'
#!/bin/sh
case "$1" in
  --version) echo "0.29.2"; exit 0 ;;
  --atleast-version=*|--exact-version=*|--max-version=*) exit 0 ;;
  *) exit 1 ;;
esac
PKG_CONFIG_STUB_EOF
  chmod +x "${PKG_CONFIG_STUB}"

  TOOLCHAIN_FILE="${CMAKE_TOOLCHAIN_FILE:-${ROOT_DIR}/scripts/mingw-x86_64-toolchain.cmake}"
  CMAKE_ARGS+=(
    "-DCMAKE_TOOLCHAIN_FILE=${TOOLCHAIN_FILE}"
    "-DPKG_CONFIG_EXECUTABLE=${PKG_CONFIG_STUB}"
    # Fusion's x86 paths use MSVC intrinsics; the OpenSSL provider is the
    # supported one for the Windows engine.
    "-DPTLS_WITH_FUSION=OFF"
    "-DWITH_FUSION=OFF"
  )

  # picoquic declares the network-thread entry point as `void*` in the public
  # header but defines it as `DWORD WINAPI` on Windows. MSVC tolerates the
  # mismatch; GCC rejects it. Align the declaration for Windows builds (the
  # `#else` branch is unchanged for other platforms).
  PACKET_LOOP_H="${PICOQUIC_DIR}/picoquic/picoquic_packet_loop.h"
  if ! grep -q "DWORD WINAPI picoquic_packet_loop_v3" "${PACKET_LOOP_H}"; then
    perl -0pi -e 's/void\* picoquic_packet_loop_v3\(void\* v_ctx\);/#ifdef _WINDOWS\nDWORD WINAPI picoquic_packet_loop_v3(LPVOID v_ctx);\n#else\nvoid* picoquic_packet_loop_v3(void* v_ctx);\n#endif/' "${PACKET_LOOP_H}"
  fi

  MINGW_COMPAT_DIR="${ROOT_DIR}/scripts/mingw-include"
  CMAKE_ARGS+=(
    "-DCMAKE_C_FLAGS=-D_WINDOWS -DPICOQUIC_WITHOUT_SSLKEYLOG -Wno-error=incompatible-pointer-types -I${SHIM_DIR} -I${MINGW_COMPAT_DIR} -include ${MINGW_COMPAT_DIR}/wincompat.h -ffile-prefix-map=${HOME}=~ -march=x86-64 -mtune=generic"
  )
  if [[ -d "${BUILD_DIR}/_deps/picotls-src" ]]; then
    CMAKE_ARGS+=("-DFETCHCONTENT_FULLY_DISCONNECTED=ON")
  fi
fi

if [[ -n "${OPENSSL_ROOT_DIR:-}" ]]; then
  CMAKE_ARGS+=("-DOPENSSL_ROOT_DIR=${OPENSSL_ROOT_DIR}")
fi
if [[ -n "${OPENSSL_INCLUDE_DIR:-}" ]]; then
  CMAKE_ARGS+=("-DOPENSSL_INCLUDE_DIR=${OPENSSL_INCLUDE_DIR}")
fi
if [[ -n "${OPENSSL_CRYPTO_LIBRARY:-}" ]]; then
  CMAKE_ARGS+=("-DOPENSSL_CRYPTO_LIBRARY=${OPENSSL_CRYPTO_LIBRARY}")
fi
if [[ -n "${OPENSSL_SSL_LIBRARY:-}" ]]; then
  CMAKE_ARGS+=("-DOPENSSL_SSL_LIBRARY=${OPENSSL_SSL_LIBRARY}")
fi
if [[ -n "${OPENSSL_USE_STATIC_LIBS:-}" ]]; then
  CMAKE_ARGS+=("-DOPENSSL_USE_STATIC_LIBS=${OPENSSL_USE_STATIC_LIBS}")
fi

# Prefer Ninja on non-Windows (much faster than make).
# On Windows, keep the Visual Studio generator — Ninja picks up MinGW GCC
# instead of MSVC, and the /FI flags are MSVC-specific.
IS_WINDOWS="${IS_WINDOWS_HOST}"
if [[ -z "${IS_WINDOWS}" ]] && command -v ninja &>/dev/null && [[ -z "${CMAKE_GENERATOR:-}" ]]; then
  if [[ -f "${BUILD_DIR}/CMakeCache.txt" ]]; then
    CACHED_GENERATOR="$(sed -n 's/^CMAKE_GENERATOR:INTERNAL=//p' "${BUILD_DIR}/CMakeCache.txt" | head -n 1)"
    if [[ -n "${CACHED_GENERATOR}" ]]; then
      CMAKE_ARGS+=("-G" "${CACHED_GENERATOR}")
    else
      CMAKE_ARGS+=("-G" "Ninja")
    fi
  else
    CMAKE_ARGS+=("-G" "Ninja")
  fi
fi

# Remap build-machine paths from __FILE__ strings in C assert macros so the
# developer's home directory is not baked into the compiled static libraries.
if [[ -z "${IS_WINDOWS}" && -z "${CROSS_WINDOWS}" ]]; then
  PORTABLE_CFLAGS="-ffile-prefix-map=${HOME}=~"
  if [[ "${HOST_ARCH}" == "x86_64" || "${HOST_ARCH}" == "amd64" ]]; then
    PORTABLE_CFLAGS="${PORTABLE_CFLAGS} -march=x86-64 -mtune=generic"
  fi
  CMAKE_ARGS+=("-DCMAKE_C_FLAGS=${PORTABLE_CFLAGS}")
fi

cmake -S "${PICOQUIC_DIR}" -B "${BUILD_DIR}" "${CMAKE_ARGS[@]}"
if [[ ${#BUILD_TARGET[@]} -gt 0 ]]; then
  cmake --build "${BUILD_DIR}" --config "${BUILD_TYPE}" "${BUILD_TARGET[@]}"
else
  cmake --build "${BUILD_DIR}" --config "${BUILD_TYPE}"
fi
