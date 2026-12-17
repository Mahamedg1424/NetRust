#!/usr/bin/env bash
set -euo pipefail

if [ "$#" -lt 1 ] || [ "$#" -gt 2 ]; then
    echo "usage: $0 <binary> [maximum-glibc-version]" >&2
    exit 2
fi

binary="$1"
maximum="${2:-GLIBC_2.35}"
if [ ! -f "$binary" ]; then
    echo "verify_glibc: not a regular file: $binary" >&2
    exit 1
fi

versions="$(objdump -T "$binary" | grep -oE 'GLIBC_[0-9]+(\.[0-9]+)+' | sort -uV || true)"
if [ -z "$versions" ]; then
    echo "verify_glibc: no GLIBC version symbols found in $binary" >&2
    exit 1
fi

MAX_GLIBC="$(printf '%s\n' "$versions" | tail -n 1)"
echo "Max required GLIBC: $MAX_GLIBC"

if [ "$(printf '%s\n%s\n' "$maximum" "$MAX_GLIBC" | sort -V | tail -n 1)" != "$maximum" ]; then
    echo "verify_glibc: $binary requires $MAX_GLIBC, exceeding allowed $maximum" >&2
    exit 1
fi
