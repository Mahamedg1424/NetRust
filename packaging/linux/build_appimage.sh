#!/usr/bin/env bash
set -euo pipefail

if [ "$#" -ne 3 ]; then
    echo "usage: $0 <version> <binary> <output-directory>" >&2
    exit 2
fi

version="$1"
binary="$2"
output_dir="$3"
script_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
max_glibc="${APPIMAGE_MAX_GLIBC:-GLIBC_2.35}"

if [ ! -x "$binary" ]; then
    echo "build_appimage: binary is not executable: $binary" >&2
    exit 1
fi
binary="$(cd -- "$(dirname -- "$binary")" && pwd)/$(basename -- "$binary")"
mkdir -p "$output_dir"
output_dir="$(cd -- "$output_dir" && pwd)"

tools_dir="${APPIMAGE_TOOLS_DIR:-${RUNNER_TEMP:-/tmp}/netrust-appimage-tools}"
mkdir -p "$tools_dir"
linuxdeploy="${LINUXDEPLOY:-$tools_dir/linuxdeploy-x86_64.AppImage}"
appimagetool="${APPIMAGETOOL:-$tools_dir/appimagetool-x86_64.AppImage}"
linuxdeploy_url="${LINUXDEPLOY_URL:-https://github.com/linuxdeploy/linuxdeploy/releases/download/continuous/linuxdeploy-x86_64.AppImage}"
appimagetool_url="${APPIMAGETOOL_URL:-https://github.com/AppImage/appimagetool/releases/download/continuous/appimagetool-x86_64.AppImage}"

download_tool() {
    local path="$1"
    local url="$2"
    if [ -x "$path" ]; then
        return
    fi
    echo "Downloading $(basename "$path")..."
    curl --fail --location --silent --show-error --retry 3 --retry-delay 2 \
        --connect-timeout 20 --output "$path" "$url"
    chmod 0755 "$path"
}

download_tool "$linuxdeploy" "$linuxdeploy_url"
download_tool "$appimagetool" "$appimagetool_url"

if command -v desktop-file-validate >/dev/null 2>&1; then
    desktop-file-validate "$script_dir/netrust.desktop"
fi

export APPIMAGE_EXTRACT_AND_RUN=1

work_dir="$(mktemp -d "${TMPDIR:-/tmp}/netrust-appimage.XXXXXX")"
trap 'rm -rf "$work_dir"' EXIT
appdir="$work_dir/AppDir"
custom_apprun="$work_dir/AppRun"
mkdir -p \
    "$appdir/usr/bin" \
    "$appdir/usr/share/applications" \
    "$appdir/usr/share/icons/hicolor/256x256/apps"

install -m 0755 "$binary" "$appdir/usr/bin/netrust"
install -m 0755 "$script_dir/AppRun" "$custom_apprun"
install -m 0644 "$script_dir/netrust.desktop" "$appdir/netrust.desktop"
install -m 0644 "$script_dir/netrust.desktop" "$appdir/usr/share/applications/netrust.desktop"
install -m 0644 "$script_dir/netrust.png" "$appdir/netrust.png"
install -m 0644 "$script_dir/netrust.png" \
    "$appdir/usr/share/icons/hicolor/256x256/apps/netrust.png"

bash "$script_dir/verify_glibc.sh" "$binary" "$max_glibc"

"$linuxdeploy" \
    --appdir "$appdir" \
    --executable "$appdir/usr/bin/netrust" \
    --desktop-file "$script_dir/netrust.desktop" \
    --icon-file "$script_dir/netrust.png" \
    --custom-apprun "$custom_apprun" \
    --exclude-library='libc.so*' \
    --exclude-library='libm.so*' \
    --exclude-library='libdl.so*' \
    --exclude-library='libpthread.so*' \
    --exclude-library='librt.so*' \
    --exclude-library='libresolv.so*' \
    --exclude-library='libgcc_s.so*' \
    --exclude-library='libstdc++.so*' \
    --exclude-library='ld-linux*'

if [ ! -f "$appdir/AppRun" ]; then
    echo "build_appimage: linuxdeploy did not create AppRun" >&2
    exit 1
fi
chmod 0755 "$appdir/AppRun"

# Keep the standard application/icon locations and the AppDir root entries in
# sync even if a future linuxdeploy version changes its root-file handling.
install -m 0644 "$script_dir/netrust.desktop" "$appdir/netrust.desktop"
install -m 0644 "$script_dir/netrust.desktop" "$appdir/usr/share/applications/netrust.desktop"
install -m 0644 "$script_dir/netrust.png" "$appdir/netrust.png"
install -m 0644 "$script_dir/netrust.png" \
    "$appdir/usr/share/icons/hicolor/256x256/apps/netrust.png"

for prefix in \
    libc.so libm.so libdl.so libpthread.so librt.so libresolv.so libgcc_s.so libstdc++.so ld-linux; do
    matches="$(find "$appdir" \( -type f -o -type l \) -name "${prefix}*" -print -quit)"
    if [ -n "$matches" ]; then
        echo "build_appimage: forbidden base library matching ${prefix}* was bundled:" >&2
        printf '%s\n' "$matches" >&2
        exit 1
    fi
done

output="$output_dir/netrust-${version}-desktop-linux-x86_64.AppImage"
rm -f "$output"
ARCH=x86_64 "$appimagetool" "$appdir" "$output"
chmod 0755 "$output"

if [ ! -s "$output" ] || [ ! -x "$output" ]; then
    echo "build_appimage: AppImage was not created or is empty: $output" >&2
    exit 1
fi

verify_dir="$work_dir/verify"
mkdir -p "$verify_dir"
(
    cd "$verify_dir"
    APPIMAGE_EXTRACT_AND_RUN=1 "$output" --appimage-extract >/dev/null
)
if [ ! -x "$verify_dir/squashfs-root/AppRun" ]; then
    echo "build_appimage: extracted AppImage has no executable AppRun" >&2
    exit 1
fi
if [ ! -x "$verify_dir/squashfs-root/usr/bin/netrust" ]; then
    echo "build_appimage: extracted AppImage has no executable usr/bin/netrust" >&2
    exit 1
fi
if [ ! -f "$verify_dir/squashfs-root/netrust.desktop" ]; then
    echo "build_appimage: extracted AppImage has no netrust.desktop" >&2
    exit 1
fi
if [ ! -f "$verify_dir/squashfs-root/usr/share/icons/hicolor/256x256/apps/netrust.png" ]; then
    echo "build_appimage: extracted AppImage is missing its 256x256 icon" >&2
    exit 1
fi
bash "$script_dir/verify_glibc.sh" "$verify_dir/squashfs-root/usr/bin/netrust" "$max_glibc"

echo "Built AppImage: $output"
sha256sum "$output"
