#!/usr/bin/env python3
"""Static guard for the Legacy edition Gradle, manifest, and release contract."""

import pathlib
import re

root = pathlib.Path(".")
gradle = (root / "android/app/build.gradle.kts").read_text(encoding="utf-8")
manifest = (root / "android/app/src/main/AndroidManifest.xml").read_text(encoding="utf-8")
nightly = (root / ".github/workflows/nightly.yml").read_text(encoding="utf-8")
release = (root / ".github/workflows/release.yml").read_text(encoding="utf-8")

standard_code = re.search(
    r"defaultConfig\s*\{.*?versionCode\s*=\s*(\d+)", gradle, re.S
)
legacy_block = re.search(r'create\("legacy"\)\s*\{(.*?)\n        \}', gradle, re.S)
if standard_code is None or legacy_block is None:
    raise SystemExit("error: missing standard or legacy Gradle flavor/versionCode")
standard_code = int(standard_code.group(1))
legacy_code = re.search(r"versionCode\s*=\s*(\d+)", legacy_block.group(1))
if legacy_code is None:
    raise SystemExit("error: legacy flavor has no versionCode")
legacy_code = int(legacy_code.group(1))
if legacy_code != standard_code + 100_000:
    raise SystemExit(
        f"error: legacy versionCode {legacy_code} must equal standard {standard_code} + 100000"
    )
for needle in (
    'flavorDimensions += "edition"',
    'create("standard")',
    'applicationIdSuffix = ".legacy"',
    "minSdk = 24",
    "targetSdk = 35",
    'versionNameSuffix = "-legacy"',
    'buildConfigField("boolean", "LEGACY_EDITION", "true")',
    "useLegacyPackaging.set(true)",
    "proguard-legacy-rules.pro",
):
    if needle not in gradle:
        raise SystemExit(f"error: Gradle is missing {needle!r}")
for needle in (
    "android.permission.SCHEDULE_EXACT_ALARM",
    'android:banner="@drawable/tv_banner"',
    'android.hardware.touchscreen" android:required="false"',
):
    if needle not in manifest:
        raise SystemExit(f"error: manifest is missing {needle!r}")
if not (root / "android/app/src/legacy/res/values/strings.xml").is_file():
    raise SystemExit("error: legacy app_name resource is missing")
if 'NetRust Legacy' not in (root / "android/app/src/legacy/res/values/strings.xml").read_text(
    encoding="utf-8"
):
    raise SystemExit("error: legacy label is not NetRust Legacy")
if not (root / "android/app/src/main/res/drawable/tv_banner.xml").is_file():
    raise SystemExit("error: TV banner drawable is missing")
for needle in ("dry_run", "inputs.dry_run"):
    if needle not in nightly:
        raise SystemExit(f"error: nightly.yml is missing {needle!r}")
for needle in (
    "build-android-legacy-rust",
    "build-android-legacy",
    "android-legacy-package",
    "netrust-legacy-${VERSION}-android-",
    "android-arm64-v8a.apk",
    "android-armeabi-v7a.apk",
    '"android_legacy"',
    "android_legacy_version_code",
    "201096778bff5355dafa3080f2935c0c77dc483c6824ae636489cd46d63be446",
    "audit_uniffi_bindings.py",
    "verify_dex_compat.py",
    "verify_legacy_elf.py",
    "verify_legacy_apk.py",
    "testStandardDebugUnitTest",
    "testLegacyDebugUnitTest",
):
    if needle not in release:
        raise SystemExit(f"error: release.yml is missing {needle!r}")
if "dry_run" not in release:
    raise SystemExit("error: release.yml is missing dry_run support")
print(
    f"LEGACY_RELEASE_CONTRACT_OK standardVersionCode={standard_code} "
    f"legacyVersionCode={legacy_code}"
)
