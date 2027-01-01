#!/usr/bin/env python3
"""Verify a signed Legacy APK's manifest, signature, cert, and ABI metadata."""

import argparse
import re


def parse_args():
    parser = argparse.ArgumentParser()
    parser.add_argument("--badging", required=True)
    parser.add_argument("--xmltree", required=True)
    parser.add_argument("--sign", required=True)
    parser.add_argument("--sign-v1", required=True)
    parser.add_argument("--abi", required=True)
    parser.add_argument("--version", required=True)
    parser.add_argument("--version-code", type=int, required=True)
    parser.add_argument("--package", default="com.netrust.app.legacy")
    parser.add_argument("--min-sdk", type=int, default=24)
    parser.add_argument("--target-sdk", type=int, default=35)
    parser.add_argument("--cert-sha256", required=True)
    return parser.parse_args()


def verified(label, text):
    match = re.search(r"Verified using " + re.escape(label) + r":\s*(true|false)", text)
    return match.group(1) if match else None


def main():
    args = parse_args()
    badging = open(args.badging, encoding="utf-8").read()
    xml = open(args.xmltree, encoding="utf-8").read()
    sign = open(args.sign, encoding="utf-8").read()
    sign_v1 = open(args.sign_v1, encoding="utf-8").read()
    v1 = verified("v1 scheme (JAR signing)", sign_v1)
    v2 = verified("v2 scheme (APK Signature Scheme v2)", sign)
    v3 = verified("v3 scheme (APK Signature Scheme v3)", sign)
    if v1 != "true" or v2 != "true" or v3 != "true":
        raise SystemExit(
            f"error: legacy signature invalid for {args.abi}: v1={v1} v2={v2} v3={v3}"
        )
    cert = re.search(r"Signer #1 certificate SHA-256 digest:\s*([0-9a-f]{64})", sign)
    if not cert:
        raise SystemExit(f"error: missing signer certificate SHA-256 for {args.abi}")
    digest = cert.group(1).lower()
    if digest != args.cert_sha256.lower():
        raise SystemExit(
            f"error: signer certificate mismatch for {args.abi}: {digest}"
        )
    if f"package: name='{args.package}'" not in badging:
        raise SystemExit(f"error: package id mismatch for {args.abi}")
    expected_version = f"{args.version}-legacy"
    if f"versionName='{expected_version}'" not in badging:
        raise SystemExit(
            f"error: versionName mismatch for {args.abi}: expected {expected_version}"
        )
    if f"versionCode='{args.version_code}'" not in badging:
        raise SystemExit(
            f"error: versionCode mismatch for {args.abi}: expected {args.version_code}"
        )
    if (
        f"sdkVersion:'{args.min_sdk}'" not in badging
        or f"targetSdkVersion:'{args.target_sdk}'" not in badging
    ):
        raise SystemExit(
            f"error: minSdk {args.min_sdk} or targetSdk {args.target_sdk} mismatch for {args.abi}"
        )
    native_line = next(
        (line for line in badging.splitlines() if line.startswith("native-code:")), ""
    )
    if f"'{args.abi}'" not in native_line:
        raise SystemExit(
            f"error: split {args.abi} is missing its ABI in badging: {native_line}"
        )
    for other in ("armeabi-v7a", "arm64-v8a", "x86_64"):
        if other != args.abi and f"'{other}'" in native_line:
            raise SystemExit(
                f"error: split {args.abi} unexpectedly contains {other}: {native_line}"
            )
    for forbidden in (
        "feature:'android.hardware.touchscreen'",
        "feature:'android.hardware.camera'",
        "feature:'android.hardware.camera.autofocus'",
        "feature:'android.hardware.microphone'",
        "feature:'android.hardware.bluetooth'",
    ):
        if forbidden in badging:
            raise SystemExit(
                f"error: unexpected required hardware feature in {args.abi}: {forbidden}"
            )
    for feature in (
        "android.hardware.touchscreen",
        "android.hardware.camera",
        "android.software.leanback",
    ):
        if feature not in xml:
            raise SystemExit(f"error: missing explicit uses-feature {feature} in {args.abi}")
        if not re.search(
            r"uses-feature-not-required:\s*name='"
            + re.escape(feature)
            + r"'",
            badging,
        ):
            raise SystemExit(
                f"error: missing uses-feature-not-required {feature} in {args.abi}"
            )
    if not re.search(r"extractNativeLibs[^\n]*(true|0xffffffff)", xml):
        raise SystemExit(f"error: extractNativeLibs=true missing from {args.abi} manifest")
    print(
        f"LEGACY_APK_VERIFY_OK abi={args.abi} package={args.package} "
        f"version={expected_version} versionCode={args.version_code} "
        f"minSdk={args.min_sdk} targetSdk={args.target_sdk} v1={v1} v2={v2} v3={v3} "
        f"certSha256={digest} extractNativeLibs=true nativeCode={native_line}"
    )


if __name__ == "__main__":
    main()
