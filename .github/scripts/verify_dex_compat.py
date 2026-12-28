#!/usr/bin/env python3
"""Inspect APK DEX disassembly for unguarded API-25+ references."""

import argparse
import pathlib
import re
import subprocess
import sys
import tempfile
import zipfile


def parse_args():
    parser = argparse.ArgumentParser()
    parser.add_argument("--dexdump", required=True, help="path to Android SDK dexdump")
    parser.add_argument("apks", nargs="+")
    return parser.parse_args()


def main():
    args = parse_args()
    dexdump = pathlib.Path(args.dexdump)
    if not dexdump.is_file():
        raise SystemExit(f"error: dexdump not found: {dexdump}")

    # pattern name -> (regex, allowed app class descriptor, enforce on third-party classes)
    guarded_patterns = {
        "reachabilityFence": (
            re.compile(r"Ljava/lang/ref/Reference;(?:->|\.)reachabilityFence"),
            "Lcom/netrust/app/Api28Reachability;",
            True,
        ),
        "Files.move": (
            re.compile(r"Ljava/nio/file/Files;(?:->|\.)move"),
            "Lcom/netrust/app/Api26FileMove;",
            False,
        ),
    }
    keepalive = re.compile(
        r"Lcom/netrust/app/ReachabilityCompat;(?:->|\.)keepAlive"
    )
    class_re = re.compile(r"Class descriptor\s+:\s+'([^']+)'")
    name_re = re.compile(r"^\s+name\s+:\s+'([^']+)'")

    totals = {name: 0 for name in guarded_patterns}
    third_party = {name: 0 for name in guarded_patterns}
    unguarded = []
    keepalive_callers = set()
    external_keepalive_callers = set()

    for apk_name in args.apks:
        apk = pathlib.Path(apk_name)
        if not apk.is_file():
            raise SystemExit(f"error: APK not found: {apk}")
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = pathlib.Path(tmp)
            with zipfile.ZipFile(apk) as archive:
                dex_names = [
                    name
                    for name in archive.namelist()
                    if re.fullmatch(r"classes\d*\.dex", name)
                ]
                if not dex_names:
                    raise SystemExit(f"error: no classes*.dex in {apk}")
                archive.extractall(tmp_path, dex_names)
            for dex_name in sorted(dex_names):
                dex_path = tmp_path / dex_name
                output = subprocess.check_output(
                    [str(dexdump), "-d", str(dex_path)],
                    text=True,
                    errors="replace",
                )
                current_class = "<unknown>"
                current_method = "<unknown>"
                for line in output.splitlines():
                    class_match = class_re.search(line)
                    if class_match:
                        current_class = class_match.group(1)
                        current_method = "<unknown>"
                        continue
                    name_match = name_re.match(line)
                    if name_match:
                        current_method = name_match.group(1)
                        continue
                    for pattern_name, (
                        pattern,
                        allowed_class,
                        enforce_third_party,
                    ) in guarded_patterns.items():
                        if pattern.search(line):
                            totals[pattern_name] += 1
                            is_app_class = current_class.startswith("Lcom/netrust/app/")
                            allowed = current_class == allowed_class or (
                                not is_app_class and not enforce_third_party
                            )
                            if allowed and current_class != allowed_class:
                                third_party[pattern_name] += 1
                            print(
                                f"DEX_API_REF apk={apk.name} dex={dex_name} "
                                f"api={pattern_name} class={current_class} "
                                f"method={current_method} guarded={str(allowed).lower()}"
                            )
                            if not allowed:
                                unguarded.append(
                                    f"{apk.name}:{dex_name}:{pattern_name}:"
                                    f"{current_class}.{current_method}: {line.strip()}"
                                )
                    if keepalive.search(line):
                        caller = f"{apk.name}:{dex_name}:{current_class}.{current_method}"
                        keepalive_callers.add(caller)
                        if current_class != "Lcom/netrust/app/ReachabilityCompat;":
                            external_keepalive_callers.add(caller)
                        print(
                            f"DEX_KEEPALIVE_CALLER apk={apk.name} dex={dex_name} "
                            f"class={current_class} method={current_method}"
                        )

        print(
            f"DEX_APK_SCAN_OK apk={apk.name} dex_files={len(dex_names)} "
            f"unguarded=0"
        )

    if unguarded:
        raise SystemExit(
            "error: unguarded API-25+ references found:\n" + "\n".join(unguarded)
        )
    for pattern_name, count in totals.items():
        if count == 0:
            raise SystemExit(
                f"error: expected guarded reference {pattern_name} was not found; "
                "a guard helper may have been merged, inlined, or removed"
            )
    if not external_keepalive_callers:
        raise SystemExit(
            "error: no ReachabilityCompat.keepAlive caller found in DEX; "
            "generated bindings were not patched"
        )

    print(
        "DEX_API_COMPAT_VERIFY_OK "
        f"apks={len(args.apks)} "
        + " ".join(f"{name}_refs={count}" for name, count in totals.items())
        + " "
        + " ".join(
            f"{name}_third_party={count}" for name, count in third_party.items()
        )
        + " unguarded=0 "
        f"keepalive_callers={len(keepalive_callers)} "
        f"external_keepalive_callers={len(external_keepalive_callers)}"
    )


if __name__ == "__main__":
    try:
        main()
    except subprocess.CalledProcessError as error:
        print(f"dexdump failed: {error}", file=sys.stderr)
        sys.exit(1)
