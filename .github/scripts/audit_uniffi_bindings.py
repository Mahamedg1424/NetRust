#!/usr/bin/env python3
"""Audit generated UniFFI Kotlin bindings for API-24-unsafe calls."""

import pathlib
import re
import sys

root = pathlib.Path(sys.argv[1] if len(sys.argv) > 1 else "android/app/src/main/java/uniffi")
if not root.is_dir():
    raise SystemExit(f"error: generated UniFFI directory not found: {root}")

files = sorted(root.rglob("*.kt"))
if not files:
    raise SystemExit(f"error: no generated UniFFI Kotlin files under {root}")

forbidden = {
    "Reference.reachabilityFence": re.compile(
        r"(?:java\.lang\.ref\.)?Reference\.reachabilityFence\("
    ),
    "java.lang.ref.Cleaner.create": re.compile(r"java\.lang\.ref\.Cleaner\.create\("),
    "Class.forName(Cleaner)": re.compile(r"Class\.forName\(\"java\.lang\.ref\.Cleaner\"\)"),
    "ThreadLocal.withInitial": re.compile(r"\bThreadLocal\.withInitial\("),
    "List/Set/Map.of": re.compile(r"\b(?:List|Set|Map)\.of\("),
    "java.nio.file": re.compile(r"\bjava\.nio\.file\."),
    "java.lang.Module": re.compile(r"\bjava\.lang\.Module\b"),
    "StackWalker": re.compile(r"\bStackWalker\b"),
    "ProcessHandle": re.compile(r"\bProcessHandle\b"),
    "InputStream.readAllBytes": re.compile(r"\.readAllBytes\("),
    "Objects.requireNonNullElse": re.compile(r"\bObjects\.requireNonNullElse\("),
    "java.time": re.compile(r"\bjava\.time\."),
}

keepalive = re.compile(r"com\.netrust\.app\.ReachabilityCompat\.keepAlive\(")
keepalive_calls = 0
problems = []


def enclosing_fun(lines, index):
    for j in range(index, -1, -1):
        match = re.match(
            r"\s*(?:internal\s+|private\s+|public\s+)?fun\s+([A-Za-z0-9_]+)", lines[j]
        )
        if match:
            return match.group(1)
    return "<unknown>"


for path in files:
    lines = path.read_text(encoding="utf-8").splitlines()
    for lineno, line in enumerate(lines, 1):
        for name, pattern in forbidden.items():
            if pattern.search(line):
                problems.append(
                    f"{path.relative_to(root)}:{lineno}: forbidden {name}: {line.strip()}"
                )
        if keepalive.search(line):
            keepalive_calls += 1
            print(
                f"UNIFFI_KEEPALIVE_CALL file={path.relative_to(root)} "
                f"line={lineno} method={enclosing_fun(lines, lineno - 1)}: {line.strip()}"
            )

if problems:
    raise SystemExit(
        "error: API-24-unsafe references remain in generated UniFFI bindings:\n"
        + "\n".join(problems)
    )
if keepalive_calls == 0:
    raise SystemExit(
        "error: generated UniFFI bindings contain no ReachabilityCompat.keepAlive call; "
        "the build-rust.sh compatibility patch did not run or no longer matches"
    )

print(
    f"UNIFFI_BINDINGS_AUDIT_OK files={len(files)} "
    f"keepAlive_calls={keepalive_calls} forbidden=0"
)
