#!/usr/bin/env python3
"""Generate concise bilingual (English/Arabic) release notes from git history."""

from __future__ import annotations

import argparse
import os
import re
import subprocess
import sys
from pathlib import Path

VERSION_RE = re.compile(r"^v?(\d+)\.(\d+)\.(\d+)$")
NOISE_RE = re.compile(
    r"^(?:"
    r"bump\s+version|"
    r"update\s+cargo\.lock\b|"
    r"update\s+(?:release|ci|workflow|cargo|dependencies|imports?|build)\b|"
    r"merge\s|"
    r"chore\b|"
    r"ci\b"
    r")",
    re.IGNORECASE,
)
FIX_RE = re.compile(
    r"\b(?:fix(?:es|ed|ing)?|bug|crash|lag|leak|race|teardown|timeout|hang|stuck|"
    r"regression|broken|wrong|mismatch|dedup(?:lication)?|harden|patch|workaround|"
    r"failure|error|drop|clean\s*up|remove)\b",
    re.IGNORECASE,
)
FEATURE_RE = re.compile(
    r"\b(?:add(?:s|ed|ing)?|support(?:s|ed)?|implement\w*|introduc\w*|new|unify|"
    r"rebuild|rebuilt|redesign\w*|rewrite|rewritten|virtualiz\w*|"
    r"optimi[sz]\w*|performance|throughput|speed|improve\w*|enabl\w*|"
    r"platform|desktop|workflow|ci)\b",
    re.IGNORECASE,
)
CONVENTIONAL_PREFIX_RE = re.compile(
    r"^(?:feat|fix|chore|docs|refactor|perf|test|build|ci)(?:\([^)]*\))?:\s*",
    re.IGNORECASE,
)
TRAILING_VERSION_RE = re.compile(r"\s*\((?:v?\d+\.\d+\.\d+)\)\s*$")
RELEASE_SUMMARY_RE = re.compile(
    r"^release\s+v?\d+\.\d+\.\d+\s*:\s*(.+)$",
    re.IGNORECASE,
)
BARE_RELEASE_RE = re.compile(
    r"^release\s+v?\d+\.\d+\.\d+\s*:?\s*$",
    re.IGNORECASE,
)

# Ordered from most specific to most general. The Arabic label is a noun
# phrase so it reads naturally after "إضافات وتحسينات في" or "إصلاحات في".
TOPICS = (
    (
        r"\btun\b|wintun|\btunnel\b|\bvpn\b|\broute\b|interface pinning|fd closure",
        "استقرار أنفاق TUN",
    ),
    (
        r"\bnetwork\b|\bdns\b|\btls\b|\bquic\b|\bmtu\b|slipstream|websocket|"
        r"\bws\b|\bhttp\b|\bproxy\b|\brelay\b|throughput|\btcp\b|\bipv4\b|"
        r"\bipv6\b|\bcdn\b|\bpacket\b|\blatency\b|\bping\b|\bprotocol\b",
        "موثوقية الشبكات والبروتوكولات",
    ),
    (
        r"\bui\b|\binterface\b|\blayout\b|\bdesktop\b|\beditor\b|"
        r"\bdashboard\b|\btray\b|\blogs?\b|\bwidget\b|\bwindow\b|\bscroll\b|"
        r"\bprofile\b|compose|app icon|\btheme\b|\bfont\b",
        "واجهة سطح المكتب وسهولة الاستخدام",
    ),
    (
        r"performance|\bmemory\b|\bram\b|\bcpu\b|optimi[sz]|\bspeed\b|startup|"
        r"\bresource\b",
        "الأداء واستهلاك الموارد",
    ),
    (
        r"updat|release|workflow|\bci\b|installer|manifest|\bbuild\b",
        "مسار الإصدار والتحديث",
    ),
    (
        r"android|shizuku|vpnservice|hotspot|\blan\b|\bapk\b|kotlin|gradle",
        "دعم أندرويد",
    ),
    (
        r"security|\bauth\b|password|credential|secret|encrypt",
        "الأمان وبيانات الاعتماد",
    ),
)

SECTION_NEW = "### What's New / ما الجديد"
SECTION_FIXED = "### What's Fixed / الإصلاحات"
FOOTER = (
    "---\n\n"
    "**تابعنا على تيليجرام / Follow NetRust on Telegram:** "
    "https://t.me/net_rust\n"
)
EMPTY_NOTE = (
    "- No user-facing changes in this release. — "
    "لا توجد تغييرات ظاهرة للمستخدم في هذا الإصدار."
)


def run_git(*args: str) -> str:
    """Run git and return stdout, or raise a concise SystemExit on failure."""
    try:
        result = subprocess.run(
            ["git", *args],
            check=True,
            capture_output=True,
            text=True,
            encoding="utf-8",
        )
    except FileNotFoundError:
        raise SystemExit("git is required to generate release notes") from None
    except subprocess.CalledProcessError as error:
        detail = (error.stderr or error.stdout or "").strip()
        raise SystemExit(f"git {' '.join(args)} failed: {detail}") from None
    return result.stdout


def parse_version(value: str) -> tuple[int, int, int] | None:
    match = VERSION_RE.match(value.strip())
    if not match:
        return None
    return tuple(int(part) for part in match.groups())


def version_tags() -> list[str]:
    """Return v-prefixed semantic tags in descending version order."""
    output = run_git("tag", "--sort=-v:refname")
    tags: list[str] = []
    for line in output.splitlines():
        tag = line.strip()
        if tag.startswith("v") and parse_version(tag) is not None:
            tags.append(tag)
    # git already sorts with version:refname; keep that order, but drop
    # duplicates while preserving the sorted sequence.
    return list(dict.fromkeys(tags))


def resolve_current_version(explicit: str | None, tags: list[str]) -> str | None:
    candidate = (explicit or os.environ.get("VERSION", "")).strip()
    if candidate:
        candidate = candidate.removeprefix("v")
        return candidate if parse_version(candidate) else None
    try:
        exact = run_git("describe", "--tags", "--exact-match", "HEAD").strip()
    except SystemExit:
        exact = ""
    if exact.startswith("v") and parse_version(exact) is not None:
        return exact[1:]
    if tags:
        return tags[0][1:]
    return None


def previous_tag(tags: list[str], current: str | None) -> str | None:
    if not tags:
        return None
    current_version = parse_version(current) if current else None
    if current_version is None:
        return tags[1] if len(tags) > 1 else None
    for tag in tags:
        parsed = parse_version(tag)
        if parsed is not None and parsed < current_version:
            return tag
    return None


def commit_subjects(previous: str | None) -> list[str]:
    shared = ["log", "--no-merges", "--reverse", "--pretty=format:%s"]
    if previous:
        output = run_git(*shared, f"{previous}..HEAD")
    else:
        output = run_git(*shared, "-n", "40", "HEAD")
    return [line.strip() for line in output.splitlines() if line.strip()]


def is_noise(subject: str) -> bool:
    text = subject.strip()
    return not text or bool(BARE_RELEASE_RE.match(text)) or bool(NOISE_RE.match(text))


def clean_subject(subject: str) -> str:
    text = subject.strip()
    release = RELEASE_SUMMARY_RE.match(text)
    if release:
        # "Release v0.32.0: rebuild desktop UI..." carries the real release
        # summary after the version. Keep that description; only a bare
        # "Release v0.32.0" is version noise and is filtered by is_noise().
        text = release.group(1).strip()
    text = CONVENTIONAL_PREFIX_RE.sub("", text)
    text = TRAILING_VERSION_RE.sub("", text)
    text = " ".join(text.split())
    if text and text[0].islower():
        text = text[0].upper() + text[1:]
    if len(text) > 140:
        cut = text[:137].rsplit(" ", 1)[0]
        text = f"{cut}…"
    return text


def classify(subject: str) -> str:
    if FIX_RE.search(subject):
        return "fixed"
    if FEATURE_RE.search(subject):
        return "new"
    # Maintenance and small corrections that do not name a bug still read
    # better under fixes than under a features heading.
    return "fixed"


def arabic_summary(subject: str, section: str) -> str:
    topic = "تحسينات عامة"
    for pattern, label in TOPICS:
        if re.search(pattern, subject, re.IGNORECASE):
            topic = label
            break
    if section == "new":
        return f"إضافات وتحسينات في {topic}"
    return f"إصلاحات في {topic}"


def render(version: str | None, previous: str | None, subjects: list[str]) -> str:
    new_items: list[str] = []
    fixed_items: list[str] = []
    seen: set[str] = set()
    for subject in subjects:
        if is_noise(subject):
            continue
        english = clean_subject(subject)
        if not english or is_noise(english) or english in seen:
            continue
        seen.add(english)
        section = classify(english)
        bullet = f"- {english} — {arabic_summary(english, section)}"
        if section == "new":
            new_items.append(bullet)
        else:
            fixed_items.append(bullet)

    lines = [SECTION_NEW, ""]
    lines.extend(new_items or [EMPTY_NOTE])
    lines.extend(["", SECTION_FIXED, ""])
    lines.extend(fixed_items or [EMPTY_NOTE])
    if previous:
        lines.extend(["", f"_Changes since {previous}._"])
    lines.extend(["", FOOTER.rstrip()])
    return "\n".join(lines) + "\n"


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Generate bilingual release notes from git history."
    )
    parser.add_argument("--output", required=True, help="markdown output path")
    parser.add_argument(
        "--version",
        help="release version without the leading v (defaults to VERSION or HEAD tag)",
    )
    args = parser.parse_args()

    tags = version_tags()
    current = resolve_current_version(args.version, tags)
    previous = previous_tag(tags, current)
    subjects = commit_subjects(previous)
    markdown = render(current, previous, subjects)

    output = Path(args.output)
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(markdown, encoding="utf-8")
    print(f"Wrote {output} ({len(subjects)} commits inspected)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
