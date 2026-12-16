#!/usr/bin/env python3
"""Bump Corvus monorepo versions in lockstep across server/, cli/, agent/, RPM specs, and Makefiles."""

from __future__ import annotations

import argparse
from pathlib import Path
import re
import sys

SEMVER_RE = re.compile(r"^\d+\.\d+\.\d+(?:[a-zA-Z0-9.-]+)?$")

TARGETS: list[tuple[str, str, str, int]] = [
    ("server/pyproject.toml", r'(?m)^(version\s*=\s*")[^"]+(")', r"\g<1>{ver}\g<2>", 1),
    ("server/package.json", r'(?m)^(\s*"version":\s*")[^"]+(")', r"\g<1>{ver}\g<2>", 1),
    ("server/corvus/maintain/archive.py", r'(?m)^(\s*return\s+")[^"]+("\s*)$', r"\g<1>{ver}\g<2>", 1),
    ("cli/pyproject.toml", r'(?m)^(version\s*=\s*")[^"]+(")', r"\g<1>{ver}\g<2>", 1),
    ("cli/src/corvus_cli/__init__.py", r'(?m)^(__version__\s*=\s*")[^"]+(")', r"\g<1>{ver}\g<2>", 1),
    ("agent/pyproject.toml", r'(?m)^(version\s*=\s*")[^"]+(")', r"\g<1>{ver}\g<2>", 1),
    ("agent/src/corvus_agent/__init__.py", r'(?m)^(__version__\s*=\s*")[^"]+(")', r"\g<1>{ver}\g<2>", 1),
    ("cli/packaging/rpm/corvus-cli.spec", r"(?m)^(Version:\s*%\{\?_version:%\{_version\}\}%\{!\?_version:)[^}]+(\})", r"\g<1>{ver}\g<2>", 1),
    ("agent/packaging/rpm/corvus-agent.spec", r"(?m)^(Version:\s*%\{\?_version:%\{_version\}\}%\{!\?_version:)[^}]+(\})", r"\g<1>{ver}\g<2>", 1),
    ("Makefile", r"(?m)^(VERSION\s*\?=\s*)\S+", r"\g<1>{ver}", 1),
    ("cli/Makefile", r"(?m)^(VERSION\s*\?=\s*)\S+", r"\g<1>{ver}", 1),
    ("agent/Makefile", r"(?m)^(VERSION\s*\?=\s*)\S+", r"\g<1>{ver}", 1),
    ("cli/scripts/build-rpm.sh", r'(?m)^(VERSION="\$\{1:-)[^}]+(\}")', r"\g<1>{ver}\g<2>", 1),
    ("cli/scripts/build-tarball.sh", r'(?m)^(VERSION="\$\{1:-)[^}]+(\}")', r"\g<1>{ver}\g<2>", 1),
    ("agent/scripts/build-rpm.sh", r'(?m)^(VERSION="\$\{1:-)[^}]+(\}")', r"\g<1>{ver}\g<2>", 1),
    ("agent/scripts/build-freebsd-pkg.sh", r'(?m)^(VERSION="\$\{1:-)[^}]+(\}")', r"\g<1>{ver}\g<2>", 1),
    ("agent/scripts/build-tarball.sh", r'(?m)^(VERSION="\$\{1:-)[^}]+(\}")', r"\g<1>{ver}\g<2>", 1),
    ("deploy/kustomize/overlays/prod/kustomization.yaml", r'(?m)^(\s*newTag:\s*)\S+', r"\g<1>{ver}", 1),
    (".github/workflows/cli-ci.yml", r'(if \[ "\$\{GITHUB_REF_TYPE\}" != "tag" \]; then VERSION=")[^"]+("; fi)', r"\g<1>{ver}\g<2>", 2),
    (".github/workflows/agent-ci.yml", r'(if \[ "\$\{GITHUB_REF_TYPE(?::-)?\}" != "tag" \]; then VERSION=")[^"]+("; fi)', r"\g<1>{ver}\g<2>", 3),
]


def main() -> int:
    parser = argparse.ArgumentParser(description="Bump Corvus monorepo version in lockstep.")
    parser.add_argument("version", help="New semantic version (e.g. 1.0.0)")
    parser.add_argument("--dry-run", action="store_true", help="Show planned updates without writing files")
    args = parser.parse_args()

    ver = args.version.lstrip("v").strip()
    if not SEMVER_RE.match(ver):
        print(f"ERROR: Invalid semantic version '{args.version}'", file=sys.stderr)
        return 1

    root = Path(__file__).resolve().parent.parent
    changed = 0
    for rel_path, pattern, replacement, expected_count in TARGETS:
        path = root / rel_path
        if not path.is_file():
            print(f"ERROR: Missing target file {rel_path}", file=sys.stderr)
            return 1
        original = path.read_text(encoding="utf-8")
        updated, count = re.subn(pattern, replacement.format(ver=ver), original, count=0)
        if count != expected_count:
            print(
                f"ERROR: Expected {expected_count} version pattern(s) in {rel_path}, found {count}",
                file=sys.stderr,
            )
            return 1
        if updated != original:
            changed += 1
            if args.dry_run:
                print(f"[DRY-RUN] would update {rel_path} -> {ver}")
            else:
                path.write_text(updated, encoding="utf-8")
                print(f"Updated {rel_path} -> {ver}")
        else:
            print(f"Unchanged {rel_path} (already {ver})")

    if ver.startswith("1.") and not args.dry_run:
        for spec_pkg in ("cli/pyproject.toml", "agent/pyproject.toml"):
            p = root / spec_pkg
            txt = p.read_text(encoding="utf-8")
            if "Development Status :: 4 - Beta" in txt:
                p.write_text(txt.replace("Development Status :: 4 - Beta", "Development Status :: 5 - Production/Stable"), encoding="utf-8")
                print(f"Promoted classifier in {spec_pkg} -> 5 - Production/Stable")

    print(f"Done ({changed} file(s) {'would be ' if args.dry_run else ''}updated to {ver}).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
