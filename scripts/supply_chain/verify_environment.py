#!/usr/bin/env python3
"""Verify an installed environment against a hash-pinned lock (read-only; standard library only).

Checks (exit code 0 only if all pass):
  1. every package in the lock is installed at EXACTLY the pinned version, and no unlisted package is installed
     (pip, setuptools, wheel and this project itself are tooling and are reported but not required);
  2. every installed file of every locked package still matches the sha256 recorded in its dist-info/RECORD
     (detects post-install tampering; .pyc files and RECORD itself are skipped);
  3. every locked package carries at least one --hash in the lock file.
Run it with the interpreter of the environment you want to verify.
"""

from __future__ import annotations

import argparse
import base64
import csv
import hashlib
import importlib.metadata as metadata
import io
import re
import sys
from pathlib import Path

REQ = re.compile(r"^([A-Za-z0-9][A-Za-z0-9._-]*)==([^\s\\]+)")
TOOLING = {"pip", "setuptools", "wheel", "claude-cad-bridge"}


def norm(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def parse_lock(path: Path) -> dict[str, dict]:
    pins: dict[str, dict] = {}
    current = None
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        match = REQ.match(line)
        if match and not line.startswith("#"):
            current = norm(match.group(1))
            pins[current] = {"version": match.group(2), "hashes": 0}
        elif line.startswith("--hash=sha256:") and current:
            pins[current]["hashes"] += 1
    return pins


def record_rows(dist: metadata.Distribution) -> list[list[str]]:
    """Rows of dist-info/RECORD, parsed directly.

    NOT via ``dist.files``: since Python 3.12 that property silently DROPS entries whose file no longer exists,
    which would hide deleted files from the integrity check.
    """
    text = dist.read_text("RECORD")
    return [row for row in csv.reader(io.StringIO(text)) if row] if text else []


def verify_record(dist: metadata.Distribution) -> tuple[int, list[str]]:
    checked, problems = 0, []
    for row in record_rows(dist):
        relative, hash_spec = row[0], (row[1] if len(row) > 1 else "")
        if not hash_spec or relative.endswith(".pyc") or relative.replace("\\", "/").endswith("/RECORD"):
            continue
        mode, _, expected = hash_spec.partition("=")
        path = Path(str(dist.locate_file(relative)))
        if not path.is_file():
            problems.append(f"missing: {relative}")
            continue
        digest = base64.urlsafe_b64encode(hashlib.new(mode, path.read_bytes()).digest()).rstrip(b"=").decode()
        checked += 1
        if digest != expected:
            problems.append(f"HASH MISMATCH: {relative}")
    return checked, problems


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--lock", type=Path, default=Path(__file__).resolve().parents[2] / "requirements-hashed.txt")
    parser.add_argument("--skip-records", action="store_true", help="only compare names/versions/hash presence")
    args = parser.parse_args()

    pins = parse_lock(args.lock)
    installed = {norm(d.metadata["Name"]): d for d in metadata.distributions()}
    failures: list[str] = []

    for name, pin in sorted(pins.items()):
        dist = installed.get(name)
        if dist is None:
            failures.append(f"not installed: {name}=={pin['version']}")
        elif dist.version != pin["version"]:
            failures.append(f"version drift: {name} installed {dist.version}, lock {pin['version']}")
        if pin["hashes"] < 1:
            failures.append(f"no hashes in lock for {name}")
    extra = sorted(n for n in installed if n not in pins and n not in TOOLING)
    for name in extra:
        failures.append(f"installed but not in lock: {name}=={installed[name].version}")

    total_files = 0
    if not args.skip_records:
        for name in sorted(pins):
            dist = installed.get(name)
            if dist is None:
                continue
            checked, problems = verify_record(dist)
            total_files += checked
            failures += [f"{name}: {p}" for p in problems]

    tooling = ", ".join(f"{n} {installed[n].version}" for n in sorted(TOOLING) if n in installed)
    print(f"lock: {args.lock.name} | packages in lock: {len(pins)} | installed matches: {len([n for n in pins if n in installed and installed[n].version == pins[n]['version']])}")
    print(f"tooling (not locked here): {tooling}")
    if not args.skip_records:
        print(f"installed files verified against RECORD sha256: {total_files}")
    if failures:
        print("\nFAILED:", *failures, sep="\n  ")
        return 1
    print("OK: environment matches the hash-pinned lock" + ("" if args.skip_records else " and no installed file was modified after install"))
    return 0


if __name__ == "__main__":
    sys.exit(main())
