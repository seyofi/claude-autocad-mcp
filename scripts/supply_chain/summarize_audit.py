#!/usr/bin/env python3
"""Summarise pip-audit JSON result files (read-only). Usage: summarize_audit.py <stamp-or-glob-fragment> [--fail-on-vulns]"""

from __future__ import annotations

import glob
import json
import os
import sys
from pathlib import Path

AUDIT_DIR = Path(__file__).resolve().parents[2] / "docs" / "audit"


def main() -> int:
    fragment = sys.argv[1]
    files = sorted(glob.glob(str(AUDIT_DIR / f"pip-audit-*{fragment}*.json")))
    if not files:
        print(f"no audit files matching *{fragment}*")
        return 2
    total_vulns = 0
    for path in files:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
        deps = data.get("dependencies", [])
        audited = [d for d in deps if "vulns" in d]
        skipped = [d for d in deps if "skip_reason" in d]
        vulnerable = [d for d in audited if d["vulns"]]
        count = sum(len(d["vulns"]) for d in vulnerable)
        total_vulns += count
        print(f"{os.path.basename(path)}: dependencies={len(deps)} audited={len(audited)} skipped={len(skipped)} vulnerable_packages={len(vulnerable)} vulns={count}")
        for d in skipped:
            print(f"   skipped {d['name']}: {d['skip_reason']}")
        for d in vulnerable:
            for v in d["vulns"]:
                print(f"   VULN {d['name']}=={d['version']}: {v['id']} aliases={v.get('aliases')} fixed_in={v.get('fix_versions')}")
    return 1 if (total_vulns and "--fail-on-vulns" in sys.argv) else 0


if __name__ == "__main__":
    sys.exit(main())
