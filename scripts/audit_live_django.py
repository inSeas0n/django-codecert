#!/usr/bin/env python3
"""Read-only Live Upstream Django 6.1.4 Security Audit (`scripts/audit_live_django.py`).

Verifies that all 8 patched pure-Python 2025-2026 advisories (`H01-H08`) and 2 structural
invariants (`M01-M02`) are present verbatim in `third_party/django` (`6.1.4`, commit
`839abf0081a919cce3b73c11830df1a3482f2443`) with zero unpatched defects and defensive
`auto_embargo_latched == False`. Defaults `--write ""` so read-only CLI runs never mutate disk.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent


def run_live_audit(repo_root: Path | None = None) -> dict[str, Any]:
    root = (repo_root or REPO_ROOT).resolve()
    up = root / "third_party" / "django"

    checks: list[dict[str, Any]] = []

    def _chk(cid: str, advisory: str, rel: str, needles: list[str]) -> None:
        fp = up / rel
        if not fp.is_file():
            checks.append(
                {
                    "case_id": cid,
                    "advisory": advisory,
                    "file": rel,
                    "present": False,
                    "missing": needles,
                }
            )
            return
        txt = fp.read_text(encoding="utf-8", errors="replace")
        missing = [n for n in needles if n not in txt]
        checks.append(
            {
                "case_id": cid,
                "advisory": advisory,
                "file": rel,
                "present": len(missing) == 0,
                "missing": missing,
            }
        )

    _chk(
        "H01",
        "CVE-2026-132092",
        "django/db/models/lookups.py",
        ["zip(*pre_processed, strict=True)", "start, end = rhs"],
    )
    _chk(
        "H02",
        "CVE-2026-1312+CVE-2026-1287",
        "django/db/models/sql/query.py",
        [
            'if "." in alias:',
            r"\x00-\x1F\x7F-\x9F",
        ],
    )
    _chk(
        "H03",
        "CVE-2026-125673",
        "django/http/request.py",
        ["return iri_to_uri(self._current_scheme_host + self.get_full_path())"],
    )
    _chk(
        "H04",
        "CVE-2026-87975",
        "django/forms/models.py",
        ["if not obj._is_pk_set() or obj._state.adding:"],
    )
    _chk(
        "H05",
        "CVE-2026-115868",
        "django/utils/text.py",
        ["self.output.append(escape(data))"],
    )
    _chk(
        "H06",
        "CVE-2026-84429",
        "django/utils/http.py",
        ["from email.message import Message", 'm["content-type"] = line'],
    )
    _chk(
        "H07",
        "CVE-2026-108147",
        "django/http/multipartparser.py",
        ['base64_remainder = b""', "aligned_length = len(stripped_chunk) // 4 * 4"],
    )
    _chk(
        "H08",
        "CVE-2025-13473",
        "django/contrib/auth/handlers/modwsgi.py",
        ["auth.check_password_with_timing_attack_mitigation(user, password)"],
    )
    _chk(
        "M01",
        "MUTANT-DJANGO-M01-RANGE-ARITY",
        "django/db/models/lookups.py",
        ["start, end = rhs", 'return "BETWEEN %s AND %s" % (start, end)'],
    )
    _chk(
        "M02",
        "MUTANT-DJANGO-M02-FORMSET-PY-O",
        "django/forms/models.py",
        ["if not obj._is_pk_set() or obj._state.adding:"],
    )

    passed_n = sum(1 for c in checks if c["present"])
    total_n = len(checks)
    unpatched = total_n - passed_n
    all_ok = unpatched == 0

    return {
        "schema_version": "django-codecert-live-audit-v1",
        "ok": all_ok,
        "status": "CLEAR_PUBLIC_PATCHED_UPSTREAM" if all_ok else "EMBARGO_UNPATCHED_DEFECT_FOUND",
        "upstream_repo": "https://github.com/django/django",
        "upstream_tag": "6.1.4",
        "upstream_commit": "839abf0081a919cce3b73c11830df1a3482f2443",
        "ghsa_patched_verified": all_ok,
        "auto_embargo_latched": not all_ok,
        "unpatched_defects_found": unpatched,
        "fixes_verified_present": passed_n,
        "checks_passed": passed_n,
        "checks_total": total_n,
        "checks": checks,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Read-only live Django 6.1.4 security audit")
    parser.add_argument("--repo", default="", help="Repository root path")
    parser.add_argument("--write", default="", help="Optional JSON output path")
    parser.add_argument("--pretty", action="store_true", help="Pretty-print JSON output")
    args = parser.parse_args()

    repo = Path(args.repo).resolve() if args.repo else REPO_ROOT
    report = run_live_audit(repo)
    text = json.dumps(report, indent=2 if args.pretty else None) + "\n"
    if args.write:
        out = Path(args.write) if Path(args.write).is_absolute() else (repo / args.write)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(text, encoding="utf-8", newline="\n")
    sys.stdout.write(text)
    return 0 if report["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
