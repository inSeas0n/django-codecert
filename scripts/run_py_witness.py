#!/usr/bin/env python3
"""Isolated TempDir Python 3.14 Witness Runner (`scripts/run_py_witness.py`).

Executes a single witness case in `harness/test_witnesses.py` strictly against
`<cwd>/third_party/django` via `PYTHONPATH` + `DJANGO_CODECERT_EXPECTED_SRC`.
Rejects syntax/import/collection errors (`SYNTAX_OR_IMPORT_ERROR_NOT_WITNESS`) by
scrubbing every `WITNESS_*` substring on pytest exit codes `2..5` or syntax/import
diagnostics so broken reverse patches can never spoof `PASS_BUG_CAUGHT`.
"""

from __future__ import annotations

import argparse
import os
import re
import subprocess
import sys
from pathlib import Path

CASE_TO_TEST: dict[str, str] = {
    "H01": "test_h01_orm_range_in_sqli",
    "H02": "test_h02_filtered_relation_alias_sqli",
    "H03": "test_h03_dot_segment_cache_poisoning",
    "H04": "test_h04_modelformset_editable_pk_idor",
    "H05": "test_h05_truncator_html_boundary_xss",
    "H06": "test_h06_header_param_quadratic_dos",
    "H07": "test_h07_multipart_base64_mem_bound",
    "H08": "test_h08_modwsgi_timing_enumeration",
    "M01": "test_m01_range_arity_guard_strip",
    "M02": "test_m02_formset_py_o_assert_bypass",
    "ALL": "",
}

SYNTAX_OR_IMPORT_RE = re.compile(
    r"(?:SyntaxError|IndentationError|TabError|ImportError|ModuleNotFoundError|ERROR collecting|INTERNALERROR)"
)
WITNESS_RE = re.compile(r"WITNESS_[A-Z0-9_]+")


def main() -> int:
    parser = argparse.ArgumentParser(description="Run isolated Django witness test")
    parser.add_argument("--case", required=True, choices=sorted(CASE_TO_TEST))
    args = parser.parse_args()

    cwd = Path.cwd().resolve()
    src_dir = (cwd / "third_party" / "django").resolve()
    if not (src_dir / "django" / "__init__.py").is_file():
        print(f"MISSING_DJANGO_SRC: {src_dir}", file=sys.stderr)
        return 2

    env = dict(os.environ)
    env["PYTHONPATH"] = str(src_dir)
    env["DJANGO_CODECERT_EXPECTED_SRC"] = str(src_dir)
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    env["PYTHONUTF8"] = "1"
    env["CUDA_VISIBLE_DEVICES"] = "-1"
    env["HIPPO_TELEMETRY"] = "0"
    env["CONNECTOME_DISABLE_LEDGER"] = "1"

    cmd = [
        sys.executable,
        "-B",
        "-m",
        "pytest",
        "harness/test_witnesses.py",
        "-v",
        "--tb=short",
        "-p",
        "no:cacheprovider",
    ]
    test_name = CASE_TO_TEST[args.case]
    if test_name:
        cmd.extend(["-k", test_name])

    proc = subprocess.run(
        cmd,
        cwd=str(cwd),
        env=env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )
    combined = f"{proc.stdout}\n{proc.stderr}"
    if proc.returncode in (2, 3, 4, 5) or (
        proc.returncode != 0 and SYNTAX_OR_IMPORT_RE.search(combined)
    ):
        scrubbed = WITNESS_RE.sub("SCRUBBED_TOKEN", combined)
        print("SYNTAX_OR_IMPORT_ERROR_NOT_WITNESS", file=sys.stderr)
        print(scrubbed, file=sys.stderr)
        return proc.returncode

    sys.stdout.write(proc.stdout)
    sys.stderr.write(proc.stderr)
    return proc.returncode


if __name__ == "__main__":
    raise SystemExit(main())
