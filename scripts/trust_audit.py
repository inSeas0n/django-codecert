#!/usr/bin/env python3
"""AST-Hardened Anti-Goodhart Dual-TCB, TempDir CVE-Reintro & 12-Check Self-Test CLI.

Subcommands:
  - `boundary`: Anti-Goodhart 4-strata project-owned + 5-strata full-repo TCB audit
                (strictly excludes vendored `lean/Vendor/ConstellationCoreSingle.lean` v1.6.0
                from Tier-1 `<= 5.0%` denominator; 0-LOC delta vs `rc trust-audit boundary`).
                Uses Python `ast.parse` (zero exemptions) to detect `import os, ctypes`,
                `cffi`, `builtins.eval`/`exec`/`compile`/`__import__`, `os.system`/`os.popen`,
                `pickle.loads`, and `subprocess.*(..., shell=True)`, plus string/char/primed-
                ident/interpolation-aware Lean scanner catching `protected`/`local`/`@[...]`
                `axiom`/`theorem` and `s!"{sorry}"` interpolation.
  - `cve-reintro`: Runs unpatched baseline + 10/10 isolated `TemporaryDirectory()` reverse/mutant
                   patches (`H01-H08`, `M01-M02`, `live_repo_unchanged == True`).
  - `self-test` (or `--self-test`): Runs 12 adversarial hard-negative anti-mirage & scanner tests.
"""

from __future__ import annotations

import argparse
import ast
import hashlib
import importlib.util
import json
import math
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

os.environ.setdefault("CUDA_VISIBLE_DEVICES", "-1")
os.environ.setdefault("HIPPO_TELEMETRY", "0")
os.environ.setdefault("CONNECTOME_DISABLE_LEDGER", "1")
os.environ.setdefault("PYTHONUTF8", "1")
os.environ.setdefault("PYTHONDONTWRITEBYTECODE", "1")
os.environ.setdefault("ELAN_NO_UPDATE", "1")

SKIP_DIRS: frozenset[str] = frozenset(
    {
        ".git",
        ".lake",
        ".venv",
        ".pytest_cache",
        ".ruff_cache",
        ".mypy_cache",
        ".ty_cache",
        "__pycache__",
        "third_party",
        "neg",
    }
)

LEAN_FORBIDDEN_RE = re.compile(
    r"(?:\b(?:sorry|sorryAx|admit|native_decide|unsafe|partial)\b"
    r"|Lean\.ofReduceBool|Lean\.trustCompiler"
    r"|@\[[^\]]*\b(?:implemented_by|extern)\b)"
)
LEAN_AXIOM_DECL_RE = re.compile(
    r"(?m)^\s*(?:@\[[^\]]*\]\s*)*(?:(?:private|protected|local|scoped|noncomputable)\s+)*axiom\b"
)
LEAN_CHAR_LIT_RE = re.compile(r"'(?:\\(?:x[0-9a-fA-F]{2}|u[0-9a-fA-F]{4}|[^\n])|[^'\\\n])'")

PY_FORBIDDEN_IMPORTS: frozenset[str] = frozenset({"ctypes", "cffi", "marshal"})
PY_FORBIDDEN_CALLS: frozenset[str] = frozenset({"eval", "exec", "compile", "__import__"})
PY_FORBIDDEN_ATTRS: frozenset[tuple[str, str]] = frozenset(
    {
        ("builtins", "eval"),
        ("builtins", "exec"),
        ("builtins", "compile"),
        ("builtins", "__import__"),
        ("os", "system"),
        ("os", "popen"),
        ("pickle", "loads"),
        ("pickle", "load"),
    }
)


def _is_lean_ident_char(ch: str) -> bool:
    return ch.isalnum() or ch in ("_", "'")


def strip_lean_comments_and_strings(text: str) -> list[str]:
    """Strip Lean `--` / nested `/- ... -/` comments and mask non-interpolated string/char literals.

    Preserves expressions inside `s!"...{...}..."` interpolated braces so `s!"{sorry}"` is caught,
    and matches `'...'` char literals ONLY when not preceded by an identifier character (`s'`).
    """
    out_chars: list[str] = []
    i, n = 0, len(text)
    block_depth = 0
    while i < n:
        ch = text[i]
        nxt = text[i + 1] if i + 1 < n else ""
        if block_depth > 0:
            if ch == "/" and nxt == "-":
                block_depth += 1
                i += 2
            elif ch == "-" and nxt == "/":
                block_depth -= 1
                i += 2
            else:
                if ch == "\n":
                    out_chars.append("\n")
                i += 1
            continue
        if ch == "-" and nxt == "-":
            while i < n and text[i] != "\n":
                i += 1
            continue
        if ch == "/" and nxt == "-":
            block_depth = 1
            i += 2
            continue
        # Handle interpolated string literal `s!"...{expr}..."`
        if (
            ch == "s"
            and nxt == "!"
            and i + 2 < n
            and text[i + 2] == '"'
            and (i == 0 or not _is_lean_ident_char(text[i - 1]))
        ):
            out_chars.extend(['s', '!', '"'])
            i += 3
            brace_depth = 0
            while i < n:
                c = text[i]
                if brace_depth > 0:
                    if c == "{":
                        brace_depth += 1
                    elif c == "}":
                        brace_depth -= 1
                    out_chars.append(c)
                    i += 1
                    continue
                if c == "\\" and i + 1 < n:
                    out_chars.extend([" ", " "])
                    i += 2
                    continue
                if c == "{":
                    brace_depth = 1
                    out_chars.append("{")
                    i += 1
                    continue
                if c == '"':
                    out_chars.append('"')
                    i += 1
                    break
                out_chars.append("\n" if c == "\n" else " ")
                i += 1
            continue
        if ch == '"':
            out_chars.append('"')
            i += 1
            while i < n:
                c = text[i]
                if c == "\\" and i + 1 < n:
                    out_chars.extend([" ", " "])
                    i += 2
                    continue
                if c == '"':
                    out_chars.append('"')
                    i += 1
                    break
                out_chars.append("\n" if c == "\n" else " ")
                i += 1
            continue
        if ch == "'" and (i == 0 or not _is_lean_ident_char(text[i - 1])):
            m = LEAN_CHAR_LIT_RE.match(text, i)
            if m:
                out_chars.append("'" + (" " * (m.end() - i - 2)) + "'")
                i = m.end()
                continue
        out_chars.append(ch)
        i += 1
    return "".join(out_chars).splitlines()


def strip_python_comments(text: str) -> list[str]:
    """Count non-empty, non-comment Python lines (0-LOC delta vs `rc trust-audit boundary`)."""
    out: list[str] = []
    in_triple: str | None = None
    for raw in text.splitlines():
        s = raw.strip()
        if not s:
            continue
        if in_triple is not None:
            if in_triple in s:
                in_triple = None
            continue
        if s.startswith("#"):
            continue
        if s.startswith('"""') or s.startswith("'''"):
            quote = s[:3]
            if s.count(quote) >= 2 and len(s) >= 6:
                continue
            in_triple = quote
            continue
        out.append(raw)
    return out


def scan_python_ast(text: str) -> list[str]:
    """Zero-exemption Python `ast.parse` security scanner catching forbidden imports & calls."""
    findings: set[str] = set()
    try:
        tree = ast.parse(text)
    except SyntaxError as exc:
        return [f"SyntaxError:L{exc.lineno}"]

    mod_aliases: dict[str, str] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                root_mod = alias.name.split(".", 1)[0]
                mod_aliases[alias.asname or root_mod] = root_mod
                if root_mod in PY_FORBIDDEN_IMPORTS:
                    findings.add(f"import:{root_mod}")
        elif isinstance(node, ast.ImportFrom):
            mod = (node.module or "").split(".", 1)[0]
            if mod in PY_FORBIDDEN_IMPORTS:
                findings.add(f"from_import:{mod}")
            for alias in node.names:
                if (mod, alias.name) in PY_FORBIDDEN_ATTRS:
                    findings.add(f"from_call:{mod}.{alias.name}")

    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            fn = node.func
            if isinstance(fn, ast.Name) and fn.id in PY_FORBIDDEN_CALLS:
                findings.add(f"call:{fn.id}")
            elif (
                isinstance(fn, ast.Name)
                and fn.id == "getattr"
                and len(node.args) >= 2
                and isinstance(node.args[0], ast.Name)
                and isinstance(node.args[1], ast.Constant)
                and isinstance(node.args[1].value, str)
            ):
                base_mod = mod_aliases.get(node.args[0].id, node.args[0].id)
                if (base_mod, node.args[1].value) in PY_FORBIDDEN_ATTRS:
                    findings.add(f"getattr:{base_mod}.{node.args[1].value}")
            elif isinstance(fn, ast.Attribute) and isinstance(fn.value, ast.Name):
                base_mod = mod_aliases.get(fn.value.id, fn.value.id)
                pair = (base_mod, fn.attr)
                if pair in PY_FORBIDDEN_ATTRS:
                    findings.add(f"call:{pair[0]}.{pair[1]}")
            for kw in node.keywords:
                if (
                    kw.arg == "shell"
                    and isinstance(kw.value, ast.Constant)
                    and kw.value.value is True
                ):
                    findings.add("call:subprocess(shell=True)")
    return sorted(findings)


def count_lean_code_lines(text: str) -> tuple[int, list[str]]:
    stripped = strip_lean_comments_and_strings(text)
    loc = 0
    hits: list[str] = []
    for line_no, code in enumerate(stripped, start=1):
        if code.strip():
            loc += 1
            m = LEAN_FORBIDDEN_RE.search(code)
            if m:
                hits.append(f"L{line_no}:{m.group(0)}")
    joined = "\n".join(stripped)
    for m in LEAN_AXIOM_DECL_RE.finditer(joined):
        line_no = joined.count("\n", 0, m.start()) + 1
        hits.append(f"L{line_no}:axiom")
    return loc, hits


def compute_boundary(repo_root: Path, max_tier1_ratio: float = 0.05) -> dict[str, Any]:
    root = repo_root.resolve()
    tier1_loc = 0
    tier2_loc = 0
    verified_lean_loc = 0
    safe_host_py_loc = 0
    vendored_canon_loc = 0
    violations: list[str] = []
    per_file: dict[str, dict[str, Any]] = {}

    for p in sorted(root.rglob("*")):
        if not p.is_file():
            continue
        rel_parts = p.relative_to(root).parts
        if any(part in SKIP_DIRS for part in rel_parts):
            continue
        rel = p.relative_to(root).as_posix()
        ext = p.suffix.lower()

        if ext == ".lean":
            txt = p.read_text(encoding="utf-8", errors="replace")
            loc, hits = count_lean_code_lines(txt)
            if rel.startswith("lean/Vendor/"):
                stratum = "stratum5_vendored_canon"
                vendored_canon_loc += loc
            elif rel.endswith("Spec/SecuritySpec.lean"):
                stratum = "stratum1_tier1_spec"
                tier1_loc += loc
            elif "/Spec/" in rel:
                stratum = "stratum2_tier2_model"
                tier2_loc += loc
                verified_lean_loc += loc
            else:
                stratum = "stratum3_disjoint_proofs"
                verified_lean_loc += loc
            if hits:
                violations.append(f"{rel}: forbidden Lean token(s) {hits}")
            per_file[rel] = {"stratum": stratum, "loc": loc}
        elif ext == ".py":
            txt = p.read_text(encoding="utf-8", errors="replace")
            lines = strip_python_comments(txt)
            loc = len(lines)
            safe_host_py_loc += loc
            ast_hits = scan_python_ast(txt)
            if ast_hits:
                violations.append(f"{rel}: forbidden Python AST construct(s) {ast_hits}")
            per_file[rel] = {"stratum": "stratum4_safe_host_python", "loc": loc}

    disjoint_proof_lean_loc = verified_lean_loc - tier2_loc
    project_owned_4strata_loc = tier1_loc + tier2_loc + disjoint_proof_lean_loc + safe_host_py_loc
    full_5strata_loc = project_owned_4strata_loc + vendored_canon_loc

    if tier1_loc <= 0:
        violations.append("tier1_spec_loc == 0 (empty Tier-1 SecuritySpec)")
    tier1_ratio = (tier1_loc / project_owned_4strata_loc) if project_owned_4strata_loc > 0 else 1.0
    if tier1_ratio > max_tier1_ratio:
        violations.append(
            f"anti_goodhart_tier1_breach: {tier1_loc}/{project_owned_4strata_loc} = "
            f"{tier1_ratio:.4f} > {max_tier1_ratio:.4f}"
        )

    passed = len(violations) == 0
    return {
        "schema": "django_codecert_trust_boundary/v1",
        "ok": passed,
        "passed": passed,
        "verdict": "PASS_TRUST_BOUNDARY" if passed else "FAIL_TRUST_BOUNDARY",
        "repo_root": ".",
        "files_scanned": len(per_file),
        "files_scanned_project_owned": sum(
            1 for v in per_file.values() if v["stratum"] != "stratum5_vendored_canon"
        ),
        "anti_goodhart_vendor_excluded": True,
        "max_tier1_ratio": max_tier1_ratio,
        "tier1_spec_loc": tier1_loc,
        "tier2_model_loc": tier2_loc,
        "disjoint_proof_lean_loc": disjoint_proof_lean_loc,
        "verified_lean_loc": verified_lean_loc,
        "safe_host_python_loc": safe_host_py_loc,
        "project_owned_4strata_loc": project_owned_4strata_loc,
        "tier1_project_owned_ratio": round(tier1_ratio, 6),
        "tier1_project_owned_pct": round(tier1_ratio * 100.0, 4),
        "vendored_canon_loc": vendored_canon_loc,
        "full_5strata_repo_loc": full_5strata_loc,
        "full_5strata_tier1_pct": round(
            (tier1_loc / full_5strata_loc) * 100.0 if full_5strata_loc > 0 else 0.0, 4
        ),
        "violations": violations,
        "per_file": per_file,
    }


def _snapshot_tree(root: Path, skip_names: frozenset[str]) -> dict[str, tuple[int, int]]:
    snap: dict[str, tuple[int, int]] = {}
    for p in root.rglob("*"):
        if not p.is_file():
            continue
        rel_parts = p.relative_to(root).parts
        if any(part in skip_names for part in rel_parts):
            continue
        st = p.stat()
        snap[p.relative_to(root).as_posix()] = (st.st_mtime_ns, st.st_size)
    return snap


def _pearson(xs: list[float], ys: list[float]) -> float:
    n = len(xs)
    mx = sum(xs) / n
    my = sum(ys) / n
    num = sum((x - mx) * (y - my) for x, y in zip(xs, ys, strict=True))
    dx = math.sqrt(sum((x - mx) ** 2 for x in xs))
    dy = math.sqrt(sum((y - my) ** 2 for y in ys))
    if dx == 0.0 or dy == 0.0:
        return 0.0
    return num / (dx * dy)


def _witness_runner_cmd(case_arg: str) -> list[str]:
    if all(importlib.util.find_spec(m) is not None for m in ("asgiref", "sqlparse", "pytest")):
        return [sys.executable, "-B", "scripts/run_py_witness.py", "--case", case_arg]
    return [
        "uv",
        "run",
        "--no-project",
        "--python",
        "3.14",
        "--with",
        "asgiref",
        "--with",
        "sqlparse",
        "--with",
        "tzdata",
        "--with",
        "pytest",
        "python",
        "-B",
        "scripts/run_py_witness.py",
        "--case",
        case_arg,
    ]


def _run_single_reintro_case(
    repo_root: Path,
    case: dict[str, Any],
    copy_ignore: frozenset[str],
    default_patch_cwd: str,
    timeout_sec: int,
) -> dict[str, Any]:
    case_id = str(case["case_id"])
    patch_rel = str(case["patch"])
    expected_sha = str(case.get("patch_sha256", "")).strip().lower()
    expected_token = str(case["expected_witness_token"])
    patch_cwd_rel = str(case.get("patch_cwd", default_patch_cwd))

    patch_path = (repo_root / patch_rel).resolve()
    if not patch_path.is_file():
        return {
            "case_id": case_id,
            "passed": False,
            "verdict": "FAIL_PATCH_APPLY",
            "detail": f"missing patch file: {patch_rel}",
        }
    actual_sha = hashlib.sha256(patch_path.read_bytes().replace(b"\r\n", b"\n")).hexdigest()
    if expected_sha and actual_sha != expected_sha:
        return {
            "case_id": case_id,
            "passed": False,
            "verdict": "FAIL_PATCH_HASH_MISMATCH",
            "detail": f"expected {expected_sha}, got {actual_sha}",
        }

    def _ignore(src: str, names: list[str]) -> set[str]:
        skip = {n for n in names if n in copy_ignore}
        if Path(src).name == "django" and Path(src).parent.name == "third_party":
            skip |= {"tests", "docs", "js_tests", "extras", ".git"}
        return skip

    with tempfile.TemporaryDirectory(prefix="django_reintro_") as td:
        tmp_repo = Path(td) / "django-codecert"
        shutil.copytree(repo_root, tmp_repo, ignore=_ignore)
        target_dir = (tmp_repo / patch_cwd_rel).resolve()
        tmp_patch = (tmp_repo / patch_rel).resolve()

        chk = subprocess.run(
            ["git", "apply", "--check", str(tmp_patch)],
            cwd=str(target_dir),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=False,
        )
        if chk.returncode != 0:
            return {
                "case_id": case_id,
                "passed": False,
                "verdict": "FAIL_PATCH_APPLY",
                "detail": f"git apply --check failed (rc={chk.returncode})",
            }

        ap = subprocess.run(
            ["git", "apply", str(tmp_patch)],
            cwd=str(target_dir),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=False,
        )
        if ap.returncode != 0:
            return {
                "case_id": case_id,
                "passed": False,
                "verdict": "FAIL_PATCH_APPLY",
                "detail": f"git apply failed (rc={ap.returncode})",
            }

        short_id = case_id.split("_", 1)[0]
        cmd = _witness_runner_cmd(short_id)
        env = dict(os.environ)
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        env["PYTHONUTF8"] = "1"
        proc = subprocess.run(
            cmd,
            cwd=str(tmp_repo),
            env=env,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout_sec,
            check=False,
        )
        combined = f"{proc.stdout}\n{proc.stderr}"
        if proc.returncode == 0:
            return {
                "case_id": case_id,
                "passed": False,
                "verdict": "FAIL_SILENT_PASS_MIRAGE",
                "exit_code": 0,
                "matched_tokens": [],
                "missing_tokens": [expected_token],
            }
        if expected_token not in combined:
            return {
                "case_id": case_id,
                "passed": False,
                "verdict": "FAIL_MISSING_WITNESS_TOKEN",
                "exit_code": proc.returncode,
                "matched_tokens": [],
                "missing_tokens": [expected_token],
            }
        return {
            "case_id": case_id,
            "passed": True,
            "verdict": "PASS_BUG_CAUGHT",
            "exit_code": proc.returncode,
            "patch": patch_rel,
            "patch_sha256": actual_sha,
            "matched_tokens": [expected_token],
            "missing_tokens": [],
        }


def run_cve_reintro(repo_root: Path, spec_path: Path) -> dict[str, Any]:
    root = repo_root.resolve()
    spec = json.loads(spec_path.read_text(encoding="utf-8"))
    copy_ignore = frozenset(
        {".git", ".lake", ".venv", ".pytest_cache", ".ruff_cache", "__pycache__"}
        | set(spec.get("copy_ignore", []))
    )
    default_patch_cwd = str(spec.get("patch_cwd", "third_party/django"))
    timeout_sec = int(spec.get("timeout_sec", 90))

    before = _snapshot_tree(
        root, frozenset({".git", ".lake", ".venv", "__pycache__", ".pytest_cache", ".ruff_cache"})
    )

    def _ignore(src: str, names: list[str]) -> set[str]:
        skip = {n for n in names if n in copy_ignore}
        if Path(src).name == "django" and Path(src).parent.name == "third_party":
            skip |= {"tests", "docs", "js_tests", "extras", ".git"}
        return skip

    with tempfile.TemporaryDirectory(prefix="django_clean_") as td:
        tmp_clean = Path(td) / "django-codecert"
        shutil.copytree(root, tmp_clean, ignore=_ignore)
        clean_proc = subprocess.run(
            _witness_runner_cmd("ALL"),
            cwd=str(tmp_clean),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout_sec,
            check=False,
        )
        clean_baseline_passed = clean_proc.returncode == 0

    results: list[dict[str, Any]] = []
    lean_surrogate = [0.0]
    py_anchor = [0.0 if clean_baseline_passed else 1.0]

    for case in spec["cases"]:
        res = _run_single_reintro_case(root, case, copy_ignore, default_patch_cwd, timeout_sec)
        results.append(res)
        short_id = str(case["case_id"]).split("_", 1)[0]
        subdir = "Historical" if short_id.startswith("H") else "Mutants"
        olean = (
            root
            / "lean"
            / ".lake"
            / "build"
            / "lib"
            / "lean"
            / "DjangoCodeCert"
            / "BugInjection"
            / subdir
            / short_id
            / "Disproof.olean"
        )
        lean_surrogate.append(1.0 if olean.is_file() else 0.0)
        py_anchor.append(1.0 if res["verdict"] == "PASS_BUG_CAUGHT" else 0.0)

    after = _snapshot_tree(
        root, frozenset({".git", ".lake", ".venv", "__pycache__", ".pytest_cache", ".ruff_cache"})
    )
    live_unchanged = before == after
    passed_cases = sum(1 for r in results if r["passed"])
    failed_cases = len(results) - passed_cases
    silent_mirages = sum(1 for r in results if r["verdict"] == "FAIL_SILENT_PASS_MIRAGE")
    corr = round(_pearson(lean_surrogate, py_anchor), 6)
    overall_ok = clean_baseline_passed and failed_cases == 0 and live_unchanged and corr >= 0.85

    return {
        "schema": "django_codecert_cve_reintro/v1",
        "ok": overall_ok,
        "passed": overall_ok,
        "verdict": "PASS_ALL_BUGS_CAUGHT" if overall_ok else "FAIL_CVE_REINTRO_INCOMPLETE",
        "repo_root": ".",
        "clean_baseline_passed": clean_baseline_passed,
        "total_cases": len(results),
        "passed_cases": passed_cases,
        "failed_cases": failed_cases,
        "silent_pass_mirages": silent_mirages,
        "live_repo_unchanged": live_unchanged,
        "surrogate_anchor_pearson_r": corr,
        "cases": results,
    }


def run_self_test(repo_root: Path) -> dict[str, Any]:
    """Run 12 adversarial hard-negative self-tests covering AST, Lean lexer, Anti-Goodhart, and TempDir."""
    root = repo_root.resolve()
    checks: list[dict[str, Any]] = []
    copy_ignore = frozenset(
        {".git", ".lake", ".venv", ".pytest_cache", ".ruff_cache", "__pycache__"}
    )

    # 1. Anti-Goodhart: 5,525-LOC vendored canon cannot rescue 6.0% project-owned Tier-1 breach
    with tempfile.TemporaryDirectory(prefix="dj_st_goodhart_") as td:
        syn = Path(td) / "syn_repo"
        (syn / "lean" / "DjangoCodeCert" / "Spec").mkdir(parents=True)
        (syn / "lean" / "DjangoCodeCert" / "Proofs").mkdir(parents=True)
        (syn / "lean" / "Vendor").mkdir(parents=True)
        (syn / "lean" / "DjangoCodeCert" / "Spec" / "SecuritySpec.lean").write_text(
            "\n".join(f"def p{i} : Prop := True" for i in range(60)) + "\n",
            encoding="utf-8",
            newline="\n",
        )
        (syn / "lean" / "DjangoCodeCert" / "Proofs" / "P.lean").write_text(
            "\n".join(f"theorem t{i} : True := trivial" for i in range(940)) + "\n",
            encoding="utf-8",
            newline="\n",
        )
        (syn / "lean" / "Vendor" / "ConstellationCoreSingle.lean").write_text(
            "\n".join(f"def v{i} : Nat := {i}" for i in range(5525)) + "\n",
            encoding="utf-8",
            newline="\n",
        )
        b_rep = compute_boundary(syn, max_tier1_ratio=0.05)
        checks.append(
            {
                "name": "anti_goodhart_vendor_excluded",
                "passed": (not b_rep["passed"])
                and b_rep["tier1_project_owned_pct"] == 6.0
                and b_rep["full_5strata_tier1_pct"] < 5.0
                and any("anti_goodhart_tier1_breach" in v for v in b_rep["violations"]),
            }
        )

    # 2. Python AST catches multi-module `import os, ctypes` and `import marshal`
    hits_2 = scan_python_ast("import os, ctypes, marshal\nfrom os import system\n")
    checks.append(
        {
            "name": "ast_reject_import_os_ctypes",
            "passed": {"import:ctypes", "import:marshal", "from_call:os.system"}.issubset(hits_2),
        }
    )

    # 3. Python AST catches `builtins.eval(...)` and aliased `getattr(b, 'eval')`
    hits_3 = scan_python_ast(
        "import builtins as b\nx = b.eval('1+1')\ny = getattr(b, 'exec')\n"
    )
    checks.append(
        {
            "name": "ast_reject_builtins_eval",
            "passed": {"call:builtins.eval", "getattr:builtins.exec"}.issubset(hits_3),
        }
    )

    # 4. Python AST catches bare `__import__` after '#' inside string literal
    hits_4 = scan_python_ast('s = "# not a comment"\nm = __import__("os")\n')
    checks.append({"name": "ast_reject_dunder_import", "passed": "call:__import__" in hits_4})

    # 5. Python AST catches `subprocess.run(..., shell=True)`
    hits_5 = scan_python_ast('import subprocess\nsubprocess.run("echo hi", shell=True)\n')
    checks.append(
        {"name": "ast_reject_subprocess_shell_true", "passed": "call:subprocess(shell=True)" in hits_5}
    )

    # 6. Lean scanner catches same-line `sorry` after `"--"` inside string literal
    _, hits_6 = count_lean_code_lines(
        'def bad : String := "https://example.com -- not a comment" ++ sorry\n'
    )
    checks.append(
        {
            "name": "lean_reject_sorry_after_dash_string",
            "passed": any("sorry" in h for h in hits_6),
        }
    )

    # 7. Lean scanner catches `sorry` inside `s!"{sorry}"` string interpolation
    _, hits_7 = count_lean_code_lines('def bad : String := s!"value={sorry}"\n')
    checks.append(
        {
            "name": "lean_reject_interpolated_sorry",
            "passed": any("sorry" in h for h in hits_7),
        }
    )

    # 8. Lean scanner catches `sorry` after `'"'` char literal AND primed identifier `s'`
    _, hits_8 = count_lean_code_lines(
        "def q : Char := '\"'\ntheorem foo (s s' : Nat) : s = s := rfl\ntheorem evil : False := sorry\n"
    )
    checks.append(
        {
            "name": "lean_reject_sorry_after_quote_char_and_primed_ident",
            "passed": any("sorry" in h for h in hits_8),
        }
    )

    # 9. Lean scanner catches `protected`/`local`/`@[...]` `axiom` declarations
    _, hits_9 = count_lean_code_lines(
        "@[inline] protected axiom sneaky : False\nlocal axiom sneaky2 : False\n"
    )
    checks.append(
        {
            "name": "lean_reject_attributed_protected_local_axiom",
            "passed": sum(1 for h in hits_9 if h.endswith(":axiom")) == 2,
        }
    )

    def _ignore_st(src: str, names: list[str]) -> set[str]:
        skip = {n for n in names if n in copy_ignore}
        if Path(src).name == "django" and Path(src).parent.name == "third_party":
            skip |= {"tests", "docs", "js_tests", "extras", ".git"}
        return skip

    # 10. TempDir hard-negative: FAIL_SILENT_PASS_MIRAGE (benign no-op comment patch)
    with tempfile.TemporaryDirectory(prefix="dj_st_noop_") as td:
        mini = Path(td) / "django-codecert"
        shutil.copytree(root, mini, ignore=_ignore_st)
        noop = mini / "patches" / "_selftest_noop.diff"
        noop.write_text(
            "--- a/django/utils/text.py\n"
            "+++ b/django/utils/text.py\n"
            "@@ -1,3 +1,4 @@\n"
            "+# benign noop comment for hard-negative mirage self-test\n"
            " import gzip\n"
            " import re\n"
            " import secrets\n",
            encoding="utf-8",
            newline="\n",
        )
        res_10 = _run_single_reintro_case(
            mini,
            {
                "case_id": "H05_noop_mirage",
                "patch": "patches/_selftest_noop.diff",
                "expected_witness_token": "WITNESS_H05_TRUNCATOR_HTML_BOUNDARY_XSS",
            },
            copy_ignore,
            "third_party/django",
            45,
        )
        checks.append(
            {
                "name": "reject_silent_pass_mirage",
                "passed": (not res_10["passed"]) and res_10["verdict"] == "FAIL_SILENT_PASS_MIRAGE",
                "observed_verdict": res_10["verdict"],
            }
        )

    # 11. TempDir hard-negative: corrupt / unapplicable patch rejected fail-closed
    with tempfile.TemporaryDirectory(prefix="dj_st_corrupt_") as td:
        mini = Path(td) / "django-codecert"
        shutil.copytree(root, mini, ignore=_ignore_st)
        bad_p = mini / "patches" / "_selftest_corrupt.diff"
        bad_p.write_text(
            "--- a/django/utils/text.py\n"
            "+++ b/django/utils/text.py\n"
            "@@ -1,2 +1,2 @@\n"
            "-NONEXISTENT_ANCHOR_LINE\n"
            "+BROKEN\n",
            encoding="utf-8",
            newline="\n",
        )
        res_11 = _run_single_reintro_case(
            mini,
            {
                "case_id": "H05_corrupt_patch",
                "patch": "patches/_selftest_corrupt.diff",
                "expected_witness_token": "WITNESS_H05_TRUNCATOR_HTML_BOUNDARY_XSS",
            },
            copy_ignore,
            "third_party/django",
            45,
        )
        checks.append(
            {
                "name": "reject_corrupt_patch",
                "passed": (not res_11["passed"]) and res_11["verdict"] == "FAIL_PATCH_APPLY",
                "observed_verdict": res_11["verdict"],
            }
        )

    # 12. TempDir hard-negative: SYNTAX_OR_IMPORT_ERROR_NOT_WITNESS scrubbing
    with tempfile.TemporaryDirectory(prefix="dj_st_syntax_") as td:
        mini = Path(td) / "django-codecert"
        shutil.copytree(root, mini, ignore=_ignore_st)
        syn_p = mini / "patches" / "_selftest_syntax.diff"
        syn_p.write_text(
            "--- a/django/utils/text.py\n"
            "+++ b/django/utils/text.py\n"
            "@@ -1,3 +1,4 @@\n"
            "+def broken_syntax(:\n"
            " import gzip\n"
            " import re\n"
            " import secrets\n",
            encoding="utf-8",
            newline="\n",
        )
        res_12 = _run_single_reintro_case(
            mini,
            {
                "case_id": "H05_syntax_mirage",
                "patch": "patches/_selftest_syntax.diff",
                "expected_witness_token": "WITNESS_H05_TRUNCATOR_HTML_BOUNDARY_XSS",
            },
            copy_ignore,
            "third_party/django",
            45,
        )
        checks.append(
            {
                "name": "reject_syntax_error_mirage",
                "passed": (not res_12["passed"])
                and res_12["verdict"] == "FAIL_MISSING_WITNESS_TOKEN",
                "observed_verdict": res_12["verdict"],
            }
        )

    all_passed = all(bool(c["passed"]) for c in checks)
    return {
        "schema": "django_codecert_selftest/v1",
        "ok": all_passed,
        "passed": all_passed,
        "verdict": "PASS_SELFTEST" if all_passed else "FAIL_SELFTEST",
        "checks_passed": sum(1 for c in checks if c["passed"]),
        "checks_total": len(checks),
        "checks": checks,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="DjangoCodeCert AST-hardened trust-audit CLI")
    parser.add_argument("--self-test", action="store_true", help="Alias for `self-test` subcommand")
    parser.add_argument("--pretty", action="store_true", help="Pretty-print JSON output")
    sub = parser.add_subparsers(dest="cmd")

    p_b = sub.add_parser("boundary", help="Compute Anti-Goodhart Dual-TCB boundary report")
    p_b.add_argument("repo_root", nargs="?", default=".")
    p_b.add_argument("--max-tier1-ratio", type=float, default=0.05)
    p_b.add_argument("--write", type=str, default="")
    p_b.add_argument("--pretty", action="store_true")

    p_c = sub.add_parser("cve-reintro", help="Execute 10/10 isolated TempDir CVE reintroduction")
    p_c.add_argument("repo_root", nargs="?", default=".")
    p_c.add_argument("--spec", default="artifacts/cve_reintro_spec.json")
    p_c.add_argument("--write", type=str, default="")
    p_c.add_argument("--pretty", action="store_true")

    p_s = sub.add_parser("self-test", help="Run 12 hard-negative AST & anti-mirage self-tests")
    p_s.add_argument("repo_root", nargs="?", default=".")
    p_s.add_argument("--write", type=str, default="")
    p_s.add_argument("--pretty", action="store_true")

    args = parser.parse_args(argv)
    if args.self_test or args.cmd == "self-test":
        repo_root = Path(getattr(args, "repo_root", ".")).resolve()
        rep = run_self_test(repo_root)
    elif args.cmd == "boundary":
        repo_root = Path(args.repo_root).resolve()
        rep = compute_boundary(repo_root, max_tier1_ratio=args.max_tier1_ratio)
    elif args.cmd == "cve-reintro":
        repo_root = Path(args.repo_root).resolve()
        rep = run_cve_reintro(repo_root, (repo_root / args.spec).resolve())
    else:
        parser.print_help()
        return 2

    out_str = json.dumps(rep, indent=2 if args.pretty else None) + "\n"
    write_path = getattr(args, "write", "")
    if write_path:
        Path(write_path).write_text(out_str, encoding="utf-8", newline="\n")
    sys.stdout.write(out_str)
    return 0 if rep["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
