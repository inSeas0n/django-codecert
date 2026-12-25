#!/usr/bin/env python3
"""Archival end-to-end verification test suite for DjangoCodeCert (django/django@6.1.4)."""

from __future__ import annotations

import hashlib
import json
import os
import re
import subprocess
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent

ALLOWED_PUBLIC_CODECERT_SLUGS: frozenset[str] = frozenset(
    {
        "django-codecert",
        "aiohttp-codecert",
        "urllib3-codecert",
        "pyca-crypto-codecert",
    }
)

CODECERT_SLUG_RE = re.compile(r"\b[a-z0-9_-]+-codecert\b", re.IGNORECASE)
HOST_LEAK_RE = re.compile(
    r"(?:[A-Za-z]:[/\\](?:Users|Anti"
    + r"gravity)"
    + r"|/mnt/[a-z]/(?:Users|Anti"
    + r"gravity)"
    + r"|AppData[/\\]Local[/\\]Temp"
    + r"|\b"
    + "jd"
    + "end"
    + r"\b)",
    re.IGNORECASE,
)


def _sha256_lf(path: Path) -> str:
    return hashlib.sha256(path.read_bytes().replace(b"\r\n", b"\n")).hexdigest()


def test_upstream_and_constellation_core_pins() -> None:
    up_pin = json.loads((REPO_ROOT / "artifacts" / "upstream_pin.json").read_text(encoding="utf-8"))
    assert up_pin["tag"] == "6.1.4"
    assert up_pin["commit"] == "839abf0081a919cce3b73c11830df1a3482f2443"
    assert up_pin["license"] == "BSD-3-Clause"
    assert up_pin["file_count"] == 17
    up_dir = REPO_ROOT / "third_party" / "django"
    assert up_dir.is_dir(), "Pinned read-only third_party/django missing"
    for rel, meta in up_pin["files"].items():
        fp = up_dir / rel
        assert fp.is_file(), f"Missing pinned upstream file: {rel}"
        raw_lf = fp.read_bytes().replace(b"\r\n", b"\n")
        assert hashlib.sha256(raw_lf).hexdigest() == meta["sha256_lf"]
        assert len(raw_lf) == int(meta["bytes_lf"])

    cc_pin = json.loads(
        (REPO_ROOT / "artifacts" / "constellation_core_pin.json").read_text(encoding="utf-8")
    )
    assert cc_pin["version"] == "1.6.0"
    assert cc_pin["sha256"] == "aa3d18ed6de75b19050bd8e0b7acca3351fb356badb751b01542c44d2dffefe1"
    assert cc_pin["bytes"] == 246695
    assert cc_pin["lines"] == 5525
    assert len(cc_pin["pillars_consumed"]) == 7
    vendor_p = REPO_ROOT / cc_pin["vendored_path"]
    assert vendor_p.is_file()
    raw = vendor_p.read_bytes()
    assert b"\r\n" not in raw
    assert hashlib.sha256(raw).hexdigest() == cc_pin["sha256"]


def test_live_160_golden_vector_parity_and_origin_lock() -> None:
    from harness.test_parity import run_parity

    rep = run_parity()
    assert rep["ok"] is True
    assert rep["total_vectors"] == 160
    assert rep["matched_vectors"] == 160
    assert rep["agreement_rate"] == 1.0
    assert rep["pearson_r"] == 1.0
    assert rep["max_abs_drift"] == 0.0
    assert rep["live_django_version"] == "6.1.4"
    assert rep["origin_lock_verified"] is True
    assert rep["zero_day_embargo_triggered"] is False
    assert rep["mismatches"] == []

    disk_rep = json.loads(
        (REPO_ROOT / "artifacts" / "parity_receipt.json").read_text(encoding="utf-8")
    )
    assert disk_rep["golden_vectors_sha256"] == rep["golden_vectors_sha256"]
    assert disk_rep["total_vectors"] == 160
    assert disk_rep["pearson_r"] == 1.0


def test_clean_witnesses_and_py_o_adversarial_origin_lock() -> None:
    from harness import test_witnesses as tw

    tw.test_h01_orm_range_in_sqli()
    tw.test_h02_filtered_relation_alias_sqli()
    tw.test_h03_dot_segment_cache_poisoning()
    tw.test_h04_modelformset_editable_pk_idor()
    tw.test_h05_truncator_html_boundary_xss()
    tw.test_h06_header_param_quadratic_dos()
    tw.test_h07_multipart_base64_mem_bound()
    tw.test_h08_modwsgi_timing_enumeration()
    tw.test_m01_range_arity_guard_strip()
    tw.test_m02_formset_py_o_assert_bypass()

    # Adversarial check under `python -O -B`: bogus EXPECTED_SRC must fail closed (never stripped assert!)
    bad_env = dict(os.environ)
    bad_env["DJANGO_CODECERT_EXPECTED_SRC"] = str(REPO_ROOT / "nonexistent_bogus_src")
    bad_env["PYTHONDONTWRITEBYTECODE"] = "1"
    bad_env["PYTHONUTF8"] = "1"
    proc = subprocess.run(
        [
            sys.executable,
            "-O",
            "-B",
            str(REPO_ROOT / "scripts" / "run_m2_py_o_child.py"),
            "--mode",
            "witness",
        ],
        cwd=str(REPO_ROOT),
        env=bad_env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode != 0, "python -O child runner failed to reject bogus EXPECTED_SRC"


def test_lean_axioms_challenge_comparator_and_neg_controls() -> None:
    va_txt = (REPO_ROOT / "lean" / "VerifyAxioms.lean").read_text(encoding="utf-8")
    guard_lines = [
        ln.strip()
        for ln in va_txt.splitlines()
        if ln.strip().startswith("/-- info:") and ln.strip().endswith("-/")
    ]
    assert len(guard_lines) == 95
    for gl in guard_lines:
        assert "Classical.choice" not in gl
        assert "Quot.sound" not in gl
        assert "sorryAx" not in gl
        assert "Lean.ofReduceBool" not in gl
    zero_n = sum(1 for gl in guard_lines if "does not depend on any axioms" in gl)
    propext_n = sum(1 for gl in guard_lines if "depends on axioms: [propext]" in gl)
    assert (zero_n, propext_n) == (93, 2)

    ch_txt = (REPO_ROOT / "lean" / "Challenge.lean").read_text(encoding="utf-8")
    ch_examples = re.findall(r"(?m)^example\b", ch_txt)
    ch_pins = re.findall(r"(?m)^#print axioms\s+([A-Za-z0-9_.']+)", ch_txt)
    assert len(ch_examples) == 34
    assert len(ch_pins) == 41

    comp_root = json.loads((REPO_ROOT / "comparator.json").read_text(encoding="utf-8"))
    comp_sub = json.loads((REPO_ROOT / "comparator" / "django.json").read_text(encoding="utf-8"))
    assert comp_root == comp_sub
    assert comp_root["solution_module"] == "DjangoCodeCert"
    assert comp_root["permitted_axioms"] == ["propext"]
    assert comp_root["theorem_names"] == ch_pins
    assert "files" not in comp_root
    for rel, sha in comp_root["file_sha256"].items():
        assert _sha256_lf(REPO_ROOT / rel) == sha

    # Case-safe NTFS check: 10 lowercase neg_*.lean controls, 0 uppercase Neg*.lean
    neg_dir = REPO_ROOT / "lean" / "neg"
    all_neg = sorted(neg_dir.glob("*.lean"))
    assert [p.name for p in all_neg if p.name.startswith("Neg")] == []
    neg_lower = [p for p in all_neg if p.name.startswith("neg_")]
    assert len(neg_lower) == 10


def test_cve_reintro_hf_export_and_harbor_seeds() -> None:
    reintro = json.loads(
        (REPO_ROOT / "artifacts" / "rc_cve_reintro_receipt.json").read_text(encoding="utf-8")
    )
    assert reintro["ok"] is True
    assert reintro["passed"] is True
    assert reintro["verdict"] == "PASS_ALL_BUGS_CAUGHT"
    assert reintro["total_cases"] == 10
    assert reintro["passed_cases"] == 10
    assert reintro["live_repo_unchanged"] is True

    hf = json.loads(
        (REPO_ROOT / "artifacts" / "hf_bug_injection_export.json").read_text(encoding="utf-8")
    )
    seeds = json.loads(
        (REPO_ROOT / "artifacts" / "codecert_bench_seeds.json").read_text(encoding="utf-8")
    )
    assert hf["row_count"] == 10 and len(hf["rows"]) == 10
    assert hf["auto_embargo_latched"] is False
    assert hf["language"] == "python"
    assert hf["domain"] == "python_web_orm_security"
    assert len({tuple(sorted(r.keys())) for r in hf["rows"]}) == 1
    for r in hf["rows"]:
        raw_lf = (REPO_ROOT / r["patch"]).read_bytes().replace(b"\r\n", b"\n")
        assert hashlib.sha256(raw_lf).hexdigest() == r["patch_sha256"]
        assert raw_lf.decode("utf-8") == r["patch_diff"]

    assert seeds["schema_version"] == "codecert-bench-seeds-v1.3"
    assert seeds["seed_count"] == 4 and len(seeds["seeds"]) == 4
    assert seeds["core_cve_overlap_count"] == 0
    assert seeds["hf_export_overlap_count"] == 0
    hf_advs = {str(r["advisory_id"]).upper() for r in hf["rows"]}
    seed_advs = {str(s["advisory_id"]).upper() for s in seeds["seeds"] if s.get("advisory_id")}
    assert (hf_advs & seed_advs) == set()
    for s in seeds["seeds"]:
        assert str(s.get("description", "")).strip() != ""


def test_dual_tcb_zero_delta_and_12_self_tests() -> None:
    from scripts.trust_audit import compute_boundary, run_self_test

    tcb = compute_boundary(REPO_ROOT, max_tier1_ratio=0.05)
    assert tcb["passed"] is True
    assert tcb["anti_goodhart_vendor_excluded"] is True
    assert tcb["tier1_project_owned_pct"] <= 5.0
    assert tcb["violations"] == []

    rc_b = json.loads(
        (REPO_ROOT / "artifacts" / "rc_trust_boundary_receipt.json").read_text(encoding="utf-8")
    )
    # Exact 0-LOC delta vs rc trust-audit boundary on both Lean and Python safe host LOC
    expected_total_lean = tcb["tier1_spec_loc"] + tcb["verified_lean_loc"] + tcb["vendored_canon_loc"]
    assert rc_b["machine_verified_loc"] == expected_total_lean
    assert rc_b["safe_host_loc"] == tcb["safe_host_python_loc"]
    assert rc_b["total_loc"] == tcb["full_5strata_repo_loc"]
    assert rc_b["beta_audit"] == 0.0
    assert rc_b["sorry_count"] == 0

    st = run_self_test(REPO_ROOT)
    assert st["passed"] is True
    assert st["checks_passed"] == 12
    assert st["checks_total"] == 12


def test_docs_theorem_names_vector_locks_and_hygiene() -> None:
    required_docs = [
        REPO_ROOT / "README.md",
        REPO_ROOT / "AGENTS.md",
        REPO_ROOT / "llms.txt",
        REPO_ROOT / "SECURITY.md",
        REPO_ROOT / "formalization.yaml",
        REPO_ROOT / "docs" / "REPORT.md",
        REPO_ROOT / "docs" / "TRUSTED_BASE.md",
    ]
    for dp in required_docs:
        assert dp.is_file(), f"Missing required doc: {dp.name}"

    assert (REPO_ROOT / "llms.txt").stat().st_size <= 2560
    assert (REPO_ROOT / "AGENTS.md").stat().st_size <= 2048

    # Cross-doc 160 golden vector lock
    for rel in ("README.md", "llms.txt", "docs/REPORT.md", "formalization.yaml"):
        txt = (REPO_ROOT / rel).read_text(encoding="utf-8")
        assert "160" in txt, f"Golden vector count 160 missing from {rel}"

    # Automated docs/REPORT.md Lean theorem membership check against VerifyAxioms.lean
    va_txt = (REPO_ROOT / "lean" / "VerifyAxioms.lean").read_text(encoding="utf-8")
    pinned_full = set(re.findall(r"(?m)^#print axioms\s+([A-Za-z0-9_.']+)", va_txt))
    pinned_leaf = {name.rsplit(".", 1)[-1] for name in pinned_full}
    report_txt = (REPO_ROOT / "docs" / "REPORT.md").read_text(encoding="utf-8")
    for m in re.finditer(r"`(DjangoCodeCert\.(?:Proofs|BugInjection|Spec\.VectorSchema)\.[A-Za-z0-9_.']+)`", report_txt):
        tok = m.group(1)
        leaf = tok.rsplit(".", 1)[-1]
        if leaf == "lean":
            continue
        assert tok in pinned_full or leaf in pinned_leaf, f"Stale theorem name in docs/REPORT.md: {tok}"

    # Verify verify_all_report.json determinism (no elapsed_sec)
    va_rep_p = REPO_ROOT / "artifacts" / "verify_all_report.json"
    assert va_rep_p.is_file()
    va_rep = json.loads(va_rep_p.read_text(encoding="utf-8"))
    assert va_rep["ok"] is True
    assert "elapsed_sec" not in va_rep

    # Zero host leaks, zero CRLF/BOM, strictly allowlisted *-codecert slugs across tracked text
    skip = {".git", ".lake", ".pytest_cache", ".ruff_cache", ".venv", "__pycache__", "third_party"}
    for p in sorted(REPO_ROOT.rglob("*")):
        if not p.is_file() or any(part in skip for part in p.relative_to(REPO_ROOT).parts):
            continue
        raw = p.read_bytes()
        assert not raw.startswith(b"\xef\xbb\xbf"), f"UTF-8 BOM in {p}"
        assert b"\r\n" not in raw, f"CRLF in {p}"
        txt = raw.decode("utf-8", errors="replace")
        assert not HOST_LEAK_RE.search(txt), f"Host-path/username leak in {p}"
        for slug_m in CODECERT_SLUG_RE.finditer(txt):
            slug = slug_m.group(0).lower()
            assert slug in ALLOWED_PUBLIC_CODECERT_SLUGS, f"Unallowlisted slug {slug} in {p}"
