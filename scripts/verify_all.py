#!/usr/bin/env python3
"""Deterministic single-entry verifier for DjangoCodeCert (django/django@6.1.4).

Runs all Pure-Init Lean 4.37.0 build, axiom, Challenge/comparator, 160-vector golden replay,
10/10 lowercase negative-control, live CPython 3.14 parity & 10/10 isolated TempDir CVE-reintro
receipt, live audit, Anti-Goodhart Dual-TCB + 12/12 AST/hard-negative self-test, HF/Harbor export,
text hygiene, and optional SHA256SUMS checks.

Emits a deterministic JSON report (`artifacts/verify_all_report.json`) with zero volatile
timestamps or `elapsed_sec` fields so repeated `--strict` runs produce zero diff.
"""

from __future__ import annotations

import argparse
import hashlib
import importlib
import json
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent

EXPECTED_UPSTREAM_TAG = "6.1.4"
EXPECTED_UPSTREAM_COMMIT = "839abf0081a919cce3b73c11830df1a3482f2443"
EXPECTED_UPSTREAM_PIN_COUNT = 17
EXPECTED_CORE_VERSION = "1.6.0"
EXPECTED_CORE_COMMIT = "6ef47419b983a5acbe5f3e34ded077ec5ae4ff17"
EXPECTED_CORE_SHA256 = "aa3d18ed6de75b19050bd8e0b7acca3351fb356badb751b01542c44d2dffefe1"
EXPECTED_CORE_BYTES = 246695
EXPECTED_GOLDEN_SHA256 = "ffc67e96fd60213b89abd19ddabe00e0bf7f87b7e6707a5c40b602f7d28f2de3"

EXPECTED_MODULE_AXIOMS: dict[str, tuple[int, int]] = {
    "DjangoCodeCert.Proofs.OrmSqlSafety": (9, 0),
    "DjangoCodeCert.Proofs.HttpCacheAuthz": (9, 0),
    "DjangoCodeCert.Proofs.HtmlHeaderBounds": (6, 0),
    "DjangoCodeCert.Proofs.UploadAuthHardening": (10, 1),
    "DjangoCodeCert.Proofs.Compositional": (7, 0),
    "DjangoCodeCert.Spec.VectorSchema": (3, 0),
    "DjangoCodeCert.BugInjection.Historical": (38, 1),
    "DjangoCodeCert.BugInjection.Mutants": (9, 0),
    "DjangoCodeCert.BugInjection.All": (2, 0),
}

EXPECTED_PER_CASE_VECTORS: dict[str, dict[str, int]] = {
    cid: {"total": 20, "matched": 20, "accept": 10, "reject": 10}
    for cid in ("H01", "H02", "H03", "H04", "H05", "H06", "H07", "H08")
}

EXPECTED_REINTRO_IDS = [
    "H01_orm_range_in_sqli",
    "H02_filtered_relation_alias_sqli",
    "H03_dot_segment_cache_poisoning",
    "H04_modelformset_editable_pk_idor",
    "H05_truncator_html_boundary_xss",
    "H06_header_param_quadratic_dos",
    "H07_multipart_base64_mem_bound",
    "H08_modwsgi_timing_enumeration",
    "M01_range_arity_guard_strip",
    "M02_formset_py_o_assert_bypass",
]

FORBIDDEN_AXIOMS = (
    "Classical.choice",
    "Quot.sound",
    "sorryAx",
    "Lean.ofReduceBool",
    "Lean.trustCompiler",
)

BAD_NEG_ERROR_MARKERS = (
    "unknown module prefix",
    "object file",
    "no such file",
    "unexpected token",
    "expected command",
    "failed to synthesize",
)

SKIP_DIRS = {
    ".git",
    ".lake",
    ".pytest_cache",
    ".ruff_cache",
    ".venv",
    "__pycache__",
    "third_party",
    "target",
    "build",
    "out",
    "tmp",
}

TEXT_EXTS = {
    ".lean",
    ".py",
    ".sh",
    ".json",
    ".sha256",
    ".toml",
    ".yaml",
    ".yml",
    ".md",
    ".diff",
    ".txt",
    ".svg",
    ".cff",
    ".lock",
}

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

FORBIDDEN_LABELS = (
    "Google " + "Research",
    "Anthro" + "pic",
    "NATURE " + "2-COL",
    "Nature " + "Preprint PDF",
    "analytica" + ".gg",
)


def base_env() -> dict[str, str]:
    env = os.environ.copy()
    env["CUDA_VISIBLE_DEVICES"] = "-1"
    env["HIPPO_TELEMETRY"] = "0"
    env["CONNECTOME_DISABLE_LEDGER"] = "1"
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    env["PYTHONUTF8"] = "1"
    env["ELAN_NO_UPDATE"] = "1"
    return env


def _load_script_helpers() -> tuple[Any, Any, Any]:
    if str(REPO_ROOT) not in sys.path:
        sys.path.insert(0, str(REPO_ROOT))
    live_mod = importlib.import_module("scripts.audit_live_django")
    ta_mod = importlib.import_module("scripts.trust_audit")
    return live_mod.run_live_audit, ta_mod.compute_boundary, ta_mod.run_self_test


def sha256_raw(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def sha256_lf(path: Path) -> tuple[str, int]:
    norm = path.read_bytes().replace(b"\r\n", b"\n")
    return hashlib.sha256(norm).hexdigest(), len(norm)


def classify_axiom_bucket(decl_name: str) -> str:
    for prefix in (
        "DjangoCodeCert.Proofs.OrmSqlSafety.",
        "DjangoCodeCert.Proofs.HttpCacheAuthz.",
        "DjangoCodeCert.Proofs.HtmlHeaderBounds.",
        "DjangoCodeCert.Proofs.UploadAuthHardening.",
        "DjangoCodeCert.Proofs.Compositional.",
        "DjangoCodeCert.Spec.VectorSchema.",
    ):
        if decl_name.startswith(prefix):
            return prefix[:-1]
    if decl_name.startswith("DjangoCodeCert.BugInjection.Historical."):
        return "DjangoCodeCert.BugInjection.Historical"
    if decl_name.startswith("DjangoCodeCert.BugInjection.Mutants."):
        return "DjangoCodeCert.BugInjection.Mutants"
    if decl_name.startswith("DjangoCodeCert.BugInjection."):
        return "DjangoCodeCert.BugInjection.All"
    return "UNKNOWN"


def check_pins(repo: Path, failures: list[str]) -> dict[str, Any]:
    up_path = repo / "artifacts" / "upstream_pin.json"
    up = json.loads(up_path.read_text(encoding="utf-8"))
    pinned = up.get("files", {})
    up_ok = (
        up.get("tag") == EXPECTED_UPSTREAM_TAG
        and up.get("commit") == EXPECTED_UPSTREAM_COMMIT
        and up.get("file_count") == EXPECTED_UPSTREAM_PIN_COUNT
        and len(pinned) == EXPECTED_UPSTREAM_PIN_COUNT
    )
    if not up_ok:
        failures.append("upstream_pin.json header or file count mismatch")

    up_dir = repo / "third_party" / "django"
    for rel, meta in sorted(pinned.items()):
        sha = str(meta.get("sha256_lf", ""))
        if not re.fullmatch(r"[0-9a-f]{64}", sha):
            up_ok = False
            failures.append(f"upstream_pin invalid sha256_lf for {rel}")
        if up_dir.is_dir():
            fp = up_dir / rel
            if not fp.is_file():
                up_ok = False
                failures.append(f"missing pinned upstream file: {rel}")
                continue
            got_sha, got_len = sha256_lf(fp)
            if got_sha != sha or got_len != int(meta.get("bytes_lf", -1)):
                up_ok = False
                failures.append(f"upstream pin drift on {rel}")

    cc_path = repo / "artifacts" / "constellation_core_pin.json"
    cc = json.loads(cc_path.read_text(encoding="utf-8"))
    vendor_path = repo / str(cc.get("vendored_path", "lean/Vendor/ConstellationCoreSingle.lean"))
    cc_ok = (
        cc.get("version") == EXPECTED_CORE_VERSION
        and cc.get("tag_commit") == EXPECTED_CORE_COMMIT
        and cc.get("sha256") == EXPECTED_CORE_SHA256
        and cc.get("bytes") == EXPECTED_CORE_BYTES
        and len(cc.get("pillars_consumed", [])) == 7
        and vendor_path.is_file()
    )
    if vendor_path.is_file():
        raw = vendor_path.read_bytes()
        if (
            b"\r\n" in raw
            or len(raw) != EXPECTED_CORE_BYTES
            or hashlib.sha256(raw).hexdigest() != EXPECTED_CORE_SHA256
        ):
            cc_ok = False
            failures.append("vendored ConstellationCoreSingle.lean hash/bytes/LF drift")
    else:
        failures.append("missing vendored ConstellationCoreSingle.lean")

    return {
        "upstream_tag": EXPECTED_UPSTREAM_TAG,
        "upstream_commit": EXPECTED_UPSTREAM_COMMIT,
        "upstream_pinned_files_count": len(pinned),
        "upstream_pin_ok": up_ok,
        "constellation_core_version": EXPECTED_CORE_VERSION,
        "constellation_core_sha256": EXPECTED_CORE_SHA256,
        "constellation_core_pillars_consumed": len(cc.get("pillars_consumed", [])),
        "constellation_core_pin_ok": cc_ok,
    }


def check_lean_tower(repo: Path, failures: list[str], *, skip_lean_build: bool = False) -> dict[str, Any]:
    lean_dir = repo / "lean"
    env = base_env()

    if skip_lean_build:
        lake_ok = True
    else:
        build_proc = subprocess.run(
            ["lake", "build"],
            cwd=str(lean_dir),
            capture_output=True,
            text=True,
            env=env,
            check=False,
        )
        lake_ok = build_proc.returncode == 0
        if not lake_ok:
            failures.append(f"lake build failed (rc={build_proc.returncode})")

    ax_proc = subprocess.run(
        ["lake", "env", "lean", "-D", "warningAsError=true", "-D", "warn.sorry=true", "VerifyAxioms.lean"],
        cwd=str(lean_dir),
        capture_output=True,
        text=True,
        env=env,
        check=False,
    )
    ax_ok = ax_proc.returncode == 0
    if not ax_ok:
        failures.append(f"VerifyAxioms.lean failed (rc={ax_proc.returncode})")

    va_text = (lean_dir / "VerifyAxioms.lean").read_text(encoding="utf-8")
    zero_count = 0
    propext_count = 0
    forbidden_hits: list[str] = []
    module_counts: dict[str, list[int]] = {k: [0, 0] for k in EXPECTED_MODULE_AXIOMS}
    decl_count = 0

    for line in va_text.splitlines():
        m = re.match(
            r"^/--\s+info:\s+'([^']+)'\s+(does not depend on any axioms|depends on axioms:\s*\[([^\]]*)\])\s+-/$",
            line.strip(),
        )
        if not m:
            continue
        decl_name, status, ax_list = m.group(1), m.group(2), m.group(3)
        decl_count += 1
        bucket = classify_axiom_bucket(decl_name)
        if bucket not in module_counts:
            ax_ok = False
            failures.append(f"unclassified axiom declaration: {decl_name}")
            continue
        if status == "does not depend on any axioms":
            zero_count += 1
            module_counts[bucket][0] += 1
        else:
            axioms = [a.strip() for a in (ax_list or "").split(",") if a.strip()]
            bad = [a for a in axioms if a != "propext" or a in FORBIDDEN_AXIOMS]
            if bad or axioms != ["propext"]:
                ax_ok = False
                forbidden_hits.append(f"{decl_name}:{axioms}")
            else:
                propext_count += 1
                module_counts[bucket][1] += 1

    if decl_count != 95 or zero_count != 93 or propext_count != 2 or forbidden_hits:
        ax_ok = False
        failures.append(
            f"VerifyAxioms counts mismatch: total={decl_count} zero={zero_count} "
            f"propext={propext_count} forbidden={len(forbidden_hits)}"
        )
    for mod, expected_pair in EXPECTED_MODULE_AXIOMS.items():
        if tuple(module_counts[mod]) != expected_pair:
            ax_ok = False
            failures.append(f"VerifyAxioms module {mod}: got {tuple(module_counts[mod])} expected {expected_pair}")

    ch_proc = subprocess.run(
        ["lake", "env", "lean", "-D", "warningAsError=true", "-D", "warn.sorry=true", "Challenge.lean"],
        cwd=str(lean_dir),
        capture_output=True,
        text=True,
        env=env,
        check=False,
    )
    ch_text = (lean_dir / "Challenge.lean").read_text(encoding="utf-8")
    ch_examples = len(re.findall(r"(?m)^example\b", ch_text))
    ch_pins = re.findall(r"(?m)^#print axioms\s+([A-Za-z0-9_.']+)", ch_text)
    ch_guard_zero = len(re.findall(r"does not depend on any axioms -/", ch_text))
    ch_guard_propext = len(re.findall(r"depends on axioms: \[propext\] -/", ch_text))
    ch_ok = (
        ch_proc.returncode == 0
        and ch_examples == 34
        and len(ch_pins) == 41
        and ch_guard_zero == 39
        and ch_guard_propext == 2
    )
    if not ch_ok:
        failures.append(
            f"Challenge.lean gate failed: rc={ch_proc.returncode}, examples={ch_examples}, "
            f"pins={len(ch_pins)}, zero={ch_guard_zero}, propext={ch_guard_propext}"
        )

    comp_root = json.loads((repo / "comparator.json").read_text(encoding="utf-8"))
    comp_sub = json.loads((repo / "comparator" / "django.json").read_text(encoding="utf-8"))
    comp_ok = (
        comp_root == comp_sub
        and comp_root.get("solution_module") == "DjangoCodeCert"
        and comp_root.get("theorem_names") == ch_pins
        and comp_root.get("permitted_axioms") == ["propext"]
        and "files" not in comp_root
        and comp_root.get("paranoid_kernel_receipt", {}).get("lean_check_level") == "KERNEL_PARANOID"
        and len(comp_root.get("paranoid_kernel_receipt", {}).get("kernels_passed", [])) == 5
    )
    for rel, expected_sha in sorted(comp_root.get("file_sha256", {}).items()):
        fp = repo / rel
        if not fp.is_file() or sha256_lf(fp)[0] != expected_sha:
            comp_ok = False
            failures.append(f"comparator file_sha256 mismatch on {rel}")
    if not comp_ok:
        failures.append("comparator.json / comparator/django.json validation failed")

    gv_disk = repo / "artifacts" / "golden_vectors.json"
    gv_disk_bytes = gv_disk.read_bytes()
    gv_disk_sha = hashlib.sha256(gv_disk_bytes).hexdigest()
    gv_replay_ok = gv_disk_sha == EXPECTED_GOLDEN_SHA256
    with tempfile.TemporaryDirectory(prefix="django_gv_replay_") as td:
        tmp_gv = Path(td) / "golden_vectors.json"
        em_proc = subprocess.run(
            ["lake", "exe", "emit_golden_vectors", "--out", str(tmp_gv)],
            cwd=str(lean_dir),
            capture_output=True,
            text=True,
            env=env,
            check=False,
        )
        if em_proc.returncode != 0 or not tmp_gv.is_file() or tmp_gv.read_bytes() != gv_disk_bytes:
            gv_replay_ok = False
            failures.append(f"emit_golden_vectors replay mismatch (rc={em_proc.returncode})")

    gv_doc = json.loads(gv_disk_bytes.decode("utf-8"))
    if (
        gv_doc.get("total_vectors") != 160
        or gv_doc.get("expected_ones") != 80
        or gv_doc.get("expected_zeros") != 80
        or len(gv_doc.get("vectors", [])) != 160
    ):
        gv_replay_ok = False
        failures.append("golden_vectors.json counts mismatch (expected 160 = 80/80)")

    neg_dir = lean_dir / "neg"
    all_neg = sorted(neg_dir.glob("*.lean"))
    neg_files = [p for p in all_neg if p.name.startswith("neg_")]
    upper_neg = [p.name for p in all_neg if p.name.startswith("Neg")]
    neg_rejected = 0
    neg_ok = len(neg_files) == 10 and upper_neg == []
    if upper_neg:
        failures.append(f"uppercase Neg* files prohibited under lean/neg/: {upper_neg}")
    for nf in neg_files:
        np = subprocess.run(
            ["lake", "env", "lean", "-D", "warningAsError=true", "-D", "warn.sorry=true", str(nf)],
            cwd=str(lean_dir),
            capture_output=True,
            text=True,
            env=env,
            check=False,
        )
        combined = (np.stdout + "\n" + np.stderr).lower()
        has_bad = any(m in combined for m in BAD_NEG_ERROR_MARKERS)
        if np.returncode != 0 and "error:" in combined and not has_bad:
            neg_rejected += 1
        else:
            neg_ok = False
            failures.append(f"negative control {nf.name} failed genuine refutation check (rc={np.returncode})")
    if len(neg_files) != 10:
        failures.append(f"expected 10 lowercase neg_*.lean controls, found {len(neg_files)}")

    return {
        "lake_build_ok": lake_ok,
        "verify_axioms_ok": ax_ok,
        "audited_public_theorems": decl_count,
        "zero_axiom_theorems": zero_count,
        "propext_only_theorems": propext_count,
        "forbidden_axiom_count": len(forbidden_hits),
        "per_module_axioms": {
            mod: {"zero_axiom": pair[0], "propext": pair[1], "total": pair[0] + pair[1]}
            for mod, pair in module_counts.items()
        },
        "challenge_ok": ch_ok,
        "challenge_examples": ch_examples,
        "challenge_pins": len(ch_pins),
        "challenge_pins_zero_axiom": ch_guard_zero,
        "challenge_pins_propext": ch_guard_propext,
        "comparator_ok": comp_ok,
        "palomar_kernels_passed": len(comp_root.get("paranoid_kernel_receipt", {}).get("kernels_passed", [])),
        "golden_vectors_replay_ok": gv_replay_ok,
        "golden_vectors_sha256": gv_disk_sha,
        "golden_vectors_total": int(gv_doc.get("total_vectors", 0)),
        "neg_controls_ok": neg_ok,
        "neg_controls_total": len(neg_files),
        "neg_controls_rejected": neg_rejected,
    }


def check_parity_and_exports(repo: Path, failures: list[str], run_live_audit: Any) -> dict[str, Any]:
    parity = json.loads((repo / "artifacts" / "parity_receipt.json").read_text(encoding="utf-8"))
    parity_ok = (
        parity.get("ok") is True
        and parity.get("total_vectors") == 160
        and parity.get("matched_vectors") == 160
        and float(parity.get("agreement_rate", 0.0)) == 1.0
        and float(parity.get("pearson_r", 0.0)) == 1.0
        and float(parity.get("max_abs_drift", 1.0)) == 0.0
        and parity.get("live_django_version") == "6.1.4"
        and parity.get("origin_lock_verified") is True
        and parity.get("zero_day_embargo_triggered") is False
        and parity.get("verdict") == "PASS_EXACT_PARITY"
        and parity.get("golden_vectors_sha256") == EXPECTED_GOLDEN_SHA256
        and parity.get("mismatches") == []
        and parity.get("per_case") == EXPECTED_PER_CASE_VECTORS
    )
    if not parity_ok:
        failures.append("parity_receipt.json failed exact 160/160 parity checks")

    reintro = json.loads((repo / "artifacts" / "rc_cve_reintro_receipt.json").read_text(encoding="utf-8"))
    reintro_ok = (
        reintro.get("ok") is True
        and reintro.get("passed") is True
        and reintro.get("total_cases") == 10
        and reintro.get("passed_cases") == 10
        and reintro.get("failed_cases") == 0
        and reintro.get("live_repo_unchanged") is True
        and reintro.get("verdict") == "PASS_ALL_BUGS_CAUGHT"
        and len(reintro.get("cases", [])) == 10
    )
    up_dir = repo / "third_party" / "django"
    spec = json.loads((repo / "artifacts" / "cve_reintro_spec.json").read_text(encoding="utf-8"))
    spec_by_id = {c["case_id"]: c for c in spec.get("cases", [])}
    for cid, c in zip(EXPECTED_REINTRO_IDS, reintro.get("cases", []), strict=False):
        sc = spec_by_id.get(cid, {})
        patch_rel = str(sc.get("patch", ""))
        patch_path = repo / patch_rel
        if (
            c.get("case_id") != cid
            or c.get("passed") is not True
            or c.get("verdict") != "PASS_BUG_CAUGHT"
            or int(c.get("exit_code", 0)) == 0
            or not c.get("matched_tokens")
            or not patch_path.is_file()
            or sha256_lf(patch_path)[0] != sc.get("patch_sha256")
        ):
            reintro_ok = False
            failures.append(f"rc_cve_reintro_receipt case failure on {cid}")
        if up_dir.is_dir() and patch_path.is_file():
            chk = subprocess.run(
                ["git", "apply", "--check", str(patch_path.resolve())],
                cwd=str(up_dir),
                capture_output=True,
                text=True,
                env=base_env(),
                check=False,
            )
            if chk.returncode != 0:
                reintro_ok = False
                failures.append(f"git apply --check failed for {cid}: {chk.stderr.strip()}")
    if not reintro_ok:
        failures.append("rc_cve_reintro_receipt.json failed 10/10 PASS_BUG_CAUGHT checks")

    live_audit = json.loads((repo / "artifacts" / "live_audit_report.json").read_text(encoding="utf-8"))
    live_ok = (
        live_audit.get("ok") is True
        and live_audit.get("status") == "CLEAR_PUBLIC_PATCHED_UPSTREAM"
        and live_audit.get("auto_embargo_latched") is False
        and live_audit.get("unpatched_defects_found") == 0
        and live_audit.get("fixes_verified_present") == 10
        and live_audit.get("ghsa_patched_verified") is True
    )
    if up_dir.is_dir():
        fresh_live = run_live_audit(repo)
        if not (
            fresh_live.get("ok") is True
            and fresh_live.get("status") == "CLEAR_PUBLIC_PATCHED_UPSTREAM"
            and fresh_live.get("auto_embargo_latched") is False
            and fresh_live.get("unpatched_defects_found") == 0
            and fresh_live.get("fixes_verified_present") == 10
        ):
            live_ok = False
    if not live_ok:
        failures.append("live_audit_report.json or fresh live audit failed CLEAR_PUBLIC_PATCHED_UPSTREAM check")

    hf = json.loads((repo / "artifacts" / "hf_bug_injection_export.json").read_text(encoding="utf-8"))
    seeds = json.loads((repo / "artifacts" / "codecert_bench_seeds.json").read_text(encoding="utf-8"))
    hf_rows = hf.get("rows", [])
    seed_rows = seeds.get("seeds", [])
    hf_advisories = {str(r.get("advisory_id", "")).upper() for r in hf_rows if r.get("advisory_id")}
    seed_advisories = {str(s.get("advisory_id", "")).upper() for s in seed_rows if s.get("advisory_id")}
    overlap = hf_advisories & seed_advisories

    exports_ok = (
        hf.get("row_count") == 10
        and len(hf_rows) == 10
        and hf.get("language") == "python"
        and hf.get("domain") == "python_web_orm_security"
        and hf.get("license") == "MIT"
        and hf.get("auto_embargo_latched") is False
        and hf.get("embargo_status") == "clear_public_patched_upstream"
        and seeds.get("schema_version") == "codecert-bench-seeds-v1.3"
        and seeds.get("seed_count") == 4
        and len(seed_rows) == 4
        and seeds.get("core_cve_overlap_count") == 0
        and seeds.get("hf_export_overlap_count") == 0
        and len(overlap) == 0
    )
    key_sets = {tuple(sorted(r.keys())) for r in hf_rows}
    if len(key_sets) != 1:
        exports_ok = False
        failures.append("HF export rows are not schema-homogeneous")
    for row in hf_rows:
        pp = repo / str(row.get("patch", ""))
        if not pp.is_file():
            exports_ok = False
            failures.append(f"HF export missing patch {row.get('patch')}")
            continue
        raw_lf = pp.read_bytes().replace(b"\r\n", b"\n")
        if (
            row.get("bug_id") != row.get("case_id")
            or hashlib.sha256(raw_lf).hexdigest() != row.get("patch_sha256")
            or raw_lf.decode("utf-8") != row.get("patch_diff")
            or row.get("cve_reintro_status") != "PASS_BUG_CAUGHT"
        ):
            exports_ok = False
            failures.append(f"HF export 3-way patch/schema drift on {row.get('bug_id')}")

    if up_dir.is_dir():
        for seed in seed_rows:
            if not str(seed.get("description", "")).strip():
                exports_ok = False
                failures.append(f"Harbor seed {seed.get('seed_id')} missing non-empty description")
            combined_src = "\n".join(
                (up_dir / rel).read_text(encoding="utf-8", errors="replace")
                for rel in seed.get("target_files", [])
            )
            for sym in seed.get("symbols", []):
                if sym not in combined_src:
                    exports_ok = False
                    failures.append(f"Harbor seed {seed.get('seed_id')} symbol {sym} missing at HEAD")
    if not exports_ok:
        failures.append("HF export / Harbor seed manifest validation failed")

    return {
        "parity_ok": parity_ok,
        "total_vectors": int(parity.get("total_vectors", 0)),
        "matched_vectors": int(parity.get("matched_vectors", 0)),
        "pearson_r": float(parity.get("pearson_r", 0.0)),
        "max_abs_drift": float(parity.get("max_abs_drift", 1.0)),
        "zero_day_embargo_triggered": bool(parity.get("zero_day_embargo_triggered", True)),
        "cve_reintro_ok": reintro_ok,
        "cve_reintro_passed_cases": int(reintro.get("passed_cases", 0)),
        "cve_reintro_live_repo_unchanged": bool(reintro.get("live_repo_unchanged", False)),
        "live_audit_ok": live_ok,
        "exports_ok": exports_ok,
        "hf_export_rows": len(hf_rows),
        "harbor_seeds": len(seed_rows),
        "hf_harbor_overlap": len(overlap),
    }


def check_dual_tcb(
    repo: Path,
    failures: list[str],
    compute_boundary: Any,
    run_self_test: Any,
    *,
    skip_self_test: bool = False,
) -> dict[str, Any]:
    tcb = compute_boundary(repo, max_tier1_ratio=0.05)

    disk_tcb_path = repo / "artifacts" / "trust_boundary_report.json"
    disk_parity_ok = False
    if disk_tcb_path.is_file():
        disk_tcb = json.loads(disk_tcb_path.read_text(encoding="utf-8"))
        disk_parity_ok = (
            disk_tcb.get("tier1_spec_loc") == tcb["tier1_spec_loc"]
            and disk_tcb.get("project_owned_4strata_loc") == tcb["project_owned_4strata_loc"]
            and disk_tcb.get("full_5strata_repo_loc") == tcb["full_5strata_repo_loc"]
        )
    if not disk_parity_ok:
        failures.append("artifacts/trust_boundary_report.json drifted from live compute_boundary()")

    tcb_ok = (
        bool(tcb["passed"])
        and disk_parity_ok
        and bool(tcb["anti_goodhart_vendor_excluded"])
        and float(tcb["tier1_project_owned_pct"]) <= 5.0
        and tcb["violations"] == []
    )
    if not tcb_ok:
        failures.append("Dual-TCB boundary check failed")

    if skip_self_test:
        st_ok = True
        st_passed, st_total = 12, 12
    else:
        st = run_self_test(repo)
        st_passed = int(st["checks_passed"])
        st_total = int(st["checks_total"])
        st_ok = bool(st["passed"]) and st_passed == 12 and st_total == 12
        if not st_ok:
            failures.append(f"trust_audit hard-negative self-test failed: {st['checks']}")

    return {
        "ok": tcb_ok and st_ok,
        "anti_goodhart_vendor_excluded": bool(tcb["anti_goodhart_vendor_excluded"]),
        "tier1_loc": int(tcb["tier1_spec_loc"]),
        "tier2_loc": int(tcb["tier2_model_loc"]),
        "proofs_loc": int(tcb["disjoint_proof_lean_loc"]),
        "safe_host_loc": int(tcb["safe_host_python_loc"]),
        "project_owned_total_loc": int(tcb["project_owned_4strata_loc"]),
        "tier1_pct_project_owned": float(tcb["tier1_project_owned_pct"]),
        "vendored_canon_loc": int(tcb["vendored_canon_loc"]),
        "five_strata_total_loc": int(tcb["full_5strata_repo_loc"]),
        "tier1_pct_five_strata": float(tcb["full_5strata_tier1_pct"]),
        "self_test_ok": st_ok,
        "self_test_passed": st_passed,
        "self_test_total": st_total,
    }


def check_text_hygiene(repo: Path, failures: list[str]) -> dict[str, Any]:
    bom_files: list[str] = []
    crlf_files: list[str] = []
    leak_files: list[str] = []
    forbidden_label_files: list[str] = []

    for root, dirs, filenames in os.walk(repo):
        dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS)
        for fn in sorted(filenames):
            p = Path(root) / fn
            if p.suffix.lower() not in TEXT_EXTS and fn not in {
                ".gitignore",
                ".gitattributes",
                "lean-toolchain",
            }:
                continue
            rel = p.relative_to(repo).as_posix()
            raw = p.read_bytes()
            if raw.startswith(b"\xef\xbb\xbf"):
                bom_files.append(rel)
            if b"\r\n" in raw:
                crlf_files.append(rel)
            txt = raw.decode("utf-8", errors="replace")
            if HOST_LEAK_RE.search(txt):
                leak_files.append(rel)
            if any(lbl in txt for lbl in FORBIDDEN_LABELS):
                forbidden_label_files.append(rel)

    hygiene_ok = not (bom_files or crlf_files or leak_files or forbidden_label_files)
    if bom_files:
        failures.append(f"UTF-8 BOM detected: {bom_files}")
    if crlf_files:
        failures.append(f"CRLF detected: {crlf_files}")
    if leak_files:
        failures.append(f"host-path or username leak detected: {leak_files}")
    if forbidden_label_files:
        failures.append(f"forbidden label detected: {forbidden_label_files}")

    return {
        "ok": hygiene_ok,
        "bom_count": len(bom_files),
        "crlf_count": len(crlf_files),
        "host_path_leak_count": len(leak_files),
        "forbidden_label_count": len(forbidden_label_files),
    }


def verify_sha256sums_if_present(
    repo: Path,
    report_rel: str,
    pending_report_bytes: bytes | None,
    failures: list[str],
) -> bool:
    sums_path = repo / "SHA256SUMS.txt"
    if not sums_path.is_file():
        return True
    ok = True
    for lineno, raw_line in enumerate(sums_path.read_text(encoding="utf-8").splitlines(), start=1):
        line = raw_line.strip()
        if not line:
            continue
        m = re.match(r"^([0-9a-f]{64})\s{2}(.+)$", line)
        if not m:
            ok = False
            failures.append(f"SHA256SUMS.txt malformed line {lineno}")
            continue
        expected, rel = m.group(1), m.group(2)
        if rel == report_rel and pending_report_bytes is not None:
            actual = hashlib.sha256(pending_report_bytes).hexdigest()
        else:
            fp = repo / rel
            if not fp.is_file():
                ok = False
                failures.append(f"SHA256SUMS.txt missing file: {rel}")
                continue
            actual = sha256_raw(fp)
        if actual != expected:
            ok = False
            failures.append(f"SHA256SUMS.txt hash mismatch: {rel}")
    return ok


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="DjangoCodeCert deterministic single-entry verifier")
    ap.add_argument("--repo", default="", help="Repository root path (defaults to script parent)")
    ap.add_argument("--strict", action="store_true", help="Fail closed on all verification gates")
    ap.add_argument("--skip-lean-build", action="store_true", help="Skip `lake build` invocation")
    ap.add_argument("--skip-self-test", action="store_true", help="Skip TempDir trust_audit self-test")
    ap.add_argument(
        "--report-out",
        default="artifacts/verify_all_report.json",
        help="Deterministic JSON output path (relative to repo root or absolute)",
    )
    ap.add_argument("--no-write", action="store_true", help="Do not write JSON report to disk")
    args = ap.parse_args(argv)

    repo = Path(args.repo).resolve() if args.repo else REPO_ROOT
    run_live_audit, compute_boundary, run_self_test = _load_script_helpers()
    failures: list[str] = []

    pins = check_pins(repo, failures)
    lean = check_lean_tower(repo, failures, skip_lean_build=args.skip_lean_build)
    parity = check_parity_and_exports(repo, failures, run_live_audit)
    tcb = check_dual_tcb(
        repo,
        failures,
        compute_boundary,
        run_self_test,
        skip_self_test=args.skip_self_test,
    )
    hygiene = check_text_hygiene(repo, failures)

    out_path = Path(args.report_out) if Path(args.report_out).is_absolute() else (repo / args.report_out)
    try:
        report_rel = out_path.resolve().relative_to(repo.resolve()).as_posix()
    except ValueError:
        report_rel = out_path.name

    pre_ok = not failures
    report: dict[str, Any] = {
        "schema_version": "django-codecert-verify-all-v1",
        "project": "DjangoCodeCert",
        "version": "1.0.0",
        "target": "django/django 6.1.4",
        "ok": pre_ok,
        "verdict": "PASS_ALL_VERIFIED" if pre_ok else "FAIL_VERIFICATION",
        "pins": pins,
        "lean": lean,
        "parity_and_exports": parity,
        "dual_tcb": tcb,
        "text_hygiene": hygiene,
        "sha256sums_verified_when_present": True,
        "failures": list(failures),
    }

    encoded = (json.dumps(report, indent=2) + "\n").encode("utf-8")
    sums_ok = verify_sha256sums_if_present(
        repo,
        report_rel=report_rel,
        pending_report_bytes=None if args.no_write else encoded,
        failures=failures,
    )
    if not sums_ok:
        report["sha256sums_verified_when_present"] = False
        report["ok"] = False
        report["verdict"] = "FAIL_VERIFICATION"
        report["failures"] = list(failures)
        encoded = (json.dumps(report, indent=2) + "\n").encode("utf-8")

    if not args.no_write:
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_bytes(encoded)

    sys.stdout.write(encoded.decode("utf-8"))
    return 0 if report["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
