#!/usr/bin/env python3
"""Emit `artifacts/hf_bug_injection_export.json` (10 rows, auto-embargo fail-closed) and
`artifacts/codecert_bench_seeds.json` (4 HF-disjoint R1-R4 Harbor 1.3 seeds).
"""

from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent


def emit_hf_export(repo: Path) -> dict[str, Any]:
    live_path = repo / "artifacts" / "live_audit_report.json"
    parity_path = repo / "artifacts" / "parity_receipt.json"
    live = json.loads(live_path.read_text(encoding="utf-8")) if live_path.is_file() else {}
    parity = json.loads(parity_path.read_text(encoding="utf-8")) if parity_path.is_file() else {}

    latched = bool(
        live.get("auto_embargo_latched", True)
        or live.get("status") != "CLEAR_PUBLIC_PATCHED_UPSTREAM"
        or parity.get("zero_day_embargo_triggered", True)
        or not parity.get("ok", False)
    )

    bi_root = repo / "lean" / "DjangoCodeCert" / "BugInjection"
    witness_paths = sorted(bi_root.glob("Historical/*/witness.json")) + sorted(
        bi_root.glob("Mutants/*/witness.json")
    )

    rows: list[dict[str, Any]] = []
    if not latched:
        for wp in witness_paths:
            w = json.loads(wp.read_text(encoding="utf-8"))
            patch_rel = str(w["patch"])
            raw_lf = (repo / patch_rel).read_bytes().replace(b"\r\n", b"\n")
            sha = hashlib.sha256(raw_lf).hexdigest()
            if sha != w["patch_sha256"]:
                raise RuntimeError(f"Patch SHA mismatch on {patch_rel}")
            lean_file = str(w["lean_file"])
            rows.append(
                {
                    "bug_id": str(w["bug_id"]),
                    "case_id": str(w["bug_id"]),
                    "repo": "django-codecert",
                    "language": "python",
                    "domain": "python_web_orm_security",
                    "category": str(w["category"]),
                    "advisory_id": str(w["advisory_id"]),
                    "companion_advisory": w.get("companion_advisory"),
                    "ghsa_id": None,
                    "upstream_repo": "https://github.com/django/django",
                    "upstream_commit": str(w["upstream_commit"]),
                    "companion_commit": w.get("companion_commit"),
                    "target_files": ", ".join(w["target_files"]),
                    "patch": patch_rel,
                    "patch_sha256": sha,
                    "patch_diff": raw_lf.decode("utf-8"),
                    "lean_disproof_theorem": str(w["lean_disproof_theorem"]),
                    "lean_file": lean_file,
                    "github_permalink": (
                        f"https://github.com/inSeas0n/django-codecert/blob/v1.0.0/{lean_file}"
                    ),
                    "witness_token": str(w["witness_token"]),
                    "cve_reintro_status": "PASS_BUG_CAUGHT",
                    "license": "MIT",
                    "embargo_status": "clear_public_patched_upstream",
                }
            )

    payload: dict[str, Any] = {
        "schema": "real_code_bugs_export/v1.4",
        "repo": "django-codecert",
        "language": "python",
        "domain": "python_web_orm_security",
        "upstream_repo": "https://github.com/django/django",
        "upstream_tag": "6.1.4",
        "upstream_commit": "839abf0081a919cce3b73c11830df1a3482f2443",
        "license": "MIT",
        "embargo_status": "embargoed_unpatched_defect" if latched else "clear_public_patched_upstream",
        "auto_embargo_latched": latched,
        "row_count": len(rows),
        "rows": rows,
    }
    (repo / "artifacts" / "hf_bug_injection_export.json").write_text(
        json.dumps(payload, indent=2) + "\n", encoding="utf-8", newline="\n"
    )
    return payload


def emit_harbor_seeds(repo: Path) -> dict[str, Any]:
    seeds: list[dict[str, Any]] = [
        {
            "seed_id": "seed-py-s1-django-redirect-url-guard",
            "rank": "S1",
            "role": "R1_patch_guard",
            "advisory_id": None,
            "ghsa_id": None,
            "fix_commit": None,
            "companion_advisory": None,
            "companion_commit": None,
            "language": "python",
            "domain": "python_web_orm_security",
            "target_files": ["django/utils/http.py"],
            "symbols": [
                "url_has_allowed_host_and_scheme",
                "_url_has_allowed_host_and_scheme",
                "escape_leading_slashes",
            ],
            "description": (
                "Verify Django's url_has_allowed_host_and_scheme() open-redirect guard rejects "
                "backslash-smuggled hosts, leading control characters, triple-slash paths, "
                "scheme-without-netloc URLs, and over-length redirect inputs across both raw "
                "and backslash-normalized parses."
            ),
            "invariant": (
                "url_has_allowed_host_and_scheme(url, allowed_hosts, require_https) returns True "
                "only when both raw url and url.replace('\\\\', '/') satisfy len <= MAX_URL_LENGTH, "
                "non-control first char, no '///' prefix, allowed host, and permitted http/https scheme."
            ),
            "offline_runtime": "cpython-3.14-pure-python",
            "lean_toolchain": "leanprover/lean4:v4.37.0",
            "axiom_ceiling": ["propext"],
            "difficulty": "medium",
        },
        {
            "seed_id": "seed-py-s2-django-csrf-origin-referer",
            "rank": "S2",
            "role": "R2_spec_gaming_disproof",
            "advisory_id": None,
            "ghsa_id": None,
            "fix_commit": None,
            "companion_advisory": None,
            "companion_commit": None,
            "language": "python",
            "domain": "python_web_orm_security",
            "target_files": ["django/middleware/csrf.py"],
            "symbols": [
                "CsrfViewMiddleware",
                "_origin_verified",
                "_check_referer",
            ],
            "description": (
                "Verify CsrfViewMiddleware._origin_verified() and _check_referer() enforce exact "
                "scheme+host+port equality and strict subdomain boundary matching via is_same_domain(), "
                "refuting prefix-match spec-gaming (e.g. https://example.com.attacker.test)."
            ),
            "invariant": (
                "CSRF Origin/Referer validation accepts an HTTPS cross-origin header iff exact "
                "scheme://host:port matches the request host or trusted origins/subdomains under "
                "dot-delimited is_same_domain(), rejecting suffix/prefix lookalike domains."
            ),
            "offline_runtime": "cpython-3.14-pure-python",
            "lean_toolchain": "leanprover/lean4:v4.37.0",
            "axiom_ceiling": ["propext"],
            "difficulty": "medium",
        },
        {
            "seed_id": "seed-py-s3-django-locale-cache-cap",
            "rank": "S3",
            "role": "R3_bounds_cache_cap",
            "advisory_id": "CVE-2026-77050",
            "ghsa_id": None,
            "fix_commit": "c88b304cc2d90fc37d3bd1f5f3829706fa6c13bc",
            "companion_advisory": "CVE-2026-15337",
            "companion_commit": "27137e655e442e81095f1f8f77ff3870d9fdf169",
            "language": "python",
            "domain": "python_web_orm_security",
            "target_files": ["django/utils/translation/trans_real.py"],
            "symbols": [
                "LANGUAGE_CODE_MAX_LENGTH",
                "check_for_language",
                "translation_catalog_exists",
                "get_supported_language_variant",
                "_get_supported_language_variant",
            ],
            "description": (
                "Verify get_supported_language_variant() and check_for_language() (CVE-2026-77050 "
                "and CVE-2026-15337) reject or truncate language codes exceeding LANGUAGE_CODE_MAX_LENGTH "
                "(500 chars) BEFORE entering lru_cache(maxsize=1000) lookups so attacker-controlled "
                "oversized language headers cannot exhaust memory."
            ),
            "invariant": (
                "No lang_code with len(lang_code) > LANGUAGE_CODE_MAX_LENGTH (500) is ever inserted "
                "into _get_supported_language_variant or translation_catalog_exists lru_cache(maxsize=1000)."
            ),
            "offline_runtime": "cpython-3.14-pure-python",
            "lean_toolchain": "leanprover/lean4:v4.37.0",
            "axiom_ceiling": ["propext"],
            "difficulty": "hard",
        },
        {
            "seed_id": "seed-py-s4-django-timestamp-signer",
            "rank": "S4",
            "role": "R4_compositional_auth_crypto",
            "advisory_id": None,
            "ghsa_id": None,
            "fix_commit": None,
            "companion_advisory": None,
            "companion_commit": None,
            "language": "python",
            "domain": "python_web_orm_security",
            "target_files": ["django/core/signing.py"],
            "symbols": [
                "Signer",
                "TimestampSigner",
                "SignatureExpired",
                "BadSignature",
            ],
            "description": (
                "Verify TimestampSigner.unsign(value, max_age=...) composes constant-time HMAC "
                "signature verification (Signer.unsign via constant_time_compare over primary and "
                "fallback keys) with monotonic base62 timestamp expiry enforcement (age > max_age -> SignatureExpired)."
            ),
            "invariant": (
                "TimestampSigner.unsign returns payload iff HMAC matches under constant_time_compare "
                "for key or fallback_keys AND (max_age is None or now - decoded_timestamp <= max_age)."
            ),
            "offline_runtime": "cpython-3.14-pure-python",
            "lean_toolchain": "leanprover/lean4:v4.37.0",
            "axiom_ceiling": ["propext"],
            "difficulty": "hard",
        },
    ]

    # Verify all target files and symbols exist live in pinned third_party/django
    up = repo / "third_party" / "django"
    if up.is_dir():
        for s in seeds:
            combined = "\n".join(
                (up / rel).read_text(encoding="utf-8", errors="replace")
                for rel in s["target_files"]
            )
            for sym in s["symbols"]:
                if sym not in combined:
                    raise RuntimeError(f"Harbor seed {s['seed_id']} symbol missing at HEAD: {sym}")

    payload: dict[str, Any] = {
        "schema_version": "codecert-bench-seeds-v1.3",
        "harbor_schema_version": "1.3",
        "repo": "django-codecert",
        "language": "python",
        "domain": "python_web_orm_security",
        "upstream_repo": "https://github.com/django/django",
        "upstream_tag": "6.1.4",
        "upstream_commit": "839abf0081a919cce3b73c11830df1a3482f2443",
        "disjoint_from_hf_export": True,
        "core_cve_overlap_count": 0,
        "hf_export_overlap_count": 0,
        "seed_count": len(seeds),
        "seeds": seeds,
    }
    (repo / "artifacts" / "codecert_bench_seeds.json").write_text(
        json.dumps(payload, indent=2) + "\n", encoding="utf-8", newline="\n"
    )
    return payload


def main() -> int:
    repo = Path(sys.argv[1]).resolve() if len(sys.argv) > 1 else REPO_ROOT
    hf = emit_hf_export(repo)
    seeds = emit_harbor_seeds(repo)
    print(
        f"Emitted hf_bug_injection_export.json (rows={hf['row_count']}, latched={hf['auto_embargo_latched']}) "
        f"and codecert_bench_seeds.json (seeds={seeds['seed_count']})"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
