# Security Policy & Coordinated Disclosure (`DjangoCodeCert`)

## Scope & Defensive Posture

`DjangoCodeCert` is an independent, strictly defensive formal verification and regression-witness campaign targeting **`django/django@6.1.4`** (`commit 839abf0081a919cce3b73c11830df1a3482f2443`, BSD-3-Clause). All eight historical advisories modeled in `lean/DjangoCodeCert/BugInjection/Historical/` (`CVE-2026-132092`, `CVE-2026-1312`, `CVE-2026-1287`, `CVE-2026-125673`, `CVE-2026-87975`, `CVE-2026-115868`, `CVE-2026-84429`, `CVE-2026-108147`, and `CVE-2025-13473`) are **already publicly disclosed and patched upstream** in Django `6.1.4` (`5.2.20` LTS).

## Automatic Live-Defect Embargo Latch

Both `scripts/audit_live_django.py` (`auto_embargo_latched`) and `harness/test_parity.py` (`zero_day_embargo_triggered`) enforce a fail-closed defensive embargo latch:

1. If any clean-upstream parity check or live fix verification detects an unpatched vulnerability in `django/django@6.1.4`, `scripts/emit_exports.py` automatically latches `auto_embargo_latched: true` and emits `0` public rows in `artifacts/hf_bug_injection_export.json`.
2. Zero offensive exploit payloads are authored; only benign static-verifier witnesses and minimal remediation patches are kept strictly local (`0` remotes, `0` public pushes, `0` public issues/PRs) until coordinated disclosure concludes.

## Reporting Vulnerabilities

- **Upstream Django Security Team:** Follow the official Django Security Policy at <https://www.djangoproject.com/security/> and email `security@djangoproject.com` directly for any suspected unpatched vulnerability in Django itself.
- **Verification Suite Issues (`DjangoCodeCert`):** Contact Jordan D. Endres (`jdendres93@gmail.com`) for issues specific to the Lean 4 proofs, parity harness, or audit scripts in this repository.

> Independent personal research by Jordan D. Endres; not affiliated with, endorsed by, or sponsored by the Django Software Foundation.
