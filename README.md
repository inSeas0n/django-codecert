<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/hero-dark.svg">
    <source media="(prefers-color-scheme: light)" srcset="assets/hero-light.svg">
    <img alt="DjangoCodeCert v1.0.0: Pure-Init Lean 4.37.0 and CPython 3.14 Real-Code Formal Verification Suite for django/django v6.1.4" src="assets/hero-light.svg" width="100%">
  </picture>
</p>

<!-- fleet:constellation:start -->
> **[@inSeas0n Research Constellation](https://github.com/inSeas0n)** · [Pillar III · Formal Verification & Silicon](https://jordanendres.com/systems) · Related: [`constellation-core`](https://doi.org/10.5281/zenodo.25638756) · [`aiohttp-codecert`](https://doi.org/10.5281/zenodo.25501956) · [`urllib3-codecert`](https://doi.org/10.5281/zenodo.25482278) · [`pyca-crypto-codecert`](https://doi.org/10.5281/zenodo.25635940) · [Agent Index](llms.txt) · [Security Policy](SECURITY.md)
<!-- fleet:constellation:end -->

# DjangoCodeCert

[![DOI](https://zenodo.org/badge/DOI/10.5281/zenodo.25641137.svg)](https://doi.org/10.5281/zenodo.25641137)

**Pure-`Init` Lean `4.37.0` (`0` Mathlib, `0` `sorry`, `0` `native_decide`, axioms `<= {propext}`) & CPython `3.14` Real-Code Formal Verification Suite for [`django/django@6.1.4`](https://github.com/django/django/tree/6.1.4)** (`commit 839abf0081a919cce3b73c11830df1a3482f2443`, `BSD-3-Clause`).

> **Attribution & Non-Affiliation:** Authored by **Jordan D. Endres** (`Independent Researcher`, Madison, WI; ORCID [`0009-0007-1081-324X`](https://orcid.org/0009-0007-1081-324X); [`jordanendres.com`](https://jordanendres.com)) with AI assistance from **Gemini 4 Neon (XHigh)** (Antigravity). All Lean 4.37.0 proofs, `BugInjection/` disproofs, negative controls, CPython 3.14 differential parity checks, isolated `TemporaryDirectory()` CVE-reintroduction runs, and 5-kernel Palomar replays were independently machine-checked (`0 B` GPU). Independent personal research; **not affiliated with, endorsed by, or sponsored by** the Django Software Foundation, Google LLC, Google DeepMind, Alphabet Inc., Springer Nature / Nature Portfolio, or Kaggle.

---

## Key Verified Metrics (`0 B` GPU)

| Verification Dimension | Machine-Checked Result | Artifact / Command |
| :--- | :--- | :--- |
| **Pure-`Init` Lean `4.37.0` Tower** | **47** positive modules (46 owned + 1 vendored `ConstellationCoreSingle.lean` `v1.6.0`, **7/12** pillars), **112/112** Lake jobs, `0` warnings, `0 sorry` | `lake build` (`lean/`) |
| **Project Public Theorems & Axioms** | **95** project public theorems (**93** zero-axiom `[]`, **2** `[propext]`, `0` `Classical.choice`, `0` `Quot.sound`) + **296** canon = **391** public total | `lean/VerifyAxioms.lean` |
| **Palomar `Challenge.lean` & 5/5 Kernels** | **34** anonymous `example` mirrors, **41** `#guard_msgs` axiom pins (**39** `[]`, **2** `[propext]`), **5/5** kernels `KERNEL_PARANOID` (`con-leche`, `con-ron`, `lean-kernel-challenge`, `leanchecker-paranoid`, `nanoda_bin`) | `lean/Challenge.lean`, `comparator.json`, `comparator/django.json` |
| **Negative Controls (`lean/neg/`)** | **10/10** lowercase `neg_01..10_*.lean` genuinely refuted (`rc = 1` on `decide`) | `lean/neg/neg_*.lean` |
| **Live CPython `3.14` + Django `6.1.4` Parity** | **160/160** Lean-emitted golden vectors (**80** accept + **80** reject, `20/CVE`, `agreement_rate = 1.0`, `pearson_r = 1.0`, `max_abs_drift = 0.0`, origin-locked) | `artifacts/golden_vectors.json`, `artifacts/parity_receipt.json` |
| **Isolated TempDir CVE-Reintro** | **10/10** `PASS_BUG_CAUGHT` (`8` pure-Python CVEs + `2` mutants incl. `python -O`, `live_repo_unchanged = true`, `0` mirages, `0` syntax/import errors) | `artifacts/rc_cve_reintro_receipt.json`, `patches/*.diff` |
| **Anti-Goodhart Dual TCB** | **0.6775%** Tier-1 (`35 / 5,166` project-owned LOC, vendor `4,492` LOC strictly excluded); **0.3624%** full-repo (`35 / 9,658` LOC); **0-LOC delta** vs. `rc` | `artifacts/trust_boundary_report.json`, `docs/TRUSTED_BASE.md` |
| **Live Upstream Audit & Exports** | `CLEAR_PUBLIC_PATCHED_UPSTREAM`, `auto_embargo_latched = false`, `0` unpatched defects, **12/12** AST self-tests, **17** pinned files, **10** HF rows + **4** disjoint Harbor `1.3` seeds | `artifacts/live_audit_report.json`, `artifacts/hf_bug_injection_export.json` |

---

## Verified Pure-Python Advisories & Structural Mutants (`H01`–`H08`, `M01`–`M02`)

| Case | Category | Advisory / Identifier | Upstream Target (`django/django@6.1.4`) | Pillar | Execution Coverage |
| :---: | :---: | :--- | :--- | :---: | :--- |
| **`H01`** | Historical | `CVE-2026-132092` | `django/db/models/lookups.py` | P1 | Live CPython `3.14` + Origin-Locked Django `6.1.4` |
| **`H02`** | Historical | `CVE-2026-1312` / `CVE-2026-1287` | `django/db/models/sql/query.py` | P1 | Live CPython `3.14` + Origin-Locked Django `6.1.4` |
| **`H03`** | Historical | `CVE-2026-125673` | `django/http/request.py` | P2 | Live CPython `3.14` + Origin-Locked Django `6.1.4` |
| **`H04`** | Historical | `CVE-2026-87975` | `django/forms/models.py` | P2 | Live CPython `3.14` + Origin-Locked Django `6.1.4` |
| **`H05`** | Historical | `CVE-2026-115868` | `django/utils/text.py` | P3 | Live CPython `3.14` + Origin-Locked Django `6.1.4` |
| **`H06`** | Historical | `CVE-2026-84429` | `django/utils/http.py` | P3 | Live CPython `3.14` + Origin-Locked Django `6.1.4` |
| **`H07`** | Historical | `CVE-2026-108147` | `django/http/multipartparser.py` | P4 | Live CPython `3.14` + Origin-Locked Django `6.1.4` |
| **`H08`** | Historical | `CVE-2025-13473` | `django/contrib/auth/handlers/modwsgi.py` | P4 | Live CPython `3.14` + Origin-Locked Django `6.1.4` |
| **`M01`** | Mutant | Range 2-RHS Arity Guard Strip | `django/db/models/lookups.py` | P1 | Live CPython `3.14` + Origin-Locked Django `6.1.4` |
| **`M02`** | Mutant | `BaseModelFormSet` `python -O` Assert Bypass | `django/forms/models.py` | P2 | Standalone `python -O -B` Child Runner |

---

## Reproducing All Verification Gates

Run all commands from the repository root (`django-codecert/`) with `CUDA_VISIBLE_DEVICES=-1`:

```bash
# 1. Shallow-clone pinned read-only upstream (gitignored third_party/django/)
git clone --depth 1 --branch 6.1.4 https://github.com/django/django.git third_party/django

# 2. Pure-Init Lean 4.37.0 build, axiom pins, and bit-exact 160-vector replay
(cd lean && lake build)
(cd lean && lake env lean -D warningAsError=true -D warn.sorry=true VerifyAxioms.lean)
(cd lean && lake env lean -D warningAsError=true -D warn.sorry=true Challenge.lean)
(cd lean && lake exe emit_golden_vectors --stdout | diff -u ../artifacts/golden_vectors.json -)

# 3. Live CPython 3.14 origin-locked 160/160 parity + 10 clean witnesses + archival pytest
uv run --no-project --python 3.14 --with asgiref --with sqlparse --with tzdata --with pytest python -B harness/test_parity.py
uv run --no-project --python 3.14 --with asgiref --with sqlparse --with tzdata --with pytest pytest harness/test_witnesses.py tests/ -v -p no:cacheprovider

# 4. Dual-TCB self-test, deterministic full verifier, and static hygiene
python -B scripts/trust_audit.py self-test
python -B scripts/verify_all.py --strict
ruff check --no-cache scripts/ harness/ tests/ && ty check
```

---

## Repository Layout & Documentation

- [`docs/REPORT.md`](docs/REPORT.md): Complete five-pillar mathematical report, per-module axiom ledger, live CPython `3.14` parity analysis, isolated CVE-reintro results, and canonical bibliography.
- [`docs/TRUSTED_BASE.md`](docs/TRUSTED_BASE.md): Anti-Goodhart Dual-TCB 4-strata / 5-strata accounting, exact `0`-LOC delta reconciliation vs. `rc trust-audit boundary`, origin-lock & `python -O -B` disclosures, and modeling boundaries.
- [`SECURITY.md`](SECURITY.md): Coordinated disclosure policy referencing upstream Django Security and the fail-closed defensive auto-embargo latch.
- [`formalization.yaml`](formalization.yaml) & [`comparator.json`](comparator.json) / [`comparator/django.json`](comparator/django.json): Palomar `v0.4` metadata and 41-theorem 5-kernel replay lock.

## Licensing

- **Code (Lean, Python, scripts):** [MIT License](LICENSE)
- **Data & Verification Receipts (`artifacts/*.json`, `comparator*.json`):** [CC0 1.0 Universal](LICENSE-DATA-CC0)
- **Documentation & Diagrams (`README.md`, `docs/`, `assets/`):** [CC BY 4.0](LICENSE-DOCS-CC-BY-4.0)
