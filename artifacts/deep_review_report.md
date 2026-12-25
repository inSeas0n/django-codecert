# Independent Blind Deep Review Report (`DjangoCodeCert v1.0.0`)

Verdict: PASS

Independent read-only re-verification of **DjangoCodeCert v1.0.0** (`django/django@6.1.4`, commit `839abf0081a919cce3b73c11830df1a3482f2443`) after remediation. Both prior High findings, Minor #1, Suggestion #1, Suggestion #2, citation alignment, and Dual-TCB synchronization have been independently inspected and live-verified with **zero Blocking/High defects** and **zero regressions** (`scripts/verify_all.py --strict --skip-lean-build --no-write`, `pytest harness/test_witnesses.py tests/ -q -p no:cacheprovider`, `ruff check --no-cache scripts/ harness/ tests/`, and `ty check` all exited `0`).

---

## 1. Lean Soundness — PASS

- **Pure-`Init` Toolchain & Vendored Canon:** Verified `lean/lean-toolchain` (`leanprover/lean4:v4.37.0`), `lean/lake-manifest.json` (`packages = []`, zero Mathlib), `lean/lakefile.toml` (`moreLeanArgs = ["-DwarningAsError=true", "-Dwarn.sorry=true"]`), and `artifacts/constellation_core_pin.json` (`ConstellationCore v1.6.0`, `lean/Vendor/ConstellationCoreSingle.lean`, `246,695 B`, `5,525` raw lines / `4,492` stripped code LOC, SHA-256 `aa3d18ed6de75b19050bd8e0b7acca3351fb356badb751b01542c44d2dffefe1`, LF-only, `7/12` canon pillars).
- **Theorems, Axioms & Tier-1 Independence:** `lean/DjangoCodeCert/Spec/SecuritySpec.lean` (`35` stripped code LOC) has zero imports (strictly decoupled from Tier-2 and vendor canon). All `95` project-owned public theorems across `46` owned positive modules match `lean/VerifyAxioms.lean` 1:1 (`93` zero-axiom `[]`, `2` `[propext]`: `h08_clean_work_add_no_overflow` and `h07_obs_sys_buggy_refutes_safe`; `0` `Classical.choice`, `0` `Quot.sound`, `0` `sorryAx`, `0` `native_decide`), plus `296` vendored canon theorems (`391` public total).
- **Challenge, Comparator, Negative Controls & BugInjection:** `lean/Challenge.lean:175` now accurately states `` `41` pins `` matching `lean/Challenge.lean:5` (`34` anonymous `example` mirrors, `41` `#guard_msgs` axiom pins: `39 []`, `2 [propext]`). `comparator.json` and `comparator/django.json` are identical with `50/50` `file_sha256` entries (including updated `lean/Challenge.lean` `4f037920...`) and `comparator_hash` (`63cda4e0...`) matching disk bit-for-bit, synchronized 1:1 with `formalization.yaml` `main_results`. Live `lake env lean` passed on `VerifyAxioms.lean` and `Challenge.lean`; all `10/10` lowercase negative controls (`lean/neg/neg_01..10_*.lean`) genuinely fail on `decide`; all `10/10` `BugInjection/` disproofs (`H01`–`H08`, `M01`–`M02`) prove genuine non-vacuity (`cleanSafe ≠ buggySafe`, with `Protocol.TransSys` / `BugCert.obsSys` refutations for `H04`, `H07`, `M02`).

---

## 2. CPython Parity & CVE-Reintro — PASS

- **Origin & Version Lock (Zero `assert`, Zero Inline Stubs):** Both `harness/django_env.py` (`load_django_env`) and `scripts/run_m2_py_o_child.py` (`_bootstrap_django`) now enforce `Path(django.__file__).resolve().is_relative_to(expected_src)` **and** `django.get_version() == "6.1.4"` via explicit `if ... raise RuntimeError(...)` (never `assert`), alongside `if __debug__: raise RuntimeError(...)` in `scripts/run_m2_py_o_child.py`. `third_party/django` is verified at commit `839abf0081a919cce3b73c11830df1a3482f2443` (`17/17` LF-pinned SHA-256 matches in `artifacts/upstream_pin.json`) with zero inline behavioral stubs in `harness/`.
- **Live Parity, Witnesses & Static Gates:** `emit_golden_vectors` replays `artifacts/golden_vectors.json` bit-for-bit (`SHA-256: ffc67e96fd60213b...`). Live CPython `3.14` parity matches `160/160` vectors (`80` accept + `80` reject, `20/CVE`, `agreement_rate = 1.0`, `pearson_r = 1.0`, `max_abs_drift = 0.0`, `origin_lock_verified = true`, `zero_day_embargo_triggered = false`). Post-remediation runs of `pytest harness/test_witnesses.py tests/ -q -p no:cacheprovider` (`17/17` passed, incl. adversarial bogus `DJANGO_CODECERT_EXPECTED_SRC` under `python -O -B`), `ruff check --no-cache scripts/ harness/ tests/`, and `ty check` all passed with `rc = 0`.
- **CVE-Reintro & Live Upstream Audit:** All `10/10` `patches/*.diff` pass `git apply --check` and match SHA-256 across all manifests. `scripts/run_py_witness.py` enforces `SYNTAX_OR_IMPORT_ERROR_NOT_WITNESS` token scrubbing. `artifacts/rc_cve_reintro_receipt.json` confirms `10/10` `PASS_BUG_CAUGHT` (`live_repo_unchanged = true`, `M02` caught via `python -O -B` child runner). `artifacts/live_audit_report.json` and fresh `run_live_audit()` confirm `CLEAR_PUBLIC_PATCHED_UPSTREAM` (`10/10` fixes verified, `auto_embargo_latched = false`, `0` unpatched defects).

---

## 3. Dual-TCB & Exports — PASS

- **Anti-Goodhart Dual-TCB & Exact 0-LOC Delta:** Live `scripts/trust_audit.py` boundary computation matches both `artifacts/trust_boundary_report.json` (identical JSON) and `artifacts/rc_trust_boundary_receipt.json` with exact **0-LOC delta**:
  - 4-strata project-owned (`58` files): Tier-1 `35` (`0.6775% <= 5.0%`) + Tier-2 `628` + Proofs/BugInjection `1,293` + Safe Host Python `3,210` = **`5,166` LOC** (`anti_goodhart_vendor_excluded = true`).
  - 5-strata full-repo (`59` files): `5,166` + Vendored Canon `4,492` = **`9,658` LOC** (`6,448` machine-verified Lean LOC + `3,210` safe host LOC; full-repo Tier-1 `0.3624%`; `beta_audit = 0.0`, `sorry_count = 0`).
- **Hardened Python AST Scanner & 12/12 Self-Tests:** Independently probed `scripts/trust_audit.py::scan_python_ast` against `import marshal`, `from marshal import loads`, `import builtins as b; b.eval('1')`, `import builtins as b; getattr(b, 'exec')('1')`, `from os import system`, and `import os as o; o.popen('ls')` — all `6/6` detected; `scripts/trust_audit.py self-test` passed `12/12`.
- **HF Export, Harbor Seeds & Modeling Boundaries:** `artifacts/hf_bug_injection_export.json` (`10` homogeneous `v1.4` rows, `auto_embargo_latched = false`) and `artifacts/codecert_bench_seeds.json` (`4` Harbor `1.3` seeds `S1`–`S4`, `0` advisory overlap, symbols verified at HEAD) pass all schema and 3-way hash checks. `docs/TRUSTED_BASE.md` §4 now explicitly documents the `Lean Functional-Abstraction Boundary` alongside the other modeling boundaries.

---

## 4. Documentation, Checksums & Hygiene — PASS

- **SHA-256 Checksum Manifest (`SHA256SUMS.txt`):** Present and verified bit-for-bit across all `137/137` non-ignored repository files (`0` missing, `0` extra, `0` malformed lines, `0` hash drifts), satisfying `.github/workflows/ci.yml` (`sha256sum -c SHA256SUMS.txt`) and live `scripts/verify_all.py --strict --skip-lean-build --no-write`.
- **Cross-Doc Consistency, Citations & Text Hygiene:** Scanned all `138` non-ignored files (`137` tracked + `SHA256SUMS.txt`): `0` UTF-8 BOMs, `0` CRLFs, `0` host-path/username leaks, `0` forbidden labels, and `0` stale pre-remediation Dual-TCB or pin counts (`0.6820%`, `5,132`, `3,176`, `9,624`, `0.3637%`, `40 pins`). `llms.txt` (`2,447 B <= 2,560 B`) and `AGENTS.md` (`1,983 B <= 2,048 B`) stay within size budgets. `docs/REPORT.md` `[7]` RFC 8018 aligns with `artifacts/citation_audit_summary.json` (`8/8 CORRECT`, `5/5` full-text claims `SUPPORTED`). Attribution and non-affiliation disclaimers are clear and accurate across all docs and metadata.

---

## 5. Explicit Findings

### Blocking
- None.

### High
- None. *(Prior High #1 `SHA256SUMS.txt` and High #2 `docs/TRUSTED_BASE.md` / AST / version-lock discrepancies are verified resolved.)*

### Minor
1. **Duplicate `H01` golden vectors & unused `has_pct_alias` field in live parity (carried over, non-blocking):** In `lean/DjangoCodeCert/Spec/VectorSchema.lean` (`djVectorsH01`), `V1`/`V3`/`V5` and `V2`/`V4` repeat identical `DjLookupInput` payloads; `harness/test_parity.py` (`_eval_h01`) does not read `params["has_pct_alias"]` (executing `Range(col, [10, 20])` identically across `V1`–`V5`), and `patches/H01_orm_range_in_sqli.diff` / `test_h01_orm_range_in_sqli` exercise Clauses 1 & 2 (`zip(strict=True)` and `Range` 2-RHS unpacking) rather than `%`-alias escaping.

### Suggestion
1. **Future release (`v1.1`):** Deduplicate `V1`–`V5` in `djVectorsH01` across varied `Range` intervals/values so all `160` golden vectors exercise distinct live inputs.
