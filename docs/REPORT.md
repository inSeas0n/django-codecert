# DjangoCodeCert Technical Report: Pure-`Init` Lean `4.37.0` & CPython `3.14` Verification of `django/django v6.1.4`

**Author:** Jordan D. Endres (`Independent Researcher`, Madison, WI; ORCID [`0009-0007-1081-324X`](https://orcid.org/0009-0007-1081-324X); [`jordanendres.com`](https://jordanendres.com)) · **AI Assistance:** Gemini 4 Neon (XHigh) (Antigravity) · **Date:** `2026-12-25` · **Version:** `1.0.0` · **GPU Compute:** `0 B` (`CUDA_VISIBLE_DEVICES=-1`).

> **Non-Affiliation Disclaimer:** Independent personal research by Jordan D. Endres. Not affiliated with, endorsed by, or sponsored by the Django Software Foundation, Google LLC, Google DeepMind, Alphabet Inc., Springer Nature / Nature Portfolio, or Kaggle.

---

## 1. Executive Summary & Upstream Grounding

`DjangoCodeCert` is a Pure-`Init` Lean `4.37.0` [1] and CPython `3.14` real-code formal verification campaign targeting [`django/django` v6.1.4](https://github.com/django/django/tree/6.1.4) [8] pinned read-only at commit `839abf0081a919cce3b73c11830df1a3482f2443` (`BSD-3-Clause`, `17` LF-canonical SHA-256-locked source files in `artifacts/upstream_pin.json`). It verifies eight live pure-Python security advisories (`CVE-2026-132092`, `CVE-2026-1312` / `CVE-2026-1287`, `CVE-2026-125673`, `CVE-2026-87975`, `CVE-2026-115868`, `CVE-2026-84429`, `CVE-2026-108147`, `CVE-2025-13473`) plus two structural mutants (`M01` `Range` 2-RHS arity guard strip; `M02` `BaseModelFormSet` `python -O` assert bypass) across five pillars (`P1`–`P5`), consuming verbatim vendored `ConstellationCore v1.6.0` (`lean/Vendor/ConstellationCoreSingle.lean`, `246,695 B`, `5,525` raw lines / `4,492` stripped code LOC, SHA-256 `aa3d18ed6de75b19050bd8e0b7acca3351fb356badb751b01542c44d2dffefe1`) across **7/12** canon pillars (`BugCert`, `ByteSec`, `Protocol`, `WireJson`, `CertComb`, `PairwiseWitness`, `CryptoPrim`).

All Lean proofs compile with `moreLeanArgs = ["-DwarningAsError=true", "-Dwarn.sorry=true"]`, `0` Mathlib, `0 sorryAx`, `0 native_decide`, `0 Classical.choice`, and `0 Quot.sound`, staying strictly inside `{propext}`. Across `47` positive Pure-`Init` Lean modules (`46` project-owned + `1` vendored canon, `112/112` Lake jobs), `DjangoCodeCert` proves **95** audited project-owned public theorems (**93** zero-axiom `[]`, **2** `[propext]`) alongside **296** vendored canon theorems (**391** public theorems total), restates **34** anonymous headline examples with **41** `#guard_msgs` axiom pins (**39** `[]`, **2** `[propext]`) in `lean/Challenge.lean` replayed across **5/5** independent Lean 4 kernels (`con-leche`, `con-ron`, `lean-kernel-challenge`, `leanchecker-paranoid`, `nanoda_bin`), refutes **10/10** lowercase negative controls (`lean/neg/neg_01..10_*.lean`), matches **160/160** Lean-emitted balanced golden vectors (**80** accept + **80** reject, `20/CVE`, `agreement_rate = 1.0`, `pearson_r = 1.0`, `max_abs_drift = 0.0`) against live origin-locked CPython `3.14` (`django/django@6.1.4`), catches **10/10** historical/mutant reversions in isolated `TemporaryDirectory()` runs (`PASS_ALL_BUGS_CAUGHT`, `live_repo_unchanged = true`), and maintains an Anti-Goodhart Dual-TCB Tier-1 ratio of **0.6775%** (`35 / 5,166` project-owned LOC; `0.3624%` across `9,658` full-repo LOC; exact `0`-LOC delta vs. `rc trust-audit boundary`).

---

## 2. Five-Pillar Formal Architecture & Invariants (`P1`–`P5`)

### Pillar P1: ORM SQL Lookup & Alias Injection Safety (`H01`, `H02`, `M01`)

- **Upstream Sources:** `django/db/models/lookups.py` (`FieldGetDbPrepValueIterableMixin.batch_process_rhs`, `Range.get_rhs_op`) and `django/db/models/sql/query.py` (`Query.add_filtered_relation`, `FORBIDDEN_ALIAS_PATTERN`).
- **H01 (`CVE-2026-132092`) & M01 (`Range` Arity Strip):** Before `6.1.4`, `batch_process_rhs` used non-strict `zip(*pre_processed)` and `Range.get_rhs_op` interpolated `rhs` without enforcing exact 2-element arity (`start, end = rhs`), allowing mismatched SQL/parameter tuples or extra RHS elements to inject SQL syntax. `DjangoCodeCert.Proofs.OrmSqlSafety.h01_clean_range_in_safe`, `DjangoCodeCert.Proofs.OrmSqlSafety.h01_clean_range_rejects_non2_rhs`, and `DjangoCodeCert.Proofs.OrmSqlSafety.h01_clean_rejects_zip_mismatch` prove that clean compilation enforces both strict zip parity and exact `Range` 2-RHS arity, while `DjangoCodeCert.BugInjection.Historical.H01.h01_buggy_refutes_range_in_safety` and `DjangoCodeCert.BugInjection.Mutants.M01.m01_buggy_refutes_range_arity` refute the reverted models.
- **H02 (`CVE-2026-1312` & `CVE-2026-1287`):** Before `6.1.4`, `add_filtered_relation` accepted `.`-delimited aliases and `FORBIDDEN_ALIAS_PATTERN` omitted ASCII/C1 control characters (`\x00`–`\x1F`, `\x7F`–`\x9F`), enabling SQL injection through crafted `FilteredRelation` and column aliases. `DjangoCodeCert.Proofs.OrmSqlSafety.h02_clean_alias_safe`, `DjangoCodeCert.Proofs.OrmSqlSafety.h02_clean_rejects_dot_in_filtered_relation`, `DjangoCodeCert.Proofs.OrmSqlSafety.h02_clean_rejects_ctrl_byte`, and `DjangoCodeCert.Proofs.OrmSqlSafety.h02_clean_rejects_sql_meta_byte` (bridging `ConstellationCore.ByteSec`) prove rejection of every dotted, control-byte, or SQL-metacharacter alias, refuted on the reverted model by `DjangoCodeCert.BugInjection.Historical.H02.h02_buggy_refutes_alias_safety` and `DjangoCodeCert.BugInjection.Historical.H02.h02_buggy_refutes_ctrl_alias_safety`.

### Pillar P2: HTTP Cache-Key Separation & ModelFormSet PK Authorization (`H03`, `H04`, `M02`)

- **Upstream Sources:** `django/http/request.py` (`HttpRequest.build_absolute_uri`), `django/utils/cache.py` (`learn_cache_key`, `get_cache_key`), and `django/forms/models.py` (`BaseModelFormSet.save_existing_objects`), aligned with URI resolution in RFC 3986 §5.2.4 [2], HTTP semantics in RFC 9110 [3], and HTTP caching in RFC 9111 [4].
- **H03 (`CVE-2026-125673`):** Previously, `build_absolute_uri(None)` passed the current path through `urljoin`, collapsing dot-segments (`/a/../b` -> `/b`) and causing distinct request paths to collide on the same Django cache key. Patched `6.1.4` constructs `iri_to_uri(self._current_scheme_host + self.get_full_path())` directly without dot-segment collapse. `DjangoCodeCert.Proofs.HttpCacheAuthz.h03_clean_cache_uri_safe` and `DjangoCodeCert.Proofs.HttpCacheAuthz.h03_clean_cache_key_injective` prove injectivity of cache-key URIs over distinct request paths, while `DjangoCodeCert.BugInjection.Historical.H03.h03_buggy_refutes_cache_separation` disproves the `urljoin`-normalizing reversion.
- **H04 (`CVE-2026-87975`) & M02 (`python -O` Assert Bypass):** Before `6.1.4`, `BaseModelFormSet.save_existing_objects()` could mutate or delete an object whose editable primary key was forged outside the formset queryset (leaving `obj._state.adding = True` or an unset PK). Patched `6.1.4` enforces an unconditional runtime check `if not obj._is_pk_set() or obj._state.adding: continue`, invariant under `python -O`. `DjangoCodeCert.Proofs.HttpCacheAuthz.h04_clean_formset_pk_authz_safe`, `DjangoCodeCert.Proofs.HttpCacheAuthz.m02_clean_formset_invariant_under_py_o`, and the operational `ConstellationCore.Protocol.TransSys` proof `DjangoCodeCert.Proofs.HttpCacheAuthz.h04_clean_formset_obs_sys_safe` prove that every reachable formset state authorizes only in-queryset persistent PKs regardless of `-O`; `DjangoCodeCert.BugInjection.Historical.H04.h04_obs_sys_buggy_refutes_safe` and `DjangoCodeCert.BugInjection.Mutants.M02.m02_obs_sys_buggy_refutes_safe` exhibit concrete unsafe traces.

### Pillar P3: HTML Truncation Escaping & Linear MIME Header Parameter Bounds (`H05`, `H06`)

- **Upstream Sources:** `django/utils/text.py` (`TruncateCharsHTMLParser.process`) and `django/utils/http.py` (`parse_header_parameters`), implementing MIME parameter parsing per RFC 2231 [6] and RFC 9110 [3].
- **H05 (`CVE-2026-115868`):** When plain text inside `Truncator(text).chars(length, html=True)` reached the exact character budget (`processed_chars == length`), pre-`6.1.4` Django appended raw `data` without `escape(data)`, emitting unescaped HTML metacharacters (`"`, `'`, `>`, `<`, `&`). `DjangoCodeCert.Proofs.HtmlHeaderBounds.h05_clean_truncator_safe` and `DjangoCodeCert.Proofs.HtmlHeaderBounds.h05_clean_escapes_exact_boundary` prove that exact-boundary text is always HTML-escaped, refuted on the reverted branch by `DjangoCodeCert.BugInjection.Historical.H05.h05_buggy_refutes_exact_boundary_escape`.
- **H06 (`CVE-2026-84429`):** Pre-`6.1.4` `django/utils/http.py` used a quadratic `_parseparam` loop whose semicolon/quote rescanning degraded to $`O(n^2)`$ time on headers with repeated quoted separators. Patched `6.1.4` delegates to stdlib `email.message.Message()`, maintaining linear scan complexity. `DjangoCodeCert.Proofs.HtmlHeaderBounds.h06_clean_header_param_linear_safe` and `DjangoCodeCert.Proofs.HtmlHeaderBounds.h06_clean_header_length_bounded` prove linear step bounds, refuted on the quadratic reversion by `DjangoCodeCert.BugInjection.Historical.H06.h06_buggy_refutes_linear_scan`.

### Pillar P4: Streaming Multipart Base64 Memory Bounds & Constant-Work Auth (`H07`, `H08`)

- **Upstream Sources:** `django/http/multipartparser.py` (`MultiPartParser.parse` Base64 streaming decoder, RFC 7578 [5]) and `django/contrib/auth/handlers/modwsgi.py` / `django/contrib/auth/__init__.py` (`check_password`, `check_password_with_timing_attack_mitigation`, PBKDF2 per RFC 8018 [7]).
- **H07 (`CVE-2026-108147`):** Pre-`6.1.4` `MultiPartParser` buffered Base64-encoded multipart bodies via greedy read-ahead rather than carrying a `< 4`-byte `base64_remainder` across bounded chunks, allowing attacker-crafted uploads to amplify peak memory well past `chunk_size`. `DjangoCodeCert.Proofs.UploadAuthHardening.h07_clean_multipart_mem_safe`, `DjangoCodeCert.Proofs.UploadAuthHardening.h07_clean_base64_carry_lt_four`, `DjangoCodeCert.Proofs.UploadAuthHardening.h07_clean_upload_obs_sys_safe`, and `DjangoCodeCert.Proofs.UploadAuthHardening.h07_clean_upload_processed_reachable_mono` (using `ConstellationCore.Protocol.TransSys`) prove bounded peak memory and monotone stream progress, while `DjangoCodeCert.BugInjection.Historical.H07.h07_obs_sys_buggy_refutes_safe` constructs an operational memory-overflow trace.
- **H08 (`CVE-2025-13473`):** Pre-`6.1.4` `modwsgi.check_password` returned early on unknown or inactive usernames without invoking a dummy PBKDF2 hash, exposing a username-enumeration oracle. Patched `6.1.4` calls `auth.check_password_with_timing_attack_mitigation(user, password)`, executing `get_user_model()().set_password(password)` on missing/inactive accounts. `DjangoCodeCert.Proofs.UploadAuthHardening.h08_clean_modwsgi_const_work_safe`, `DjangoCodeCert.Proofs.UploadAuthHardening.h08_clean_modwsgi_work_indistinguishable`, and `DjangoCodeCert.Proofs.UploadAuthHardening.h08_clean_work_add_no_overflow` (bridging `ConstellationCore.CryptoPrim`) prove constant hasher work across all account states, refuted on the early-return model by `DjangoCodeCert.BugInjection.Historical.H08.h08_buggy_refutes_const_work`.

### Pillar P5: Compositional End-to-End Safety & Anti-Goodhart Dual-TCB

- `DjangoCodeCert.Proofs.Compositional.p5_four_pillar_safe` and `DjangoCodeCert.Proofs.Compositional.p5_django_master_crown` compose Pillars `P1`–`P4` with the `160`-vector self-parity certificate (`DjangoCodeCert.Spec.VectorSchema.dj_self_parity_all_match_160`) and the `10/10` bug-disproof bundle (`DjangoCodeCert.BugInjection.dj_all_ten_bugs_disproved`).
- `DjangoCodeCert.Proofs.Compositional.p5_dual_tcb_anti_goodhart`, `DjangoCodeCert.Proofs.Compositional.p5_dual_tcb_v160_dominance`, and `DjangoCodeCert.Proofs.Compositional.p5_dual_tcb_gaming_witness` prove constructively that project-owned Tier-1 compliance (`<= 5%`) strictly dominates vendor-diluted accounting and exhibit a concrete witness where vendor inclusion would falsely mask a TCB violation.
- `DjangoCodeCert.Proofs.Compositional.p5_certcomb_four_pillar_zip_sound` and `DjangoCodeCert.Proofs.Compositional.p5_pairwise_witness_disjoint_w1_w8` lift `ConstellationCore.CertComb` and `ConstellationCore.PairwiseWitness` across the 4-pillar boundary and 8 CVE witnesses.

---

## 3. Per-Module Theorem & Axiom Audit (`VerifyAxioms.lean` & `Challenge.lean`)

Every project-owned public theorem is pinned with `#guard_msgs (whitespace := lax) in #print axioms` in `lean/VerifyAxioms.lean` (`95` total: `93` zero-axiom `[]`, `2` `[propext]`, `0 Classical.choice`, `0 Quot.sound`, `0 sorryAx`, `0 native_decide`).

| Module | Zero-Axiom `[]` | `[propext]` Only | Total |
| :--- | :---: | :---: | :---: |
| `OrmSqlSafety` | 9 | 0 | 9 |
| `HttpCacheAuthz` | 9 | 0 | 9 |
| `HtmlHeaderBounds` | 6 | 0 | 6 |
| `UploadAuthHardening` | 10 | 1 | 11 |
| `Compositional` | 7 | 0 | 7 |
| `VectorSchema` | 3 | 0 | 3 |
| `Historical` | 38 | 1 | 39 |
| `Mutants` | 9 | 0 | 9 |
| `All` | 2 | 0 | 2 |
| **Project-Owned Total** | **93** | **2** | **95** |

In addition, `lean/Vendor/ConstellationCoreSingle.lean` (`v1.6.0`) contributes `296` vendored public canon theorems (`391` public theorems repo-wide). `lean/Challenge.lean` mirrors **34** anonymous headline examples and pins **41** headline theorems (**39** `[]`, **2** `[propext]`), synchronized 1:1 with `comparator.json` and `comparator/django.json` and independently replayed across **5/5** Lean 4 kernels (`con-leche`, `con-ron`, `lean-kernel-challenge`, `leanchecker-paranoid`, `nanoda_bin`).

---

## 4. Live CPython `3.14` Parity (`160/160`) & Isolated TempDir CVE-Reintro (`10/10`)

1. **Deterministic Golden Vectors (`160 = 80 accept + 80 reject`):** `lean/EmitGoldenVectors.lean` emits `artifacts/golden_vectors.json` (`SHA-256: ffc67e96fd60213b89abd19ddabe00e0bf7f87b7e6707a5c40b602f7d28f2de3`), allocating exactly `20` balanced vectors (`10` accept + `10` reject) to each live CVE `H01`–`H08`.
2. **Origin-Locked Live Execution (`r = 1.0`, `0` drift):** `harness/test_parity.py` executes under `uv run --no-project --python 3.14 --with asgiref --with sqlparse --with tzdata --with pytest`, verifies via runtime `if ... raise` that `django` imports exclusively from `third_party/django` (`6.1.4`), and matches **160/160** vectors (`agreement_rate = 1.0`, `pearson_r = 1.0`, `max_abs_drift = 0.0`, `0` mismatches, `zero_day_embargo_triggered = false`).
3. **Isolated `TemporaryDirectory()` CVE-Reintroduction (`10/10 PASS_BUG_CAUGHT`):** Running `rc trust-audit cve-reintro . --spec artifacts/cve_reintro_spec.json` applies each `git apply --check`-verified unified diff (`patches/{H01..H08,M01,M02}_*.diff`) inside a disposable TempDir copy, scrubbing syntax/import errors (`SYNTAX_OR_IMPORT_ERROR_NOT_WITNESS`) and exercising `M02` via a standalone `python -O -B` child process (`scripts/run_m2_py_o_child.py`), catching **10/10** bugs (`exit_code = 1`, exact `WITNESS_*` tokens, `0` silent-pass mirages, `live_repo_unchanged = true`).
4. **Live Surface Audit, Dual-TCB & Exports:** `scripts/audit_live_django.py` reports `CLEAR_PUBLIC_PATCHED_UPSTREAM` (`10/10` fixes verified present, `17/17` LF-pinned files, `auto_embargo_latched = false`, `0` unpatched defects). `scripts/trust_audit.py` enforces `35 / 5,166 = 0.6775% <= 5.0%` project-owned Tier-1 (`anti_goodhart_vendor_excluded = true`; `9,658` full-repo LOC including `4,492` vendored canon LOC -> `0.3624%`, exact `0`-LOC delta vs. `rc trust-audit boundary`) and passes **12/12** AST/hard-negative self-tests. `artifacts/hf_bug_injection_export.json` exports `10` schema-homogeneous `v1.4` rows (`auto_embargo_latched = false`), paired with `4` HF-disjoint R1–R4 Harbor `1.3` seeds (`S1`–`S4`) in `artifacts/codecert_bench_seeds.json`.

---

## 5. References

[1] L. de Moura and S. Ullrich, "The Lean 4 Theorem Prover and Programming Language," in *Automated Deduction – CADE 28*, Lecture Notes in Computer Science, vol. 12699, pp. 625–635, Springer, 2021. DOI: [10.1007/978-3-030-79876-5_37](https://doi.org/10.1007/978-3-030-79876-5_37).

[2] T. Berners-Lee, R. Fielding, and L. Masinter, "Uniform Resource Identifier (URI): Generic Syntax," IETF RFC 3986, January 2005. DOI: [10.17487/RFC3986](https://doi.org/10.17487/RFC3986).

[3] R. Fielding, M. Nottingham, and J. Reschke, "HTTP Semantics," IETF RFC 9110, June 2022. DOI: [10.17487/RFC9110](https://doi.org/10.17487/RFC9110).

[4] R. Fielding, M. Nottingham, and J. Reschke, "HTTP Caching," IETF RFC 9111, June 2022. DOI: [10.17487/RFC9111](https://doi.org/10.17487/RFC9111).

[5] L. Masinter, "Returning Values from Forms: multipart/form-data," IETF RFC 7578, July 2015. DOI: [10.17487/RFC7578](https://doi.org/10.17487/RFC7578).

[6] N. Freed and K. Moore, "MIME Parameter Value and Encoded Word Extensions: Character Sets, Languages, and Continuations," IETF RFC 2231, November 1997. DOI: [10.17487/RFC2231](https://doi.org/10.17487/RFC2231).

[7] B. Kaliski and A. Rusch, "PKCS #5: Password-Based Cryptography Specification Version 2.1," IETF RFC 8018, January 2017. DOI: [10.17487/RFC8018](https://doi.org/10.17487/RFC8018).

[8] Django Software Foundation, `django/django` v6.1.4 (commit `839abf0081a919cce3b73c11830df1a3482f2443`), December 2026. URL: [https://github.com/django/django/tree/6.1.4](https://github.com/django/django/tree/6.1.4).
