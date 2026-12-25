# Trusted Computing Base (TCB) & Anti-Goodhart Boundary Audit (`DjangoCodeCert`)

## 1. Anti-Goodhart Dual-TCB Partition

`DjangoCodeCert` enforces the `<= 5.0%` Tier-1 specification ceiling strictly against the **4-strata project-owned denominator** (`anti_goodhart_vendor_excluded = true`), excluding verbatim vendored `ConstellationCoreSingle.lean` (`v1.6.0`, `4,492` stripped code LOC) from both numerator and denominator, and transparently reports the 5-strata full-repository sum alongside it.

### 4-Strata Project-Owned Partition (`58` files, `100.00%` exact disjoint sum)

| Stratum | Scope | Files | Code LOC | Share of Project-Owned LOC |
| :---: | :--- | :---: | :---: | :---: |
| **Stratum 1** | Tier-1 Security Spec (`lean/DjangoCodeCert/Spec/SecuritySpec.lean`) | 1 | **35** | **0.6775%** (`<= 5.00%` PASS) |
| **Stratum 2** | Tier-2 Executable Models (`lean/DjangoCodeCert/Spec/*.lean` ex-Tier-1) | 5 | **628** | **12.1564%** |
| **Stratum 3** | Disjoint Lean Proofs & BugInjection (`Proofs/`, `BugInjection/`, `Challenge`, `VerifyAxioms`, root, emitter) | 40 | **1,293** | **25.0290%** |
| **Stratum 4** | Safe Host Code (`harness/`, `scripts/`, `tests/` pure Python) | 12 | **3,210** | **62.1370%** |
| **Total** | **Project-Owned Disjoint Sum** (`35 + 628 + 1,293 + 3,210`) | **58** | **5,166** | **100.0000%** |

### 5-Strata Full-Repository Sum (`59` files, transparent vendor reporting)

| Stratum | Scope | Files | Code LOC | Tier-1 Full-Repo Ratio |
| :---: | :--- | :---: | :---: | :---: |
| **Strata 1–4** | Project-Owned Code (`Spec`, `Proofs`, `BugInjection`, Safe Host) | 58 | 5,166 | — |
| **Stratum 5** | Vendored `ConstellationCoreSingle.lean` `v1.6.0` (SHA-256 `aa3d18ed...efe1`, unmodified) | 1 | 4,492 | — |
| **Total** | **Full-Repo Sum** (`5,166 + 4,492`) | **59** | **9,658** | **0.3624%** (`35 / 9,658`) |

### Per-File Tier-1 & Tier-2 Breakdown (`artifacts/trust_boundary_report.json`)

| File | Stratum | Stripped Code LOC |
| :--- | :--- | :---: |
| `lean/DjangoCodeCert/Spec/SecuritySpec.lean` | Stratum 1 (Tier-1) | 35 |
| `lean/DjangoCodeCert/Spec/OrmSqlSafety.lean` | Stratum 2 (Tier-2) | 44 |
| `lean/DjangoCodeCert/Spec/HttpCacheAuthz.lean` | Stratum 2 (Tier-2) | 69 |
| `lean/DjangoCodeCert/Spec/HtmlHeaderBounds.lean` | Stratum 2 (Tier-2) | 44 |
| `lean/DjangoCodeCert/Spec/UploadAuthHardening.lean` | Stratum 2 (Tier-2) | 82 |
| `lean/DjangoCodeCert/Spec/VectorSchema.lean` | Stratum 2 (Tier-2) | 389 |

---

## 2. Exact `scripts/trust_audit.py` vs. `rc trust-audit boundary` Reconciliation (`0`-LOC Delta)

| Metric | `scripts/trust_audit.py boundary` | `rc trust-audit boundary` | Exact Delta |
| :--- | :---: | :---: | :---: |
| Files Scanned (incl. vendor) | 59 (`47` Lean + `12` Host) | 59 (`47` Lean + `12` Host) | **`0`** |
| Machine-Verified Lean LOC | `6,448` (`35 + 628 + 1,293 + 4,492`) | `6,448` | **`0` LOC** |
| Safe Host LOC (Python) | `3,210` | `3,210` | **`0` LOC** |
| Full-Repo Total LOC | `9,658` | `9,658` | **`0` LOC** |
| Boundary / Unsafe / Sorry Items | `0` (`0` Lean holes, `0` Py forbidden) | `0` (`beta_audit = 0.0%`, `sorry_count = 0`) | **`0`** |

`scripts/trust_audit.py` performs comment-and-string-aware Lean lexical scanning together with Python `ast.parse` inspection (eliminating regex-only false negatives on `eval`/`exec`/`compile`/`__import__`/`ctypes`/`pickle`/`marshal`/dynamic `getattr(builtins, ...)`). `scripts/trust_audit.py self-test` passes **12/12** adversarial hard-negative checks: `anti_goodhart_vendor_excluded`, `ast_reject_import_os_ctypes`, `ast_reject_builtins_eval`, `ast_reject_dunder_import`, `ast_reject_subprocess_shell_true`, `lean_reject_sorry_after_dash_string`, `lean_reject_interpolated_sorry`, `lean_reject_sorry_after_quote_char_and_primed_ident`, `lean_reject_attributed_protected_local_axiom`, `reject_silent_pass_mirage`, `reject_corrupt_patch`, and `reject_syntax_error_mirage`.

---

## 3. Origin-Locked CPython `3.14` Execution & `python -O` Anti-Assert Disclosure

`DjangoCodeCert` never installs `Django` from PyPI into the verification environment and contains **zero** inline behavioral stubs or copied Django functions:

1. **Zero-Pollution Origin Lock (`harness/django_env.py`):** Every parity and witness run executes under `uv run --no-project --python 3.14 --with asgiref --with sqlparse --with tzdata --with pytest`, prepending the target `third_party/django/` checkout onto `sys.path[0]` and enforcing via explicit `if ... raise RuntimeError(...)` (never `assert`, which `python -O` would strip) that `Path(django.__file__).resolve().is_relative_to(expected_src)` and `django.get_version() == "6.1.4"`.
2. **Standalone `python -O -B` Child Runner (`M02`, `scripts/run_m2_py_o_child.py`):** To prove that `BaseModelFormSet.save_existing_objects()` cannot rely on Python `assert` for editable-PK authorization, `M02` launches a fresh `python -O -B` child process with `DJANGO_CODECERT_EXPECTED_SRC` bound to the isolated TempDir `third_party/django`. Archival pytest (`tests/test_django.py`) additionally runs an adversarial `python -O -B` check with a bogus `DJANGO_CODECERT_EXPECTED_SRC` confirming fail-closed rejection (`rc != 0`).
3. **Syntax/Import Error Scrubbing (`scripts/run_py_witness.py`):** Every isolated TempDir CVE-reintro case enforces `SYNTAX_OR_IMPORT_ERROR_NOT_WITNESS` scrubbing so broken patches cannot spoof `PASS_BUG_CAUGHT`.

---

## 4. Modeling Boundaries & Explicit Assumptions

- **Lean Functional-Abstraction Boundary (`H01`–`H08`, `M01`–`M02`):** Tier-2 Lean models formalize the security-critical decision boundaries as Pure-`Init` functional abstractions—combining structural `ConstellationCore.ByteSec`, `CertComb`, and `Protocol.TransSys` (`obsSys`) transition-system proofs with modeled clean/buggy behavioral functions for `H03`, `H05`, `H06`, and `H08`—rather than a formal CPython bytecode interpreter. Grounding to unmodified `django/django@6.1.4` source code is established empirically by the `160/160` origin-locked CPython `3.14` parity harness (`r = 1.0`, `max_abs_drift = 0.0`) and `10/10` isolated `TemporaryDirectory()` CVE-reintroduction kills (`PASS_BUG_CAUGHT`).
- **SQLite In-Memory Backend vs. Third-Party Database Backends (P1 / `H01`, `H02`, `M01`):** Live CPython `3.14` parity and witness tests compile ORM queries through Django `6.1.4`'s real `SQLCompiler` (`django.db.backends.sqlite3` `:memory:`). Backend-specific SQL dialects (PostgreSQL `psycopg`, MySQL, Oracle) share the same `FieldGetDbPrepValueIterableMixin.batch_process_rhs`, `Range.get_rhs_op`, `Query.add_filtered_relation`, and `FORBIDDEN_ALIAS_PATTERN` guards verified here, though dialect-specific driver quoting outside Django core is out of scope.
- **In-Process Django Cache Middleware vs. External Reverse Proxies (P2 / `H03`):** `HttpCacheAuthz` formalizes and tests `HttpRequest.build_absolute_uri(None)` and Django's `learn_cache_key` / `get_cache_key` separation (`django/http/request.py`, `django/utils/cache.py`). External CDN/proxy URI normalization rules (such as Nginx or Varnish rewriting before requests reach WSGI/ASGI) remain outside Django's process boundary.
- **Deterministic Step & Call Counting vs. Wall-Clock / Microarchitectural Timing (P3 / `H06`, P4 / `H08`):** Rather than relying on noisy wall-clock sleep or CPU-cycle benchmarks, `H06` instruments exact CPython `sys.settrace` line executions inside `django/utils/http.py` (separating linear `O(n)` scanning from quadratic `O(n^2)` rescanning deterministically), and `H08` instruments exact `User.set_password` / PBKDF2 dummy-hasher invocations inside `django/contrib/auth/handlers/modwsgi.py` and `django/contrib/auth/__init__.py`. Hardware cache-line, branch-predictor, and database query-plan timing outside Python's password-hasher call path are outside Lean's functional model.
- **Bounded-Chunk Multipart Streaming (P4 / `H07`):** `UploadAuthHardening` proves that `Base64` remainder carry stays strictly `< 4` bytes and per-chunk peak memory stays bounded by `chunk_size` (`2048 B` in parity/witnesses; `parse_boundary_stream` header chunk size `1024 B`). Underlying OS socket/WSGI server buffering prior to Django's `LazyStream` is outside Django's multipart parser.
- **Trusted Proof Checkers:** Soundness of the Lean proofs rests on the Lean `4.37.0` kernel and independently verified 5-kernel Palomar replay (`con-leche`, `con-ron`, `lean-kernel-challenge`, `leanchecker-paranoid`, `nanoda_bin`).
