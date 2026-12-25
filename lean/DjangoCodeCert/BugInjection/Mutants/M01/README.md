# M01 — `M01_range_arity_guard_strip` (MUTANT-DJANGO-M01-RANGE-ARITY)

- **Category:** `mutant`
- **Target File(s):** `django/db/models/lookups.py`
- **Reverse/Mutant Patch:** `patches/M01_range_arity_guard_strip.diff` (`SHA-256: d4343b229d6c9cbe59f34efa3ebb1ea467ac231b8b77a61a6f74be277eab4b40`)
- **Witness Token:** `WITNESS_M01_RANGE_ARITY_GUARD_STRIP`
- **Lean Disproof:** `DjangoCodeCert.BugInjection.Mutants.M01.m01_buggy_refutes_range_arity` (`0 sorry`, `ConstellationCore.BugCert`)

Structural Mutant M01: strips exact 2-RHS unpacking in Range.get_rhs_op while keeping zip(strict=True) intact.
