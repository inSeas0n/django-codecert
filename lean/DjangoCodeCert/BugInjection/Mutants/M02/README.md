# M02 — `M02_formset_py_o_assert_bypass` (MUTANT-DJANGO-M02-FORMSET-PY-O)

- **Category:** `mutant`
- **Target File(s):** `django/forms/models.py`
- **Reverse/Mutant Patch:** `patches/M02_formset_py_o_assert_bypass.diff` (`SHA-256: ea337725c660f0c737951b5ee8f526ecf067ad61e6b6ae2b337ce13876f7ae88`)
- **Witness Token:** `WITNESS_M02_FORMSET_PY_O_ASSERT_BYPASS`
- **Lean Disproof:** `DjangoCodeCert.BugInjection.Mutants.M02.m02_buggy_refutes_py_o_authz` (`0 sorry`, `ConstellationCore.BugCert`)

Structural Mutant M02: replaces BaseModelFormSet _state.adding check with assert stripped under python -O.
