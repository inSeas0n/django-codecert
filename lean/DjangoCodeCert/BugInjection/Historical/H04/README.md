# H04 — `H04_modelformset_editable_pk_idor` (CVE-2026-87975)

- **Category:** `historical_cve`
- **Target File(s):** `django/forms/models.py`
- **Reverse/Mutant Patch:** `patches/H04_modelformset_editable_pk_idor.diff` (`SHA-256: 7940d1689ed35428b74790b054c5328eb26ee1757fec74ef1e24327a640a2d39`)
- **Witness Token:** `WITNESS_H04_MODELFORMSET_EDITABLE_PK_IDOR`
- **Lean Disproof:** `DjangoCodeCert.BugInjection.Historical.H04.h04_buggy_refutes_pk_authz` (`0 sorry`, `ConstellationCore.BugCert`)

CVE-2026-87975: BaseModelFormSet.save_existing_objects() omits obj._state.adding guard on editable PKs.
