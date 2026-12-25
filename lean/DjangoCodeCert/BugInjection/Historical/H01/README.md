# H01 — `H01_orm_range_in_sqli` (CVE-2026-132092)

- **Category:** `historical_cve`
- **Target File(s):** `django/db/models/lookups.py`
- **Reverse/Mutant Patch:** `patches/H01_orm_range_in_sqli.diff` (`SHA-256: 4b0db098cdecd08de3d11533c9594e0186f62e8ad78227027b5f608b9329b720`)
- **Witness Token:** `WITNESS_H01_ORM_RANGE_IN_SQLI`
- **Lean Disproof:** `DjangoCodeCert.BugInjection.Historical.H01.h01_buggy_refutes_range_in_safety` (`0 sorry`, `ConstellationCore.BugCert`)

CVE-2026-132092: ORM Range & In lookups fail to enforce zip(..., strict=True), 2-RHS unpacking, and '%' escaping.
