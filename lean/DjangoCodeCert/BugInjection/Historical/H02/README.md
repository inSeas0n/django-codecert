# H02 — `H02_filtered_relation_alias_sqli` (CVE-2026-1312)

- **Category:** `historical_cve`
- **Target File(s):** `django/db/models/sql/query.py`
- **Reverse/Mutant Patch:** `patches/H02_filtered_relation_alias_sqli.diff` (`SHA-256: e3050f2f83bd8b06b27e42cd08bc0205adb3178566051963742ded3f804f02ab`)
- **Witness Token:** `WITNESS_H02_FILTERED_RELATION_ALIAS_SQLI`
- **Lean Disproof:** `DjangoCodeCert.BugInjection.Historical.H02.h02_buggy_refutes_alias_safety` (`0 sorry`, `ConstellationCore.BugCert`)

CVE-2026-1312 + CVE-2026-1287: FilteredRelation/check_alias permits dotted (0x2E) and control-char (0x00..0x1F, 0x7F..0x9F) column aliases.
