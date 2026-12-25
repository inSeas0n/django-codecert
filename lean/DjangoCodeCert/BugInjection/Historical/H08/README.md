# H08 — `H08_modwsgi_timing_enumeration` (CVE-2025-13473)

- **Category:** `historical_cve`
- **Target File(s):** `django/contrib/auth/handlers/modwsgi.py`
- **Reverse/Mutant Patch:** `patches/H08_modwsgi_timing_enumeration.diff` (`SHA-256: 08519354a8b3650cabbd08c05cebf05f865a1f627f0f574174cfcd0c42c9c64d`)
- **Witness Token:** `WITNESS_H08_MODWSGI_TIMING_ENUMERATION`
- **Lean Disproof:** `DjangoCodeCert.BugInjection.Historical.H08.h08_buggy_refutes_const_work` (`0 sorry`, `ConstellationCore.BugCert`)

CVE-2025-13473: mod_wsgi check_password() skips dummy password hasher on unknown/inactive users.
