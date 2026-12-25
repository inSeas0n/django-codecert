# H06 — `H06_header_param_quadratic_dos` (CVE-2026-84429)

- **Category:** `historical_cve`
- **Target File(s):** `django/utils/http.py`
- **Reverse/Mutant Patch:** `patches/H06_header_param_quadratic_dos.diff` (`SHA-256: 466a84b1b77f30a792945fe383825d8e8fc99bb81a39da0b3c9ce6edcb6fbb6a`)
- **Witness Token:** `WITNESS_H06_HEADER_PARAM_QUADRATIC_DOS`
- **Lean Disproof:** `DjangoCodeCert.BugInjection.Historical.H06.h06_buggy_refutes_linear_scan` (`0 sorry`, `ConstellationCore.BugCert`)

CVE-2026-84429: Legacy _parseparam() rescans quoted separators quadratically O(n^2).
