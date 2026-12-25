# H05 — `H05_truncator_html_boundary_xss` (CVE-2026-115868)

- **Category:** `historical_cve`
- **Target File(s):** `django/utils/text.py`
- **Reverse/Mutant Patch:** `patches/H05_truncator_html_boundary_xss.diff` (`SHA-256: ca1bd3d4215a9a4a73b6be59bf5eae555b866bbe22b53e3decb8b6fcf36a517d`)
- **Witness Token:** `WITNESS_H05_TRUNCATOR_HTML_BOUNDARY_XSS`
- **Lean Disproof:** `DjangoCodeCert.BugInjection.Historical.H05.h05_buggy_refutes_exact_boundary_escape` (`0 sorry`, `ConstellationCore.BugCert`)

CVE-2026-115868: Truncator.chars(html=True) omits escape() when len(text) == limit.
