# H03 — `H03_dot_segment_cache_poisoning` (CVE-2026-125673)

- **Category:** `historical_cve`
- **Target File(s):** `django/http/request.py`
- **Reverse/Mutant Patch:** `patches/H03_dot_segment_cache_poisoning.diff` (`SHA-256: 4d571f6696d78e185d8dd252c8d127d83a0b6b4bc8a4c1938ca90092d32ff5a3`)
- **Witness Token:** `WITNESS_H03_DOT_SEGMENT_CACHE_POISONING`
- **Lean Disproof:** `DjangoCodeCert.BugInjection.Historical.H03.h03_buggy_refutes_cache_separation` (`0 sorry`, `ConstellationCore.BugCert`)

CVE-2026-125673: HttpRequest.build_absolute_uri() collapses dot segments via urljoin, poisoning cache keys.
