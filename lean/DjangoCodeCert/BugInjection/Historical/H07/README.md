# H07 — `H07_multipart_base64_mem_bound` (CVE-2026-108147)

- **Category:** `historical_cve`
- **Target File(s):** `django/http/multipartparser.py`
- **Reverse/Mutant Patch:** `patches/H07_multipart_base64_mem_bound.diff` (`SHA-256: 22ace83c1728633c388c261458f7395a5e43fe8e7ab471e33f6a147f7b7b4152`)
- **Witness Token:** `WITNESS_H07_MULTIPART_BASE64_MEM_BOUND`
- **Lean Disproof:** `DjangoCodeCert.BugInjection.Historical.H07.h07_buggy_refutes_mem_bound` (`0 sorry`, `ConstellationCore.BugCert`)

CVE-2026-108147: MultiPartParser buffers full base64 uploads in RAM when reading ahead.
