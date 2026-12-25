/-
  Negative Control 07 (H07 / CVE-2026-108147):
  Falsifies claiming reverted buffering MultiPartParser respects FILE_UPLOAD_MAX_MEMORY_SIZE on wH07.
-/
import DjangoCodeCert.BugInjection.Historical.H07.Witness

open DjangoCodeCert.BugInjection.Historical.H07

theorem neg_07_buggy_h07_is_safe : h07BuggySafe wH07 = true := by
  decide
