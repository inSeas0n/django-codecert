/-
  Negative Control 01 (H01 / CVE-2026-132092):
  Falsifies claiming the reverted pre-6.1.4 Range/In lookup is safe on witness wH01.
-/
import DjangoCodeCert.BugInjection.Historical.H01.Witness

open DjangoCodeCert.BugInjection.Historical.H01

theorem neg_01_buggy_h01_is_safe : h01BuggySafe wH01 = true := by
  decide
