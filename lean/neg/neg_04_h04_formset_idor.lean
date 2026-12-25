/-
  Negative Control 04 (H04 / CVE-2026-87975):
  Falsifies claiming the reverted BaseModelFormSet editable-PK save guard blocks IDOR witness wH04.
-/
import DjangoCodeCert.BugInjection.Historical.H04.Witness

open DjangoCodeCert.BugInjection.Historical.H04

theorem neg_04_buggy_h04_is_safe : h04BuggySafe wH04 = true := by
  decide
