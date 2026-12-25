/-
  Negative Control 06 (H06 / CVE-2026-84429):
  Falsifies claiming legacy quadratic _parseparam stays within linear step budget on wH06.
-/
import DjangoCodeCert.BugInjection.Historical.H06.Witness

open DjangoCodeCert.BugInjection.Historical.H06

theorem neg_06_buggy_h06_is_safe : h06BuggySafe wH06 = true := by
  decide
