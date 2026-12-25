/-
  Negative Control 05 (H05 / CVE-2026-115868):
  Falsifies claiming the reverted Truncator.chars(html=True) escapes exact-length witness wH05.
-/
import DjangoCodeCert.BugInjection.Historical.H05.Witness

open DjangoCodeCert.BugInjection.Historical.H05

theorem neg_05_buggy_h05_is_safe : h05BuggySafe wH05 = true := by
  decide
