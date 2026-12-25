/-
  Negative Control 03 (H03 / CVE-2026-125673):
  Falsifies claiming the reverted urljoin build_absolute_uri preserves dot-segment cache separation.
-/
import DjangoCodeCert.BugInjection.Historical.H03.Witness

open DjangoCodeCert.BugInjection.Historical.H03

theorem neg_03_buggy_h03_is_safe : h03BuggySafe wH03 = true := by
  decide
