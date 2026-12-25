/-
  Negative Control 02 (H02 / CVE-2026-1312 + CVE-2026-1287):
  Falsifies claiming the reverted alias validator is safe on dotted FilteredRelation alias wH02Dot.
-/
import DjangoCodeCert.BugInjection.Historical.H02.Witness

open DjangoCodeCert.BugInjection.Historical.H02

theorem neg_02_buggy_h02_is_safe : h02BuggySafe wH02Dot = true := by
  decide
