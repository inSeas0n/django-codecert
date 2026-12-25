/-
  Negative Control 08 (H08 / CVE-2025-13473):
  Falsifies claiming reverted mod_wsgi check_password runs constant-work hashing on unknown user wH08.
-/
import DjangoCodeCert.BugInjection.Historical.H08.Witness

open DjangoCodeCert.BugInjection.Historical.H08

theorem neg_08_buggy_h08_is_safe : h08BuggySafe wH08 = true := by
  decide
