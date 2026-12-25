/-
  Negative Control 10 (M02 / BaseModelFormSet python -O assert strip):
  Falsifies claiming mutant M02 enforces editable-PK authorization under python -O on wM02.
-/
import DjangoCodeCert.BugInjection.Mutants.M02.Witness

open DjangoCodeCert.BugInjection.Mutants.M02

theorem neg_10_buggy_m02_is_safe : m02BuggySafe wM02 = true := by
  decide
