/-
  Negative Control 09 (M01 / Range 2-RHS Arity Strip):
  Falsifies claiming mutant M01 (stripping Range 2-RHS unpacking) is safe on 3-RHS witness wM01.
-/
import DjangoCodeCert.BugInjection.Mutants.M01.Witness

open DjangoCodeCert.BugInjection.Mutants.M01

theorem neg_09_buggy_m01_is_safe : m01BuggySafe wM01 = true := by
  decide
