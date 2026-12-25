import Vendor.ConstellationCoreSingle
import DjangoCodeCert.BugInjection.Historical.H01.NonVacuity

namespace DjangoCodeCert.BugInjection.Historical.H01

open ConstellationCore.BugCert

theorem h01_buggy_not_safe : ¬ (h01BuggySafe wH01 = true) :=
  buggy_not_safe_of_bool h01BuggySafe wH01 h01_buggy_unsafe_on_wH01

theorem h01_buggy_refutes_range_in_safety : ¬ (∀ q, h01BuggySafe q = true) :=
  disproof_forall_bool h01BuggySafe wH01 h01_buggy_unsafe_on_wH01

/-- Multi-clause failure certificate: both `zip(strict=True)` and `Range` 2-RHS clauses fail. -/
def h01BuggyClauses : List ClauseResult :=
  [ClauseResult.fail 1, ClauseResult.fail 2]

theorem h01_buggy_multi_clause_fails : allClausesPass h01BuggyClauses = false :=
  allClausesPass_false_of_fail_mem h01BuggyClauses 1 (List.Mem.head _)

end DjangoCodeCert.BugInjection.Historical.H01
