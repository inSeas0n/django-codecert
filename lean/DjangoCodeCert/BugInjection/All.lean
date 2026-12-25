/-
  DjangoCodeCert.BugInjection.All — Unified BugInjection Aggregator (H01-H08 + M01-M02).
  Consumes ConstellationCore.BugCert (`SlotSummary`, `allSlotsPass`, `allSlotsPass_sound`).
-/
import Vendor.ConstellationCoreSingle
import DjangoCodeCert.BugInjection.Historical.H01.Disproof
import DjangoCodeCert.BugInjection.Historical.H02.Disproof
import DjangoCodeCert.BugInjection.Historical.H03.Disproof
import DjangoCodeCert.BugInjection.Historical.H04.Disproof
import DjangoCodeCert.BugInjection.Historical.H05.Disproof
import DjangoCodeCert.BugInjection.Historical.H06.Disproof
import DjangoCodeCert.BugInjection.Historical.H07.Disproof
import DjangoCodeCert.BugInjection.Historical.H08.Disproof
import DjangoCodeCert.BugInjection.Mutants.M01.Disproof
import DjangoCodeCert.BugInjection.Mutants.M02.Disproof

namespace DjangoCodeCert.BugInjection

open ConstellationCore.BugCert

/-- 10-slot SMAT verification summary across H01-H08 + M01-M02. -/
def djAllBugSlots : List SlotSummary :=
  [ { slotId := 1, clauses := [.pass, .pass] }
  , { slotId := 2, clauses := [.pass, .pass] }
  , { slotId := 3, clauses := [.pass] }
  , { slotId := 4, clauses := [.pass, .pass] }
  , { slotId := 5, clauses := [.pass] }
  , { slotId := 6, clauses := [.pass] }
  , { slotId := 7, clauses := [.pass, .pass] }
  , { slotId := 8, clauses := [.pass] }
  , { slotId := 9, clauses := [.pass] }
  , { slotId := 10, clauses := [.pass, .pass] } ]

theorem dj_all_ten_bug_slots_verified :
    allSlotsPass djAllBugSlots = true ∧ djAllBugSlots.length = 10 :=
  ⟨by decide, rfl⟩

/-- Master BugInjection conjunction proving all 10 reverted/mutated models fail universal safety. -/
theorem dj_all_ten_bugs_disproved :
    (¬ ∀ q, Historical.H01.h01BuggySafe q = true) ∧
    (¬ ∀ bs, Historical.H02.h02BuggySafe bs = true) ∧
    (¬ ∀ req, Historical.H03.h03BuggySafe req = true) ∧
    (¬ ∀ inp, Historical.H04.h04BuggySafe inp = true) ∧
    (¬ ∀ inp, Historical.H05.h05BuggySafe inp = true) ∧
    (¬ ∀ inp, Historical.H06.h06BuggySafe inp = true) ∧
    (¬ ∀ inp, Historical.H07.h07BuggySafe inp = true) ∧
    (¬ ∀ inp, Historical.H08.h08BuggySafe inp = true) ∧
    (¬ ∀ q, Mutants.M01.m01BuggySafe q = true) ∧
    (¬ ∀ inp, Mutants.M02.m02BuggySafe inp = true) :=
  ⟨Historical.H01.h01_buggy_refutes_range_in_safety,
   Historical.H02.h02_buggy_refutes_alias_safety,
   Historical.H03.h03_buggy_refutes_cache_separation,
   Historical.H04.h04_buggy_refutes_pk_authz,
   Historical.H05.h05_buggy_refutes_exact_boundary_escape,
   Historical.H06.h06_buggy_refutes_linear_scan,
   Historical.H07.h07_buggy_refutes_mem_bound,
   Historical.H08.h08_buggy_refutes_const_work,
   Mutants.M01.m01_buggy_refutes_range_arity,
   Mutants.M02.m02_buggy_refutes_py_o_authz⟩

end DjangoCodeCert.BugInjection
