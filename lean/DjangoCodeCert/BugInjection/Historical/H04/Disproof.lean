import Vendor.ConstellationCoreSingle
import DjangoCodeCert.Proofs.HttpCacheAuthz
import DjangoCodeCert.BugInjection.Historical.H04.NonVacuity

namespace DjangoCodeCert.BugInjection.Historical.H04

open ConstellationCore.Protocol
open ConstellationCore.BugCert
open DjangoCodeCert.Spec.HttpCacheAuthz

theorem h04_buggy_refutes_pk_authz : ¬ (∀ inp, h04BuggySafe inp = true) :=
  disproof_forall_bool h04BuggySafe wH04 h04_buggy_unsafe_on_wH04

/-- Operational `Protocol.TransSys` (`BugCert.obsSys`) refutation: forged editable PK reaches violation. -/
theorem h04_obs_sys_buggy_refutes_safe :
    ¬ (∀ st, Reachable (djFormsetSysBuggyH4 10 20) st → noViolation st) := by
  let s0 : DjFormsetCore :=
    { qsMinPk := 10, qsMaxPk := 20, lastPk := 0, wasPkSet := false, wasAdding := false, didMutate := false }
  let s1 : DjFormsetCore :=
    { qsMinPk := 10, qsMaxPk := 20, lastPk := 999, wasPkSet := true, wasAdding := true, didMutate := true }
  refine obsSys_buggy_refutes_safe (s0 := s0) (s1 := s1) ⟨rfl, rfl, rfl⟩ ?_ (by decide)
  exact ⟨wH04, rfl, rfl, rfl, rfl, rfl, rfl, rfl, by decide⟩

end DjangoCodeCert.BugInjection.Historical.H04
