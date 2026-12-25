import Vendor.ConstellationCoreSingle
import DjangoCodeCert.Proofs.HttpCacheAuthz
import DjangoCodeCert.BugInjection.Mutants.M02.NonVacuity

namespace DjangoCodeCert.BugInjection.Mutants.M02

open ConstellationCore.Protocol
open ConstellationCore.BugCert
open DjangoCodeCert.Spec.HttpCacheAuthz

theorem m02_buggy_refutes_py_o_authz : ¬ (∀ inp, m02BuggySafe inp = true) :=
  disproof_forall_bool m02BuggySafe wM02 m02_buggy_unsafe_on_wM02

/-- Operational `Protocol.TransSys` (`BugCert.obsSys`) refutation under `python -O`. -/
theorem m02_obs_sys_buggy_refutes_safe :
    ¬ (∀ st, Reachable (djFormsetSysBuggyM2 10 20) st → noViolation st) := by
  let s0 : DjFormsetCore :=
    { qsMinPk := 10, qsMaxPk := 20, lastPk := 0, wasPkSet := false, wasAdding := false, didMutate := false }
  let s1 : DjFormsetCore :=
    { qsMinPk := 10, qsMaxPk := 20, lastPk := 999, wasPkSet := true, wasAdding := true, didMutate := true }
  refine obsSys_buggy_refutes_safe (s0 := s0) (s1 := s1) ⟨rfl, rfl, rfl⟩ ?_ (by decide)
  exact ⟨wM02, rfl, rfl, rfl, rfl, rfl, rfl, rfl, by decide⟩

end DjangoCodeCert.BugInjection.Mutants.M02
