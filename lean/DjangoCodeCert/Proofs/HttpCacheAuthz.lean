/-
  DjangoCodeCert.Proofs.HttpCacheAuthz — Pillar 2 Soundness Proofs (H3 CVE-2026-125673,
  H4 CVE-2026-87975, M2 python -O assert-stripping mutant).
  Pure Init-only Lean 4.37.0, axioms strictly <= {propext}.
-/
import Vendor.ConstellationCoreSingle
import DjangoCodeCert.Spec.SecuritySpec
import DjangoCodeCert.Spec.HttpCacheAuthz

namespace DjangoCodeCert.Proofs.HttpCacheAuthz

open ConstellationCore.CertComb
open ConstellationCore.Protocol
open ConstellationCore.BugCert
open DjangoCodeCert.Spec
open DjangoCodeCert.Spec.HttpCacheAuthz

theorem h03_clean_cache_uri_safe (req : DjCacheReq) :
    HttpCacheUriSafe req.rawRouteId (djBuildCacheKeyClean req) :=
  rfl

theorem h03_clean_cache_uri_bool_safe (req : DjCacheReq) :
    djCacheKeySafeBool req (djBuildCacheKeyClean req) = true :=
  decide_eq_true rfl

theorem h03_clean_cache_key_injective (r1 r2 : DjCacheReq)
    (heq : djBuildCacheKeyClean r1 = djBuildCacheKeyClean r2) :
    r1.rawRouteId = r2.rawRouteId :=
  heq

theorem h04_clean_formset_pk_authz_safe (inp : DjFormsetInput) :
    FormsetPkAuthzSafe inp.submittedPk inp.qsMinPk inp.qsMaxPk
      inp.pkSet inp.isAdding (djFormsetSaveClean inp) := by
  intro hall
  have h12 : (inp.pkSet && !inp.isAdding) = true := bool_and_left hall
  have hqs : djPkInQs inp.submittedPk inp.qsMinPk inp.qsMaxPk = true := bool_and_right hall
  have hpk : inp.pkSet = true := bool_and_left h12
  have hnotadd : (!inp.isAdding) = true := bool_and_right h12
  have hadd : inp.isAdding = false := by
    cases ha : inp.isAdding with
    | false => rfl
    | true => rw [ha] at hnotadd; exact Bool.noConfusion hnotadd
  have hbounds : inp.qsMinPk ≤ inp.submittedPk ∧ inp.submittedPk ≤ inp.qsMaxPk :=
    of_decide_eq_true hqs
  exact ⟨hpk, hadd, hbounds.1, hbounds.2⟩

theorem h04_clean_formset_bool_safe (inp : DjFormsetInput) :
    djFormsetSafeBool inp (djFormsetSaveClean inp) = true := by
  unfold djFormsetSafeBool
  cases h : djFormsetSaveClean inp with
  | false => rfl
  | true => exact h

theorem h04_clean_rejects_adding_instance (inp : DjFormsetInput) (hadd : inp.isAdding = true) :
    djFormsetSaveClean inp = false := by
  apply bool_eq_false_of_not_true
  intro hall
  have hf := (h04_clean_formset_pk_authz_safe inp hall).2.1
  rw [hadd] at hf
  exact Bool.noConfusion hf

theorem h04_clean_rejects_out_of_qs_pk (inp : DjFormsetInput)
    (hout : ¬(inp.qsMinPk ≤ inp.submittedPk ∧ inp.submittedPk ≤ inp.qsMaxPk)) :
    djFormsetSaveClean inp = false := by
  apply bool_eq_false_of_not_true
  intro hall
  have hb := (h04_clean_formset_pk_authz_safe inp hall).2.2
  exact hout hb

theorem m02_clean_formset_invariant_under_py_o (inp : DjFormsetInput) :
    djFormsetSaveClean { inp with pyOptimize := true } =
    djFormsetSaveClean { inp with pyOptimize := false } :=
  rfl

theorem h04_clean_formset_obs_sys_safe (qsMin qsMax : Nat) :
    ∀ st, Reachable (djFormsetSysClean qsMin qsMax) st → noViolation st := by
  refine obsSys_clean_safe ?_ ?_
  · intro s hinit
    unfold djFormsetViol
    rw [hinit.2.2]
    rfl
  · intro s s' hstep
    match hstep with
    | ⟨inp, hmin, hmax, hsmin, hsmax, hpk, hpkset, hadd, hmut⟩ =>
      unfold djFormsetViol
      cases hm : s'.didMutate with
      | false => rfl
      | true =>
        have hclean : djFormsetSaveClean inp = true := by
          rw [← hmut]
          exact hm
        have h12 : (inp.pkSet && !inp.isAdding) = true := bool_and_left hclean
        have hqs : djPkInQs inp.submittedPk inp.qsMinPk inp.qsMaxPk = true := bool_and_right hclean
        have hpset : inp.pkSet = true := bool_and_left h12
        have hnadd : (!inp.isAdding) = true := bool_and_right h12
        have haddf : inp.isAdding = false := by
          cases ha : inp.isAdding with
          | false => rfl
          | true => rw [ha] at hnadd; exact Bool.noConfusion hnadd
        have hqss : djPkInQs s'.lastPk s'.qsMinPk s'.qsMaxPk = true := by
          rw [hpk, hsmin, hsmax, ← hmin, ← hmax]
          exact hqs
        rw [hpkset, hadd, hpset, haddf, hqss]
        rfl

end DjangoCodeCert.Proofs.HttpCacheAuthz
