import Vendor.ConstellationCoreSingle
import DjangoCodeCert.Proofs.UploadAuthHardening
import DjangoCodeCert.BugInjection.Historical.H07.NonVacuity

namespace DjangoCodeCert.BugInjection.Historical.H07

open ConstellationCore.Protocol
open ConstellationCore.BugCert
open DjangoCodeCert.Spec.UploadAuthHardening

theorem h07_buggy_refutes_mem_bound : ¬ (∀ inp, h07BuggySafe inp = true) :=
  disproof_forall_bool h07BuggySafe wH07 h07_buggy_unsafe_on_wH07

/-- Operational `Protocol.TransSys` (`BugCert.obsSys`) refutation: base64 buffering breaches cap. -/
theorem h07_obs_sys_buggy_refutes_safe :
    ¬ (∀ st, Reachable (djUploadSysBuggyH7 65536 2621440) st → noViolation st) := by
  let s0 : DjUploadStreamCore :=
    { chunkSize := 65536, maxMem := 2621440, totalProcessed := 0, carryRem := 0, peakRam := 0 }
  let s1 : DjUploadStreamCore :=
    { chunkSize := 65536, maxMem := 2621440, totalProcessed := 10485760, carryRem := 0, peakRam := 10485760 }
  have hcm : (65536 : Nat) ≤ 2621440 :=
    (ConstellationCore.ByteSec.frameBoundOk_sound 65536 65536 2621440 h07_clean_safe_on_wH07).2.1
  have htot : (10485760 : Nat) = 0 + 10485760 := (Nat.zero_add 10485760).symm
  have hcarry : (0 : Nat) = djBase64CarryNext 0 10485760 := by
    unfold djBase64CarryNext
    have hmul : (4 : Nat) * 2621440 = 10485760 := rfl
    have hmod0 : 10485760 % 4 = 0 :=
      Eq.trans (congrArg (fun x => x % 4) hmul.symm) (Nat.mul_mod_left 4 2621440)
    exact Eq.trans hmod0.symm (congrArg (fun x => x % 4) htot)
  have hpeak : (10485760 : Nat) =
      if decide (0 ≤ djUploadPeakBuggyH7 wH07) then djUploadPeakBuggyH7 wH07 else 0 := by
    have h0le : decide ((0 : Nat) ≤ 10485760) = true := decide_eq_true (Nat.zero_le 10485760)
    show (10485760 : Nat) = if decide ((0 : Nat) ≤ 10485760) then 10485760 else 0
    rw [h0le]
    rfl
  have hviol : djUploadViol s1 = true := by
    show !ConstellationCore.ByteSec.frameBoundOk 65536 10485760 2621440 = true
    have hf : ConstellationCore.ByteSec.frameBoundOk 65536 10485760 2621440 = false :=
      h07_buggy_unsafe_on_wH07
    rw [hf]
    rfl
  refine obsSys_buggy_refutes_safe (s0 := s0) (s1 := s1)
    ⟨rfl, rfl, hcm, rfl, rfl, rfl⟩ ?_ hviol
  exact ⟨wH07, rfl, rfl, hcm, rfl, rfl, htot, hcarry, hpeak⟩

end DjangoCodeCert.BugInjection.Historical.H07
