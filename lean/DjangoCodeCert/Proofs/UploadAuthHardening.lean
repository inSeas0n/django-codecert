/-
  DjangoCodeCert.Proofs.UploadAuthHardening — Pillar 4 Soundness Proofs (H7 CVE-2026-108147,
  H8 CVE-2025-13473).
  Consumes ConstellationCore.ByteSec, Protocol, BugCert, and CryptoPrim.
  Pure Init-only Lean 4.37.0, axioms strictly <= {propext}.
-/
import Vendor.ConstellationCoreSingle
import DjangoCodeCert.Spec.SecuritySpec
import DjangoCodeCert.Spec.UploadAuthHardening

namespace DjangoCodeCert.Proofs.UploadAuthHardening

open ConstellationCore.ByteSec
open ConstellationCore.Protocol
open ConstellationCore.BugCert
open ConstellationCore.CryptoPrim
open DjangoCodeCert.Spec
open DjangoCodeCert.Spec.UploadAuthHardening

theorem h07_clean_peak_le_chunk (inp : DjUploadInput) :
    djUploadPeakClean inp ≤ inp.chunkSize := by
  unfold djUploadPeakClean
  cases h : decide (inp.uploadBytes ≤ inp.chunkSize) with
  | true => exact of_decide_eq_true h
  | false => exact Nat.le_refl inp.chunkSize

theorem h07_clean_multipart_mem_safe (inp : DjUploadInput) :
    MultipartBase64MemSafe inp.chunkSize inp.maxMem (djUploadPeakClean inp) := by
  intro hcm
  have hpc : djUploadPeakClean inp ≤ inp.chunkSize := h07_clean_peak_le_chunk inp
  exact ⟨hpc, Nat.le_trans hpc hcm⟩

theorem h07_clean_multipart_bool_safe (inp : DjUploadInput)
    (hcm : inp.chunkSize ≤ inp.maxMem) :
    djUploadSafeBool inp (djUploadPeakClean inp) = true :=
  decide_eq_true ⟨hcm, h07_clean_peak_le_chunk inp⟩

theorem h07_clean_base64_carry_lt_four (rem chunkLen : Nat) :
    djBase64CarryNext rem chunkLen < 4 :=
  Nat.mod_lt (rem + chunkLen) (by decide : 0 < 4)

private def djUploadStrongInv (st : ObsState DjUploadStreamCore) : Prop :=
  st.violated = false ∧
  st.core.chunkSize ≤ st.core.maxMem ∧
  st.core.peakRam ≤ st.core.chunkSize

theorem h07_clean_upload_obs_sys_safe (chunkSize maxMem : Nat) :
    ∀ st, Reachable (djUploadSysClean chunkSize maxMem) st → noViolation st := by
  intro st hr
  have hinv : ∀ s, Reachable (djUploadSysClean chunkSize maxMem) s → djUploadStrongInv s := by
    refine inv_holds_all_reachable (djUploadSysClean chunkSize maxMem) djUploadStrongInv ⟨?_, ?_⟩
    · intro s hs
      have hcore := hs.1
      have hcm : s.core.chunkSize ≤ s.core.maxMem := by
        rw [hcore.1, hcore.2.1]
        exact hcore.2.2.1
      have hp0 : s.core.peakRam ≤ s.core.chunkSize := by
        rw [hcore.2.2.2.2.2]
        exact Nat.zero_le s.core.chunkSize
      have hfb : frameBoundOk s.core.chunkSize s.core.peakRam s.core.maxMem = true :=
        decide_eq_true ⟨hcm, hp0⟩
      have hvf : djUploadViol s.core = false := by
        unfold djUploadViol
        rw [hfb]
        rfl
      have hsv : s.violated = false := by
        rw [hs.2]
        exact hvf
      exact ⟨hsv, hcm, hp0⟩
    · intro s s' hpre hstep
      match hstep.1 with
      | ⟨inp, hics, himm, _, hscs, hsmm, _, _, hpeak⟩ =>
        have hcm' : s'.core.chunkSize ≤ s'.core.maxMem := by
          rw [hscs, hsmm]
          exact hpre.2.1
        have hp' : s'.core.peakRam ≤ s'.core.chunkSize := by
          rw [hpeak, hscs]
          cases hcmp : decide (s.core.peakRam ≤ djUploadPeakClean inp) with
          | true =>
            have hle := h07_clean_peak_le_chunk inp
            rw [hics] at hle
            exact hle
          | false => exact hpre.2.2
        have hfb' : frameBoundOk s'.core.chunkSize s'.core.peakRam s'.core.maxMem = true :=
          decide_eq_true ⟨hcm', hp'⟩
        have hvf' : djUploadViol s'.core = false := by
          unfold djUploadViol
          rw [hfb']
          rfl
        have hsv' : s'.violated = false := by
          rw [hstep.2, hpre.1, hvf']
          rfl
        exact ⟨hsv', hcm', hp'⟩
  exact (hinv st hr).1

theorem h07_clean_upload_processed_mono (chunkSize maxMem : Nat) :
    EpochMono (djUploadSysClean chunkSize maxMem) (fun st => st.core.totalProcessed) := by
  intro s s' hstep
  match hstep.1 with
  | ⟨inp, _, _, _, _, _, htot, _, _⟩ =>
    show s.core.totalProcessed ≤ s'.core.totalProcessed
    rw [htot]
    exact Nat.le_add_right s.core.totalProcessed inp.uploadBytes

theorem h07_clean_upload_processed_reachable_mono (chunkSize maxMem : Nat)
    {st0 st : ObsState DjUploadStreamCore}
    (hr : ReachableFrom (djUploadSysClean chunkSize maxMem) st0 st) :
    st0.core.totalProcessed ≤ st.core.totalProcessed :=
  epoch_mono_reachable (djUploadSysClean chunkSize maxMem)
    (fun s => s.core.totalProcessed) (h07_clean_upload_processed_mono chunkSize maxMem) hr

theorem h08_clean_modwsgi_const_work_safe (inp : DjAuthInput) :
    ModWsgiConstWorkSafe inp.hasherWork.toNat
      (djModWsgiCheckClean inp).workUnits (djModWsgiCheckClean inp).hasherInvoked :=
  ⟨rfl, rfl⟩

theorem h08_clean_modwsgi_bool_safe (inp : DjAuthInput) :
    djAuthConstWorkBool inp (djModWsgiCheckClean inp) = true := by
  unfold djAuthConstWorkBool djModWsgiCheckClean
  show (true && decide (inp.hasherWork.toNat = inp.hasherWork.toNat)) = true
  rw [decide_eq_true rfl]
  rfl

theorem h08_clean_modwsgi_work_indistinguishable (inp1 inp2 : DjAuthInput)
    (hwork : inp1.hasherWork = inp2.hasherWork) :
    (djModWsgiCheckClean inp1).workUnits = (djModWsgiCheckClean inp2).workUnits ∧
    (djModWsgiCheckClean inp1).hasherInvoked = (djModWsgiCheckClean inp2).hasherInvoked :=
  ⟨congrArg UInt32.toNat hwork, rfl⟩

theorem h08_clean_work_add_no_overflow (inp : DjAuthInput)
    (hno : djWorkNoOverflow inp = true) :
    (inp.hasherWork + inp.overheadWork).toNat =
    inp.hasherWork.toNat + inp.overheadWork.toNat :=
  addNoOverflowU32_sound inp.hasherWork inp.overheadWork hno

end DjangoCodeCert.Proofs.UploadAuthHardening
