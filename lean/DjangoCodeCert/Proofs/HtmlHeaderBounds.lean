/-
  DjangoCodeCert.Proofs.HtmlHeaderBounds — Pillar 3 Soundness Proofs (H5 CVE-2026-115868,
  H6 CVE-2026-84429).
  Pure Init-only Lean 4.37.0, axioms strictly <= {propext}.
-/
import Vendor.ConstellationCoreSingle
import DjangoCodeCert.Spec.SecuritySpec
import DjangoCodeCert.Spec.HtmlHeaderBounds

namespace DjangoCodeCert.Proofs.HtmlHeaderBounds

open ConstellationCore.ByteSec
open DjangoCodeCert.Spec
open DjangoCodeCert.Spec.HtmlHeaderBounds

theorem h05_clean_truncator_safe (inp : DjTruncateInput) :
    HtmlTruncatorSafe (djHasHtmlMeta inp.textBytes)
      (djTruncateHtmlClean inp).escaped inp.inAttrContext :=
  fun _ _ => rfl

theorem h05_clean_truncator_bool_safe (inp : DjTruncateInput) :
    djTruncateSafeBool inp (djTruncateHtmlClean inp) = true := by
  unfold djTruncateSafeBool djTruncateHtmlClean
  cases (inp.inAttrContext && djHasHtmlMeta inp.textBytes) <;> rfl

theorem h05_clean_escapes_exact_boundary (inp : DjTruncateInput)
    (_heq : inp.textBytes.length = inp.limit) :
    (djTruncateHtmlClean inp).escaped = true :=
  rfl

theorem h06_clean_header_param_linear_safe (inp : DjHeaderParamInput) :
    HeaderParamLinearSafe inp.nSep (djHeaderStepsClean inp) := by
  show inp.nSep + 4 ≤ 2 * inp.nSep + 16
  have h2 : inp.nSep ≤ 2 * inp.nSep := by
    rw [Nat.succ_mul 1 inp.nSep, Nat.one_mul]
    exact Nat.le_add_left inp.nSep inp.nSep
  exact Nat.add_le_add h2 (by decide : 4 ≤ 16)

theorem h06_clean_header_param_bool_safe (inp : DjHeaderParamInput) :
    djHeaderStepsSafeBool inp (djHeaderStepsClean inp) = true :=
  decide_eq_true (h06_clean_header_param_linear_safe inp)

theorem h06_clean_header_length_bounded (inp : DjHeaderParamInput)
    (hok : djHeaderLengthOk inp = true) :
    inp.lineLen ≤ DJ_MAX_HEADER_LENGTH :=
  (sliceInBounds_sound 0 inp.lineLen DJ_MAX_HEADER_LENGTH hok).2.1

end DjangoCodeCert.Proofs.HtmlHeaderBounds
