/-
  DjangoCodeCert.Proofs.OrmSqlSafety — Pillar 1 Soundness Proofs (H1 CVE-2026-132092,
  H2 CVE-2026-1312 + CVE-2026-1287, M1 Range arity).
  Pure Init-only Lean 4.37.0, axioms strictly <= {propext}.
-/
import Vendor.ConstellationCoreSingle
import DjangoCodeCert.Spec.SecuritySpec
import DjangoCodeCert.Spec.OrmSqlSafety

namespace DjangoCodeCert.Proofs.OrmSqlSafety

open ConstellationCore.ByteSec
open ConstellationCore.CertComb
open DjangoCodeCert.Spec
open DjangoCodeCert.Spec.OrmSqlSafety

theorem h01_clean_range_in_safe (q : DjLookupInput) :
    OrmRangeInSafe q.isRange q.sqlCount q.paramCount q.rhsLen
      q.hasPctAlias (djCompileRangeInClean q).pctEscaped (djCompileRangeInClean q).compiledOk := by
  intro hcomp
  have hzip : decide (q.sqlCount = q.paramCount) = true := bool_and_left hcomp
  have hrange : (!q.isRange || decide (q.rhsLen = 2)) = true := bool_and_right hcomp
  refine ⟨of_decide_eq_true hzip, ?_, ?_⟩
  · intro hisr
    rw [hisr] at hrange
    exact of_decide_eq_true hrange
  · intro hpct
    show q.hasPctAlias = true
    exact hpct

theorem h01_clean_range_in_bool_safe (q : DjLookupInput) :
    djRangeInSafeBool q (djCompileRangeInClean q) = true := by
  unfold djRangeInSafeBool djCompileRangeInClean
  cases hz : decide (q.sqlCount = q.paramCount) with
  | false => rfl
  | true =>
    cases hr : q.isRange with
    | false =>
      cases hp : q.hasPctAlias <;> rfl
    | true =>
      cases h2 : decide (q.rhsLen = 2) with
      | false => rfl
      | true =>
        cases hp : q.hasPctAlias <;> rfl

theorem h01_clean_range_rejects_non2_rhs (q : DjLookupInput)
    (hisr : q.isRange = true) (hne : q.rhsLen ≠ 2) :
    (djCompileRangeInClean q).compiledOk = false := by
  apply bool_eq_false_of_not_true
  intro hcomp
  exact hne ((h01_clean_range_in_safe q hcomp).2.1 hisr)

theorem h01_clean_rejects_zip_mismatch (q : DjLookupInput)
    (hne : q.sqlCount ≠ q.paramCount) :
    (djCompileRangeInClean q).compiledOk = false := by
  apply bool_eq_false_of_not_true
  intro hcomp
  exact hne (h01_clean_range_in_safe q hcomp).1

private theorem djAliasByteClean_sound (via : Bool) (b : Nat)
    (h : djAliasByteClean via b = true) :
    (via = true → b ≠ 46) ∧
    ¬(b < 32 ∨ (127 ≤ b ∧ b ≤ 159)) ∧
    b ≠ 39 ∧ b ≠ 34 ∧ b ≠ 59 := by
  have h12 : (!(via && isDot b) && !djIsAliasCtrlByte b) = true := bool_and_left h
  have h3 : (!djIsSqlMetaByte b) = true := bool_and_right h
  have h1 : (!(via && isDot b)) = true := bool_and_left h12
  have h2 : (!djIsAliasCtrlByte b) = true := bool_and_right h12
  have hnotmeta : ¬(b = 39 ∨ b = 34 ∨ b = 96 ∨ b = 91 ∨ b = 93 ∨ b = 59 ∨ b = 35 ∨ b = 32) := by
    have hf : djIsSqlMetaByte b = false := by
      cases hm : djIsSqlMetaByte b with
      | false => rfl
      | true => rw [hm] at h3; exact Bool.noConfusion h3
    exact of_decide_eq_false hf
  have hnotctrl : ¬(b < 32 ∨ (127 ≤ b ∧ b ≤ 159)) := by
    have hf : djIsAliasCtrlByte b = false := by
      cases hc : djIsAliasCtrlByte b with
      | false => rfl
      | true => rw [hc] at h2; exact Bool.noConfusion h2
    exact of_decide_eq_false hf
  refine ⟨?_, hnotctrl, ?_, ?_, ?_⟩
  · intro hvia h46
    rw [hvia, h46] at h1
    exact Bool.noConfusion h1
  · intro h39
    exact hnotmeta (Or.inl h39)
  · intro h34
    exact hnotmeta (Or.inr (Or.inl h34))
  · intro h59
    exact hnotmeta (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inl h59))))))

theorem h02_clean_alias_safe (viaFilteredRel : Bool) (bs : List Nat) :
    OrmAliasSafe bs viaFilteredRel (djCheckAliasClean viaFilteredRel bs) := by
  intro hacc b hb
  have hall : checkAll (djAliasByteClean viaFilteredRel) bs = true := bool_and_right hacc
  exact djAliasByteClean_sound viaFilteredRel b (checkAll_sound _ bs hall b hb)

theorem h02_clean_alias_bool_safe (viaFilteredRel : Bool) (bs : List Nat) :
    djAliasSafeBool viaFilteredRel bs (djCheckAliasClean viaFilteredRel bs) = true := by
  unfold djAliasSafeBool
  cases h : djCheckAliasClean viaFilteredRel bs with
  | false => rfl
  | true => exact bool_and_right h

theorem h02_clean_rejects_dot_in_filtered_relation (bs : List Nat) (hdot : (46 : Nat) ∈ bs) :
    djCheckAliasClean true bs = false := by
  apply bool_eq_false_of_not_true
  intro hacc
  exact (h02_clean_alias_safe true bs hacc 46 hdot).1 rfl rfl

theorem h02_clean_rejects_ctrl_byte (via : Bool) (bs : List Nat) (b : Nat)
    (hb : b ∈ bs) (hctrl : b < 32 ∨ (127 ≤ b ∧ b ≤ 159)) :
    djCheckAliasClean via bs = false := by
  apply bool_eq_false_of_not_true
  intro hacc
  exact (h02_clean_alias_safe via bs hacc b hb).2.1 hctrl

theorem h02_clean_rejects_sql_meta_byte (via : Bool) (bs : List Nat) (b : Nat)
    (hb : b ∈ bs) (hmeta : b = 39 ∨ b = 34 ∨ b = 59) :
    djCheckAliasClean via bs = false := by
  apply bool_eq_false_of_not_true
  intro hacc
  have hs := h02_clean_alias_safe via bs hacc b hb
  cases hmeta with
  | inl h39 => exact hs.2.2.1 h39
  | inr hrest =>
    cases hrest with
    | inl h34 => exact hs.2.2.2.1 h34
    | inr h59 => exact hs.2.2.2.2 h59

end DjangoCodeCert.Proofs.OrmSqlSafety
