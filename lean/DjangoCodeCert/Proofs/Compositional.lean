/-
  DjangoCodeCert.Proofs.Compositional — Pillar 5 Compositional 4-Pillar Master Safety (DJ09),
  Anti-Goodhart Dual-TCB Dominance (DJ10), CertComb 4-Pillar Aggregation, and
  PairwiseWitness Disjoint Counterexample Separation across W1-W8.
  Consumes ConstellationCore.CertComb and ConstellationCore.PairwiseWitness.
  Pure Init-only Lean 4.37.0, axioms strictly <= {propext}.
-/
import Vendor.ConstellationCoreSingle
import DjangoCodeCert.Spec.SecuritySpec
import DjangoCodeCert.Proofs.OrmSqlSafety
import DjangoCodeCert.Proofs.HttpCacheAuthz
import DjangoCodeCert.Proofs.HtmlHeaderBounds
import DjangoCodeCert.Proofs.UploadAuthHardening

namespace DjangoCodeCert.Proofs.Compositional

open ConstellationCore.CertComb
open ConstellationCore.PairwiseWitness
open DjangoCodeCert.Spec
open DjangoCodeCert.Spec.OrmSqlSafety
open DjangoCodeCert.Spec.HttpCacheAuthz
open DjangoCodeCert.Spec.HtmlHeaderBounds
open DjangoCodeCert.Spec.UploadAuthHardening
open DjangoCodeCert.Proofs.OrmSqlSafety
open DjangoCodeCert.Proofs.HttpCacheAuthz
open DjangoCodeCert.Proofs.HtmlHeaderBounds
open DjangoCodeCert.Proofs.UploadAuthHardening

/-- DJ09 (Tier-1 `FourPillarSafe`): 4-pillar guard conjunction eliminates all 8 exploits. -/
theorem p5_four_pillar_safe
    (g1 g2 g3 g4 g5 g6 g7 g8 e1 e2 e3 e4 e5 e6 e7 e8 : Prop) :
    FourPillarSafe g1 g2 g3 g4 g5 g6 g7 g8 e1 e2 e3 e4 e5 e6 e7 e8 := by
  intro hlaws hguards hany
  cases hany with
  | inl he1 => exact hlaws.1 hguards.1 he1
  | inr r1 =>
    cases r1 with
    | inl he2 => exact hlaws.2.1 hguards.2.1 he2
    | inr r2 =>
      cases r2 with
      | inl he3 => exact hlaws.2.2.1 hguards.2.2.1 he3
      | inr r3 =>
        cases r3 with
        | inl he4 => exact hlaws.2.2.2.1 hguards.2.2.2.1 he4
        | inr r4 =>
          cases r4 with
          | inl he5 => exact hlaws.2.2.2.2.1 hguards.2.2.2.2.1 he5
          | inr r5 =>
            cases r5 with
            | inl he6 => exact hlaws.2.2.2.2.2.1 hguards.2.2.2.2.2.1 he6
            | inr r6 =>
              cases r6 with
              | inl he7 => exact hlaws.2.2.2.2.2.2.1 hguards.2.2.2.2.2.2.1 he7
              | inr he8 => exact hlaws.2.2.2.2.2.2.2 hguards.2.2.2.2.2.2.2 he8

/-- DJ10 (Tier-1 `DualTcbAntiGoodhart`): ex-vendor Tier-1 <= 5% dominates inclusive TCB. -/
theorem p5_dual_tcb_anti_goodhart (tier1 ownedTotal vendorLoc : Nat) :
    DualTcbAntiGoodhart tier1 ownedTotal vendorLoc := by
  intro hex
  rw [Nat.mul_add]
  exact Nat.le_trans hex (Nat.le_add_right (5 * ownedTotal) (5 * vendorLoc))

/-- Vendored `ConstellationCoreSingle.lean v1.6.0` line count (`5,525` LOC). -/
def DJ_VENDOR_V160_LOC : Nat := 5525

/-- Specialization of DJ10 to `ConstellationCoreSingle.lean v1.6.0` (`5,525` LOC). -/
theorem p5_dual_tcb_v160_dominance (tier1 ownedTotal : Nat) :
    tier1 * 100 ≤ 5 * ownedTotal →
    tier1 * 100 ≤ 5 * (ownedTotal + DJ_VENDOR_V160_LOC) :=
  p5_dual_tcb_anti_goodhart tier1 ownedTotal DJ_VENDOR_V160_LOC

/-- Anti-Goodhart necessity witness: inclusive pass (`60 / 6,525 = 0.92%`) masks an
    owned-denominator breach (`60 / 1,000 = 6.0% > 5.0%`). -/
theorem p5_dual_tcb_gaming_witness :
    60 * 100 ≤ 5 * (1000 + DJ_VENDOR_V160_LOC) ∧ ¬(60 * 100 ≤ 5 * 1000) :=
  ⟨by decide, by decide⟩

/-- Universal Master Crown Theorem conjoining all 4 security pillars (H1-H8 + M1-M2). -/
theorem p5_django_master_crown
    (q : DjLookupInput) (via : Bool) (aliasBs : List Nat)
    (req : DjCacheReq) (fInp : DjFormsetInput)
    (tInp : DjTruncateInput) (hInp : DjHeaderParamInput)
    (uInp : DjUploadInput) (aInp : DjAuthInput) :
    OrmRangeInSafe q.isRange q.sqlCount q.paramCount q.rhsLen
      q.hasPctAlias (djCompileRangeInClean q).pctEscaped (djCompileRangeInClean q).compiledOk ∧
    OrmAliasSafe aliasBs via (djCheckAliasClean via aliasBs) ∧
    HttpCacheUriSafe req.rawRouteId (djBuildCacheKeyClean req) ∧
    FormsetPkAuthzSafe fInp.submittedPk fInp.qsMinPk fInp.qsMaxPk
      fInp.pkSet fInp.isAdding (djFormsetSaveClean fInp) ∧
    HtmlTruncatorSafe (djHasHtmlMeta tInp.textBytes)
      (djTruncateHtmlClean tInp).escaped tInp.inAttrContext ∧
    HeaderParamLinearSafe hInp.nSep (djHeaderStepsClean hInp) ∧
    MultipartBase64MemSafe uInp.chunkSize uInp.maxMem (djUploadPeakClean uInp) ∧
    ModWsgiConstWorkSafe aInp.hasherWork.toNat
      (djModWsgiCheckClean aInp).workUnits (djModWsgiCheckClean aInp).hasherInvoked :=
  ⟨h01_clean_range_in_safe q,
   h02_clean_alias_safe via aliasBs,
   h03_clean_cache_uri_safe req,
   h04_clean_formset_pk_authz_safe fInp,
   h05_clean_truncator_safe tInp,
   h06_clean_header_param_linear_safe hInp,
   h07_clean_multipart_mem_safe uInp,
   h08_clean_modwsgi_const_work_safe aInp⟩

/-- Compositional 4-pillar certificate aggregator consuming `ConstellationCore.CertComb.checkAllZip`. -/
def djCheckPillarCerts (pillarIds : List Nat) (verdicts : List Bool) : Bool :=
  checkAllZip (fun id ok => decide (1 ≤ id ∧ id ≤ 4) && ok) pillarIds verdicts

theorem p5_certcomb_four_pillar_zip_sound (pillarIds : List Nat) (verdicts : List Bool)
    (h : djCheckPillarCerts pillarIds verdicts = true) :
    pillarIds.length = verdicts.length ∧
    ∀ (i : Nat) (hi : i < pillarIds.length) (hv : i < verdicts.length),
      1 ≤ pillarIds[i] ∧ pillarIds[i] ≤ 4 ∧ verdicts[i] = true := by
  have hz := checkAllZip_sound (fun id ok => decide (1 ≤ id ∧ id ≤ 4) && ok) pillarIds verdicts h
  refine ⟨hz.1, ?_⟩
  intro i hi hv
  have hbi := hz.2 i hi hv
  have hrange : 1 ≤ pillarIds[i] ∧ pillarIds[i] ≤ 4 := of_decide_eq_true (bool_and_left hbi)
  have hok : verdicts[i] = true := bool_and_right hbi
  exact ⟨hrange.1, hrange.2, hok⟩

/-- Canonical witness class descriptors for W1-W8 (pairwise disjoint CWE/slot IDs). -/
def djCanonicalWitnessIds : List Nat := [1, 2, 3, 4, 5, 6, 7, 8]

/-- Pairwise strict-separation certificate consuming `ConstellationCore.PairwiseWitness.checkWitnessCert`. -/
def djWitnessSeparationCert : Bool :=
  checkWitnessCert
    (fun frame id => decide (frame = id ∧ 1 ≤ id ∧ id ≤ 8))
    (fun a b => decide (a < b))
    djCanonicalWitnessIds
    djCanonicalWitnessIds

theorem p5_pairwise_witness_disjoint_w1_w8 :
    ∀ (i j : Nat)
      (hi : i < djCanonicalWitnessIds.length)
      (hj : j < djCanonicalWitnessIds.length),
      i < j → djCanonicalWitnessIds[i] ≠ djCanonicalWitnessIds[j] := by
  have hcert : djWitnessSeparationCert = true := by decide
  refine witness_pairwise_lift
    (fun frame id => decide (frame = id ∧ 1 ≤ id ∧ id ≤ 8))
    (fun a b => decide (a < b))
    (fun f1 f2 => f1 ≠ f2)
    djCanonicalWitnessIds djCanonicalWitnessIds hcert ?_
  intro f1 f2 s1 s2 hv1 hv2 hp
  have h1 : f1 = s1 := (of_decide_eq_true hv1).1
  have h2 : f2 = s2 := (of_decide_eq_true hv2).1
  have hlt : s1 < s2 := of_decide_eq_true hp
  rw [h1, h2]
  exact Nat.ne_of_lt hlt

end DjangoCodeCert.Proofs.Compositional
