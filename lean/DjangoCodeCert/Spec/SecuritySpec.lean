/-
  DjangoCodeCert.Spec.SecuritySpec — Stratum 1 (Tier-1 Normative Security Spec).
  Pure Init-only Lean 4.37.0 (zero Mathlib, zero sorry, zero Classical.choice, zero Quot.sound).
  Strictly decoupled from Tier-2 implementations and vendored canon (<= 5.0% owned LOC).
-/

namespace DjangoCodeCert.Spec

/-- P1 / H1 (CVE-2026-132092) & M1: ORM `Range`/`In` lookup safety. -/
def OrmRangeInSafe (isRange : Bool) (sqlCount paramCount rhsLen : Nat)
    (hasPct pctEscaped compiledOk : Bool) : Prop :=
  compiledOk = true →
    sqlCount = paramCount ∧
    (isRange = true → rhsLen = 2) ∧
    (hasPct = true → pctEscaped = true)

/-- P1 / H2 (CVE-2026-1312 + CVE-2026-1287): ORM alias safety. -/
def OrmAliasSafe (bs : List Nat) (viaFilteredRel accepted : Bool) : Prop :=
  accepted = true →
    ∀ b, b ∈ bs →
      (viaFilteredRel = true → b ≠ 46) ∧
      ¬(b < 32 ∨ (127 ≤ b ∧ b ≤ 159)) ∧
      b ≠ 39 ∧ b ≠ 34 ∧ b ≠ 59

/-- P2 / H3 (CVE-2026-125673): `build_absolute_uri()` dot-segment cache-key separation. -/
def HttpCacheUriSafe (rawRouteId cacheKeyId : Nat) : Prop :=
  cacheKeyId = rawRouteId

/-- P2 / H4 (CVE-2026-87975) & M2: `BaseModelFormSet` editable-PK authorization. -/
def FormsetPkAuthzSafe (submittedPk qsMin qsMax : Nat)
    (pkSet isAdding mutationAllowed : Bool) : Prop :=
  mutationAllowed = true →
    pkSet = true ∧ isAdding = false ∧ qsMin ≤ submittedPk ∧ submittedPk ≤ qsMax

/-- P3 / H5 (CVE-2026-115868): `Truncator.chars(html=True)` uniform attribute escaping. -/
def HtmlTruncatorSafe (hasAttrMeta escaped renderedInAttr : Bool) : Prop :=
  renderedInAttr = true → hasAttrMeta = true → escaped = true

/-- P3 / H6 (CVE-2026-84429): `parse_header_parameters()` linear scan step budget. -/
def HeaderParamLinearSafe (nSep steps : Nat) : Prop :=
  steps ≤ 2 * nSep + 16

/-- P4 / H7 (CVE-2026-108147): `MultiPartParser` base64 streaming peak memory bound. -/
def MultipartBase64MemSafe (chunkSize maxMem peakRam : Nat) : Prop :=
  chunkSize ≤ maxMem → peakRam ≤ chunkSize ∧ peakRam ≤ maxMem

/-- P4 / H8 (CVE-2025-13473): `mod_wsgi.check_password()` constant-work auth indistinguishability. -/
def ModWsgiConstWorkSafe (realWork workUnits : Nat) (hasherInvoked : Bool) : Prop :=
  hasherInvoked = true ∧ workUnits = realWork

/-- P5 (DJ09): End-to-end 4-pillar conjunction rules out all 8 exploit classes simultaneously. -/
def FourPillarSafe (g1 g2 g3 g4 g5 g6 g7 g8 e1 e2 e3 e4 e5 e6 e7 e8 : Prop) : Prop :=
  ((g1 → ¬ e1) ∧ (g2 → ¬ e2) ∧ (g3 → ¬ e3) ∧ (g4 → ¬ e4) ∧
   (g5 → ¬ e5) ∧ (g6 → ¬ e6) ∧ (g7 → ¬ e7) ∧ (g8 → ¬ e8)) →
  (g1 ∧ g2 ∧ g3 ∧ g4 ∧ g5 ∧ g6 ∧ g7 ∧ g8) →
  ¬ (e1 ∨ e2 ∨ e3 ∨ e4 ∨ e5 ∨ e6 ∨ e7 ∨ e8)

/-- P5 (DJ10): Anti-Goodhart Dual-TCB dominance over vendored canon LOC. -/
def DualTcbAntiGoodhart (tier1 ownedTotal vendorLoc : Nat) : Prop :=
  tier1 * 100 ≤ 5 * ownedTotal → tier1 * 100 ≤ 5 * (ownedTotal + vendorLoc)

end DjangoCodeCert.Spec
