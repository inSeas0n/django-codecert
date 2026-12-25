/-
  DjangoCodeCert.Spec.OrmSqlSafety — Pillar 1 Tier-2 Models (H1 CVE-2026-132092,
  H2 CVE-2026-1312 + CVE-2026-1287, M1 Range 2-RHS arity mutant).
  Consumes ConstellationCore.ByteSec and ConstellationCore.CertComb.
-/
import Vendor.ConstellationCoreSingle
import DjangoCodeCert.Spec.SecuritySpec

namespace DjangoCodeCert.Spec.OrmSqlSafety

open ConstellationCore.ByteSec
open ConstellationCore.CertComb

/-- Query compilation descriptor for ORM `Range` and `In` lookups (`django/db/models/lookups.py`). -/
structure DjLookupInput where
  isRange : Bool
  sqlCount : Nat
  paramCount : Nat
  rhsLen : Nat
  hasPctAlias : Bool
  deriving DecidableEq, Repr

/-- Compilation output capturing admission and `%` escaping state. -/
structure DjLookupResult where
  compiledOk : Bool
  pctEscaped : Bool
  deriving DecidableEq, Repr

/-- Patched Django 6.1.4 (`1eb6104c58`): enforces `zip(..., strict=True)`, exact 2-element
    `Range` unpacking (`start, end = rhs`), and `%` escaping on alias/key transforms. -/
def djCompileRangeInClean (q : DjLookupInput) : DjLookupResult :=
  let zipStrict := decide (q.sqlCount = q.paramCount)
  let rangeArity := !q.isRange || decide (q.rhsLen = 2)
  { compiledOk := zipStrict && rangeArity
    pctEscaped := q.hasPctAlias }

/-- Executable boolean safety predicate corresponding to `OrmRangeInSafe`. -/
def djRangeInSafeBool (q : DjLookupInput) (r : DjLookupResult) : Bool :=
  !r.compiledOk ||
    (decide (q.sqlCount = q.paramCount) &&
     (!q.isRange || decide (q.rhsLen = 2)) &&
     (!q.hasPctAlias || r.pctEscaped))

/-- Reverted pre-6.1.4 lookup (`H1`): drops `strict=True`, `Range` 2-RHS check, and `%` escape. -/
def djCompileRangeInBuggyH1 (_q : DjLookupInput) : DjLookupResult :=
  { compiledOk := true, pctEscaped := false }

/-- Structural mutant (`M1`): retains `zip(strict=True)` and `%` escaping, but strips the
    exact `start, end = rhs` 2-element unpacking in `Range.get_rhs_op`. -/
def djCompileRangeInBuggyM1 (q : DjLookupInput) : DjLookupResult :=
  { compiledOk := decide (q.sqlCount = q.paramCount)
    pctEscaped := q.hasPctAlias }

/-- ASCII/C1 control-character predicate matching Django's `\x00-\x1F\x7F-\x9F` regex. -/
def djIsAliasCtrlByte (b : Nat) : Bool :=
  decide (b < 32 ∨ (127 ≤ b ∧ b ≤ 159))

/-- SQL punctuation/whitespace bytes rejected by `FORBIDDEN_ALIAS_PATTERN`. -/
def djIsSqlMetaByte (b : Nat) : Bool :=
  decide (b = 39 ∨ b = 34 ∨ b = 96 ∨ b = 91 ∨ b = 93 ∨ b = 59 ∨ b = 35 ∨ b = 32)

/-- Per-byte admission rule for Django 6.1.4 `check_alias` + `add_filtered_relation`. -/
def djAliasByteClean (viaFilteredRel : Bool) (b : Nat) : Bool :=
  !(viaFilteredRel && isDot b) && !djIsAliasCtrlByte b && !djIsSqlMetaByte b

/-- Patched Django 6.1.4 (`005d60d97c` + `e891a84c7e`) column alias validator.
    Consumes `ConstellationCore.ByteSec.allBytes`, `noCtlHeader`, and `CertComb.checkAll`. -/
def djCheckAliasClean (viaFilteredRel : Bool) (bs : List Nat) : Bool :=
  allBytes bs && noCtlHeader bs && checkAll (djAliasByteClean viaFilteredRel) bs

/-- Executable boolean safety checker for `OrmAliasSafe`. -/
def djAliasSafeBool (viaFilteredRel : Bool) (bs : List Nat) (accepted : Bool) : Bool :=
  !accepted || checkAll (djAliasByteClean viaFilteredRel) bs

/-- Reverted pre-6.0.2 alias validator (`H2`): accepts `.` in `FilteredRelation` and
    control bytes `\x00-\x1F\x7F-\x9F` in `FORBIDDEN_ALIAS_PATTERN`. -/
def djCheckAliasBuggyH2 (_viaFilteredRel : Bool) (bs : List Nat) : Bool :=
  allBytes bs && checkAll (fun b => !djIsSqlMetaByte b) bs

end DjangoCodeCert.Spec.OrmSqlSafety
