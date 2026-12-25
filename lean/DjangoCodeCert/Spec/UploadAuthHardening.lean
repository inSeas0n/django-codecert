/-
  DjangoCodeCert.Spec.UploadAuthHardening — Pillar 4 Tier-2 Models (H7 CVE-2026-108147,
  H8 CVE-2025-13473).
  Consumes ConstellationCore.ByteSec, ConstellationCore.Protocol, ConstellationCore.BugCert,
  and ConstellationCore.CryptoPrim.
-/
import Vendor.ConstellationCoreSingle
import DjangoCodeCert.Spec.SecuritySpec

namespace DjangoCodeCert.Spec.UploadAuthHardening

open ConstellationCore.ByteSec
open ConstellationCore.Protocol
open ConstellationCore.BugCert
open ConstellationCore.CryptoPrim

/-- Upload descriptor for `MultiPartParser._parse()` base64 file uploads (`django/http/multipartparser.py`). -/
structure DjUploadInput where
  uploadBytes : Nat
  chunkSize : Nat
  maxMem : Nat
  cteIsBase64 : Bool
  deriving DecidableEq, Repr

/-- Patched Django 6.1.4 (`5d95d9236f`): decodes base64 chunks incrementally, carrying 0..3
    remainder bytes so peak RAM stays `<= min(uploadBytes, chunkSize)`. -/
def djUploadPeakClean (inp : DjUploadInput) : Nat :=
  if decide (inp.uploadBytes ≤ inp.chunkSize) then inp.uploadBytes else inp.chunkSize

/-- Base64 quartet carry remainder transition (`< 4` bytes carried between chunks). -/
def djBase64CarryNext (rem chunkLen : Nat) : Nat :=
  (rem + chunkLen) % 4

/-- Reverted pre-6.1.3 `MultiPartParser._parse()` (`H7`): read-ahead loop buffers the full
    base64 upload in `stripped_parts` when whitespace chunks keep `stripped_length % 4 != 0`. -/
def djUploadPeakBuggyH7 (inp : DjUploadInput) : Nat :=
  if inp.cteIsBase64 then inp.uploadBytes else djUploadPeakClean inp

/-- Executable boolean memory bound predicate delegating to `ConstellationCore.ByteSec.frameBoundOk`. -/
def djUploadSafeBool (inp : DjUploadInput) (peakRam : Nat) : Bool :=
  frameBoundOk inp.chunkSize peakRam inp.maxMem

/-- Operational streaming state for `MultiPartParser` (`Protocol.TransSys` + `BugCert.obsSys`). -/
structure DjUploadStreamCore where
  chunkSize : Nat
  maxMem : Nat
  totalProcessed : Nat
  carryRem : Nat
  peakRam : Nat
  deriving DecidableEq, Repr

/-- Symmetric violation observer shared verbatim by clean and H7 upload transition systems. -/
def djUploadViol (s : DjUploadStreamCore) : Bool :=
  !frameBoundOk s.chunkSize s.peakRam s.maxMem

/-- Initial streaming state with `chunkSize ≤ maxMem`, `peakRam = 0`, `carryRem = 0`. -/
def djUploadInit (chunkSize maxMem : Nat) (s : DjUploadStreamCore) : Prop :=
  s.chunkSize = chunkSize ∧
  s.maxMem = maxMem ∧
  chunkSize ≤ maxMem ∧
  s.totalProcessed = 0 ∧
  s.carryRem = 0 ∧
  s.peakRam = 0

/-- Operational streaming chunk step parameterized by the peak-RAM model `peakFn`. -/
def djUploadStepWith (peakFn : DjUploadInput → Nat) (s s' : DjUploadStreamCore) : Prop :=
  ∃ inp : DjUploadInput,
    inp.chunkSize = s.chunkSize ∧
    inp.maxMem = s.maxMem ∧
    s.chunkSize ≤ s.maxMem ∧
    s'.chunkSize = s.chunkSize ∧
    s'.maxMem = s.maxMem ∧
    s'.totalProcessed = s.totalProcessed + inp.uploadBytes ∧
    s'.carryRem = djBase64CarryNext s.carryRem inp.uploadBytes ∧
    s'.peakRam = if decide (s.peakRam ≤ peakFn inp) then peakFn inp else s.peakRam

/-- Observed `Protocol.TransSys` for patched streaming `MultiPartParser`. -/
def djUploadSysClean (chunkSize maxMem : Nat) : TransSys (ObsState DjUploadStreamCore) :=
  obsSys (djUploadInit chunkSize maxMem) (djUploadStepWith djUploadPeakClean) djUploadViol

/-- Observed `Protocol.TransSys` for reverted H7 buffering `MultiPartParser`. -/
def djUploadSysBuggyH7 (chunkSize maxMem : Nat) : TransSys (ObsState DjUploadStreamCore) :=
  obsSys (djUploadInit chunkSize maxMem) (djUploadStepWith djUploadPeakBuggyH7) djUploadViol

/-- Authentication attempt descriptor for `modwsgi.check_password()` (`django/contrib/auth/handlers/modwsgi.py`). -/
structure DjAuthInput where
  userExists : Bool
  userActive : Bool
  passwordValid : Bool
  hasherWork : UInt32
  overheadWork : UInt32
  deriving DecidableEq, Repr

/-- Authentication outcome & constant-work oracle observation. -/
structure DjAuthResult where
  authOutcome : Option Bool
  hasherInvoked : Bool
  workUnits : Nat
  deriving DecidableEq, Repr

/-- Checked `UInt32` work-unit accumulation guard consuming `ConstellationCore.CryptoPrim.addNoOverflowU32`. -/
def djWorkNoOverflow (inp : DjAuthInput) : Bool :=
  addNoOverflowU32 inp.hasherWork inp.overheadWork

/-- Patched Django 6.1.4 (`3eb814e02a` + `check_password_with_timing_attack_mitigation`):
    invokes `UserModel().set_password(password)` on unknown/inactive users for constant work. -/
def djModWsgiCheckClean (inp : DjAuthInput) : DjAuthResult :=
  let outcome := if inp.userExists && inp.userActive then some inp.passwordValid else none
  { authOutcome := outcome
    hasherInvoked := true
    workUnits := inp.hasherWork.toNat }

/-- Reverted pre-6.0.2 `modwsgi.check_password()` (`H8`): returns `None` immediately on
    unknown/inactive users without invoking the password hasher (`workUnits = 1`). -/
def djModWsgiCheckBuggyH8 (inp : DjAuthInput) : DjAuthResult :=
  if inp.userExists && inp.userActive then
    { authOutcome := some inp.passwordValid
      hasherInvoked := true
      workUnits := inp.hasherWork.toNat }
  else
    { authOutcome := none
      hasherInvoked := false
      workUnits := 1 }

/-- Executable boolean safety predicate for `ModWsgiConstWorkSafe`. -/
def djAuthConstWorkBool (inp : DjAuthInput) (r : DjAuthResult) : Bool :=
  r.hasherInvoked && decide (r.workUnits = inp.hasherWork.toNat)

end DjangoCodeCert.Spec.UploadAuthHardening
