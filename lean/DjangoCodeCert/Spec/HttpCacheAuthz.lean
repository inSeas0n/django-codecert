/-
  DjangoCodeCert.Spec.HttpCacheAuthz — Pillar 2 Tier-2 Models (H3 CVE-2026-125673,
  H4 CVE-2026-87975, M2 python -O assert-stripping mutant).
  Consumes ConstellationCore.ByteSec, ConstellationCore.Protocol, and ConstellationCore.BugCert.
-/
import Vendor.ConstellationCoreSingle
import DjangoCodeCert.Spec.SecuritySpec

namespace DjangoCodeCert.Spec.HttpCacheAuthz

open ConstellationCore.ByteSec
open ConstellationCore.Protocol
open ConstellationCore.BugCert

/-- Request descriptor for `HttpRequest.build_absolute_uri()` cache-key generation (`django/http/request.py`). -/
structure DjCacheReq where
  rawRouteId : Nat
  collapsedRouteId : Nat
  pathBytes : List Nat
  deriving DecidableEq, Repr

/-- Dot-segment detector delegating to `ConstellationCore.ByteSec.hasDotDotSeg`. -/
def djPathHasDotSeg (bs : List Nat) : Bool :=
  hasDotDotSeg bs

/-- Patched Django 6.1.4 (`2fa6e4160c`): `build_absolute_uri(None)` preserves raw path segments
    without `urljoin` dot-segment collapse, preserving raw-route cache-key injectivity. -/
def djBuildCacheKeyClean (req : DjCacheReq) : Nat :=
  req.rawRouteId

/-- Reverted pre-6.1.4 `build_absolute_uri(None)` (`H3`): routes through `urljoin` and
    collapses dot-segment paths onto `collapsedRouteId`. -/
def djBuildCacheKeyBuggyH3 (req : DjCacheReq) : Nat :=
  if djPathHasDotSeg req.pathBytes then req.collapsedRouteId else req.rawRouteId

/-- Executable boolean safety predicate for `HttpCacheUriSafe`. -/
def djCacheKeySafeBool (req : DjCacheReq) (cacheKeyId : Nat) : Bool :=
  decide (cacheKeyId = req.rawRouteId)

/-- Submission descriptor for `BaseModelFormSet.save_existing_objects()` (`django/forms/models.py`). -/
structure DjFormsetInput where
  submittedPk : Nat
  qsMinPk : Nat
  qsMaxPk : Nat
  editablePk : Bool
  pkSet : Bool
  isAdding : Bool
  pyOptimize : Bool
  deriving DecidableEq, Repr

/-- Membership predicate for the authorized initial queryset PK interval `[qsMin, qsMax]`. -/
def djPkInQs (pk qsMin qsMax : Nat) : Bool :=
  decide (qsMin ≤ pk ∧ pk ≤ qsMax)

/-- Patched Django 6.1.4 (`83cbd21be5`): refuses `save_existing_objects` mutation unless PK is set,
    `_state.adding` is false, and the PK belongs to the initial queryset (invariant under `-O`). -/
def djFormsetSaveClean (inp : DjFormsetInput) : Bool :=
  inp.pkSet && !inp.isAdding && djPkInQs inp.submittedPk inp.qsMinPk inp.qsMaxPk

/-- Reverted pre-6.1.2 `BaseModelFormSet.save_existing_objects` (`H4`): omits `obj._state.adding`
    guard, allowing forged editable PKs outside the initial queryset to mutate/delete rows. -/
def djFormsetSaveBuggyH4 (inp : DjFormsetInput) : Bool :=
  if inp.editablePk then inp.pkSet
  else inp.pkSet && !inp.isAdding && djPkInQs inp.submittedPk inp.qsMinPk inp.qsMaxPk

/-- Structural mutant (`M2`): guards `_state.adding` via `assert`, which Python `-O`
    (`pyOptimize = true`, `__debug__ == False`) strips into a silent no-op. -/
def djFormsetSaveBuggyM2 (inp : DjFormsetInput) : Bool :=
  if inp.pyOptimize && inp.editablePk then inp.pkSet
  else inp.pkSet && !inp.isAdding && djPkInQs inp.submittedPk inp.qsMinPk inp.qsMaxPk

/-- Executable boolean safety predicate for `FormsetPkAuthzSafe`. -/
def djFormsetSafeBool (inp : DjFormsetInput) (allowed : Bool) : Bool :=
  !allowed || (inp.pkSet && !inp.isAdding && djPkInQs inp.submittedPk inp.qsMinPk inp.qsMaxPk)

/-- Operational core state for `BaseModelFormSet` transition-system safety (`BugCert.obsSys`). -/
structure DjFormsetCore where
  qsMinPk : Nat
  qsMaxPk : Nat
  lastPk : Nat
  wasPkSet : Bool
  wasAdding : Bool
  didMutate : Bool
  deriving DecidableEq, Repr

/-- Symmetric violation observer shared verbatim by clean, H4, and M2 transition systems. -/
def djFormsetViol (s : DjFormsetCore) : Bool :=
  s.didMutate && (!s.wasPkSet || s.wasAdding || !djPkInQs s.lastPk s.qsMinPk s.qsMaxPk)

/-- Initial formset state before any POST submission. -/
def djFormsetInit (qsMin qsMax : Nat) (s : DjFormsetCore) : Prop :=
  s.qsMinPk = qsMin ∧ s.qsMaxPk = qsMax ∧ s.didMutate = false

/-- Operational formset save step parameterized by the decision function `decideSave`. -/
def djFormsetStepWith (decideSave : DjFormsetInput → Bool) (s s' : DjFormsetCore) : Prop :=
  ∃ inp : DjFormsetInput,
    inp.qsMinPk = s.qsMinPk ∧
    inp.qsMaxPk = s.qsMaxPk ∧
    s'.qsMinPk = s.qsMinPk ∧
    s'.qsMaxPk = s.qsMaxPk ∧
    s'.lastPk = inp.submittedPk ∧
    s'.wasPkSet = inp.pkSet ∧
    s'.wasAdding = inp.isAdding ∧
    s'.didMutate = decideSave inp

/-- Observed `Protocol.TransSys` for clean Django 6.1.4 formset saves. -/
def djFormsetSysClean (qsMin qsMax : Nat) : TransSys (ObsState DjFormsetCore) :=
  obsSys (djFormsetInit qsMin qsMax) (djFormsetStepWith djFormsetSaveClean) djFormsetViol

/-- Observed `Protocol.TransSys` for reverted H4 formset saves. -/
def djFormsetSysBuggyH4 (qsMin qsMax : Nat) : TransSys (ObsState DjFormsetCore) :=
  obsSys (djFormsetInit qsMin qsMax) (djFormsetStepWith djFormsetSaveBuggyH4) djFormsetViol

/-- Observed `Protocol.TransSys` for mutant M2 (`python -O`) formset saves. -/
def djFormsetSysBuggyM2 (qsMin qsMax : Nat) : TransSys (ObsState DjFormsetCore) :=
  obsSys (djFormsetInit qsMin qsMax) (djFormsetStepWith djFormsetSaveBuggyM2) djFormsetViol

end DjangoCodeCert.Spec.HttpCacheAuthz
