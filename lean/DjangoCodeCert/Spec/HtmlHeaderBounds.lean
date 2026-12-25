/-
  DjangoCodeCert.Spec.HtmlHeaderBounds — Pillar 3 Tier-2 Models (H5 CVE-2026-115868,
  H6 CVE-2026-84429).
  Consumes ConstellationCore.ByteSec and ConstellationCore.CertComb.
-/
import Vendor.ConstellationCoreSingle
import DjangoCodeCert.Spec.SecuritySpec

namespace DjangoCodeCert.Spec.HtmlHeaderBounds

open ConstellationCore.ByteSec
open ConstellationCore.CertComb

/-- HTML attribute/tag metacharacter predicate (`"`, `'`, `<`, `>`, `&`). -/
def djIsHtmlMetaByte (b : Nat) : Bool :=
  decide (b = 34 ∨ b = 39 ∨ b = 60 ∨ b = 62 ∨ b = 38)

/-- Returns `true` iff `bs` contains at least one HTML metacharacter. -/
def djHasHtmlMeta : List Nat → Bool
  | [] => false
  | b :: rest => djIsHtmlMetaByte b || djHasHtmlMeta rest

/-- Input descriptor for `Truncator.chars(limit, html=True)` (`django/utils/text.py`). -/
structure DjTruncateInput where
  textBytes : List Nat
  limit : Nat
  inAttrContext : Bool
  deriving DecidableEq, Repr

/-- Output descriptor recording whether text was HTML-escaped and/or truncated. -/
structure DjTruncateResult where
  escaped : Bool
  truncated : Bool
  deriving DecidableEq, Repr

/-- Patched Django 6.1.4 (`454f44fc8f`): `TruncateCharsHTMLParser.process` escapes data
    uniformly on `< limit`, `= limit`, and `> limit` branches. -/
def djTruncateHtmlClean (inp : DjTruncateInput) : DjTruncateResult :=
  { escaped := true
    truncated := decide (inp.limit < inp.textBytes.length) }

/-- Reverted pre-6.1.4 `TruncateCharsHTMLParser.process` (`H5`): appends unescaped `data`
    when `processed_chars == length` (exact-length boundary). -/
def djTruncateHtmlBuggyH5 (inp : DjTruncateInput) : DjTruncateResult :=
  { escaped := !decide (inp.textBytes.length = inp.limit)
    truncated := decide (inp.limit < inp.textBytes.length) }

/-- Executable boolean safety predicate for `HtmlTruncatorSafe`. -/
def djTruncateSafeBool (inp : DjTruncateInput) (r : DjTruncateResult) : Bool :=
  !(inp.inAttrContext && djHasHtmlMeta inp.textBytes) || r.escaped

/-- Django `django.utils.http.MAX_HEADER_LENGTH` constant (`10_000` bytes). -/
def DJ_MAX_HEADER_LENGTH : Nat := 10000

/-- Input descriptor for `parse_header_parameters()` (`django/utils/http.py`). -/
structure DjHeaderParamInput where
  nSep : Nat
  unclosedQuote : Bool
  lineLen : Nat
  deriving DecidableEq, Repr

/-- Linear step budget `2 * n_sep + 16` matching `DJ06`. -/
def djHeaderLinearBudget (nSep : Nat) : Nat :=
  2 * nSep + 16

/-- Length admission guard consuming `ConstellationCore.ByteSec.sliceInBounds`. -/
def djHeaderLengthOk (inp : DjHeaderParamInput) : Bool :=
  sliceInBounds 0 inp.lineLen DJ_MAX_HEADER_LENGTH

/-- Patched Django 6.1.4 (`7ff7fcc050`): stdlib `email.message.Message` scans separators
    in a single linear pass (`n_sep + 4` steps). -/
def djHeaderStepsClean (inp : DjHeaderParamInput) : Nat :=
  inp.nSep + 4

/-- Reverted pre-6.1.2 `_parseparam` (`H6`): rescans `s.count('"', 0, end)` on every `;`
    inside an unclosed quote (`n_sep * (n_sep + 1) / 2` quadratic steps). -/
def djHeaderStepsBuggyH6 (inp : DjHeaderParamInput) : Nat :=
  if inp.unclosedQuote then inp.nSep * (inp.nSep + 1) / 2 else inp.nSep + 4

/-- Executable boolean safety predicate for `HeaderParamLinearSafe`. -/
def djHeaderStepsSafeBool (inp : DjHeaderParamInput) (steps : Nat) : Bool :=
  decide (steps ≤ djHeaderLinearBudget inp.nSep)

end DjangoCodeCert.Spec.HtmlHeaderBounds
