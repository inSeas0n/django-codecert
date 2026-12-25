import Vendor.ConstellationCoreSingle
import DjangoCodeCert.Spec.HtmlHeaderBounds

namespace DjangoCodeCert.BugInjection.Historical.H05

open DjangoCodeCert.Spec.HtmlHeaderBounds

/-- Canonical counterexample W5 (CVE-2026-115868): 12-char `\"><img src=x` at exact `limit = 12`. -/
def wH05 : DjTruncateInput :=
  { textBytes := [34, 62, 60, 105, 109, 103, 32, 115, 114, 99, 61, 120]
    limit := 12
    inAttrContext := true }

def h05CleanSafe (inp : DjTruncateInput) : Bool :=
  djTruncateSafeBool inp (djTruncateHtmlClean inp)

def h05BuggySafe (inp : DjTruncateInput) : Bool :=
  djTruncateSafeBool inp (djTruncateHtmlBuggyH5 inp)

end DjangoCodeCert.BugInjection.Historical.H05
