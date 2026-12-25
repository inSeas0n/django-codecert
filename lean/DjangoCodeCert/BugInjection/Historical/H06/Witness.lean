import Vendor.ConstellationCoreSingle
import DjangoCodeCert.Spec.HtmlHeaderBounds

namespace DjangoCodeCert.BugInjection.Historical.H06

open DjangoCodeCert.Spec.HtmlHeaderBounds

/-- Canonical counterexample W6 (CVE-2026-84429): `nSep = 100` inside an unclosed quote
    (`5050` quadratic steps > linear budget `216`). -/
def wH06 : DjHeaderParamInput :=
  { nSep := 100, unclosedQuote := true, lineLen := 120 }

def h06CleanSafe (inp : DjHeaderParamInput) : Bool :=
  djHeaderStepsSafeBool inp (djHeaderStepsClean inp)

def h06BuggySafe (inp : DjHeaderParamInput) : Bool :=
  djHeaderStepsSafeBool inp (djHeaderStepsBuggyH6 inp)

end DjangoCodeCert.BugInjection.Historical.H06
