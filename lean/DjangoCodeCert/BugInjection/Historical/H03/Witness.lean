import Vendor.ConstellationCoreSingle
import DjangoCodeCert.Spec.HttpCacheAuthz

namespace DjangoCodeCert.BugInjection.Historical.H03

open DjangoCodeCert.Spec.HttpCacheAuthz

/-- Canonical counterexample W3 (CVE-2026-125673): path `"/a/../b"` (`rawRouteId=404`, `collapsedRouteId=1`). -/
def wH03 : DjCacheReq :=
  { rawRouteId := 404, collapsedRouteId := 1, pathBytes := [47, 97, 47, 46, 46, 47, 98] }

def h03CleanSafe (req : DjCacheReq) : Bool :=
  djCacheKeySafeBool req (djBuildCacheKeyClean req)

def h03BuggySafe (req : DjCacheReq) : Bool :=
  djCacheKeySafeBool req (djBuildCacheKeyBuggyH3 req)

end DjangoCodeCert.BugInjection.Historical.H03
