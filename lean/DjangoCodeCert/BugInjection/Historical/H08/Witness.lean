import Vendor.ConstellationCoreSingle
import DjangoCodeCert.Spec.UploadAuthHardening

namespace DjangoCodeCert.BugInjection.Historical.H08

open DjangoCodeCert.Spec.UploadAuthHardening

/-- Canonical counterexample W8 (CVE-2025-13473): nonexistent user skipping hasher (`1 != 10000`). -/
def wH08 : DjAuthInput :=
  { userExists := false, userActive := false, passwordValid := false,
    hasherWork := 10000, overheadWork := 50 }

def h08CleanSafe (inp : DjAuthInput) : Bool :=
  djAuthConstWorkBool inp (djModWsgiCheckClean inp)

def h08BuggySafe (inp : DjAuthInput) : Bool :=
  djAuthConstWorkBool inp (djModWsgiCheckBuggyH8 inp)

end DjangoCodeCert.BugInjection.Historical.H08
