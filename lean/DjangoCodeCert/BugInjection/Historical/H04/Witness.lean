import Vendor.ConstellationCoreSingle
import DjangoCodeCert.Spec.HttpCacheAuthz

namespace DjangoCodeCert.BugInjection.Historical.H04

open DjangoCodeCert.Spec.HttpCacheAuthz

/-- Canonical counterexample W4 (CVE-2026-87975): forged editable PK `999` outside `[10, 20]`. -/
def wH04 : DjFormsetInput :=
  { submittedPk := 999, qsMinPk := 10, qsMaxPk := 20,
    editablePk := true, pkSet := true, isAdding := true, pyOptimize := false }

def h04CleanSafe (inp : DjFormsetInput) : Bool :=
  djFormsetSafeBool inp (djFormsetSaveClean inp)

def h04BuggySafe (inp : DjFormsetInput) : Bool :=
  djFormsetSafeBool inp (djFormsetSaveBuggyH4 inp)

end DjangoCodeCert.BugInjection.Historical.H04
