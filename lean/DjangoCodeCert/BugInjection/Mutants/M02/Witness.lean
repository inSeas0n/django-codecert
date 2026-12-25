import Vendor.ConstellationCoreSingle
import DjangoCodeCert.Spec.HttpCacheAuthz

namespace DjangoCodeCert.BugInjection.Mutants.M02

open DjangoCodeCert.Spec.HttpCacheAuthz

/-- Structural mutant witness M2: forged editable PK `999` under `python -O` (`pyOptimize = true`). -/
def wM02 : DjFormsetInput :=
  { submittedPk := 999, qsMinPk := 10, qsMaxPk := 20,
    editablePk := true, pkSet := true, isAdding := true, pyOptimize := true }

def m02CleanSafe (inp : DjFormsetInput) : Bool :=
  djFormsetSafeBool inp (djFormsetSaveClean inp)

def m02BuggySafe (inp : DjFormsetInput) : Bool :=
  djFormsetSafeBool inp (djFormsetSaveBuggyM2 inp)

end DjangoCodeCert.BugInjection.Mutants.M02
