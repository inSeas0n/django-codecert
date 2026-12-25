import Vendor.ConstellationCoreSingle
import DjangoCodeCert.Spec.OrmSqlSafety

namespace DjangoCodeCert.BugInjection.Mutants.M01

open DjangoCodeCert.Spec.OrmSqlSafety

/-- Structural mutant witness M1: `sqlCount = paramCount = 3` (passes `zip(strict=True)`),
    but `isRange = true` with `rhsLen = 3 != 2`. -/
def wM01 : DjLookupInput :=
  { isRange := true, sqlCount := 3, paramCount := 3, rhsLen := 3, hasPctAlias := false }

def m01CleanSafe (q : DjLookupInput) : Bool :=
  djRangeInSafeBool q (djCompileRangeInClean q)

def m01BuggySafe (q : DjLookupInput) : Bool :=
  djRangeInSafeBool q (djCompileRangeInBuggyM1 q)

end DjangoCodeCert.BugInjection.Mutants.M01
