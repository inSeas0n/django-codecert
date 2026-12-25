import Vendor.ConstellationCoreSingle
import DjangoCodeCert.Spec.OrmSqlSafety

namespace DjangoCodeCert.BugInjection.Historical.H01

open DjangoCodeCert.Spec.OrmSqlSafety

/-- Canonical counterexample W1 (CVE-2026-132092): `Range` lookup with mismatched zip
    arity (`2 != 3`), 3-element RHS, and unescaped `%` alias. -/
def wH01 : DjLookupInput :=
  { isRange := true, sqlCount := 2, paramCount := 3, rhsLen := 3, hasPctAlias := true }

def h01CleanSafe (q : DjLookupInput) : Bool :=
  djRangeInSafeBool q (djCompileRangeInClean q)

def h01BuggySafe (q : DjLookupInput) : Bool :=
  djRangeInSafeBool q (djCompileRangeInBuggyH1 q)

end DjangoCodeCert.BugInjection.Historical.H01
