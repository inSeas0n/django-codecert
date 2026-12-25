import Vendor.ConstellationCoreSingle
import DjangoCodeCert.Spec.OrmSqlSafety

namespace DjangoCodeCert.BugInjection.Historical.H02

open DjangoCodeCert.Spec.OrmSqlSafety

/-- Canonical counterexample W2a (CVE-2026-1312): dotted FilteredRelation alias `"rel.a"`. -/
def wH02Dot : List Nat := [114, 101, 108, 46, 97]

/-- Canonical counterexample W2b (CVE-2026-1287): control-byte column alias `"bad\x01a"`. -/
def wH02Ctrl : List Nat := [98, 97, 100, 1, 97]

def h02CleanSafe (bs : List Nat) : Bool :=
  djAliasSafeBool true bs (djCheckAliasClean true bs)

def h02BuggySafe (bs : List Nat) : Bool :=
  djAliasSafeBool true bs (djCheckAliasBuggyH2 true bs)

end DjangoCodeCert.BugInjection.Historical.H02
