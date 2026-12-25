import Vendor.ConstellationCoreSingle
import DjangoCodeCert.BugInjection.Mutants.M01.NonVacuity

namespace DjangoCodeCert.BugInjection.Mutants.M01

open ConstellationCore.BugCert

theorem m01_buggy_refutes_range_arity : ¬ (∀ q, m01BuggySafe q = true) :=
  disproof_forall_bool m01BuggySafe wM01 m01_buggy_unsafe_on_wM01

end DjangoCodeCert.BugInjection.Mutants.M01
