import Vendor.ConstellationCoreSingle
import DjangoCodeCert.BugInjection.Historical.H05.NonVacuity

namespace DjangoCodeCert.BugInjection.Historical.H05

open ConstellationCore.BugCert

theorem h05_buggy_refutes_exact_boundary_escape : ¬ (∀ inp, h05BuggySafe inp = true) :=
  disproof_forall_bool h05BuggySafe wH05 h05_buggy_unsafe_on_wH05

end DjangoCodeCert.BugInjection.Historical.H05
