import Vendor.ConstellationCoreSingle
import DjangoCodeCert.BugInjection.Historical.H06.NonVacuity

namespace DjangoCodeCert.BugInjection.Historical.H06

open ConstellationCore.BugCert

theorem h06_buggy_refutes_linear_scan : ¬ (∀ inp, h06BuggySafe inp = true) :=
  disproof_forall_bool h06BuggySafe wH06 h06_buggy_unsafe_on_wH06

end DjangoCodeCert.BugInjection.Historical.H06
