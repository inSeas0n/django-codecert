import Vendor.ConstellationCoreSingle
import DjangoCodeCert.BugInjection.Historical.H08.NonVacuity

namespace DjangoCodeCert.BugInjection.Historical.H08

open ConstellationCore.BugCert

theorem h08_buggy_refutes_const_work : ¬ (∀ inp, h08BuggySafe inp = true) :=
  disproof_forall_bool h08BuggySafe wH08 h08_buggy_unsafe_on_wH08

end DjangoCodeCert.BugInjection.Historical.H08
