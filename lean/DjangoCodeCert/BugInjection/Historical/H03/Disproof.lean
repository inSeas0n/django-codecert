import Vendor.ConstellationCoreSingle
import DjangoCodeCert.BugInjection.Historical.H03.NonVacuity

namespace DjangoCodeCert.BugInjection.Historical.H03

open ConstellationCore.BugCert

theorem h03_buggy_refutes_cache_separation : ¬ (∀ req, h03BuggySafe req = true) :=
  disproof_forall_bool h03BuggySafe wH03 h03_buggy_unsafe_on_wH03

end DjangoCodeCert.BugInjection.Historical.H03
