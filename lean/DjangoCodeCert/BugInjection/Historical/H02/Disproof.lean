import Vendor.ConstellationCoreSingle
import DjangoCodeCert.BugInjection.Historical.H02.NonVacuity

namespace DjangoCodeCert.BugInjection.Historical.H02

open ConstellationCore.BugCert

theorem h02_buggy_refutes_alias_safety : ¬ (∀ bs, h02BuggySafe bs = true) :=
  disproof_forall_bool h02BuggySafe wH02Dot h02_buggy_unsafe_on_dot

theorem h02_buggy_refutes_ctrl_alias_safety : ¬ (h02BuggySafe wH02Ctrl = true) :=
  buggy_not_safe_of_bool h02BuggySafe wH02Ctrl h02_buggy_unsafe_on_ctrl

end DjangoCodeCert.BugInjection.Historical.H02
