import Vendor.ConstellationCoreSingle
import DjangoCodeCert.BugInjection.Historical.H03.Witness

namespace DjangoCodeCert.BugInjection.Historical.H03

open ConstellationCore.BugCert

theorem h03_clean_safe_on_wH03 : h03CleanSafe wH03 = true := by decide

theorem h03_buggy_unsafe_on_wH03 : h03BuggySafe wH03 = false := by decide

theorem h03_nonvacuous_clean_ne_buggy : h03CleanSafe ≠ h03BuggySafe :=
  clean_ne_buggy_of_bool_witness h03CleanSafe h03BuggySafe wH03
    h03_clean_safe_on_wH03 h03_buggy_unsafe_on_wH03

end DjangoCodeCert.BugInjection.Historical.H03
