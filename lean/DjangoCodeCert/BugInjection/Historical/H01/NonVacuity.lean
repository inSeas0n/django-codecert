import Vendor.ConstellationCoreSingle
import DjangoCodeCert.BugInjection.Historical.H01.Witness

namespace DjangoCodeCert.BugInjection.Historical.H01

open ConstellationCore.BugCert

theorem h01_clean_safe_on_wH01 : h01CleanSafe wH01 = true := by decide

theorem h01_buggy_unsafe_on_wH01 : h01BuggySafe wH01 = false := by decide

theorem h01_nonvacuous_clean_ne_buggy : h01CleanSafe ≠ h01BuggySafe :=
  clean_ne_buggy_of_bool_witness h01CleanSafe h01BuggySafe wH01
    h01_clean_safe_on_wH01 h01_buggy_unsafe_on_wH01

end DjangoCodeCert.BugInjection.Historical.H01
