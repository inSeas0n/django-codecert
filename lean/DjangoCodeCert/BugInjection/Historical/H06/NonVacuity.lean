import Vendor.ConstellationCoreSingle
import DjangoCodeCert.BugInjection.Historical.H06.Witness

namespace DjangoCodeCert.BugInjection.Historical.H06

open ConstellationCore.BugCert

theorem h06_clean_safe_on_wH06 : h06CleanSafe wH06 = true := by decide

theorem h06_buggy_unsafe_on_wH06 : h06BuggySafe wH06 = false := by decide

theorem h06_nonvacuous_clean_ne_buggy : h06CleanSafe ≠ h06BuggySafe :=
  clean_ne_buggy_of_bool_witness h06CleanSafe h06BuggySafe wH06
    h06_clean_safe_on_wH06 h06_buggy_unsafe_on_wH06

end DjangoCodeCert.BugInjection.Historical.H06
