import Vendor.ConstellationCoreSingle
import DjangoCodeCert.BugInjection.Historical.H05.Witness

namespace DjangoCodeCert.BugInjection.Historical.H05

open ConstellationCore.BugCert

theorem h05_clean_safe_on_wH05 : h05CleanSafe wH05 = true := by decide

theorem h05_buggy_unsafe_on_wH05 : h05BuggySafe wH05 = false := by decide

theorem h05_nonvacuous_clean_ne_buggy : h05CleanSafe ≠ h05BuggySafe :=
  clean_ne_buggy_of_bool_witness h05CleanSafe h05BuggySafe wH05
    h05_clean_safe_on_wH05 h05_buggy_unsafe_on_wH05

end DjangoCodeCert.BugInjection.Historical.H05
