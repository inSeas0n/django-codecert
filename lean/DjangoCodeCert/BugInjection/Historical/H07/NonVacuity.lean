import Vendor.ConstellationCoreSingle
import DjangoCodeCert.BugInjection.Historical.H07.Witness

namespace DjangoCodeCert.BugInjection.Historical.H07

open ConstellationCore.BugCert

theorem h07_clean_safe_on_wH07 : h07CleanSafe wH07 = true := by decide

theorem h07_buggy_unsafe_on_wH07 : h07BuggySafe wH07 = false := by decide

theorem h07_nonvacuous_clean_ne_buggy : h07CleanSafe ≠ h07BuggySafe :=
  clean_ne_buggy_of_bool_witness h07CleanSafe h07BuggySafe wH07
    h07_clean_safe_on_wH07 h07_buggy_unsafe_on_wH07

end DjangoCodeCert.BugInjection.Historical.H07
