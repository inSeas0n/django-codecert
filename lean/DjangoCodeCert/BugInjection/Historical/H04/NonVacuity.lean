import Vendor.ConstellationCoreSingle
import DjangoCodeCert.BugInjection.Historical.H04.Witness

namespace DjangoCodeCert.BugInjection.Historical.H04

open ConstellationCore.BugCert

theorem h04_clean_safe_on_wH04 : h04CleanSafe wH04 = true := by decide

theorem h04_buggy_unsafe_on_wH04 : h04BuggySafe wH04 = false := by decide

theorem h04_nonvacuous_clean_ne_buggy : h04CleanSafe ≠ h04BuggySafe :=
  clean_ne_buggy_of_bool_witness h04CleanSafe h04BuggySafe wH04
    h04_clean_safe_on_wH04 h04_buggy_unsafe_on_wH04

end DjangoCodeCert.BugInjection.Historical.H04
