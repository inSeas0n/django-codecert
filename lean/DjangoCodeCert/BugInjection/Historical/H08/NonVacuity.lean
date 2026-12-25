import Vendor.ConstellationCoreSingle
import DjangoCodeCert.BugInjection.Historical.H08.Witness

namespace DjangoCodeCert.BugInjection.Historical.H08

open ConstellationCore.BugCert

theorem h08_clean_safe_on_wH08 : h08CleanSafe wH08 = true := by decide

theorem h08_buggy_unsafe_on_wH08 : h08BuggySafe wH08 = false := by decide

theorem h08_nonvacuous_clean_ne_buggy : h08CleanSafe ≠ h08BuggySafe :=
  clean_ne_buggy_of_bool_witness h08CleanSafe h08BuggySafe wH08
    h08_clean_safe_on_wH08 h08_buggy_unsafe_on_wH08

end DjangoCodeCert.BugInjection.Historical.H08
