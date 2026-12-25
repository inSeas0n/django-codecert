import Vendor.ConstellationCoreSingle
import DjangoCodeCert.BugInjection.Mutants.M01.Witness

namespace DjangoCodeCert.BugInjection.Mutants.M01

open ConstellationCore.BugCert

theorem m01_clean_safe_on_wM01 : m01CleanSafe wM01 = true := by decide

theorem m01_buggy_unsafe_on_wM01 : m01BuggySafe wM01 = false := by decide

theorem m01_nonvacuous_clean_ne_buggy : m01CleanSafe ≠ m01BuggySafe :=
  clean_ne_buggy_of_bool_witness m01CleanSafe m01BuggySafe wM01
    m01_clean_safe_on_wM01 m01_buggy_unsafe_on_wM01

end DjangoCodeCert.BugInjection.Mutants.M01
