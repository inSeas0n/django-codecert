import Vendor.ConstellationCoreSingle
import DjangoCodeCert.BugInjection.Mutants.M02.Witness

namespace DjangoCodeCert.BugInjection.Mutants.M02

open ConstellationCore.BugCert

theorem m02_clean_safe_on_wM02 : m02CleanSafe wM02 = true := by decide

theorem m02_buggy_unsafe_on_wM02 : m02BuggySafe wM02 = false := by decide

theorem m02_nonvacuous_clean_ne_buggy : m02CleanSafe ≠ m02BuggySafe :=
  clean_ne_buggy_of_bool_witness m02CleanSafe m02BuggySafe wM02
    m02_clean_safe_on_wM02 m02_buggy_unsafe_on_wM02

end DjangoCodeCert.BugInjection.Mutants.M02
