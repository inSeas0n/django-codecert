import Vendor.ConstellationCoreSingle
import DjangoCodeCert.BugInjection.Historical.H02.Witness

namespace DjangoCodeCert.BugInjection.Historical.H02

open ConstellationCore.BugCert

theorem h02_clean_safe_on_dot : h02CleanSafe wH02Dot = true := by decide

theorem h02_buggy_unsafe_on_dot : h02BuggySafe wH02Dot = false := by decide

theorem h02_clean_safe_on_ctrl : h02CleanSafe wH02Ctrl = true := by decide

theorem h02_buggy_unsafe_on_ctrl : h02BuggySafe wH02Ctrl = false := by decide

theorem h02_nonvacuous_clean_ne_buggy : h02CleanSafe ≠ h02BuggySafe :=
  clean_ne_buggy_of_bool_witness h02CleanSafe h02BuggySafe wH02Dot
    h02_clean_safe_on_dot h02_buggy_unsafe_on_dot

end DjangoCodeCert.BugInjection.Historical.H02
