import Vendor.ConstellationCoreSingle
import DjangoCodeCert.Spec.UploadAuthHardening

namespace DjangoCodeCert.BugInjection.Historical.H07

open DjangoCodeCert.Spec.UploadAuthHardening

/-- Canonical counterexample W7 (CVE-2026-108147): 10 MiB base64 upload exceeding 2.5 MiB cap. -/
def wH07 : DjUploadInput :=
  { uploadBytes := 10485760, chunkSize := 65536, maxMem := 2621440, cteIsBase64 := true }

def h07CleanSafe (inp : DjUploadInput) : Bool :=
  djUploadSafeBool inp (djUploadPeakClean inp)

def h07BuggySafe (inp : DjUploadInput) : Bool :=
  djUploadSafeBool inp (djUploadPeakBuggyH7 inp)

end DjangoCodeCert.BugInjection.Historical.H07
