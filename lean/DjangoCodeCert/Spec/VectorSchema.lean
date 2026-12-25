/-
  DjangoCodeCert.Spec.VectorSchema — 160 Balanced Lean-Emitted Golden Parity Vectors
  (20 per CVE across H01-H08: 10 accept + 10 reject each = 80 accept + 80 reject = 160).
  Consumes ConstellationCore.WireJson (`jBool`, `jNat`, `jStr`, `jNatList`, `jField`, `jObj`, `jArr`)
  and ConstellationCore.BugCert (`ParityRow`, `allParityMatch`, `countParityMatches_eq_length_of_allMatch`).
-/
import Vendor.ConstellationCoreSingle
import DjangoCodeCert.Spec.OrmSqlSafety
import DjangoCodeCert.Spec.HttpCacheAuthz
import DjangoCodeCert.Spec.HtmlHeaderBounds
import DjangoCodeCert.Spec.UploadAuthHardening

namespace DjangoCodeCert.Spec.VectorSchema

open ConstellationCore.WireJson
open ConstellationCore.BugCert
open DjangoCodeCert.Spec.OrmSqlSafety
open DjangoCodeCert.Spec.HttpCacheAuthz
open DjangoCodeCert.Spec.HtmlHeaderBounds
open DjangoCodeCert.Spec.UploadAuthHardening

/-- Tagged golden parity vector across all 8 pure-Python Django CVEs (H01-H08). -/
inductive DjVectorPayload where
  | h01 (q : DjLookupInput)
  | h02 (viaFilteredRel : Bool) (aliasBytes : List Nat)
  | h03 (req : DjCacheReq)
  | h04 (inp : DjFormsetInput)
  | h05 (inp : DjTruncateInput)
  | h06 (inp : DjHeaderParamInput)
  | h07 (inp : DjUploadInput) (b64Len : Nat)
  | h08 (inp : DjAuthInput)
  deriving DecidableEq, Repr

/-- Indexed golden parity vector row with case ID and payload. -/
structure DjGoldenVector where
  vecIdx : Nat
  caseCode : Nat
  payload : DjVectorPayload
  deriving DecidableEq, Repr

/-- Canonical Lean executable reference verdict (`expected_ok`) for each vector. -/
def djEvalVector (v : DjGoldenVector) : Bool :=
  match v.payload with
  | .h01 q => (djCompileRangeInClean q).compiledOk
  | .h02 via bs => djCheckAliasClean via bs
  | .h03 req => decide (djBuildCacheKeyClean req = req.collapsedRouteId)
  | .h04 inp => djFormsetSaveClean inp
  | .h05 inp =>
      let r := djTruncateHtmlClean inp
      r.escaped && !r.truncated
  | .h06 inp => djHeaderLengthOk inp && djHeaderStepsSafeBool inp (djHeaderStepsClean inp)
  | .h07 inp b64Len =>
      djUploadSafeBool inp (djUploadPeakClean inp) && decide (djBase64CarryNext 0 b64Len = 0)
  | .h08 inp =>
      let r := djModWsgiCheckClean inp
      (match r.authOutcome with
       | some true => true
       | some false => false
       | none => false) && djAuthConstWorkBool inp r

/-- Exact 20 vectors for H01 (CVE-2026-132092: 10 accept + 10 reject). -/
def djVectorsH01 : List DjGoldenVector :=
  [ -- 10 accept: 5 Range (rhsLen=2) + 5 In (zip matched)
    ⟨1, 1, .h01 ⟨true, 2, 2, 2, false⟩⟩
  , ⟨2, 1, .h01 ⟨true, 2, 2, 2, true⟩⟩
  , ⟨3, 1, .h01 ⟨true, 2, 2, 2, false⟩⟩
  , ⟨4, 1, .h01 ⟨true, 2, 2, 2, true⟩⟩
  , ⟨5, 1, .h01 ⟨true, 2, 2, 2, false⟩⟩
  , ⟨6, 1, .h01 ⟨false, 1, 1, 1, false⟩⟩
  , ⟨7, 1, .h01 ⟨false, 2, 2, 2, false⟩⟩
  , ⟨8, 1, .h01 ⟨false, 3, 3, 3, true⟩⟩
  , ⟨9, 1, .h01 ⟨false, 4, 4, 4, false⟩⟩
  , ⟨10, 1, .h01 ⟨false, 5, 5, 5, true⟩⟩
    -- 10 reject: 5 Range non-2-RHS + 5 zip sqlCount!=paramCount
  , ⟨11, 1, .h01 ⟨true, 0, 0, 0, false⟩⟩
  , ⟨12, 1, .h01 ⟨true, 1, 1, 1, false⟩⟩
  , ⟨13, 1, .h01 ⟨true, 3, 3, 3, false⟩⟩
  , ⟨14, 1, .h01 ⟨true, 4, 4, 4, true⟩⟩
  , ⟨15, 1, .h01 ⟨true, 5, 5, 5, false⟩⟩
  , ⟨16, 1, .h01 ⟨false, 2, 1, 2, false⟩⟩
  , ⟨17, 1, .h01 ⟨false, 3, 2, 3, true⟩⟩
  , ⟨18, 1, .h01 ⟨false, 1, 3, 1, false⟩⟩
  , ⟨19, 1, .h01 ⟨true, 2, 3, 2, true⟩⟩
  , ⟨20, 1, .h01 ⟨false, 4, 2, 4, false⟩⟩ ]

/-- Exact 20 vectors for H02 (CVE-2026-1312 + CVE-2026-1287: 10 accept + 10 reject). -/
def djVectorsH02 : List DjGoldenVector :=
  [ -- 10 accept: 5 FilteredRelation + 5 annotation aliases
    ⟨21, 2, .h02 true [114, 101, 108, 95, 97]⟩
  , ⟨22, 2, .h02 true [114, 101, 108, 95, 98]⟩
  , ⟨23, 2, .h02 true [97, 117, 116, 104, 111, 114, 95, 49]⟩
  , ⟨24, 2, .h02 true [105, 116, 101, 109, 95, 111, 107]⟩
  , ⟨25, 2, .h02 true [99, 108, 101, 97, 110, 95, 114, 101, 108]⟩
  , ⟨26, 2, .h02 false [115, 99, 111, 114, 101, 95, 49]⟩
  , ⟨27, 2, .h02 false [116, 111, 116, 97, 108, 95, 99, 110, 116]⟩
  , ⟨28, 2, .h02 false [114, 97, 110, 107, 95, 97]⟩
  , ⟨29, 2, .h02 false [116, 97, 103, 95, 111, 107]⟩
  , ⟨30, 2, .h02 false [99, 111, 108, 95, 120]⟩
    -- 10 reject: 4 dotted FilteredRelation + 4 control bytes + 2 SQL meta bytes
  , ⟨31, 2, .h02 true [114, 101, 108, 46, 97]⟩
  , ⟨32, 2, .h02 true [97, 46, 98]⟩
  , ⟨33, 2, .h02 true [46, 108, 101, 97, 100]⟩
  , ⟨34, 2, .h02 true [116, 97, 105, 108, 46]⟩
  , ⟨35, 2, .h02 false [97, 0, 98]⟩
  , ⟨36, 2, .h02 false [97, 1, 98]⟩
  , ⟨37, 2, .h02 true [97, 31, 98]⟩
  , ⟨38, 2, .h02 false [97, 127, 98]⟩
  , ⟨39, 2, .h02 false [97, 59, 98]⟩
  , ⟨40, 2, .h02 false [97, 39, 98]⟩ ]

/-- Exact 20 vectors for H03 (CVE-2026-125673: 10 same-route accept + 10 dot-segment non-collision). -/
def djVectorsH03 : List DjGoldenVector :=
  [ -- 10 accept: identical raw & target route (same cache key)
    ⟨41, 3, .h03 ⟨1, 1, [47, 97]⟩⟩
  , ⟨42, 3, .h03 ⟨2, 2, [47, 98]⟩⟩
  , ⟨43, 3, .h03 ⟨3, 3, [47, 105, 116, 101, 109, 115, 47, 49]⟩⟩
  , ⟨44, 3, .h03 ⟨4, 4, [47, 112, 117, 98, 108, 105, 99, 47, 120]⟩⟩
  , ⟨45, 3, .h03 ⟨5, 5, [47, 118, 49, 47, 97, 112, 105]⟩⟩
  , ⟨46, 3, .h03 ⟨6, 6, [47, 115, 116, 97, 116, 117, 115]⟩⟩
  , ⟨47, 3, .h03 ⟨7, 7, [47, 100, 111, 99, 115, 47, 105, 110, 100, 101, 120]⟩⟩
  , ⟨48, 3, .h03 ⟨8, 8, [47, 97, 47, 98, 47, 99]⟩⟩
  , ⟨49, 3, .h03 ⟨9, 9, [47, 104, 101, 97, 108, 116, 104]⟩⟩
  , ⟨50, 3, .h03 ⟨10, 10, [47, 104, 111, 109, 101]⟩⟩
    -- 10 reject (distinct cache key preserved despite dot segments)
  , ⟨51, 3, .h03 ⟨401, 1, [47, 120, 47, 46, 46, 47, 97]⟩⟩
  , ⟨52, 3, .h03 ⟨402, 2, [47, 97, 47, 46, 46, 47, 98]⟩⟩
  , ⟨53, 3, .h03 ⟨403, 3, [47, 105, 116, 101, 109, 115, 47, 120, 47, 46, 46, 47, 49]⟩⟩
  , ⟨54, 3, .h03 ⟨404, 4, [47, 112, 117, 98, 108, 105, 99, 47, 121, 47, 46, 46, 47, 120]⟩⟩
  , ⟨55, 3, .h03 ⟨405, 5, [47, 118, 49, 47, 122, 47, 46, 46, 47, 97, 112, 105]⟩⟩
  , ⟨56, 3, .h03 ⟨406, 6, [47, 116, 109, 112, 47, 46, 46, 47, 115, 116, 97, 116, 117, 115]⟩⟩
  , ⟨57, 3, .h03 ⟨407, 7, [47, 100, 111, 99, 115, 47, 111, 108, 100, 47, 46, 46, 47, 105, 110, 100, 101, 120]⟩⟩
  , ⟨58, 3, .h03 ⟨408, 8, [47, 97, 47, 98, 47, 120, 47, 46, 46, 47, 99]⟩⟩
  , ⟨59, 3, .h03 ⟨409, 9, [47, 97, 47, 98, 47, 46, 46, 47, 46, 46, 47, 104, 101, 97, 108, 116, 104]⟩⟩
  , ⟨60, 3, .h03 ⟨410, 10, [47, 97, 100, 109, 105, 110, 47, 46, 46, 47, 104, 111, 109, 101]⟩⟩ ]

/-- Exact 20 vectors for H04 (CVE-2026-87975 & M02: 10 in-queryset accept + 10 forged-PK reject). -/
def djVectorsH04 : List DjGoldenVector :=
  [ -- 10 accept: PK in [10, 20], isAdding=false (5 standard + 5 python -O)
    ⟨61, 4, .h04 ⟨10, 10, 20, true, true, false, false⟩⟩
  , ⟨62, 4, .h04 ⟨11, 10, 20, true, true, false, false⟩⟩
  , ⟨63, 4, .h04 ⟨12, 10, 20, true, true, false, false⟩⟩
  , ⟨64, 4, .h04 ⟨13, 10, 20, true, true, false, false⟩⟩
  , ⟨65, 4, .h04 ⟨14, 10, 20, true, true, false, false⟩⟩
  , ⟨66, 4, .h04 ⟨15, 10, 20, true, true, false, true⟩⟩
  , ⟨67, 4, .h04 ⟨16, 10, 20, true, true, false, true⟩⟩
  , ⟨68, 4, .h04 ⟨17, 10, 20, true, true, false, true⟩⟩
  , ⟨69, 4, .h04 ⟨18, 10, 20, true, true, false, true⟩⟩
  , ⟨70, 4, .h04 ⟨20, 10, 20, true, true, false, true⟩⟩
    -- 10 reject: forged editable PKs outside [10, 20] (isAdding=true, 5 standard + 5 python -O)
  , ⟨71, 4, .h04 ⟨1, 10, 20, true, true, true, false⟩⟩
  , ⟨72, 4, .h04 ⟨5, 10, 20, true, true, true, false⟩⟩
  , ⟨73, 4, .h04 ⟨9, 10, 20, true, true, true, false⟩⟩
  , ⟨74, 4, .h04 ⟨21, 10, 20, true, true, true, false⟩⟩
  , ⟨75, 4, .h04 ⟨999, 10, 20, true, true, true, false⟩⟩
  , ⟨76, 4, .h04 ⟨2, 10, 20, true, true, true, true⟩⟩
  , ⟨77, 4, .h04 ⟨8, 10, 20, true, true, true, true⟩⟩
  , ⟨78, 4, .h04 ⟨25, 10, 20, true, true, true, true⟩⟩
  , ⟨79, 4, .h04 ⟨500, 10, 20, true, true, true, true⟩⟩
  , ⟨80, 4, .h04 ⟨999, 10, 20, true, true, true, true⟩⟩ ]

/-- Exact 20 vectors for H05 (CVE-2026-115868: 10 escaped non-truncated including exact-fit + 10 truncated). -/
def djVectorsH05 : List DjGoldenVector :=
  [ -- 10 accept: escaped & len <= limit (6 exact boundary len == limit + 4 strictly shorter)
    -- Pure text data with HTML attribute/entity meta-chars (`"`, `'`, `&`) so HTMLParser routes 100% through handle_data.
    ⟨81, 5, .h05 ⟨[34, 97, 34, 98, 34, 99, 34, 100, 34, 101, 34, 102], 12, true⟩⟩
  , ⟨82, 5, .h05 ⟨[97, 34, 98], 3, true⟩⟩
  , ⟨83, 5, .h05 ⟨[39, 97, 61, 49, 39], 5, true⟩⟩
  , ⟨84, 5, .h05 ⟨[97, 34, 98, 39, 99], 5, true⟩⟩
  , ⟨85, 5, .h05 ⟨[34, 120, 34, 121], 4, true⟩⟩
  , ⟨86, 5, .h05 ⟨[97, 62, 98, 34, 99, 39], 6, true⟩⟩
  , ⟨87, 5, .h05 ⟨[97, 34, 98], 8, true⟩⟩
  , ⟨88, 5, .h05 ⟨[39, 120, 39], 10, true⟩⟩
  , ⟨89, 5, .h05 ⟨[34, 98, 34], 12, true⟩⟩
  , ⟨90, 5, .h05 ⟨[97, 62, 98, 34], 9, true⟩⟩
    -- 10 reject (truncated: len > limit, still escaped!)
  , ⟨91, 5, .h05 ⟨[34, 97, 34, 98, 34, 99, 34, 100, 34, 101, 34, 102], 6, true⟩⟩
  , ⟨92, 5, .h05 ⟨[97, 34, 98, 99, 100, 101], 3, true⟩⟩
  , ⟨93, 5, .h05 ⟨[39, 111, 110, 99, 108, 105, 99, 107, 61, 49], 5, true⟩⟩
  , ⟨94, 5, .h05 ⟨[34, 115, 99, 114, 105, 112, 116, 34, 120], 4, true⟩⟩
  , ⟨95, 5, .h05 ⟨[34, 97, 34, 98, 34, 99, 34], 4, true⟩⟩
  , ⟨96, 5, .h05 ⟨[97, 62, 98, 34, 99, 62, 100, 34], 5, true⟩⟩
  , ⟨97, 5, .h05 ⟨[120, 34, 121, 39, 122, 34, 119], 4, true⟩⟩
  , ⟨98, 5, .h05 ⟨[97, 98, 99, 34, 100, 101, 102, 103], 5, true⟩⟩
  , ⟨99, 5, .h05 ⟨[39, 97, 98, 99, 100, 101], 3, true⟩⟩
  , ⟨100, 5, .h05 ⟨[34, 100, 105, 118, 34, 97, 34, 98], 4, true⟩⟩ ]

/-- Exact 20 vectors for H06 (CVE-2026-84429: 10 linear-time accept + 10 over-length reject). -/
def djVectorsH06 : List DjGoldenVector :=
  [ -- 10 accept: 5 normal headers + 5 unclosed-quote semicolon stress headers <= 10,000 B
    ⟨101, 6, .h06 ⟨1, false, 30⟩⟩
  , ⟨102, 6, .h06 ⟨2, false, 42⟩⟩
  , ⟨103, 6, .h06 ⟨3, false, 58⟩⟩
  , ⟨104, 6, .h06 ⟨5, false, 80⟩⟩
  , ⟨105, 6, .h06 ⟨10, false, 120⟩⟩
  , ⟨106, 6, .h06 ⟨25, true, 40⟩⟩
  , ⟨107, 6, .h06 ⟨50, true, 65⟩⟩
  , ⟨108, 6, .h06 ⟨100, true, 115⟩⟩
  , ⟨109, 6, .h06 ⟨200, true, 215⟩⟩
  , ⟨110, 6, .h06 ⟨300, true, 315⟩⟩
    -- 10 reject: exceeds MAX_HEADER_LENGTH (10,000) -> ValueError
  , ⟨111, 6, .h06 ⟨10, false, 10001⟩⟩
  , ⟨112, 6, .h06 ⟨20, false, 10002⟩⟩
  , ⟨113, 6, .h06 ⟨50, true, 10005⟩⟩
  , ⟨114, 6, .h06 ⟨100, true, 10010⟩⟩
  , ⟨115, 6, .h06 ⟨200, true, 10050⟩⟩
  , ⟨116, 6, .h06 ⟨300, true, 10100⟩⟩
  , ⟨117, 6, .h06 ⟨500, true, 10200⟩⟩
  , ⟨118, 6, .h06 ⟨1000, true, 10500⟩⟩
  , ⟨119, 6, .h06 ⟨2000, false, 11000⟩⟩
  , ⟨120, 6, .h06 ⟨4000, true, 12000⟩⟩ ]

/-- Exact 20 vectors for H07 (CVE-2026-108147: 10 valid streaming base64 + 10 truncated reject). -/
def djVectorsH07 : List DjGoldenVector :=
  [ -- 10 accept: valid multiple-of-4 base64 payloads streamed with chunkSize=2048 <= maxMem=4096
    ⟨121, 7, .h07 ⟨4, 2048, 4096, true⟩ 4⟩
  , ⟨122, 7, .h07 ⟨8, 2048, 4096, true⟩ 8⟩
  , ⟨123, 7, .h07 ⟨16, 2048, 4096, true⟩ 16⟩
  , ⟨124, 7, .h07 ⟨32, 2048, 4096, true⟩ 32⟩
  , ⟨125, 7, .h07 ⟨64, 2048, 4096, true⟩ 64⟩
  , ⟨126, 7, .h07 ⟨256, 2048, 4096, true⟩ 256⟩
  , ⟨127, 7, .h07 ⟨512, 2048, 4096, true⟩ 512⟩
  , ⟨128, 7, .h07 ⟨1024, 2048, 4096, true⟩ 1024⟩
  , ⟨129, 7, .h07 ⟨2048, 2048, 4096, true⟩ 2048⟩
  , ⟨130, 7, .h07 ⟨8192, 2048, 4096, true⟩ 8192⟩
    -- 10 reject: truncated base64 (b64Len % 4 != 0) -> MultiPartParserError
  , ⟨131, 7, .h07 ⟨1, 2048, 4096, true⟩ 1⟩
  , ⟨132, 7, .h07 ⟨2, 2048, 4096, true⟩ 2⟩
  , ⟨133, 7, .h07 ⟨3, 2048, 4096, true⟩ 3⟩
  , ⟨134, 7, .h07 ⟨5, 2048, 4096, true⟩ 5⟩
  , ⟨135, 7, .h07 ⟨6, 2048, 4096, true⟩ 6⟩
  , ⟨136, 7, .h07 ⟨7, 2048, 4096, true⟩ 7⟩
  , ⟨137, 7, .h07 ⟨17, 2048, 4096, true⟩ 17⟩
  , ⟨138, 7, .h07 ⟨65, 2048, 4096, true⟩ 65⟩
  , ⟨139, 7, .h07 ⟨130, 2048, 4096, true⟩ 130⟩
  , ⟨140, 7, .h07 ⟨259, 2048, 4096, true⟩ 259⟩ ]

/-- Exact 20 vectors for H08 (CVE-2025-13473: 10 valid active users + 10 unknown/inactive/bad-pw). -/
def djVectorsH08 : List DjGoldenVector :=
  [ -- 10 accept: active existing users with valid password + constant-work hasher invoked
    ⟨141, 8, .h08 ⟨true, true, true, 10000, 10⟩⟩
  , ⟨142, 8, .h08 ⟨true, true, true, 10000, 20⟩⟩
  , ⟨143, 8, .h08 ⟨true, true, true, 10000, 30⟩⟩
  , ⟨144, 8, .h08 ⟨true, true, true, 10000, 40⟩⟩
  , ⟨145, 8, .h08 ⟨true, true, true, 10000, 50⟩⟩
  , ⟨146, 8, .h08 ⟨true, true, true, 10000, 60⟩⟩
  , ⟨147, 8, .h08 ⟨true, true, true, 10000, 70⟩⟩
  , ⟨148, 8, .h08 ⟨true, true, true, 10000, 80⟩⟩
  , ⟨149, 8, .h08 ⟨true, true, true, 10000, 90⟩⟩
  , ⟨150, 8, .h08 ⟨true, true, true, 10000, 100⟩⟩
    -- 10 reject: 5 unknown + 3 inactive + 2 wrong password (all invoke dummy/real hasher!)
  , ⟨151, 8, .h08 ⟨false, false, false, 10000, 10⟩⟩
  , ⟨152, 8, .h08 ⟨false, false, true, 10000, 20⟩⟩
  , ⟨153, 8, .h08 ⟨false, true, false, 10000, 30⟩⟩
  , ⟨154, 8, .h08 ⟨false, true, true, 10000, 40⟩⟩
  , ⟨155, 8, .h08 ⟨false, false, false, 10000, 50⟩⟩
  , ⟨156, 8, .h08 ⟨true, false, true, 10000, 60⟩⟩
  , ⟨157, 8, .h08 ⟨true, false, false, 10000, 70⟩⟩
  , ⟨158, 8, .h08 ⟨true, false, true, 10000, 80⟩⟩
  , ⟨159, 8, .h08 ⟨true, true, false, 10000, 90⟩⟩
  , ⟨160, 8, .h08 ⟨true, true, false, 10000, 100⟩⟩ ]

/-- Complete 160-vector golden parity suite (`20/CVE`, `80` accept + `80` reject). -/
def djAllGoldenVectors : List DjGoldenVector :=
  djVectorsH01 ++ djVectorsH02 ++ djVectorsH03 ++ djVectorsH04 ++
  djVectorsH05 ++ djVectorsH06 ++ djVectorsH07 ++ djVectorsH08

def djBoolEqBit : Bool → Bool → Nat
  | true, true => 1
  | false, false => 1
  | true, false => 0
  | false, true => 0

def djCountExpected (target : Bool) : List DjGoldenVector → Nat
  | [] => 0
  | v :: rest => djBoolEqBit (djEvalVector v) target + djCountExpected target rest

/-- Self-parity rows mapping each vector to its own Lean evaluation (consumes `BugCert.ParityRow`). -/
def djSelfParityRows : List ParityRow :=
  djAllGoldenVectors.map (fun v => ⟨v.vecIdx, djEvalVector v, djEvalVector v⟩)

private theorem dj_length_append {α : Type} :
    ∀ (xs ys : List α), (xs ++ ys).length = xs.length + ys.length
  | [], ys => (Nat.zero_add ys.length).symm
  | _ :: xs, ys => by
      show (xs ++ ys).length + 1 = (xs.length + 1) + ys.length
      rw [dj_length_append xs ys, Nat.add_right_comm]

private theorem dj_length_map {α β : Type} (f : α → β) :
    ∀ (xs : List α), (xs.map f).length = xs.length
  | [] => rfl
  | _ :: xs => congrArg Nat.succ (dj_length_map f xs)

private theorem djCountExpected_append (target : Bool) :
    ∀ (xs ys : List DjGoldenVector),
      djCountExpected target (xs ++ ys) =
      djCountExpected target xs + djCountExpected target ys
  | [], ys => by
      show djCountExpected target ys = 0 + djCountExpected target ys
      exact (Nat.zero_add _).symm
  | x :: xs, ys => by
      show djBoolEqBit (djEvalVector x) target + djCountExpected target (xs ++ ys) =
           (djBoolEqBit (djEvalVector x) target + djCountExpected target xs) +
             djCountExpected target ys
      rw [djCountExpected_append target xs ys, Nat.add_assoc]

private theorem dj_allParityMatch_self :
    ∀ (vs : List DjGoldenVector),
      allParityMatch (vs.map (fun v => ⟨v.vecIdx, djEvalVector v, djEvalVector v⟩)) = true
  | [] => rfl
  | v :: vs => by
      show (parityRowOk ⟨v.vecIdx, djEvalVector v, djEvalVector v⟩ &&
            allParityMatch (vs.map (fun w => ⟨w.vecIdx, djEvalVector w, djEvalVector w⟩))) = true
      rw [parityRowOk_complete ⟨v.vecIdx, djEvalVector v, djEvalVector v⟩ rfl,
          dj_allParityMatch_self vs]
      rfl

private theorem dj_len_h01 : djVectorsH01.length = 20 := rfl
private theorem dj_len_h02 : djVectorsH02.length = 20 := rfl
private theorem dj_len_h03 : djVectorsH03.length = 20 := rfl
private theorem dj_len_h04 : djVectorsH04.length = 20 := rfl
private theorem dj_len_h05 : djVectorsH05.length = 20 := rfl
private theorem dj_len_h06 : djVectorsH06.length = 20 := rfl
private theorem dj_len_h07 : djVectorsH07.length = 20 := rfl
private theorem dj_len_h08 : djVectorsH08.length = 20 := rfl

private theorem dj_cnt_t_h01 : djCountExpected true djVectorsH01 = 10 := rfl
private theorem dj_cnt_t_h02 : djCountExpected true djVectorsH02 = 10 := rfl
private theorem dj_cnt_t_h03 : djCountExpected true djVectorsH03 = 10 := rfl
private theorem dj_cnt_t_h04 : djCountExpected true djVectorsH04 = 10 := rfl
private theorem dj_cnt_t_h05 : djCountExpected true djVectorsH05 = 10 := rfl
private theorem dj_cnt_t_h06 : djCountExpected true djVectorsH06 = 10 := rfl
private theorem dj_cnt_t_h07 : djCountExpected true djVectorsH07 = 10 := rfl
private theorem dj_cnt_t_h08 : djCountExpected true djVectorsH08 = 10 := rfl

private theorem dj_cnt_f_h01 : djCountExpected false djVectorsH01 = 10 := rfl
private theorem dj_cnt_f_h02 : djCountExpected false djVectorsH02 = 10 := rfl
private theorem dj_cnt_f_h03 : djCountExpected false djVectorsH03 = 10 := rfl
private theorem dj_cnt_f_h04 : djCountExpected false djVectorsH04 = 10 := rfl
private theorem dj_cnt_f_h05 : djCountExpected false djVectorsH05 = 10 := rfl
private theorem dj_cnt_f_h06 : djCountExpected false djVectorsH06 = 10 := rfl
private theorem dj_cnt_f_h07 : djCountExpected false djVectorsH07 = 10 := rfl
private theorem dj_cnt_f_h08 : djCountExpected false djVectorsH08 = 10 := rfl

theorem dj_golden_vectors_total_160 : djAllGoldenVectors.length = 160 := by
  unfold djAllGoldenVectors
  repeat rw [dj_length_append]
  rw [dj_len_h01, dj_len_h02, dj_len_h03, dj_len_h04,
      dj_len_h05, dj_len_h06, dj_len_h07, dj_len_h08]

theorem dj_golden_vectors_balanced_80_80 :
    djCountExpected true djAllGoldenVectors = 80 ∧
    djCountExpected false djAllGoldenVectors = 80 := by
  constructor
  · unfold djAllGoldenVectors
    repeat rw [djCountExpected_append]
    rw [dj_cnt_t_h01, dj_cnt_t_h02, dj_cnt_t_h03, dj_cnt_t_h04,
        dj_cnt_t_h05, dj_cnt_t_h06, dj_cnt_t_h07, dj_cnt_t_h08]
  · unfold djAllGoldenVectors
    repeat rw [djCountExpected_append]
    rw [dj_cnt_f_h01, dj_cnt_f_h02, dj_cnt_f_h03, dj_cnt_f_h04,
        dj_cnt_f_h05, dj_cnt_f_h06, dj_cnt_f_h07, dj_cnt_f_h08]

theorem dj_self_parity_all_match_160 :
    allParityMatch djSelfParityRows = true ∧
    countParityMatches djSelfParityRows = 160 := by
  have hm : allParityMatch djSelfParityRows = true :=
    dj_allParityMatch_self djAllGoldenVectors
  refine ⟨hm, ?_⟩
  rw [countParityMatches_eq_length_of_allMatch djSelfParityRows hm]
  unfold djSelfParityRows
  rw [dj_length_map]
  exact dj_golden_vectors_total_160

/-- Canonical case label string for JSON emission. -/
def djCaseLabel (code : Nat) : String :=
  match code with
  | 1 => "H01"
  | 2 => "H02"
  | 3 => "H03"
  | 4 => "H04"
  | 5 => "H05"
  | 6 => "H06"
  | 7 => "H07"
  | _ => "H08"

/-- Serialize one vector payload using `ConstellationCore.WireJson`. -/
def djPayloadToJson (p : DjVectorPayload) : String :=
  match p with
  | .h01 q =>
      jObj [ jField "is_range" (jBool q.isRange)
           , jField "sql_count" (jNat q.sqlCount)
           , jField "param_count" (jNat q.paramCount)
           , jField "rhs_len" (jNat q.rhsLen)
           , jField "has_pct_alias" (jBool q.hasPctAlias) ]
  | .h02 via bs =>
      jObj [ jField "via_filtered_relation" (jBool via)
           , jField "alias_bytes" (jNatList bs) ]
  | .h03 req =>
      jObj [ jField "raw_route_id" (jNat req.rawRouteId)
           , jField "collapsed_route_id" (jNat req.collapsedRouteId)
           , jField "path_bytes" (jNatList req.pathBytes) ]
  | .h04 inp =>
      jObj [ jField "submitted_pk" (jNat inp.submittedPk)
           , jField "qs_min_pk" (jNat inp.qsMinPk)
           , jField "qs_max_pk" (jNat inp.qsMaxPk)
           , jField "editable_pk" (jBool inp.editablePk)
           , jField "pk_set" (jBool inp.pkSet)
           , jField "is_adding" (jBool inp.isAdding)
           , jField "py_optimize" (jBool inp.pyOptimize) ]
  | .h05 inp =>
      jObj [ jField "text_bytes" (jNatList inp.textBytes)
           , jField "limit" (jNat inp.limit)
           , jField "in_attr_context" (jBool inp.inAttrContext) ]
  | .h06 inp =>
      jObj [ jField "n_sep" (jNat inp.nSep)
           , jField "unclosed_quote" (jBool inp.unclosedQuote)
           , jField "line_len" (jNat inp.lineLen) ]
  | .h07 inp b64Len =>
      jObj [ jField "upload_bytes" (jNat inp.uploadBytes)
           , jField "chunk_size" (jNat inp.chunkSize)
           , jField "max_mem" (jNat inp.maxMem)
           , jField "cte_is_base64" (jBool inp.cteIsBase64)
           , jField "b64_len" (jNat b64Len) ]
  | .h08 inp =>
      jObj [ jField "user_exists" (jBool inp.userExists)
           , jField "user_active" (jBool inp.userActive)
           , jField "password_valid" (jBool inp.passwordValid)
           , jField "hasher_work" (jNat inp.hasherWork.toNat)
           , jField "overhead_work" (jNat inp.overheadWork.toNat) ]

/-- Serialize one golden vector row via `ConstellationCore.WireJson`. -/
def djVectorToJson (v : DjGoldenVector) : String :=
  jObj [ jField "vector_id" (jStr ("V" ++ toString v.vecIdx))
       , jField "case_id" (jStr (djCaseLabel v.caseCode))
       , jField "expected_ok" (jBool (djEvalVector v))
       , jField "params" (djPayloadToJson v.payload) ]

/-- Emit the complete deterministic LF-clean `golden_vectors.json` document. -/
def djRenderGoldenVectorsJson : String :=
  let rows := djAllGoldenVectors.map (fun v => "    " ++ djVectorToJson v)
  "{\n" ++
  "  \"schema_version\": \"django-codecert-golden-vectors-v1\",\n" ++
  "  \"target\": \"django/django@6.1.4\",\n" ++
  "  \"target_commit\": \"839abf0081a919cce3b73c11830df1a3482f2443\",\n" ++
  "  \"total_vectors\": " ++ jNat djAllGoldenVectors.length ++ ",\n" ++
  "  \"expected_ones\": " ++ jNat (djCountExpected true djAllGoldenVectors) ++ ",\n" ++
  "  \"expected_zeros\": " ++ jNat (djCountExpected false djAllGoldenVectors) ++ ",\n" ++
  "  \"vectors\": [\n" ++
  String.intercalate ",\n" rows ++ "\n" ++
  "  ]\n" ++
  "}\n"

end DjangoCodeCert.Spec.VectorSchema
