/-
  Challenge — Palomar Mirror of Pillars P1–P5 Headline Theorems, ConstellationCore v1.6.0
  Composition (7/12 Pillars), 160-Vector Parity Schema & All 10 Historical/Mutant Disproofs
  (`H01–H08`, `M01–M02`).
  Contains 34 anonymous `example` mirrors and 41 `#guard_msgs (whitespace := lax) in #print axioms`
  axiom-ceiling pins confirming every theorem stays strictly <= {propext}
  (39 zero-axiom `[]`, 2 `[propext]`, 0 Classical.choice, 0 Quot.sound, 0 sorryAx, 0 native_decide).
-/
import DjangoCodeCert

open ConstellationCore.ByteSec
open ConstellationCore.Protocol
open ConstellationCore.CertComb
open ConstellationCore.PairwiseWitness
open ConstellationCore.BugCert
open DjangoCodeCert.Spec
open DjangoCodeCert.Spec.OrmSqlSafety
open DjangoCodeCert.Spec.HttpCacheAuthz
open DjangoCodeCert.Spec.HtmlHeaderBounds
open DjangoCodeCert.Spec.UploadAuthHardening
open DjangoCodeCert.Spec.VectorSchema
open DjangoCodeCert.Proofs.OrmSqlSafety
open DjangoCodeCert.Proofs.HttpCacheAuthz
open DjangoCodeCert.Proofs.HtmlHeaderBounds
open DjangoCodeCert.Proofs.UploadAuthHardening
open DjangoCodeCert.Proofs.Compositional
open DjangoCodeCert.BugInjection

/-! ### Part 1: Pillars P1–P4 Patched `django/django@6.1.4` Tier-1 Soundness Mirrors -/

example (q : DjLookupInput) :
    OrmRangeInSafe q.isRange q.sqlCount q.paramCount q.rhsLen
      q.hasPctAlias (djCompileRangeInClean q).pctEscaped (djCompileRangeInClean q).compiledOk :=
  h01_clean_range_in_safe q

example (q : DjLookupInput) (hisr : q.isRange = true) (hne : q.rhsLen ≠ 2) :
    (djCompileRangeInClean q).compiledOk = false :=
  h01_clean_range_rejects_non2_rhs q hisr hne

example (q : DjLookupInput) (hne : q.sqlCount ≠ q.paramCount) :
    (djCompileRangeInClean q).compiledOk = false :=
  h01_clean_rejects_zip_mismatch q hne

example (viaFilteredRel : Bool) (bs : List Nat) :
    OrmAliasSafe bs viaFilteredRel (djCheckAliasClean viaFilteredRel bs) :=
  h02_clean_alias_safe viaFilteredRel bs

example (bs : List Nat) (hdot : (46 : Nat) ∈ bs) :
    djCheckAliasClean true bs = false :=
  h02_clean_rejects_dot_in_filtered_relation bs hdot

example (via : Bool) (bs : List Nat) (b : Nat)
    (hb : b ∈ bs) (hctrl : b < 32 ∨ (127 ≤ b ∧ b ≤ 159)) :
    djCheckAliasClean via bs = false :=
  h02_clean_rejects_ctrl_byte via bs b hb hctrl

example (req : DjCacheReq) :
    HttpCacheUriSafe req.rawRouteId (djBuildCacheKeyClean req) :=
  h03_clean_cache_uri_safe req

example (r1 r2 : DjCacheReq) (heq : djBuildCacheKeyClean r1 = djBuildCacheKeyClean r2) :
    r1.rawRouteId = r2.rawRouteId :=
  h03_clean_cache_key_injective r1 r2 heq

example (inp : DjFormsetInput) :
    FormsetPkAuthzSafe inp.submittedPk inp.qsMinPk inp.qsMaxPk
      inp.pkSet inp.isAdding (djFormsetSaveClean inp) :=
  h04_clean_formset_pk_authz_safe inp

example (inp : DjFormsetInput) :
    djFormsetSaveClean { inp with pyOptimize := true } =
    djFormsetSaveClean { inp with pyOptimize := false } :=
  m02_clean_formset_invariant_under_py_o inp

example (qsMin qsMax : Nat) :
    ∀ st, Reachable (djFormsetSysClean qsMin qsMax) st → noViolation st :=
  h04_clean_formset_obs_sys_safe qsMin qsMax

example (inp : DjTruncateInput) :
    HtmlTruncatorSafe (djHasHtmlMeta inp.textBytes)
      (djTruncateHtmlClean inp).escaped inp.inAttrContext :=
  h05_clean_truncator_safe inp

example (inp : DjHeaderParamInput) :
    HeaderParamLinearSafe inp.nSep (djHeaderStepsClean inp) :=
  h06_clean_header_param_linear_safe inp

example (inp : DjHeaderParamInput) (hok : djHeaderLengthOk inp = true) :
    inp.lineLen ≤ DJ_MAX_HEADER_LENGTH :=
  h06_clean_header_length_bounded inp hok

example (inp : DjUploadInput) :
    MultipartBase64MemSafe inp.chunkSize inp.maxMem (djUploadPeakClean inp) :=
  h07_clean_multipart_mem_safe inp

example (chunkSize maxMem : Nat) :
    ∀ st, Reachable (djUploadSysClean chunkSize maxMem) st → noViolation st :=
  h07_clean_upload_obs_sys_safe chunkSize maxMem

example (inp : DjAuthInput) :
    ModWsgiConstWorkSafe inp.hasherWork.toNat
      (djModWsgiCheckClean inp).workUnits (djModWsgiCheckClean inp).hasherInvoked :=
  h08_clean_modwsgi_const_work_safe inp

example (inp : DjAuthInput) (hno : djWorkNoOverflow inp = true) :
    (inp.hasherWork + inp.overheadWork).toNat =
    inp.hasherWork.toNat + inp.overheadWork.toNat :=
  h08_clean_work_add_no_overflow inp hno

/-! ### Part 2: Pillar 5 Compositional Safety, Dual-TCB, CertComb, PairwiseWitness & Vectors -/

example (g1 g2 g3 g4 g5 g6 g7 g8 e1 e2 e3 e4 e5 e6 e7 e8 : Prop) :
    FourPillarSafe g1 g2 g3 g4 g5 g6 g7 g8 e1 e2 e3 e4 e5 e6 e7 e8 :=
  p5_four_pillar_safe g1 g2 g3 g4 g5 g6 g7 g8 e1 e2 e3 e4 e5 e6 e7 e8

example (tier1 ownedTotal : Nat) :
    tier1 * 100 ≤ 5 * ownedTotal →
    tier1 * 100 ≤ 5 * (ownedTotal + DJ_VENDOR_V160_LOC) :=
  p5_dual_tcb_v160_dominance tier1 ownedTotal

example :
    60 * 100 ≤ 5 * (1000 + DJ_VENDOR_V160_LOC) ∧ ¬(60 * 100 ≤ 5 * 1000) :=
  p5_dual_tcb_gaming_witness

example (pillarIds : List Nat) (verdicts : List Bool)
    (h : djCheckPillarCerts pillarIds verdicts = true) :
    pillarIds.length = verdicts.length ∧
    ∀ (i : Nat) (hi : i < pillarIds.length) (hv : i < verdicts.length),
      1 ≤ pillarIds[i] ∧ pillarIds[i] ≤ 4 ∧ verdicts[i] = true :=
  p5_certcomb_four_pillar_zip_sound pillarIds verdicts h

example :
    ∀ (i j : Nat)
      (hi : i < djCanonicalWitnessIds.length)
      (hj : j < djCanonicalWitnessIds.length),
      i < j → djCanonicalWitnessIds[i] ≠ djCanonicalWitnessIds[j] :=
  p5_pairwise_witness_disjoint_w1_w8

example :
    allParityMatch djSelfParityRows = true ∧ countParityMatches djSelfParityRows = 160 :=
  dj_self_parity_all_match_160

/-! ### Part 3: 10 Historical/Mutant Disproof Mirrors (`H01–H08`, `M01–M02`) -/

example : ¬ (∀ q, Historical.H01.h01BuggySafe q = true) :=
  Historical.H01.h01_buggy_refutes_range_in_safety

example : ¬ (∀ bs, Historical.H02.h02BuggySafe bs = true) :=
  Historical.H02.h02_buggy_refutes_alias_safety

example : ¬ (∀ req, Historical.H03.h03BuggySafe req = true) :=
  Historical.H03.h03_buggy_refutes_cache_separation

example : ¬ (∀ inp, Historical.H04.h04BuggySafe inp = true) :=
  Historical.H04.h04_buggy_refutes_pk_authz

example : ¬ (∀ inp, Historical.H05.h05BuggySafe inp = true) :=
  Historical.H05.h05_buggy_refutes_exact_boundary_escape

example : ¬ (∀ inp, Historical.H06.h06BuggySafe inp = true) :=
  Historical.H06.h06_buggy_refutes_linear_scan

example : ¬ (∀ inp, Historical.H07.h07BuggySafe inp = true) :=
  Historical.H07.h07_buggy_refutes_mem_bound

example : ¬ (∀ inp, Historical.H08.h08BuggySafe inp = true) :=
  Historical.H08.h08_buggy_refutes_const_work

example : ¬ (∀ q, Mutants.M01.m01BuggySafe q = true) :=
  Mutants.M01.m01_buggy_refutes_range_arity

example : ¬ (∀ inp, Mutants.M02.m02BuggySafe inp = true) :=
  Mutants.M02.m02_buggy_refutes_py_o_authz

/-! ### Part 4: Kernel Axiom Ceiling Pins (`41` pins, strictly `<= {propext}`) -/

/-- info: 'DjangoCodeCert.Proofs.OrmSqlSafety.h01_clean_range_in_safe' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms DjangoCodeCert.Proofs.OrmSqlSafety.h01_clean_range_in_safe

/-- info: 'DjangoCodeCert.Proofs.OrmSqlSafety.h01_clean_range_rejects_non2_rhs' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms DjangoCodeCert.Proofs.OrmSqlSafety.h01_clean_range_rejects_non2_rhs

/-- info: 'DjangoCodeCert.Proofs.OrmSqlSafety.h01_clean_rejects_zip_mismatch' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms DjangoCodeCert.Proofs.OrmSqlSafety.h01_clean_rejects_zip_mismatch

/-- info: 'DjangoCodeCert.Proofs.OrmSqlSafety.h02_clean_alias_safe' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms DjangoCodeCert.Proofs.OrmSqlSafety.h02_clean_alias_safe

/-- info: 'DjangoCodeCert.Proofs.OrmSqlSafety.h02_clean_rejects_dot_in_filtered_relation' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms DjangoCodeCert.Proofs.OrmSqlSafety.h02_clean_rejects_dot_in_filtered_relation

/-- info: 'DjangoCodeCert.Proofs.OrmSqlSafety.h02_clean_rejects_ctrl_byte' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms DjangoCodeCert.Proofs.OrmSqlSafety.h02_clean_rejects_ctrl_byte

/-- info: 'DjangoCodeCert.Proofs.HttpCacheAuthz.h03_clean_cache_uri_safe' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms DjangoCodeCert.Proofs.HttpCacheAuthz.h03_clean_cache_uri_safe

/-- info: 'DjangoCodeCert.Proofs.HttpCacheAuthz.h03_clean_cache_key_injective' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms DjangoCodeCert.Proofs.HttpCacheAuthz.h03_clean_cache_key_injective

/-- info: 'DjangoCodeCert.Proofs.HttpCacheAuthz.h04_clean_formset_pk_authz_safe' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms DjangoCodeCert.Proofs.HttpCacheAuthz.h04_clean_formset_pk_authz_safe

/-- info: 'DjangoCodeCert.Proofs.HttpCacheAuthz.m02_clean_formset_invariant_under_py_o' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms DjangoCodeCert.Proofs.HttpCacheAuthz.m02_clean_formset_invariant_under_py_o

/-- info: 'DjangoCodeCert.Proofs.HttpCacheAuthz.h04_clean_formset_obs_sys_safe' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms DjangoCodeCert.Proofs.HttpCacheAuthz.h04_clean_formset_obs_sys_safe

/-- info: 'DjangoCodeCert.Proofs.HtmlHeaderBounds.h05_clean_truncator_safe' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms DjangoCodeCert.Proofs.HtmlHeaderBounds.h05_clean_truncator_safe

/-- info: 'DjangoCodeCert.Proofs.HtmlHeaderBounds.h05_clean_escapes_exact_boundary' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms DjangoCodeCert.Proofs.HtmlHeaderBounds.h05_clean_escapes_exact_boundary

/-- info: 'DjangoCodeCert.Proofs.HtmlHeaderBounds.h06_clean_header_param_linear_safe' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms DjangoCodeCert.Proofs.HtmlHeaderBounds.h06_clean_header_param_linear_safe

/-- info: 'DjangoCodeCert.Proofs.HtmlHeaderBounds.h06_clean_header_length_bounded' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms DjangoCodeCert.Proofs.HtmlHeaderBounds.h06_clean_header_length_bounded

/-- info: 'DjangoCodeCert.Proofs.UploadAuthHardening.h07_clean_multipart_mem_safe' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms DjangoCodeCert.Proofs.UploadAuthHardening.h07_clean_multipart_mem_safe

/-- info: 'DjangoCodeCert.Proofs.UploadAuthHardening.h07_clean_base64_carry_lt_four' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms DjangoCodeCert.Proofs.UploadAuthHardening.h07_clean_base64_carry_lt_four

/-- info: 'DjangoCodeCert.Proofs.UploadAuthHardening.h07_clean_upload_obs_sys_safe' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms DjangoCodeCert.Proofs.UploadAuthHardening.h07_clean_upload_obs_sys_safe

/-- info: 'DjangoCodeCert.Proofs.UploadAuthHardening.h07_clean_upload_processed_reachable_mono' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms DjangoCodeCert.Proofs.UploadAuthHardening.h07_clean_upload_processed_reachable_mono

/-- info: 'DjangoCodeCert.Proofs.UploadAuthHardening.h08_clean_modwsgi_const_work_safe' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms DjangoCodeCert.Proofs.UploadAuthHardening.h08_clean_modwsgi_const_work_safe

/-- info: 'DjangoCodeCert.Proofs.UploadAuthHardening.h08_clean_modwsgi_work_indistinguishable' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms DjangoCodeCert.Proofs.UploadAuthHardening.h08_clean_modwsgi_work_indistinguishable

/-- info: 'DjangoCodeCert.Proofs.UploadAuthHardening.h08_clean_work_add_no_overflow' depends on axioms: [propext] -/
#guard_msgs (whitespace := lax) in
#print axioms DjangoCodeCert.Proofs.UploadAuthHardening.h08_clean_work_add_no_overflow

/-- info: 'DjangoCodeCert.Proofs.Compositional.p5_four_pillar_safe' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms DjangoCodeCert.Proofs.Compositional.p5_four_pillar_safe

/-- info: 'DjangoCodeCert.Proofs.Compositional.p5_dual_tcb_anti_goodhart' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms DjangoCodeCert.Proofs.Compositional.p5_dual_tcb_anti_goodhart

/-- info: 'DjangoCodeCert.Proofs.Compositional.p5_dual_tcb_v160_dominance' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms DjangoCodeCert.Proofs.Compositional.p5_dual_tcb_v160_dominance

/-- info: 'DjangoCodeCert.Proofs.Compositional.p5_dual_tcb_gaming_witness' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms DjangoCodeCert.Proofs.Compositional.p5_dual_tcb_gaming_witness

/-- info: 'DjangoCodeCert.Proofs.Compositional.p5_django_master_crown' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms DjangoCodeCert.Proofs.Compositional.p5_django_master_crown

/-- info: 'DjangoCodeCert.Proofs.Compositional.p5_certcomb_four_pillar_zip_sound' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms DjangoCodeCert.Proofs.Compositional.p5_certcomb_four_pillar_zip_sound

/-- info: 'DjangoCodeCert.Proofs.Compositional.p5_pairwise_witness_disjoint_w1_w8' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms DjangoCodeCert.Proofs.Compositional.p5_pairwise_witness_disjoint_w1_w8

/-- info: 'DjangoCodeCert.Spec.VectorSchema.dj_self_parity_all_match_160' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms DjangoCodeCert.Spec.VectorSchema.dj_self_parity_all_match_160

/-- info: 'DjangoCodeCert.BugInjection.dj_all_ten_bugs_disproved' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms DjangoCodeCert.BugInjection.dj_all_ten_bugs_disproved

/-- info: 'DjangoCodeCert.BugInjection.Historical.H01.h01_buggy_refutes_range_in_safety' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms DjangoCodeCert.BugInjection.Historical.H01.h01_buggy_refutes_range_in_safety

/-- info: 'DjangoCodeCert.BugInjection.Historical.H02.h02_buggy_refutes_alias_safety' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms DjangoCodeCert.BugInjection.Historical.H02.h02_buggy_refutes_alias_safety

/-- info: 'DjangoCodeCert.BugInjection.Historical.H03.h03_buggy_refutes_cache_separation' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms DjangoCodeCert.BugInjection.Historical.H03.h03_buggy_refutes_cache_separation

/-- info: 'DjangoCodeCert.BugInjection.Historical.H04.h04_obs_sys_buggy_refutes_safe' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms DjangoCodeCert.BugInjection.Historical.H04.h04_obs_sys_buggy_refutes_safe

/-- info: 'DjangoCodeCert.BugInjection.Historical.H05.h05_buggy_refutes_exact_boundary_escape' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms DjangoCodeCert.BugInjection.Historical.H05.h05_buggy_refutes_exact_boundary_escape

/-- info: 'DjangoCodeCert.BugInjection.Historical.H06.h06_buggy_refutes_linear_scan' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms DjangoCodeCert.BugInjection.Historical.H06.h06_buggy_refutes_linear_scan

/-- info: 'DjangoCodeCert.BugInjection.Historical.H07.h07_obs_sys_buggy_refutes_safe' depends on axioms: [propext] -/
#guard_msgs (whitespace := lax) in
#print axioms DjangoCodeCert.BugInjection.Historical.H07.h07_obs_sys_buggy_refutes_safe

/-- info: 'DjangoCodeCert.BugInjection.Historical.H08.h08_buggy_refutes_const_work' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms DjangoCodeCert.BugInjection.Historical.H08.h08_buggy_refutes_const_work

/-- info: 'DjangoCodeCert.BugInjection.Mutants.M01.m01_buggy_refutes_range_arity' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms DjangoCodeCert.BugInjection.Mutants.M01.m01_buggy_refutes_range_arity

/-- info: 'DjangoCodeCert.BugInjection.Mutants.M02.m02_obs_sys_buggy_refutes_safe' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms DjangoCodeCert.BugInjection.Mutants.M02.m02_obs_sys_buggy_refutes_safe
