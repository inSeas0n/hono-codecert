/-
  HonoCodeCert.Proofs.Compositional — Pillar P5 Compositional Safety, Dual-TCB & Pairwise Separation
  Directly consumes `ConstellationCore.CertComb`, `ConstellationCore.PairwiseWitness`,
  `ConstellationCore.ByteSec`, `ConstellationCore.BugCert`, and Pillars P1-P4.
  Pure-Init Lean 4.37.0 (0 sorry, 0 Classical.choice, 0 Quot.sound, axioms <= {propext}).
-/
import Vendor.ConstellationCoreSingle
import HonoCodeCert.Proofs.RouterBoundary
import HonoCodeCert.Proofs.RouterStaticConfinement
import HonoCodeCert.Proofs.ValidatorBodyBounds
import HonoCodeCert.Proofs.HttpSemanticsCrypto

namespace HonoCodeCert.Proofs.Compositional

open HonoCodeCert.Spec
open HonoCodeCert.Spec.P1
open HonoCodeCert.Spec.P2
open HonoCodeCert.Spec.P3
open HonoCodeCert.Spec.P4
open HonoCodeCert.Proofs.P1
open HonoCodeCert.Proofs.P2
open HonoCodeCert.Proofs.P3
open HonoCodeCert.Proofs.P4
open ConstellationCore.CertComb
open ConstellationCore.PairwiseWitness
open ConstellationCore.ByteSec
open ConstellationCore.BugCert

/-- HN09 Capstone Theorem: Universal 4-pillar conjunction across ALL 8 Hono v5.0.5
    security invariants (`H1`–`H8`) holds simultaneously for arbitrary request inputs. -/
theorem hn09_hono_four_pillar_crown
    (inp1 : H1RouteInput)
    (inp2 : H2MountInput)
    (inp3 : H3MatchInput)
    (inp4 : H4StaticInput)
    (inp5 : H5ValidatorInput) (hJF5 : inp5.isJsonOrFormTarget = true)
    (limit6 : Nat) (chunks6 : List Nat)
    (m7 : HttpMethod) (hasBody7 ovReq7 : Bool)
    (inp8 : H8CookieNonceInput) :
    let o1 := hcEvalH1Clean inp1
    let o2 := hcEvalH2Clean inp2
    let o4 := hcEvalH4Clean inp4
    let o5 := hcEvalH5Clean inp5
    let o6 := hcRunBodyLimitClean limit6 chunks6
    let o7 := hcEvalH7Clean m7 hasBody7 ovReq7
    let o8 := hcEvalH8Clean inp8
    H1ProtoRouterSpec o1.isProtoMethod o1.isProtoParam o1.hasRegexBackref o1.routeAccepted o1.protoPolluted ∧
    H2MountGetPathSpec inp2.mountTrailingStar (hcIsSchemelessUrl inp2.requestUrl)
      inp2.reqInProtectedPrefix o2.firstSegDropped o2.forwardedOutsideScope o2.authMwExecuted ∧
    H3RouterEquivSpec inp3.hasEmptyMidSeg (hcCanonicalMatch inp3)
      (hcTrieMatchClean inp3) (hcLinearMatchClean inp3) ∧
    H4ServeStaticJailSpec o4.decodePasses o4.hasRawPercent inp4.allowPercentInPath
      o4.onlyLiteralPercent o4.rewriteEscapesRoot o4.insideRoot o4.pathServed ∧
    H5ValidatorBoundsSpec o5.nQuotes o5.steps o5.mediaTypeCount o5.validationRan o5.requestAccepted ∧
    H6BodyLimitRamSpec o6.maxLimit o6.retainedBufCount o6.peakRetainedBytes o6.totalReceived o6.accepted ∧
    H7HeadCancelOverrideSpec o7.method o7.hasBodyStream o7.overrideRequested o7.bodyCanceled o7.methodOverridden ∧
    H8SignedCookieNonceSpec o8.macMatches o8.b64Canonical o8.nonceHasSpecial o8.nonceEscaped
      o8.cookieAccepted inp8.scriptRendered :=
  ⟨h1_clean_satisfies_spec inp1,
   h2_clean_satisfies_spec inp2,
   h3_clean_satisfies_spec inp3,
   h4_clean_satisfies_spec inp4,
   h5_clean_satisfies_spec inp5 hJF5,
   h6_exec_clean_satisfies_spec limit6 chunks6,
   h7_clean_satisfies_spec m7 hasBody7 ovReq7,
   h8_clean_satisfies_spec inp8⟩

/-- HN10 Anti-Goodhart Dual-TCB Dominance: If project-owned Tier-1 LOC satisfies `<= 5%`
    excluding vendored `ConstellationCoreSingle.lean` (`5,525` raw lines / `4,492` stripped code LOC),
    then the inclusive full-repo ratio is automatically `<= 5%` (`[]` zero-axiom). -/
theorem hn10_dual_tcb_dominance (tier1 owned vendor : Nat)
    (hExVendor : tier1 * 100 ≤ 5 * owned) :
    tier1 * 100 ≤ 5 * (owned + vendor) := by
  have h1 : 5 * owned ≤ 5 * (owned + vendor) :=
    Nat.mul_le_mul_left 5 (Nat.le_add_right owned vendor)
  exact Nat.le_trans hExVendor h1

/-- Anti-Goodhart gaming refutation witness: a 5,525-raw-line (4,492 stripped code LOC) vendored
    canon CANNOT rescue an 80-LOC Tier-1 breach over a 1,000-LOC project-owned base (`8% > 5%`
    ex-vendor while `1.22% <= 5%` inclusive). -/
theorem hn10_anti_goodhart_gaming_refuted :
    ¬ (80 * 100 ≤ 5 * 1000) ∧ (80 * 100 ≤ 5 * (1000 + 5525)) :=
  ⟨by decide, by decide⟩

/-- Pairwise separation of all 10 HonoCodeCert bug/mutant slot IDs (`H1..H8, M1..M2`)
    directly consuming `ConstellationCore.PairwiseWitness.checkAllNatPairs_sound`. -/
def hcWitnessSlotIds : List Nat := [1, 2, 3, 4, 5, 6, 7, 8, 9, 10]

theorem pairwise_witness_slots_disjoint :
    ∀ i j, (hi : i < hcWitnessSlotIds.length) → (hj : j < hcWitnessSlotIds.length) →
      i < j → decide (hcWitnessSlotIds[i] ≠ hcWitnessSlotIds[j]) = true :=
  checkAllNatPairs_sound (fun a b => decide (a ≠ b)) hcWitnessSlotIds (by decide)

/-- Batch policy verification theorem consuming `ConstellationCore.CertComb.checkAll_sound`. -/
theorem batch_pillar_flags_all_ok (flags : List Bool) (h : checkAll (fun b => b) flags = true) :
    ∀ b, b ∈ flags → b = true :=
  checkAll_sound (fun b => b) flags h

/-- Byte-window slice containment theorem consuming `ConstellationCore.ByteSec.sliceInBounds_sound`. -/
theorem path_prefix_slice_safe (off len cap : Nat) (h : sliceInBounds off len cap = true) :
    noOverflowWindow off len cap :=
  sliceInBounds_sound off len cap h

/-- Parity matrix completeness theorem consuming `ConstellationCore.BugCert.countParityMatches_eq_length_of_allMatch`. -/
theorem parity_rows_exact_agreement (rows : List ParityRow) (h : allParityMatch rows = true) :
    countParityMatches rows = rows.length :=
  countParityMatches_eq_length_of_allMatch rows h

/-- Multi-clause slot summary theorem consuming `ConstellationCore.BugCert.allSlotsPass_sound`. -/
theorem all_bug_slots_verified (slots : List SlotSummary) (h : allSlotsPass slots = true) :
    ∀ s, s ∈ slots → ∀ c, c ∈ s.clauses → c = ClauseResult.pass :=
  allSlotsPass_sound slots h

end HonoCodeCert.Proofs.Compositional
