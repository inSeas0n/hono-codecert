/-
  HonoCodeCert.Proofs.ValidatorBodyBounds — Pillar P3 Proofs (H5, H6, M2)
  Pure-Init Lean 4.37.0 (0 sorry, 0 Classical.choice, 0 Quot.sound, axioms <= {propext}).
-/
import HonoCodeCert.Spec.ValidatorBodyBounds

namespace HonoCodeCert.Proofs.P3

open HonoCodeCert.Spec
open HonoCodeCert.Spec.P3
open ConstellationCore.Protocol
open ConstellationCore.BugCert

private theorem hcQuoteScanStepsClean_le_quotes :
    ∀ (ct : List Nat), hcQuoteScanStepsClean ct ≤ hcCountQuotes ct + 1
  | [] => Nat.le_refl 1
  | b :: rest => by
    unfold hcQuoteScanStepsClean hcCountQuotes
    cases hSemi : decide (b = 59)
    · have ih := hcQuoteScanStepsClean_le_quotes rest
      cases hQ : decide (b = 34)
      · change 0 + hcQuoteScanStepsClean rest ≤ 0 + hcCountQuotes rest + 1
        rw [Nat.zero_add, Nat.zero_add]
        exact ih
      · change 1 + hcQuoteScanStepsClean rest ≤ 1 + hcCountQuotes rest + 1
        rw [Nat.add_assoc]
        exact Nat.add_le_add_left ih 1
    · change 1 ≤ (if decide (b = 34) = true then 1 else 0) + hcCountQuotes rest + 1
      exact Nat.le_add_left 1 _

/-- Constructive structural-induction bound: for every raw `Content-Type` byte sequence `ct`,
    `hcQuoteScanStepsClean ct ≤ 2 * hcCountQuotes ct + 16` (`[]` zero-axiom). -/
theorem hc_linear_quote_bound (ct : List Nat) :
    hcQuoteScanStepsClean ct ≤ 2 * hcCountQuotes ct + 16 := by
  have hScan : hcQuoteScanStepsClean ct ≤ hcCountQuotes ct + 1 :=
    hcQuoteScanStepsClean_le_quotes ct
  have hDouble : hcCountQuotes ct ≤ 2 * hcCountQuotes ct := by
    rw [Nat.two_mul]
    exact Nat.le_add_right (hcCountQuotes ct) (hcCountQuotes ct)
  have hConst : (1 : Nat) ≤ 16 := by decide
  exact Nat.le_trans hScan (Nat.add_le_add hDouble hConst)

/-- Universal Tier-1 soundness for Pillar P3 H5: clean `validator()` (`6a158d48` + `dd26925b`)
    runs in strictly linear work and rejects multi-media-type headers on `json`/`form` targets. -/
theorem h5_clean_satisfies_spec (inp : H5ValidatorInput)
    (hTarget : inp.isJsonOrFormTarget = true) :
    let out := hcEvalH5Clean inp
    H5ValidatorBoundsSpec out.nQuotes out.steps out.mediaTypeCount
      out.validationRan out.requestAccepted := by
  dsimp only [hcEvalH5Clean, H5ValidatorBoundsSpec]
  refine ⟨hc_linear_quote_bound inp.rawHeaderBytes, ?_, ?_⟩
  · intro hMulti
    rw [hTarget]
    have hd : decide (1 < hcMediaTypeCount inp.rawHeaderBytes) = true := decide_eq_true hMulti
    rw [hd]
    rfl
  · intro hAcc
    cases hRej : (inp.isJsonOrFormTarget && decide (1 < hcMediaTypeCount inp.rawHeaderBytes))
    · rfl
    · rw [hRej] at hAcc
      cases hAcc

/-- Any `Content-Type` header containing a comma before `';'` has `mediaTypeCount > 1`
    and is rejected with HTTP 400 on `json`/`form` targets (`GHSA-j3r2-rrfw-mq2r`). -/
theorem h5_multi_media_rejected (inp : H5ValidatorInput)
    (hTarget : inp.isJsonOrFormTarget = true)
    (hComma : 0 < hcCountCommas (hcExtractMediaType inp.rawHeaderBytes)) :
    (hcEvalH5Clean inp).requestAccepted = false := by
  have hspec := h5_clean_satisfies_spec inp hTarget
  exact hspec.2.1 (Nat.add_lt_add_left hComma 1)

/-- Clean `bodyLimit()` operational states never trigger `hcBodyLimitViolation`. -/
theorem h6_clean_step_preserves_spec (_limit : Nat) :
    ∀ s s', H6BodyLimitRamSpec s.maxLimit s.retainedBufCount s.peakRetainedBytes s.totalReceived s.accepted →
      BodyLimitStepClean s s' →
      H6BodyLimitRamSpec s'.maxLimit s'.retainedBufCount s'.peakRetainedBytes s'.totalReceived s'.accepted := by
  intro s s' hInv hStep
  cases hStep with
  | acceptChunk chunkLen _ hFit =>
    dsimp only [H6BodyLimitRamSpec]
    refine ⟨Nat.le_refl 1, hFit, ?_⟩
    intro hGt
    exact False.elim (Nat.not_lt.mpr hFit hGt)
  | rejectOverflow chunkLen _ _ =>
    dsimp only [H6BodyLimitRamSpec] at hInv ⊢
    exact ⟨hInv.1, hInv.2.1, fun _ => rfl⟩

/-- Any state satisfying `H6BodyLimitRamSpec` has `hcBodyLimitViolation s = false`. -/
theorem h6_spec_implies_no_violation (s : BodyLimitState)
    (hSpec : H6BodyLimitRamSpec s.maxLimit s.retainedBufCount s.peakRetainedBytes s.totalReceived s.accepted) :
    hcBodyLimitViolation s = false := by
  unfold hcBodyLimitViolation
  have h1 : decide (1 < s.retainedBufCount) = false :=
    decide_eq_false (Nat.not_lt.mpr hSpec.1)
  have h2 : decide (s.maxLimit < s.peakRetainedBytes) = false :=
    decide_eq_false (Nat.not_lt.mpr hSpec.2.1)
  rw [h1, h2]
  cases h3 : decide (s.maxLimit < s.totalReceived)
  · rfl
  · have hGt : s.maxLimit < s.totalReceived := of_decide_eq_true h3
    have hAcc : s.accepted = false := hSpec.2.2 hGt
    rw [hAcc]
    rfl

/-- Universal reachability safety for clean `bodyLimit()` observed transition system
    via `ConstellationCore.Protocol.inv_holds_all_reachable` & `ConstellationCore.BugCert.noViolation`. -/
theorem h6_clean_obs_safe (limit : Nat) :
    ∀ os, Reachable (hcBodyLimitSysClean limit) os → noViolation os := by
  have hBoth : ∀ os, Reachable (hcBodyLimitSysClean limit) os →
      noViolation os ∧ H6BodyLimitRamSpec os.core.maxLimit os.core.retainedBufCount
        os.core.peakRetainedBytes os.core.totalReceived os.core.accepted := by
    intro os hr
    exact inv_holds_all_reachable (hcBodyLimitSysClean limit)
      (fun o => noViolation o ∧ H6BodyLimitRamSpec o.core.maxLimit o.core.retainedBufCount
        o.core.peakRetainedBytes o.core.totalReceived o.core.accepted)
      ⟨fun o hInit => by
          have hCore : hcBodyLimitInit limit o.core := hInit.1
          have hSpec : H6BodyLimitRamSpec o.core.maxLimit o.core.retainedBufCount
              o.core.peakRetainedBytes o.core.totalReceived o.core.accepted := by
            rw [hCore]
            dsimp only [H6BodyLimitRamSpec]
            exact ⟨Nat.zero_le 1, Nat.zero_le limit, fun h => False.elim (Nat.not_lt_zero limit h)⟩
          refine ⟨?_, hSpec⟩
          show o.violated = false
          rw [hInit.2]
          exact h6_spec_implies_no_violation o.core hSpec,
       fun o o' hInv hStep => by
          have hSpec' := h6_clean_step_preserves_spec limit o.core o'.core hInv.2 hStep.1
          refine ⟨?_, hSpec'⟩
          show o'.violated = false
          rw [hStep.2, hInv.1, h6_spec_implies_no_violation o'.core hSpec']
          rfl⟩
      os hr
  intro os hr
  exact (hBoth os hr).1

/-- Universal Tier-1 invariant over all reachable states of clean `bodyLimit()`. -/
theorem h6_clean_reachable_satisfies_spec (limit : Nat) :
    ∀ os, Reachable (hcBodyLimitSysClean limit) os →
      H6BodyLimitRamSpec os.core.maxLimit os.core.retainedBufCount
        os.core.peakRetainedBytes os.core.totalReceived os.core.accepted := by
  intro os hr
  exact inv_holds_all_reachable (hcBodyLimitSysClean limit)
    (fun o => H6BodyLimitRamSpec o.core.maxLimit o.core.retainedBufCount
      o.core.peakRetainedBytes o.core.totalReceived o.core.accepted)
    ⟨fun o hInit => by
        dsimp only
        have hCore : hcBodyLimitInit limit o.core := hInit.1
        rw [hCore]
        dsimp only [H6BodyLimitRamSpec]
        exact ⟨Nat.zero_le 1, Nat.zero_le limit, fun h => False.elim (Nat.not_lt_zero limit h)⟩,
     fun o o' hInv hStep => h6_clean_step_preserves_spec limit o.core o'.core hInv hStep.1⟩
    os hr

/-- Step-level byte monotonicity helper for `BodyLimitStepClean`. -/
theorem h6_clean_step_received_mono :
    ∀ s s', BodyLimitStepClean s s' → s.totalReceived ≤ s'.totalReceived := by
  intro s s' hStep
  cases hStep with
  | acceptChunk chunkLen _ _ => exact Nat.le_add_right s.totalReceived chunkLen
  | rejectOverflow chunkLen _ _ => exact Nat.le_add_right s.totalReceived chunkLen

/-- Monotonicity of received byte counter across clean `bodyLimit()` transitions
    (`ConstellationCore.Protocol.EpochMono`). -/
theorem h6_clean_received_epoch_mono (limit : Nat) :
    EpochMono (hcBodyLimitSysClean limit) (fun os => os.core.totalReceived) := by
  intro os os' hStep
  exact h6_clean_step_received_mono os.core os'.core hStep.1

/-- Structural induction proving the executable chunk-stream fold `hcRunBodyLimitClean`
    satisfies `H6BodyLimitRamSpec` for every chunk sequence `chunks : List Nat`. -/
theorem hcRunBodyLimitCleanAux_preserves_spec :
    ∀ (chunks : List Nat) (s : BodyLimitState),
      H6BodyLimitRamSpec s.maxLimit s.retainedBufCount s.peakRetainedBytes s.totalReceived s.accepted →
      let s' := hcRunBodyLimitCleanAux s chunks
      H6BodyLimitRamSpec s'.maxLimit s'.retainedBufCount s'.peakRetainedBytes s'.totalReceived s'.accepted
  | [], s, hInv => hInv
  | c :: cs, s, hInv => by
    unfold hcRunBodyLimitCleanAux
    cases hAcc : s.accepted
    · simpa [hAcc] using hInv
    · dsimp only
      cases hFit : decide (s.totalReceived + c ≤ s.maxLimit)
      · dsimp only [H6BodyLimitRamSpec] at hInv ⊢
        exact ⟨hInv.1, hInv.2.1, fun _ => rfl⟩
      · have hLe : s.totalReceived + c ≤ s.maxLimit := of_decide_eq_true hFit
        apply hcRunBodyLimitCleanAux_preserves_spec cs
        dsimp only [H6BodyLimitRamSpec]
        exact ⟨Nat.le_refl 1, hLe, fun hGt => False.elim (Nat.not_lt.mpr hLe hGt)⟩

/-- Top-level executable soundness for `hcRunBodyLimitClean`. -/
theorem h6_exec_clean_satisfies_spec (limit : Nat) (chunks : List Nat) :
    let s := hcRunBodyLimitClean limit chunks
    H6BodyLimitRamSpec s.maxLimit s.retainedBufCount s.peakRetainedBytes s.totalReceived s.accepted := by
  apply hcRunBodyLimitCleanAux_preserves_spec
  dsimp only [H6BodyLimitRamSpec]
  exact ⟨Nat.zero_le 1, Nat.zero_le limit, fun h => False.elim (Nat.not_lt_zero limit h)⟩

end HonoCodeCert.Proofs.P3
