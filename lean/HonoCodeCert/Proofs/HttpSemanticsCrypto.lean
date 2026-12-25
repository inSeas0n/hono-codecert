/-
  HonoCodeCert.Proofs.HttpSemanticsCrypto — Pillar P4 Proofs (H7, H8)
  Pure-Init Lean 4.37.0 (0 sorry, 0 Classical.choice, 0 Quot.sound, axioms <= {propext}).
-/
import HonoCodeCert.Spec.HttpSemanticsCrypto

namespace HonoCodeCert.Proofs.P4

open HonoCodeCert.Spec
open HonoCodeCert.Spec.P4
open ConstellationCore.Protocol
open ConstellationCore.BugCert
open ConstellationCore.CryptoPrim

/-- Dispatched clean H7 state invariant. -/
def hcH7StateSafe (s : HeadOverrideState) : Prop :=
  s.dispatched = true →
    H7HeadCancelOverrideSpec s.method s.hasBodyStream s.overrideRequested
      s.bodyCanceled s.methodOverridden

/-- Clean H7 step preserves `hcH7StateSafe`. -/
theorem h7_clean_step_preserves_safe :
    ∀ s s', hcH7StateSafe s → H7StepClean s s' → hcH7StateSafe s' := by
  intro s s' _ hStep
  cases hStep with
  | dispatch _ =>
    intro _
    dsimp only [H7HeadCancelOverrideSpec]
    refine ⟨?_, ?_⟩
    · intro hHead hBody
      rw [hHead, hBody]
      rfl
    · intro hHO hOv
      cases hHO with
      | inl hHead => rw [hHead, hOv]; rfl
      | inr hOpt => rw [hOpt, hOv]; rfl

/-- Any state satisfying `hcH7StateSafe` has `hcH7Violation s = false`. -/
theorem h7_safe_implies_no_violation (s : HeadOverrideState) (hSafe : hcH7StateSafe s) :
    hcH7Violation s = false := by
  unfold hcH7Violation
  cases hDisp : s.dispatched
  · rfl
  · have hSpec := hSafe hDisp
    cases hm : s.method
    · rfl
    · rfl
    · rfl
    · rfl
    · cases hb : s.hasBodyStream
      · cases hov : s.overrideRequested
        · rfl
        · have hNoOv : s.methodOverridden = false := hSpec.2 (Or.inl hm) hov
          rw [hNoOv]; rfl
      · have hCan : s.bodyCanceled = true := hSpec.1 hm hb
        rw [hCan]
        cases hov : s.overrideRequested
        · rfl
        · have hNoOv : s.methodOverridden = false := hSpec.2 (Or.inl hm) hov
          rw [hNoOv]; rfl
    · cases hov : s.overrideRequested
      · rfl
      · have hNoOv : s.methodOverridden = false := hSpec.2 (Or.inr hm) hov
        rw [hNoOv]; rfl
    · rfl
    · rfl

/-- Universal reachability safety for clean H7 observed transition system
    via `ConstellationCore.BugCert.obsSys_clean_safe` (`GHSA-mw99` + `7b23ea05`). -/
theorem h7_clean_obs_safe (m : HttpMethod) (hasBody ovReq : Bool) :
    ∀ os, Reachable (hcH7SysClean m hasBody ovReq) os → noViolation os := by
  refine obsSys_clean_safe (initCore := hcH7Init m hasBody ovReq) (rawStep := H7StepClean)
    (viol := hcH7Violation) ?_ ?_
  · intro s hInit
    rw [hInit]
    rfl
  · intro s s' hStep
    apply h7_safe_implies_no_violation s'
    cases hStep with
    | dispatch hNotYet =>
      exact h7_clean_step_preserves_safe s _ (fun h => by rw [h] at hNotYet; cases hNotYet)
        (H7StepClean.dispatch s hNotYet)

/-- Universal Tier-1 soundness for executable `hcEvalH7Clean`. -/
theorem h7_clean_satisfies_spec (m : HttpMethod) (hasBody ovReq : Bool) :
    let out := hcEvalH7Clean m hasBody ovReq
    H7HeadCancelOverrideSpec out.method out.hasBodyStream out.overrideRequested
      out.bodyCanceled out.methodOverridden := by
  dsimp only [hcEvalH7Clean, H7HeadCancelOverrideSpec]
  refine ⟨?_, ?_⟩
  · intro hHead hBody
    rw [hHead, hBody]; rfl
  · intro hHO hOv
    cases hHO with
    | inl hHead => rw [hHead, hOv]; rfl
    | inr hOpt => rw [hOpt, hOv]; rfl

/-- Helper: `hcHasHtmlSpecial` distributes over list append. -/
theorem hcHasHtmlSpecial_append : ∀ (xs ys : List Nat),
    hcHasHtmlSpecial (xs ++ ys) = (hcHasHtmlSpecial xs || hcHasHtmlSpecial ys)
  | [], ys => by rfl
  | x :: xs, ys => by
    change (hcIsHtmlSpecialByte x || hcHasHtmlSpecial (xs ++ ys)) =
      ((hcIsHtmlSpecialByte x || hcHasHtmlSpecial xs) || hcHasHtmlSpecial ys)
    rw [hcHasHtmlSpecial_append xs ys, Bool.or_assoc]

/-- Structural induction proving `hcEscapeHtmlBytes` eliminates every HTML attribute/tag
    breakout byte (`"`, `'`, `<`, `>`) from JSX `scriptNonce` strings (`aeb5e626edf4`). -/
theorem hcEscapeHtmlBytes_no_special : ∀ (bs : List Nat),
    hcHasHtmlSpecial (hcEscapeHtmlBytes bs) = false
  | [] => rfl
  | b :: rest => by
    unfold hcEscapeHtmlBytes
    cases h34 : decide (b = 34)
    · cases h38 : decide (b = 38)
      · cases h39 : decide (b = 39)
        · cases h60 : decide (b = 60)
          · cases h62 : decide (b = 62)
            · change (hcIsHtmlSpecialByte b || hcHasHtmlSpecial (hcEscapeHtmlBytes rest)) = false
              have hNotSp : hcIsHtmlSpecialByte b = false := by
                unfold hcIsHtmlSpecialByte
                rw [h34, h39, h60, h62]; rfl
              rw [hNotSp, hcEscapeHtmlBytes_no_special rest]; rfl
            · change hcHasHtmlSpecial ([38, 103, 116, 59] ++ hcEscapeHtmlBytes rest) = false
              rw [hcHasHtmlSpecial_append, hcEscapeHtmlBytes_no_special rest]; rfl
          · change hcHasHtmlSpecial ([38, 108, 116, 59] ++ hcEscapeHtmlBytes rest) = false
            rw [hcHasHtmlSpecial_append, hcEscapeHtmlBytes_no_special rest]; rfl
        · change hcHasHtmlSpecial ([38, 35, 51, 57, 59] ++ hcEscapeHtmlBytes rest) = false
          rw [hcHasHtmlSpecial_append, hcEscapeHtmlBytes_no_special rest]; rfl
      · change hcHasHtmlSpecial ([38, 97, 109, 112, 59] ++ hcEscapeHtmlBytes rest) = false
        rw [hcHasHtmlSpecial_append, hcEscapeHtmlBytes_no_special rest]; rfl
    · change hcHasHtmlSpecial ([38, 113, 117, 111, 116, 59] ++ hcEscapeHtmlBytes rest) = false
      rw [hcHasHtmlSpecial_append, hcEscapeHtmlBytes_no_special rest]; rfl

/-- Universal Tier-1 soundness for Pillar P4 H8: clean signed cookie verification + JSX
    `scriptNonce` escaping satisfies `H8SignedCookieNonceSpec` (`990fd654` + `aeb5e626`). -/
theorem h8_clean_satisfies_spec (inp : H8CookieNonceInput) :
    let out := hcEvalH8Clean inp
    H8SignedCookieNonceSpec out.macMatches out.b64Canonical out.nonceHasSpecial
      out.nonceEscaped out.cookieAccepted inp.scriptRendered := by
  dsimp only [hcEvalH8Clean, H8SignedCookieNonceSpec]
  refine ⟨?_, ?_⟩
  · intro hAcc
    cases hM : digestEq (sha256Bytes inp.msgBytes) inp.claimedDigest <;>
    cases hC : hcB64TrailingSextetCanonical inp.lastB64Byte
    · rw [hM, hC] at hAcc; cases hAcc
    · rw [hM, hC] at hAcc; cases hAcc
    · rw [hM, hC] at hAcc; cases hAcc
    · exact ⟨rfl, rfl⟩
  · intro _ _
    rw [hcEscapeHtmlBytes_no_special inp.nonceBytes]
    rfl

/-- Non-canonical Base64 trailing sextet (`val % 4 ≠ 0`) is rejected even when the
    underlying SHA-256 MAC digest matches (`990fd654bdb0`). -/
theorem h8_noncanonical_b64_rejected (inp : H8CookieNonceInput)
    (hNonCanon : hcB64TrailingSextetCanonical inp.lastB64Byte = false) :
    (hcEvalH8Clean inp).cookieAccepted = false := by
  dsimp only [hcEvalH8Clean]
  rw [hNonCanon]
  cases digestEq (sha256Bytes inp.msgBytes) inp.claimedDigest <;> rfl

/-- Cryptographic anchor directly consuming `ConstellationCore.CryptoPrim` NIST SHA-256 KATs. -/
theorem h8_crypto_prim_nist_anchored :
    sha256Bytes [] = nistEmptyDigest ∧ sha256Bytes nistAbcBytes = nistAbcDigest :=
  ⟨sha256_empty_nist, sha256_abc_nist⟩

end HonoCodeCert.Proofs.P4
