/-
  BugInjection H8 NonVacuity — Separates clean canonical Base64 + escaped nonce from reverted H8
  using `ConstellationCore.CryptoPrim.sha256_abc_nist` and `ConstellationCore.BugCert`.
-/
import Vendor.ConstellationCoreSingle
import HonoCodeCert.Proofs.HttpSemanticsCrypto
import HonoCodeCert.BugInjection.Historical.H8.Witness

namespace HonoCodeCert.BugInjection.Historical.H8

open HonoCodeCert.Spec
open HonoCodeCert.Spec.P4
open ConstellationCore.CryptoPrim
open ConstellationCore.BugCert

theorem clean_accepts_canonical_and_rejects_malleable :
    (hcEvalH8Clean benignCookieNonceInputW).cookieAccepted = true ∧
    (hcEvalH8Clean malleableCookieNonceInputW).cookieAccepted = false ∧
    (hcEvalH8Clean malleableCookieNonceInputW).nonceEscaped = true := by
  refine ⟨?_, ?_, ?_⟩
  · dsimp only [hcEvalH8Clean, benignCookieNonceInputW]
    rw [sha256_abc_nist]
    rfl
  · dsimp only [hcEvalH8Clean, malleableCookieNonceInputW]
    rw [sha256_abc_nist]
    rfl
  · dsimp only [hcEvalH8Clean, malleableCookieNonceInputW]
    rfl

theorem clean_ne_buggy_h8 : hcEvalH8Clean ≠ hcEvalH8Buggy := by
  refine nonvacuous_separates hcEvalH8Clean hcEvalH8Buggy malleableCookieNonceInputW ?_
  refine disproof_of_proj_ne (fun o => o.cookieAccepted) ?_
  have hc : (hcEvalH8Clean malleableCookieNonceInputW).cookieAccepted = false :=
    clean_accepts_canonical_and_rejects_malleable.2.1
  have hb : (hcEvalH8Buggy malleableCookieNonceInputW).cookieAccepted = true := by
    dsimp only [hcEvalH8Buggy, malleableCookieNonceInputW]
    rw [sha256_abc_nist]
    rfl
  rw [hc, hb]
  exact Bool.noConfusion

end HonoCodeCert.BugInjection.Historical.H8
