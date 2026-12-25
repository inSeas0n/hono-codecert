/-
  BugInjection H8 Disproof — Reverted signed-cookie verifier accepts non-canonical Base64 MAC
  AND leaves JSX `scriptNonce` unescaped (`990fd654bdb0` + `aeb5e626edf4`).
-/
import Vendor.ConstellationCoreSingle
import HonoCodeCert.Spec.HttpSemanticsCrypto
import HonoCodeCert.BugInjection.Historical.H8.Witness

namespace HonoCodeCert.BugInjection.Historical.H8

open HonoCodeCert.Spec
open HonoCodeCert.Spec.P4
open ConstellationCore.CryptoPrim
open ConstellationCore.BugCert

theorem buggy_accepts_malleable_b64 :
    (hcEvalH8Buggy malleableCookieNonceInputW).cookieAccepted = true := by
  dsimp only [hcEvalH8Buggy, malleableCookieNonceInputW]
  rw [sha256_abc_nist]
  rfl

theorem buggy_not_safe :
    ¬ (let o := hcEvalH8Buggy malleableCookieNonceInputW
       H8SignedCookieNonceSpec o.macMatches o.b64Canonical o.nonceHasSpecial
         o.nonceEscaped o.cookieAccepted malleableCookieNonceInputW.scriptRendered) := by
  intro h
  have hCanon : (hcEvalH8Buggy malleableCookieNonceInputW).b64Canonical = true :=
    (h.1 buggy_accepts_malleable_b64).2
  cases hCanon

theorem buggy_leaves_nonce_unescaped :
    (hcEvalH8Buggy malleableCookieNonceInputW).nonceEscaped = false := rfl

theorem buggy_not_forall_safe :
    ¬ (∀ inp, (let o := hcEvalH8Buggy inp; !o.cookieAccepted || o.b64Canonical) = true) := by
  refine disproof_forall_bool
    (fun inp => let o := hcEvalH8Buggy inp; !o.cookieAccepted || o.b64Canonical)
    malleableCookieNonceInputW ?_
  dsimp only
  rw [buggy_accepts_malleable_b64]
  rfl

end HonoCodeCert.BugInjection.Historical.H8
