/-
  Negative Control `neg_09_h8_noncanonical_b64.lean` — MUST fail type-checking via ground `by decide` falsification.
-/
import HonoCodeCert.BugInjection.Historical.H8.Witness

open HonoCodeCert.Spec.P4 HonoCodeCert.BugInjection.Historical.H8

theorem neg_09_must_fail : hcB64TrailingSextetCanonical malleableCookieNonceInputW.lastB64Byte = true := by decide
