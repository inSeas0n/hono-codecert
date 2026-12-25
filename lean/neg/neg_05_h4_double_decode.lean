/-
  Negative Control `neg_05_h4_double_decode.lean` — MUST fail type-checking via ground `by decide` falsification.
-/
import HonoCodeCert.BugInjection.Historical.H4.Witness

open HonoCodeCert.Spec.P2 HonoCodeCert.BugInjection.Historical.H4

theorem neg_05_must_fail : (hcEvalH4Buggy doubleDecodeInputW).decodePasses ≤ 1 := by decide
