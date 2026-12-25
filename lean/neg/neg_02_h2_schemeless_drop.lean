/-
  Negative Control `neg_02_h2_schemeless_drop.lean` — MUST fail type-checking via ground `by decide` falsification.
-/
import HonoCodeCert.BugInjection.Historical.H2.Witness

open HonoCodeCert.Spec.P1 HonoCodeCert.BugInjection.Historical.H2

theorem neg_02_must_fail : (hcEvalH2Buggy schemelessMountInputW).firstSegDropped = false := by decide
