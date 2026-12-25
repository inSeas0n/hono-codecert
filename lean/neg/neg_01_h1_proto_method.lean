/-
  Negative Control `neg_01_h1_proto_method.lean` — MUST fail type-checking via ground `by decide` falsification.
-/
import HonoCodeCert.BugInjection.Historical.H1.Witness

open HonoCodeCert.Spec.P1 HonoCodeCert.BugInjection.Historical.H1

theorem neg_01_must_fail : (hcEvalH1Buggy protoMethodInputW).protoPolluted = false := by decide
