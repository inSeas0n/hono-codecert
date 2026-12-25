/-
  Negative Control `neg_10_m1_linear_proto_param.lean` — MUST fail type-checking via ground `by decide` falsification.
-/
import HonoCodeCert.BugInjection.Mutants.M1.Witness

open HonoCodeCert.Spec.P1 HonoCodeCert.BugInjection.Mutants.M1

theorem neg_10_must_fail : (hcEvalM1Buggy linearProtoParamInputW).routeAccepted = false := by decide
