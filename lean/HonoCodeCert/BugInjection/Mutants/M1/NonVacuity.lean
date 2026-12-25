/-
  BugInjection M1 NonVacuity — Separates clean `LinearRouter` from mutant M1.
-/
import Vendor.ConstellationCoreSingle
import HonoCodeCert.Proofs.RouterBoundary
import HonoCodeCert.BugInjection.Mutants.M1.Witness

namespace HonoCodeCert.BugInjection.Mutants.M1

open HonoCodeCert.Spec
open HonoCodeCert.Spec.P1
open ConstellationCore.BugCert

theorem clean_rejects_linear_proto_param :
    (hcEvalH1Clean linearProtoParamInputW).routeAccepted = false := rfl

theorem clean_ne_mutant_m1 : hcEvalH1Clean ≠ hcEvalM1Buggy :=
  nonvacuous_separates hcEvalH1Clean hcEvalM1Buggy linearProtoParamInputW
    (disproof_of_proj_ne (fun o => o.routeAccepted) (by decide))

end HonoCodeCert.BugInjection.Mutants.M1
