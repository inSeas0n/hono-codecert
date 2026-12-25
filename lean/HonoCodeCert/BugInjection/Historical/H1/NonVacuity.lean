/-
  BugInjection H1 NonVacuity — Separates clean v5.0.5 from reverted `GHSA-656w-x92q-369m`
  using `ConstellationCore.BugCert.clean_ne_buggy_of_bool_witness`.
-/
import Vendor.ConstellationCoreSingle
import HonoCodeCert.Proofs.RouterBoundary
import HonoCodeCert.BugInjection.Historical.H1.Witness

namespace HonoCodeCert.BugInjection.Historical.H1

open HonoCodeCert.Spec
open HonoCodeCert.Spec.P1
open ConstellationCore.BugCert

theorem clean_accepts_benign : (hcEvalH1Clean benignRouteInputW).routeAccepted = true := rfl

theorem clean_rejects_proto_method_witness :
    (hcEvalH1Clean protoMethodInputW).routeAccepted = false ∧
    (hcEvalH1Clean protoMethodInputW).protoPolluted = false := ⟨rfl, rfl⟩

theorem clean_ne_buggy_h1 : hcEvalH1Clean ≠ hcEvalH1Buggy :=
  nonvacuous_separates hcEvalH1Clean hcEvalH1Buggy protoMethodInputW
    (disproof_of_proj_ne (fun o => o.protoPolluted) (by decide))

end HonoCodeCert.BugInjection.Historical.H1
