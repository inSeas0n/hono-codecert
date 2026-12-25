/-
  BugInjection H2 NonVacuity — Separates clean `getPath`/`mount` from reverted H2
  via `ConstellationCore.BugCert.clean_ne_buggy_of_bool_witness`.
-/
import Vendor.ConstellationCoreSingle
import HonoCodeCert.Proofs.RouterBoundary
import HonoCodeCert.BugInjection.Historical.H2.Witness

namespace HonoCodeCert.BugInjection.Historical.H2

open HonoCodeCert.Spec
open HonoCodeCert.Spec.P1
open ConstellationCore.BugCert

theorem clean_preserves_schemeless_path :
    (hcEvalH2Clean schemelessMountInputW).extractedPath = schemelessMountInputW.requestUrl ∧
    (hcEvalH2Clean schemelessMountInputW).authMwExecuted = true := ⟨rfl, rfl⟩

theorem clean_ne_buggy_h2 : hcEvalH2Clean ≠ hcEvalH2Buggy :=
  nonvacuous_separates hcEvalH2Clean hcEvalH2Buggy schemelessMountInputW
    (disproof_of_proj_ne (fun o => o.authMwExecuted) (by decide))

end HonoCodeCert.BugInjection.Historical.H2
