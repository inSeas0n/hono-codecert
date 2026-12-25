/-
  BugInjection H4 NonVacuity — Clean `serveStatic` accepts literal `%25` while rejecting `%2e%2e`.
-/
import Vendor.ConstellationCoreSingle
import HonoCodeCert.Proofs.RouterStaticConfinement
import HonoCodeCert.BugInjection.Historical.H4.Witness

namespace HonoCodeCert.BugInjection.Historical.H4

open HonoCodeCert.Spec
open HonoCodeCert.Spec.P2
open ConstellationCore.BugCert

theorem clean_serves_benign_literal_percent :
    (hcEvalH4Clean benignPercentInputW).pathServed = true ∧
    (hcEvalH4Clean doubleDecodeInputW).pathServed = false ∧
    (hcEvalH4Clean rewriteEscapeInputW).pathServed = false := ⟨rfl, rfl, rfl⟩

theorem clean_ne_buggy_h4 : hcEvalH4Clean ≠ hcEvalH4Buggy :=
  nonvacuous_separates hcEvalH4Clean hcEvalH4Buggy doubleDecodeInputW
    (disproof_of_proj_ne (fun o => o.pathServed) (by decide))

end HonoCodeCert.BugInjection.Historical.H4
