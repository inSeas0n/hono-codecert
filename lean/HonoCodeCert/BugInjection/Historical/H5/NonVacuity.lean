/-
  BugInjection H5 NonVacuity — Clean `validator()` accepts valid single-media JSON and
  separates cleanly from quadratic/multi-media-bypassing buggy `validator()`.
-/
import Vendor.ConstellationCoreSingle
import HonoCodeCert.Proofs.ValidatorBodyBounds
import HonoCodeCert.BugInjection.Historical.H5.Witness

namespace HonoCodeCert.BugInjection.Historical.H5

open HonoCodeCert.Spec
open HonoCodeCert.Spec.P3
open ConstellationCore.BugCert

theorem clean_accepts_benign_json :
    (hcEvalH5Clean benignValidatorInputW).requestAccepted = true ∧
    (hcEvalH5Clean multiQuoteMediaInputW).requestAccepted = false := ⟨rfl, rfl⟩

theorem clean_ne_buggy_h5 : hcEvalH5Clean ≠ hcEvalH5Buggy :=
  nonvacuous_separates hcEvalH5Clean hcEvalH5Buggy multiQuoteMediaInputW
    (disproof_of_proj_ne (fun o => o.steps) (by decide))

end HonoCodeCert.BugInjection.Historical.H5
