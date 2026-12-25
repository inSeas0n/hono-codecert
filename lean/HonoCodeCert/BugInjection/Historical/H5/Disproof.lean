/-
  BugInjection H5 Disproof — Reverted `validator()` exceeds linear step budget (5050 > 216)
  AND accepts multi-media-type headers without validation (`GHSA-fp85` + `GHSA-j3r2`).
-/
import Vendor.ConstellationCoreSingle
import HonoCodeCert.Spec.ValidatorBodyBounds
import HonoCodeCert.BugInjection.Historical.H5.Witness

namespace HonoCodeCert.BugInjection.Historical.H5

open HonoCodeCert.Spec
open HonoCodeCert.Spec.P3
open ConstellationCore.BugCert

theorem buggy_not_safe :
    ¬ (let o := hcEvalH5Buggy multiQuoteMediaInputW
       H5ValidatorBoundsSpec o.nQuotes o.steps o.mediaTypeCount o.validationRan o.requestAccepted) := by
  intro h
  have hRej : (hcEvalH5Buggy multiQuoteMediaInputW).requestAccepted = false :=
    h.2.1 (by decide)
  cases hRej

theorem buggy_steps_exceed_linear_budget :
    (hcEvalH5Buggy multiQuoteMediaInputW).steps = 5050 ∧
    2 * (hcEvalH5Buggy multiQuoteMediaInputW).nQuotes + 16 < (hcEvalH5Buggy multiQuoteMediaInputW).steps :=
  ⟨rfl, by decide⟩

theorem buggy_not_forall_linear :
    ¬ (∀ inp, decide ((hcEvalH5Buggy inp).steps ≤ 2 * (hcEvalH5Buggy inp).nQuotes + 16) = true) :=
  disproof_forall_bool
    (fun inp => decide ((hcEvalH5Buggy inp).steps ≤ 2 * (hcEvalH5Buggy inp).nQuotes + 16))
    multiQuoteMediaInputW rfl

end HonoCodeCert.BugInjection.Historical.H5
