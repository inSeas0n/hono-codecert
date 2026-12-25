/-
  BugInjection H2 Disproof — Reverted `mount()`/`getPath()` violates `H2MountGetPathSpec`.
-/
import Vendor.ConstellationCoreSingle
import HonoCodeCert.Spec.RouterBoundary
import HonoCodeCert.BugInjection.Historical.H2.Witness

namespace HonoCodeCert.BugInjection.Historical.H2

open HonoCodeCert.Spec
open HonoCodeCert.Spec.P1
open ConstellationCore.BugCert

theorem buggy_not_safe :
    ¬ (let o := hcEvalH2Buggy schemelessMountInputW
       H2MountGetPathSpec schemelessMountInputW.mountTrailingStar
         (hcIsSchemelessUrl schemelessMountInputW.requestUrl)
         schemelessMountInputW.reqInProtectedPrefix
         o.firstSegDropped o.forwardedOutsideScope o.authMwExecuted) := by
  intro h
  have hDrop : (hcEvalH2Buggy schemelessMountInputW).firstSegDropped = false := h.1 rfl
  cases hDrop

theorem buggy_not_forall_safe :
    ¬ (∀ inp, (let o := hcEvalH2Buggy inp; !o.firstSegDropped && !o.forwardedOutsideScope) = true) :=
  disproof_forall_bool
    (fun inp => let o := hcEvalH2Buggy inp; !o.firstSegDropped && !o.forwardedOutsideScope)
    schemelessMountInputW rfl

theorem buggy_drops_admin_segment :
    hcGetPathBuggy schemelessMountInputW.requestUrl = [47, 115, 101, 99, 114, 101, 116] := rfl

end HonoCodeCert.BugInjection.Historical.H2
