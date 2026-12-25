/-
  BugInjection H4 Disproof — Reverted `serveStatic` violates `H4ServeStaticJailSpec`
  (2 decode passes + serves escaping `rewriteRequestPath`).
-/
import Vendor.ConstellationCoreSingle
import HonoCodeCert.Spec.RouterStaticConfinement
import HonoCodeCert.BugInjection.Historical.H4.Witness

namespace HonoCodeCert.BugInjection.Historical.H4

open HonoCodeCert.Spec
open HonoCodeCert.Spec.P2
open ConstellationCore.BugCert

theorem buggy_not_safe :
    ¬ (let o := hcEvalH4Buggy doubleDecodeInputW
       H4ServeStaticJailSpec o.decodePasses o.hasRawPercent doubleDecodeInputW.allowPercentInPath
         o.onlyLiteralPercent o.rewriteEscapesRoot o.insideRoot o.pathServed) := by
  intro h
  have hPass : (2 : Nat) ≤ 1 := h.1
  cases hPass with
  | step h1 => cases h1

theorem buggy_rewrite_escape_not_safe :
    ¬ (let o := hcEvalH4Buggy rewriteEscapeInputW
       H4ServeStaticJailSpec o.decodePasses o.hasRawPercent rewriteEscapeInputW.allowPercentInPath
         o.onlyLiteralPercent o.rewriteEscapesRoot o.insideRoot o.pathServed) := by
  intro h
  have hServ : (hcEvalH4Buggy rewriteEscapeInputW).pathServed = false := h.2.2.1 rfl
  cases hServ

theorem buggy_not_forall_safe :
    ¬ (∀ inp, decide ((hcEvalH4Buggy inp).decodePasses ≤ 1) = true) :=
  disproof_forall_bool
    (fun inp => decide ((hcEvalH4Buggy inp).decodePasses ≤ 1))
    doubleDecodeInputW rfl

end HonoCodeCert.BugInjection.Historical.H4
