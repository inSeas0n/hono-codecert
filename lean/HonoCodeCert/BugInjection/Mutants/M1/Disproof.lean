/-
  BugInjection M1 Disproof — Mutant `LinearRouter` accepts `/:__proto__` violating `H1ProtoRouterSpec`.
-/
import Vendor.ConstellationCoreSingle
import HonoCodeCert.Spec.RouterBoundary
import HonoCodeCert.BugInjection.Mutants.M1.Witness

namespace HonoCodeCert.BugInjection.Mutants.M1

open HonoCodeCert.Spec
open HonoCodeCert.Spec.P1
open ConstellationCore.BugCert

theorem buggy_not_safe :
    ¬ (let o := hcEvalM1Buggy linearProtoParamInputW
       H1ProtoRouterSpec o.isProtoMethod o.isProtoParam o.hasRegexBackref
         o.routeAccepted o.protoPolluted) := by
  intro h
  have hp : (hcEvalM1Buggy linearProtoParamInputW).protoPolluted = false := h.2
  cases hp

theorem mutant_not_forall_safe :
    ¬ (∀ inp, (let o := hcEvalM1Buggy inp; !o.protoPolluted) = true) :=
  disproof_forall_bool (fun inp => !(hcEvalM1Buggy inp).protoPolluted) linearProtoParamInputW rfl

end HonoCodeCert.BugInjection.Mutants.M1
