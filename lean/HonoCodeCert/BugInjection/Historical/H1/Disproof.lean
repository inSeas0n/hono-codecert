/-
  BugInjection H1 Disproof — Reverted `TrieRouter` violates `H1ProtoRouterSpec`
  (`ConstellationCore.BugCert.disproof_forall_bool`).
-/
import Vendor.ConstellationCoreSingle
import HonoCodeCert.Spec.RouterBoundary
import HonoCodeCert.BugInjection.Historical.H1.Witness

namespace HonoCodeCert.BugInjection.Historical.H1

open HonoCodeCert.Spec
open HonoCodeCert.Spec.P1
open ConstellationCore.BugCert

theorem buggy_not_safe :
    ¬ (let o := hcEvalH1Buggy protoMethodInputW
       H1ProtoRouterSpec o.isProtoMethod o.isProtoParam o.hasRegexBackref
         o.routeAccepted o.protoPolluted) := by
  intro h
  have hp : (hcEvalH1Buggy protoMethodInputW).protoPolluted = false := h.2
  cases hp

theorem buggy_not_forall_safe :
    ¬ (∀ inp, (let o := hcEvalH1Buggy inp; !o.protoPolluted) = true) :=
  disproof_forall_bool (fun inp => !(hcEvalH1Buggy inp).protoPolluted) protoMethodInputW rfl

theorem buggy_proto_param_pollutes :
    (hcEvalH1Buggy protoParamInputW).protoPolluted = true := rfl

end HonoCodeCert.BugInjection.Historical.H1
