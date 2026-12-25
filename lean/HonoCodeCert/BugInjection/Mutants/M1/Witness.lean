/-
  BugInjection M1 Witness (Structural Mutant):
  `LinearRouter` accepts route parameter `":__proto__"` when `hasProtoParam` guard is dropped.
-/
import HonoCodeCert.Spec.RouterBoundary

namespace HonoCodeCert.BugInjection.Mutants.M1

open HonoCodeCert.Spec
open HonoCodeCert.Spec.P1

def linearProtoParamInputW : H1RouteInput :=
  { router := .linear
    methodName := [71, 69, 84]
    routeSegs := [[117, 115, 101, 114, 115], 58 :: hcProtoBytes]
    regexConstraint := [] }

end HonoCodeCert.BugInjection.Mutants.M1
