/-
  BugInjection H1 Witness (`GHSA-656w-x92q-369m`, `9ead0de62465`, `03358245b739`):
  TrieRouter `__proto__` method lookup + `/:__proto__` param + regex backreference.
-/
import HonoCodeCert.Spec.RouterBoundary

namespace HonoCodeCert.BugInjection.Historical.H1

open HonoCodeCert.Spec
open HonoCodeCert.Spec.P1

/-- Concrete witness: HTTP method `"__proto__"` on route `"/hello"` in `TrieRouter`. -/
def protoMethodInputW : H1RouteInput :=
  { router := .trie
    methodName := hcProtoBytes
    routeSegs := [[104, 101, 108, 108, 111]]
    regexConstraint := [] }

/-- Concrete witness: route parameter `":__proto__"` in `TrieRouter`. -/
def protoParamInputW : H1RouteInput :=
  { router := .trie
    methodName := [71, 69, 84]
    routeSegs := [[117, 115, 101, 114, 115], 58 :: hcProtoBytes]
    regexConstraint := [] }

/-- Concrete witness: benign `GET /hello` route (non-vacuity check). -/
def benignRouteInputW : H1RouteInput :=
  { router := .trie
    methodName := [71, 69, 84]
    routeSegs := [[104, 101, 108, 108, 111]]
    regexConstraint := [91, 48, 45, 57, 93, 43] }

end HonoCodeCert.BugInjection.Historical.H1
