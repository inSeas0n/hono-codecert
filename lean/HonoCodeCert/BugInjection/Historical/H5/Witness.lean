/-
  BugInjection H5 Witness (`GHSA-fp85-3h2p-83r3`, `GHSA-j3r2-rrfw-mq2r`):
  Quadratic unclosed-quote `Content-Type` DoS (100 quotes -> 5050 > 216) + multi-media skip.
-/
import HonoCodeCert.Spec.ValidatorBodyBounds

namespace HonoCodeCert.BugInjection.Historical.H5

open HonoCodeCert.Spec
open HonoCodeCert.Spec.P3

/-- Witness matching Z3 `W5`: 2 comma-separated media types (`"a/j,t/p;"`) followed by 100 unclosed quotes. -/
def multiQuoteMediaInputW : H5ValidatorInput :=
  { rawHeaderBytes := [97, 47, 106, 44, 116, 47, 112, 59] ++ List.replicate 100 34
    isJsonOrFormTarget := true
    schemaValid := true }

/-- Benign single media type `"a/j"` with 0 quotes and valid schema. -/
def benignValidatorInputW : H5ValidatorInput :=
  { rawHeaderBytes := [97, 47, 106]
    isJsonOrFormTarget := true
    schemaValid := true }

end HonoCodeCert.BugInjection.Historical.H5
