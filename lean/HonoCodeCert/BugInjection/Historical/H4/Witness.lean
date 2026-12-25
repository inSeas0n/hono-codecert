/-
  BugInjection H4 Witness (`GHSA-74fm-fwc7-3fwp`, `e15d4f63d233`):
  `serveStatic` double-decode under `allowPercentInPath` + escaping `rewriteRequestPath`.
-/
import HonoCodeCert.Spec.RouterStaticConfinement

namespace HonoCodeCert.BugInjection.Historical.H4

open HonoCodeCert.Spec
open HonoCodeCert.Spec.P2

/-- Double-encoded `"/%2e%2e/sec"` with `allowPercentInPath := true`. -/
def doubleDecodeInputW : H4StaticInput :=
  { rootDir := [47, 112, 117, 98]
    rawReqPath := [47, 37, 50, 101, 37, 50, 101, 47, 115, 101, 99]
    allowPercentInPath := true
    rewrittenPath := [47, 115, 101, 99] }

/-- Rewrite-escape witness where `rewriteRequestPath` returns `"../sec"`. -/
def rewriteEscapeInputW : H4StaticInput :=
  { rootDir := [47, 112, 117, 98]
    rawReqPath := [47, 111, 107]
    allowPercentInPath := false
    rewrittenPath := [46, 46, 47, 115, 101, 99] }

/-- Benign literal `%25` filename `"/100%25.txt"` under `allowPercentInPath := true`. -/
def benignPercentInputW : H4StaticInput :=
  { rootDir := [47, 112, 117, 98]
    rawReqPath := [47, 49, 48, 48, 37, 50, 53, 46, 116, 120, 116]
    allowPercentInPath := true
    rewrittenPath := [47, 49, 48, 48, 37, 46, 116, 120, 116] }

end HonoCodeCert.BugInjection.Historical.H4
