/-
  HonoCodeCert.BugInjection.All — Unified Barrel Re-Export of All 10 Non-Vacuity & Disproof Modules
  (8 Historical Advisories H1-H8 + 2 Structural Mutants M1-M2 via `ConstellationCore.BugCert`).
  Pure-Init Lean 4.37.0 (0 sorry, 0 Classical.choice, 0 Quot.sound, axioms <= {propext}).
-/
import HonoCodeCert.BugInjection.Historical.H1.Witness
import HonoCodeCert.BugInjection.Historical.H1.NonVacuity
import HonoCodeCert.BugInjection.Historical.H1.Disproof
import HonoCodeCert.BugInjection.Historical.H2.Witness
import HonoCodeCert.BugInjection.Historical.H2.NonVacuity
import HonoCodeCert.BugInjection.Historical.H2.Disproof
import HonoCodeCert.BugInjection.Historical.H3.Witness
import HonoCodeCert.BugInjection.Historical.H3.NonVacuity
import HonoCodeCert.BugInjection.Historical.H3.Disproof
import HonoCodeCert.BugInjection.Historical.H4.Witness
import HonoCodeCert.BugInjection.Historical.H4.NonVacuity
import HonoCodeCert.BugInjection.Historical.H4.Disproof
import HonoCodeCert.BugInjection.Historical.H5.Witness
import HonoCodeCert.BugInjection.Historical.H5.NonVacuity
import HonoCodeCert.BugInjection.Historical.H5.Disproof
import HonoCodeCert.BugInjection.Historical.H6.Witness
import HonoCodeCert.BugInjection.Historical.H6.NonVacuity
import HonoCodeCert.BugInjection.Historical.H6.Disproof
import HonoCodeCert.BugInjection.Historical.H7.Witness
import HonoCodeCert.BugInjection.Historical.H7.NonVacuity
import HonoCodeCert.BugInjection.Historical.H7.Disproof
import HonoCodeCert.BugInjection.Historical.H8.Witness
import HonoCodeCert.BugInjection.Historical.H8.NonVacuity
import HonoCodeCert.BugInjection.Historical.H8.Disproof
import HonoCodeCert.BugInjection.Mutants.M1.Witness
import HonoCodeCert.BugInjection.Mutants.M1.NonVacuity
import HonoCodeCert.BugInjection.Mutants.M1.Disproof
import HonoCodeCert.BugInjection.Mutants.M2.Witness
import HonoCodeCert.BugInjection.Mutants.M2.NonVacuity
import HonoCodeCert.BugInjection.Mutants.M2.Disproof

namespace HonoCodeCert.BugInjection

open HonoCodeCert.Spec
open HonoCodeCert.Spec.P1
open HonoCodeCert.Spec.P2
open HonoCodeCert.Spec.P3
open HonoCodeCert.Spec.P4
open ConstellationCore.Protocol
open ConstellationCore.BugCert

/-- Master conjunction proving all 10 `honojs/hono` bug/mutant reversions (`H1`-`H8`, `M1`-`M2`)
    strictly falsify their corresponding Tier-1 security specifications. -/
theorem all_ten_reversions_disproved :
    (¬ (let o := hcEvalH1Buggy Historical.H1.protoMethodInputW
        H1ProtoRouterSpec o.isProtoMethod o.isProtoParam o.hasRegexBackref o.routeAccepted o.protoPolluted)) ∧
    (¬ (let o := hcEvalH2Buggy Historical.H2.schemelessMountInputW
        H2MountGetPathSpec Historical.H2.schemelessMountInputW.mountTrailingStar
          (hcIsSchemelessUrl Historical.H2.schemelessMountInputW.requestUrl)
          Historical.H2.schemelessMountInputW.reqInProtectedPrefix
          o.firstSegDropped o.forwardedOutsideScope o.authMwExecuted)) ∧
    (¬ H3RouterEquivSpec Historical.H3.trailingSlashInputW.hasEmptyMidSeg
        (hcCanonicalMatch Historical.H3.trailingSlashInputW)
        (hcTrieMatchBuggy Historical.H3.trailingSlashInputW)
        (hcLinearMatchBuggy Historical.H3.trailingSlashInputW)) ∧
    (¬ (let o := hcEvalH4Buggy Historical.H4.doubleDecodeInputW
        H4ServeStaticJailSpec o.decodePasses o.hasRawPercent Historical.H4.doubleDecodeInputW.allowPercentInPath
          o.onlyLiteralPercent o.rewriteEscapesRoot o.insideRoot o.pathServed)) ∧
    (¬ (let o := hcEvalH5Buggy Historical.H5.multiQuoteMediaInputW
        H5ValidatorBoundsSpec o.nQuotes o.steps o.mediaTypeCount o.validationRan o.requestAccepted)) ∧
    (¬ (∀ os, Reachable (hcBodyLimitSysBuggyH6 Historical.H6.limitW) os → noViolation os)) ∧
    (¬ (∀ os, Reachable (hcH7SysBuggy .head true true) os → noViolation os)) ∧
    (¬ (let o := hcEvalH8Buggy Historical.H8.malleableCookieNonceInputW
        H8SignedCookieNonceSpec o.macMatches o.b64Canonical o.nonceHasSpecial
          o.nonceEscaped o.cookieAccepted Historical.H8.malleableCookieNonceInputW.scriptRendered)) ∧
    (¬ (let o := hcEvalM1Buggy Mutants.M1.linearProtoParamInputW
        H1ProtoRouterSpec o.isProtoMethod o.isProtoParam o.hasRegexBackref o.routeAccepted o.protoPolluted)) ∧
    (¬ (∀ os, Reachable (hcBodyLimitSysBuggyM2 Mutants.M2.limitM2W) os → noViolation os)) :=
  ⟨Historical.H1.buggy_not_safe,
   Historical.H2.buggy_not_safe,
   Historical.H3.buggy_not_safe,
   Historical.H4.buggy_not_safe,
   Historical.H5.buggy_not_safe,
   Historical.H6.buggy_not_safe,
   Historical.H7.buggy_not_safe,
   Historical.H8.buggy_not_safe,
   Mutants.M1.buggy_not_safe,
   Mutants.M2.buggy_not_safe⟩

end HonoCodeCert.BugInjection
