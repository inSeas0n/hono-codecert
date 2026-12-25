/-
  BugInjection H3 Witness (`GHSA-4g8q-x826-x59j`, `GHSA-w7f3-43qv-6mx9`, `GHSA-wc4m-2pcm-27j4`):
  Constrained-param trailing slash, middle-wildcard empty segment, and longest alternation match.
-/
import HonoCodeCert.Spec.RouterStaticConfinement

namespace HonoCodeCert.BugInjection.Historical.H3

open HonoCodeCert.Spec
open HonoCodeCert.Spec.P2

def trailingSlashInputW : H3MatchInput :=
  { shape := .constrainedTrailingSlash
    hasTrailingSlash := true
    hasEmptyMidSeg := false
    needsLongerMatch := false
    basePathMatches := true }

def emptyMidWildcardInputW : H3MatchInput :=
  { shape := .middleWildcard
    hasTrailingSlash := false
    hasEmptyMidSeg := true
    needsLongerMatch := false
    basePathMatches := true }

def longerAlternationInputW : H3MatchInput :=
  { shape := .constrainedAlternation
    hasTrailingSlash := false
    hasEmptyMidSeg := false
    needsLongerMatch := true
    basePathMatches := true }

end HonoCodeCert.BugInjection.Historical.H3
