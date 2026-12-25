/-
  HonoCodeCert.Spec.RouterStaticConfinement — Pillar P2 Tier-2 Models (H3, H4)
  Models `TrieRouter` & `LinearRouter` constrained-parameter trailing-slash matching,
  middle-wildcard empty-segment exclusion, and longest constrained-parameter matching (`H3`),
  plus `serveStatic` single-pass URI decoding and post-`rewriteRequestPath` root jail (`H4`)
  directly consuming `ConstellationCore.ByteSec`.
-/
import Vendor.ConstellationCoreSingle
import HonoCodeCert.Spec.SecuritySpec

namespace HonoCodeCert.Spec.P2

open HonoCodeCert.Spec
open ConstellationCore.ByteSec

/-- Pattern shape exercising the three H3 router consistency advisories. -/
inductive H3RouteShape where
  | constrainedTrailingSlash   -- e.g. `/:path{.+}/` (`GHSA-4g8q-x826-x59j`)
  | middleWildcard             -- e.g. `/a/*/b` (`GHSA-w7f3-43qv-6mx9`)
  | constrainedAlternation     -- e.g. `/:id{a|ab}` (`GHSA-wc4m-2pcm-27j4`)
  deriving DecidableEq, Repr

/-- Input record for Pillar P2 H3 cross-router matching consistency. -/
structure H3MatchInput where
  shape : H3RouteShape
  hasTrailingSlash : Bool
  hasEmptyMidSeg : Bool
  needsLongerMatch : Bool
  basePathMatches : Bool
  deriving DecidableEq, Repr

/-- Canonical route matching predicate shared across `RegExpRouter`, `TrieRouter`, and `LinearRouter`. -/
def hcCanonicalMatch (inp : H3MatchInput) : Bool :=
  match inp.shape with
  | .constrainedTrailingSlash => inp.basePathMatches && inp.hasTrailingSlash && !inp.hasEmptyMidSeg
  | .middleWildcard => inp.basePathMatches && !inp.hasEmptyMidSeg
  | .constrainedAlternation => inp.basePathMatches && !inp.hasEmptyMidSeg

/-- Clean Hono v5.0.5 `TrieRouter` match evaluator (`getPattern` `next === ''` + `part !== ''`). -/
def hcTrieMatchClean (inp : H3MatchInput) : Bool :=
  match inp.shape with
  | .constrainedTrailingSlash =>
    -- `getPattern` emits `^(?:pattern)(?=/$)` when `next === ''`
    inp.basePathMatches && inp.hasTrailingSlash && !inp.hasEmptyMidSeg
  | .middleWildcard =>
    -- `if (pattern !== '*' || part !== '')` excludes empty middle segments
    inp.basePathMatches && !inp.hasEmptyMidSeg
  | .constrainedAlternation =>
    inp.basePathMatches && !inp.hasEmptyMidSeg

/-- Clean Hono v5.0.5 `LinearRouter` match evaluator (anchored lookahead `next ? '(?=/)' : '$'`). -/
def hcLinearMatchClean (inp : H3MatchInput) : Bool :=
  match inp.shape with
  | .constrainedTrailingSlash =>
    inp.basePathMatches && inp.hasTrailingSlash && !inp.hasEmptyMidSeg
  | .middleWildcard =>
    inp.basePathMatches && !inp.hasEmptyMidSeg
  | .constrainedAlternation =>
    -- Lookahead `$` forces regex engine to try longer match `ab` instead of stopping at `a`
    inp.basePathMatches && !inp.hasEmptyMidSeg

/-- Reverted `TrieRouter` (`GHSA-4g8q` + `GHSA-w7f3`): misses trailing slash after constrained
    param AND accepts empty middle segment at standalone `*`. -/
def hcTrieMatchBuggy (inp : H3MatchInput) : Bool :=
  match inp.shape with
  | .constrainedTrailingSlash => false
  | .middleWildcard => inp.basePathMatches
  | .constrainedAlternation => inp.basePathMatches && !inp.hasEmptyMidSeg

/-- Reverted `LinearRouter` (`GHSA-wc4m`): drops end lookahead so shorter prefix alternative
    fails full-segment match when `needsLongerMatch = true`. -/
def hcLinearMatchBuggy (inp : H3MatchInput) : Bool :=
  match inp.shape with
  | .constrainedTrailingSlash => inp.basePathMatches && inp.hasTrailingSlash && !inp.hasEmptyMidSeg
  | .middleWildcard => inp.basePathMatches && !inp.hasEmptyMidSeg
  | .constrainedAlternation => inp.basePathMatches && !inp.hasEmptyMidSeg && !inp.needsLongerMatch

/-- Scans byte list for ASCII `'%'` (37). -/
def hcHasPercentByte : List Nat → Bool
  | [] => false
  | b :: rest => decide (b = 37) || hcHasPercentByte rest

/-- Single-pass percent-25 literal check (`filename === req.path.replace(/%25/g, '%')`):
    every `'%'` in the routed path must be immediately followed by `"25"` (50, 53) so
    `tryDecodeURI` decodes only literal `%25` -> `%` and never a second encoded byte like `%2e`. -/
def hcOnlyLiteralPercent25Aux (state : Nat) : List Nat → Bool
  | [] => decide (state = 0)
  | b :: rest =>
    match state with
    | 0 =>
      if decide (b = 37) then hcOnlyLiteralPercent25Aux 1 rest
      else hcOnlyLiteralPercent25Aux 0 rest
    | 1 =>
      if decide (b = 50) then hcOnlyLiteralPercent25Aux 2 rest
      else false
    | _ =>
      if decide (b = 53) then hcOnlyLiteralPercent25Aux 0 rest
      else false

/-- True iff every `%` occurrence in `rawPath` is literally `%25`. -/
def hcOnlyLiteralPercent25 (rawPath : List Nat) : Bool :=
  hcOnlyLiteralPercent25Aux 0 rawPath

/-- Single-pass literal `%25` replacement (`c.req.path.replace(/%25/g, '%')`), preserving
    non-`%25` escapes and trailing `'%'` verbatim without `Classical.choice`. -/
def hcDecodeOnce : List Nat → List Nat
  | [] => []
  | b :: rest =>
    if decide (b = 37) then
      match rest with
      | [] => [b]
      | b1 :: rest1 =>
        match rest1 with
        | [] => [b, b1]
        | b2 :: tail =>
          if decide (b1 = 50) && decide (b2 = 53) then
            37 :: hcDecodeOnce tail
          else
            b :: hcDecodeOnce (b1 :: b2 :: tail)
    else
      b :: hcDecodeOnce rest

/-- Input record for Pillar P2 H4 (`serveStatic` single-decode & post-rewrite root confinement). -/
structure H4StaticInput where
  rootDir : List Nat
  rawReqPath : List Nat
  allowPercentInPath : Bool
  rewrittenPath : List Nat
  deriving DecidableEq, Repr

/-- Output record for Pillar P2 H4 `serveStatic` evaluation. -/
structure H4StaticOutcome where
  decodePasses : Nat
  hasRawPercent : Bool
  onlyLiteralPercent : Bool
  rewriteEscapesRoot : Bool
  insideRoot : Bool
  pathServed : Bool
  deriving DecidableEq, Repr

/-- Clean Hono v5.0.5 `serveStatic` path validator (`GHSA-74fm-fwc7-3fwp` + `e15d4f63d233`),
    directly consuming `ConstellationCore.ByteSec.confinedUnderRoot` & `pathNormalizedSafe`. -/
def hcEvalH4Clean (inp : H4StaticInput) : H4StaticOutcome :=
  let hasPct := hcHasPercentByte inp.rawReqPath
  let onlyLitPct := hcOnlyLiteralPercent25 inp.rawReqPath
  let pctOk := (!hasPct) || (inp.allowPercentInPath && onlyLitPct)
  let decoded := hcDecodeOnce inp.rawReqPath
  let preRewriteSafe := pathNormalizedSafe decoded
  let postRewriteSafe := confinedUnderRoot inp.rootDir inp.rewrittenPath
  let rwEscapes := !postRewriteSafe
  let served := pctOk && preRewriteSafe && postRewriteSafe
  { decodePasses := 1
    hasRawPercent := hasPct
    onlyLiteralPercent := onlyLitPct
    rewriteEscapesRoot := rwEscapes
    insideRoot := postRewriteSafe
    pathServed := served }

/-- Buggy H4 (`GHSA-74fm` + `e15d4f63`): with `allowPercentInPath`, decodes a second time
    without verifying `filename === path.replace(/%25/g, '%')` and skips post-rewrite jail check. -/
def hcEvalH4Buggy (inp : H4StaticInput) : H4StaticOutcome :=
  let hasPct := hcHasPercentByte inp.rawReqPath
  let onlyLitPct := hcOnlyLiteralPercent25 inp.rawReqPath
  let postRewriteSafe := confinedUnderRoot inp.rootDir inp.rewrittenPath
  let rwEscapes := !postRewriteSafe
  let pctOk := (!hasPct) || inp.allowPercentInPath
  { decodePasses := if hasPct && inp.allowPercentInPath then 2 else 1
    hasRawPercent := hasPct
    onlyLiteralPercent := onlyLitPct
    rewriteEscapesRoot := rwEscapes
    insideRoot := postRewriteSafe && ((!hasPct) || onlyLitPct)
    pathServed := pctOk }

end HonoCodeCert.Spec.P2
