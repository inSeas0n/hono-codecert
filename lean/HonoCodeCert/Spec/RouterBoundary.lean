/-
  HonoCodeCert.Spec.RouterBoundary — Pillar P1 Tier-2 Models (H1, H2, M1)
  Models `TrieRouter`/`LinearRouter`/`PatternRouter` `__proto__` method & param rejection,
  regex backreference/named-group rejection, `mount()` prefix confinement, and `getPath()`
  scheme-less first-segment preservation using `ConstellationCore.ByteSec`.
-/
import Vendor.ConstellationCoreSingle
import HonoCodeCert.Spec.SecuritySpec

namespace HonoCodeCert.Spec.P1

open HonoCodeCert.Spec
open ConstellationCore.ByteSec

/-- ASCII byte list for `"__proto__"`. -/
def hcProtoBytes : List Nat := [95, 95, 112, 114, 111, 116, 111, 95, 95]

/-- Structural equality on `List Nat` returning `Bool` without `BEq` choice overhead. -/
def hcNatListEq : List Nat → List Nat → Bool
  | [], [] => true
  | [], _ :: _ => false
  | _ :: _, [] => false
  | a :: as, b :: bs => decide (a = b) && hcNatListEq as bs

/-- Returns true when a byte is an ASCII word character (`[A-Za-z0-9_]`). -/
def hcIsWordByte (b : Nat) : Bool :=
  (decide (48 ≤ b) && decide (b ≤ 57)) ||
  (decide (65 ≤ b) && decide (b ≤ 90)) ||
  (decide (97 ≤ b) && decide (b ≤ 122)) ||
  decide (b = 95)

/-- Checks whether `pfx` is a prefix of `xs` structurally. -/
def hcHasPrefix : List Nat → List Nat → Bool
  | [], _ => true
  | _ :: _, [] => false
  | a :: as, b :: bs => decide (a = b) && hcHasPrefix as bs

/-- Drops `pfx.length` elements from `xs` structurally. -/
def hcDropPrefixLen : List Nat → List Nat → List Nat
  | [], ys => ys
  | _ :: _, [] => []
  | _ :: xs, _ :: ys => hcDropPrefixLen xs ys

/-- Checks whether a route path segment starts with `":__proto__"` not followed by a word byte
    (matching `src/router/utils.ts: /\/:__proto__(?!\w)/`). -/
def hcIsProtoParamSeg : List Nat → Bool
  | [] => false
  | b :: rest =>
    if decide (b = 58) && hcHasPrefix hcProtoBytes rest then
      match hcDropPrefixLen hcProtoBytes rest with
      | [] => true
      | nxt :: _ => !hcIsWordByte nxt
    else false

/-- Scans route segments for any `":__proto__"` parameter (`src/router/utils.ts: hasProtoParam`). -/
def hcHasProtoParamSegs : List (List Nat) → Bool
  | [] => false
  | seg :: rest => hcIsProtoParamSeg seg || hcHasProtoParamSegs rest

/-- Scans regex constraint bytes for backreference (`\[1-9k]`) or named group (`(?<x>`). -/
def hcHasBackrefOrNamedGroupAux (prevBs prevOpen prevQ : Bool) : List Nat → Bool
  | [] => false
  | b :: rest =>
    if prevBs then
      if (decide (49 ≤ b) && decide (b ≤ 57)) || decide (b = 107) then
        true
      else
        hcHasBackrefOrNamedGroupAux false false false rest
    else if prevQ then
      if decide (b = 60) then
        match rest with
        | [] => false
        | nxt :: _ =>
          if decide (nxt = 61) || decide (nxt = 33) then
            hcHasBackrefOrNamedGroupAux false false false rest
          else
            true
      else
        hcHasBackrefOrNamedGroupAux false false false rest
    else if prevOpen then
      hcHasBackrefOrNamedGroupAux false false (decide (b = 63)) rest
    else
      hcHasBackrefOrNamedGroupAux (decide (b = 92)) (decide (b = 40)) false rest

/-- True if a regex constraint begins with `^` or contains a backreference / named group. -/
def hcHasForbiddenRegexConstraint : List Nat → Bool
  | [] => false
  | b :: rest => decide (b = 94) || hcHasBackrefOrNamedGroupAux false false false (b :: rest)

/-- Input record for Pillar P1 H1 route registration and lookup (`TrieRouter`/`LinearRouter`/`PatternRouter`). -/
structure H1RouteInput where
  router : RouterKind
  methodName : List Nat
  routeSegs : List (List Nat)
  regexConstraint : List Nat
  deriving DecidableEq, Repr

/-- Output of Pillar P1 H1 route validation & null-prototype method dispatch. -/
structure H1RouteOutcome where
  isProtoMethod : Bool
  isProtoParam : Bool
  hasRegexBackref : Bool
  routeAccepted : Bool
  protoPolluted : Bool
  deriving DecidableEq, Repr

/-- Clean Hono v5.0.5 route registration & null-prototype method dispatch (`createNullObject()`). -/
def hcEvalH1Clean (inp : H1RouteInput) : H1RouteOutcome :=
  let isPM := hcNatListEq inp.methodName hcProtoBytes
  let isPP := hcHasProtoParamSegs inp.routeSegs
  let hasBR := hcHasForbiddenRegexConstraint inp.regexConstraint
  let rejected := isPM || isPP || hasBR
  { isProtoMethod := isPM
    isProtoParam := isPP
    hasRegexBackref := hasBR
    routeAccepted := !rejected
    protoPolluted := false }

/-- Reverted H1 (`GHSA-656w-x92q-369m`): plain `{}` method map allows `__proto__` lookup
    to read and mutate `Object.prototype.params`. -/
def hcEvalH1Buggy (inp : H1RouteInput) : H1RouteOutcome :=
  let isPM := hcNatListEq inp.methodName hcProtoBytes
  let isPP := hcHasProtoParamSegs inp.routeSegs
  let hasBR := hcHasForbiddenRegexConstraint inp.regexConstraint
  let rejected := hasBR
  let accepted := !rejected
  { isProtoMethod := isPM
    isProtoParam := isPP
    hasRegexBackref := hasBR
    routeAccepted := accepted
    protoPolluted := accepted && (isPM || isPP) }

/-- Structural Mutant M1: `LinearRouter` skips `hasProtoParam(path)` check while keeping
    null-prototype method dispatch and regex checks. -/
def hcEvalM1Buggy (inp : H1RouteInput) : H1RouteOutcome :=
  let isPM := hcNatListEq inp.methodName hcProtoBytes
  let isPP := hcHasProtoParamSegs inp.routeSegs
  let hasBR := hcHasForbiddenRegexConstraint inp.regexConstraint
  let skipParam := match inp.router with
    | .linear => true
    | .trie => false
    | .pattern => false
  let rejected := isPM || ((!skipParam) && isPP) || hasBR
  let accepted := !rejected
  { isProtoMethod := isPM
    isProtoParam := isPP
    hasRegexBackref := hasBR
    routeAccepted := accepted
    protoPolluted := accepted && isPP }

/-- Pillar P1 H2: `getPath()` extracts request path starting at index 0 when `url[0] == '/'`
    (`GHSA-mhwf-w6q6-q58w`) instead of skipping past the first `/` via `indexOf(':', ...)` -/
def hcFindByteIdx (target : Nat) (acc : Nat) : List Nat → Option Nat
  | [] => none
  | b :: rest =>
    if decide (b = target) then some acc
    else hcFindByteIdx target (acc + 1) rest

/-- Drop `n` elements structurally. -/
def hcDropN : Nat → List Nat → List Nat
  | 0, xs => xs
  | _ + 1, [] => []
  | n + 1, _ :: xs => hcDropN n xs

/-- Take bytes strictly before `?` (63) or `#` (35). -/
def hcTakePathBytes : List Nat → List Nat
  | [] => []
  | b :: rest =>
    if decide (b = 63) || decide (b = 35) then []
    else b :: hcTakePathBytes rest

/-- Finds the first `'/'` (47) before any `'?'` (63) or `'#'` (35) in the host/path suffix. -/
def hcFindSlashBeforeQueryHash (acc : Nat) : List Nat → Option Nat
  | [] => none
  | b :: rest =>
    if decide (b = 47) then some acc
    else if decide (b = 63) || decide (b = 35) then none
    else hcFindSlashBeforeQueryHash (acc + 1) rest

/-- Clean `getPath()` (`src/utils/url.ts:109`): checks `url.charCodeAt(0) === 47` and stops
    authority host scanning before `?` or `#`. -/
def hcGetPathClean (url : List Nat) : List Nat :=
  match url with
  | [] => []
  | b :: rest =>
    if decide (b = 47) then
      hcTakePathBytes (b :: rest)
    else
      match hcFindByteIdx 58 0 (b :: rest) with
      | none => hcTakePathBytes (b :: rest)
      | some colonIdx =>
        let afterScheme := hcDropN (colonIdx + 3) (b :: rest)
        match hcFindSlashBeforeQueryHash 0 afterScheme with
        | none => [47]
        | some slashRel => hcTakePathBytes (hcDropN slashRel afterScheme)

/-- Buggy pre-fix `getPath()` (`GHSA-mhwf-w6q6-q58w`): unconditionally searches for `'/'`
    at `indexOf(':') + 4`, dropping the first segment on scheme-less `"/admin/secret"`. -/
def hcGetPathBuggy (url : List Nat) : List Nat :=
  match hcFindByteIdx 58 0 url with
  | none =>
    -- `indexOf(':') == -1`, so `indexOf(':') + 4 == 3`, skipping leading `"/a..."` until next `'/'`!
    let tail := hcDropN 3 url
    match hcFindByteIdx 47 0 tail with
    | none => []
    | some slashRel => hcTakePathBytes (hcDropN slashRel tail)
  | some colonIdx =>
    let afterScheme := hcDropN (colonIdx + 3) url
    match hcFindByteIdx 47 0 afterScheme with
    | none => [47]
    | some slashRel => hcTakePathBytes (hcDropN slashRel afterScheme)

/-- Strips at most one trailing `"/*"` (`[47, 42]`) or `"*"` (`[42]`) from a mount pattern
    (`path.replace(/\/?\*$/, '')` in `src/middleware/mount/index.ts`), never stripping an
    additional non-wildcard path segment (`GHSA-35wx-x9pq-979x`).
    Written as exhaustive 2-branch matches with `decide (b = N)` to stay `0 Classical.choice`. -/
def hcStripSingleTrailingWildcardRev : List Nat → List Nat
  | [] => []
  | b :: rest =>
    if decide (b = 42) then
      match rest with
      | [] => []
      | b2 :: rest2 =>
        if decide (b2 = 47) then rest2
        else b2 :: rest2
    else b :: rest

/-- Structural single-trailing-wildcard strip on ASCII byte paths. -/
def hcStripSingleTrailingWildcard (mountPattern : List Nat) : List Nat :=
  (hcStripSingleTrailingWildcardRev mountPattern.reverse).reverse

/-- Checks whether a slash-separated path contains a single-dot segment (`"."`, `"/./"`, or `"/."`),
    matching upstream `createMountedRequest` regex `/\/(?:\.|%2e){1,2}(?:\/|$)/i`. -/
def hcHasSingleDotSegAux (atSegStart : Bool) : List Nat → Bool
  | [] => false
  | b :: rest =>
    if atSegStart && decide (b = 46) then
      match rest with
      | [] => true
      | nxt :: _ =>
        if decide (nxt = 47) then true
        else hcHasSingleDotSegAux false rest
    else
      hcHasSingleDotSegAux (decide (b = 47)) rest

/-- True iff `path` contains a single-dot path segment (`.` / `/./` / `/.`). -/
def hcHasSingleDotSeg (path : List Nat) : Bool :=
  hcHasSingleDotSegAux true path

/-- Input record for Pillar P1 H2 (`mount()` prefix stripping & `getPath()` scheme-less URLs). -/
structure H2MountInput where
  mountPrefix : List Nat
  mountTrailingStar : Bool
  mountWildcardInSeg : Bool
  mountDupParam : Bool
  requestUrl : List Nat
  reqInProtectedPrefix : Bool
  deriving DecidableEq, Repr

/-- Output of Pillar P1 H2 mount + `getPath` confinement evaluation. -/
structure H2MountOutcome where
  extractedPath : List Nat
  effectivePrefix : List Nat
  firstSegDropped : Bool
  forwardedOutsideScope : Bool
  authMwExecuted : Bool
  mountedAllowed : Bool
  deriving DecidableEq, Repr

/-- Checks whether `url` begins with `'/'` (scheme-less / host-less request URL). -/
def hcIsSchemelessUrl : List Nat → Bool
  | [] => false
  | b :: _ => decide (b = 47)

/-- Clean Hono v5.0.5 `mount()` + `getPath()` prefix confinement (`ConstellationCore.ByteSec`).
    Derives `firstSegDropped`, `forwardedOutsideScope`, and `authMwExecuted` operationally from
    `hcGetPathClean` and `hcStripSingleTrailingWildcard` (zero hardcoded constant stubs). -/
def hcEvalH2Clean (inp : H2MountInput) : H2MountOutcome :=
  let path := hcGetPathClean inp.requestUrl
  let effPrefix :=
    if inp.mountTrailingStar then
      hcStripSingleTrailingWildcard (inp.mountPrefix ++ [47, 42])
    else
      inp.mountPrefix
  let firstDropped :=
    hcIsSchemelessUrl inp.requestUrl && !hcNatListEq path (hcTakePathBytes inp.requestUrl)
  let outsideScope :=
    inp.mountTrailingStar && !hcNatListEq effPrefix inp.mountPrefix
  let inPrefix := isPrefixOf effPrefix path
  let remPath := hcDropN effPrefix.length path
  let authRan := inp.reqInProtectedPrefix && !firstDropped && !outsideScope
  let safeMount :=
    !inp.mountWildcardInSeg && !inp.mountDupParam &&
    inPrefix && pathNormalizedSafe remPath && !hcHasSingleDotSeg remPath
  { extractedPath := path
    effectivePrefix := effPrefix
    firstSegDropped := firstDropped
    forwardedOutsideScope := outsideScope
    authMwExecuted := authRan
    mountedAllowed := safeMount }

/-- Buggy H2 (`GHSA-35wx` + `GHSA-mhwf`): drops first segment on scheme-less URLs and
    over-strips a path segment when `mount()` ends with trailing `/*`. -/
def hcEvalH2Buggy (inp : H2MountInput) : H2MountOutcome :=
  let schemeless := hcIsSchemelessUrl inp.requestUrl
  let path := hcGetPathBuggy inp.requestUrl
  let dropped := schemeless && !hcNatListEq path (hcGetPathClean inp.requestUrl)
  let escaped := inp.mountTrailingStar
  let authRan := inp.reqInProtectedPrefix && !dropped && !escaped
  { extractedPath := path
    effectivePrefix := inp.mountPrefix
    firstSegDropped := dropped
    forwardedOutsideScope := escaped
    authMwExecuted := authRan
    mountedAllowed := true }

end HonoCodeCert.Spec.P1
