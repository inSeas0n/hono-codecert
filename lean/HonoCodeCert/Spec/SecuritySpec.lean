/-
  HonoCodeCert.Spec.SecuritySpec — Tier-1 Security Specifications (H1-H8 + Composite)
  Pure-Init Lean 4.37.0 (0 Mathlib, 0 sorry, 0 Classical.choice, 0 Quot.sound).
  Author: Jordan D. Endres (Independent Researcher, Madison, WI)
  Target: honojs/hono v5.0.5 (commit 10314ab3bf8d90105a520dda1090aebeafc322e8)

  All predicates formulate independent semantic security invariants over abstract
  inputs and outputs without referencing Tier-2 model implementations.
-/

namespace HonoCodeCert.Spec

/-- Supported HTTP methods relevant to Hono routing, HEAD cancellation, and method-override. -/
inductive HttpMethod where
  | get
  | post
  | put
  | delete
  | head
  | options
  | protoKey
  | other
  deriving DecidableEq, Repr

/-- Target Hono router backends verified for cross-router equivalence. -/
inductive RouterKind where
  | trie
  | linear
  | pattern
  deriving DecidableEq, Repr

/-- H1 (`GHSA-656w-x92q-369m`, `9ead0de62465`, `03358245b739`): Routers reject `__proto__`
    as an HTTP method lookup key or route parameter name, reject regex backreferences and
    named capture groups, and never pollute `Object.prototype`. -/
def H1ProtoRouterSpec
    (isProtoMethod isProtoParam hasRegexBackref routeAccepted protoPolluted : Bool) : Prop :=
  ((isProtoMethod = true ∨ isProtoParam = true ∨ hasRegexBackref = true) →
      routeAccepted = false) ∧
  protoPolluted = false

/-- H2 (`GHSA-35wx-x9pq-979x`, `GHSA-mhwf-w6q6-q58w`): `mount()` with trailing `/*` preserves
    outer prefix confinement and `getPath()` preserves the first path segment on scheme-less URLs. -/
def H2MountGetPathSpec
    (mountTrailingStar urlSchemeless reqInProtectedPrefix
      firstSegDropped forwardedOutsideScope authMwExecuted : Bool) : Prop :=
  (urlSchemeless = true → firstSegDropped = false) ∧
  (mountTrailingStar = true → forwardedOutsideScope = false) ∧
  (reqInProtectedPrefix = true → authMwExecuted = true)

/-- H3 (`GHSA-4g8q-x826-x59j`, `GHSA-w7f3-43qv-6mx9`, `GHSA-wc4m-2pcm-27j4`): `TrieRouter`
    and `LinearRouter` agree with canonical constrained-parameter and middle-wildcard matching
    and never match an empty segment at a standalone middle wildcard. -/
def H3RouterEquivSpec
    (hasEmptyMidSeg canonicalMatch trieMwMatch linearMwMatch : Bool) : Prop :=
  trieMwMatch = canonicalMatch ∧
  linearMwMatch = canonicalMatch ∧
  (hasEmptyMidSeg = true → trieMwMatch = false ∧ linearMwMatch = false)

/-- H4 (`GHSA-74fm-fwc7-3fwp`, `e15d4f63d233`): `serveStatic` performs at most one URI decode
    pass, rejects non-literal percent escapes under `allowPercentInPath`, rejects parent traversal
    after `rewriteRequestPath`, and serves only paths confined inside root. -/
def H4ServeStaticJailSpec
    (decodePasses : Nat)
    (hasRawPercent allowPercent onlyLiteralPercent rewriteEscapesRoot insideRoot pathServed : Bool) :
    Prop :=
  decodePasses ≤ 1 ∧
  (hasRawPercent = true → (allowPercent = false ∨ onlyLiteralPercent = false) →
      pathServed = false) ∧
  (rewriteEscapesRoot = true → pathServed = false) ∧
  (pathServed = true → insideRoot = true)

/-- H5 (`GHSA-fp85-3h2p-83r3`, `GHSA-j3r2-rrfw-mq2r`): `validator()` scans `Content-Type` in
    strictly linear work (`steps ≤ 2 * nQuotes + 16`), rejects multi-media-type headers, and
    never accepts a request without running validation. -/
def H5ValidatorBoundsSpec
    (nQuotes steps mediaTypeCount : Nat)
    (validationRan requestAccepted : Bool) : Prop :=
  steps ≤ 2 * nQuotes + 16 ∧
  (1 < mediaTypeCount → requestAccepted = false) ∧
  (requestAccepted = true → validationRan = true)

/-- H6 (`GHSA-39q9-qp46-w8xg`): `bodyLimit()` coalesces streaming chunks into at most one
    bounded buffer (`retainedBufCount ≤ 1`, `peakRetainedBytes ≤ maxLimit`) and rejects streams
    exceeding `maxLimit`. -/
def H6BodyLimitRamSpec
    (maxLimit retainedBufCount peakRetainedBytes totalReceived : Nat)
    (accepted : Bool) : Prop :=
  retainedBufCount ≤ 1 ∧
  peakRetainedBytes ≤ maxLimit ∧
  (maxLimit < totalReceived → accepted = false)

/-- H7 (`GHSA-mw99-gmf7-9h45`, `7b23ea055eae`): `Hono` cancels any response body stream on
    `HEAD` requests and `methodOverride` refuses to override `HEAD` or `OPTIONS` requests. -/
def H7HeadCancelOverrideSpec
    (method : HttpMethod)
    (hasBodyStream overrideRequested bodyCanceled methodOverridden : Bool) : Prop :=
  (method = .head → hasBodyStream = true → bodyCanceled = true) ∧
  ((method = .head ∨ method = .options) → overrideRequested = true → methodOverridden = false)

/-- H8 (`990fd654bdb0`, `aeb5e626edf4`): Signed cookies accept only verified canonical Base64
    signatures and streaming JSX boundaries always escape special characters in `scriptNonce`. -/
def H8SignedCookieNonceSpec
    (macMatches b64Canonical nonceHasSpecial nonceEscaped cookieAccepted scriptRendered : Bool) :
    Prop :=
  (cookieAccepted = true → macMatches = true ∧ b64Canonical = true) ∧
  (scriptRendered = true → nonceHasSpecial = true → nonceEscaped = true)

end HonoCodeCert.Spec
