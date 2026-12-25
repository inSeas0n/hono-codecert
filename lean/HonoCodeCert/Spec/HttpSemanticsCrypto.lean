/-
  HonoCodeCert.Spec.HttpSemanticsCrypto — Pillar P4 Tier-2 Models (H7, H8)
  Models `HEAD` response body cancellation + `methodOverride` `HEAD`/`OPTIONS` blocking (`H7`)
  via `ConstellationCore.Protocol`, and canonical Base64 HMAC-SHA256 signed-cookie verification
  + JSX `scriptNonce` escaping (`H8`) directly consuming `ConstellationCore.CryptoPrim`.
-/
import Vendor.ConstellationCoreSingle
import HonoCodeCert.Spec.SecuritySpec

namespace HonoCodeCert.Spec.P4

open HonoCodeCert.Spec
open ConstellationCore.Protocol
open ConstellationCore.BugCert
open ConstellationCore.CryptoPrim

/-- Returns true when a method is forbidden from being overridden (`GET`, `HEAD`, `OPTIONS`). -/
def hcMethodOverrideForbidden : HttpMethod → Bool
  | .get => true
  | .head => true
  | .options => true
  | .post => false
  | .put => false
  | .delete => false
  | .protoKey => false
  | .other => false

/-- Buggy pre-fix `methodOverride` guard (`7b23ea055eae`): blocked only `GET`. -/
def hcMethodOverrideForbiddenBuggy : HttpMethod → Bool
  | .get => true
  | .head => false
  | .options => false
  | .post => false
  | .put => false
  | .delete => false
  | .protoKey => false
  | .other => false

/-- Operational state for Pillar P4 H7 `HEAD` dispatch & `methodOverride` lifecycle. -/
structure HeadOverrideState where
  method : HttpMethod
  hasBodyStream : Bool
  overrideRequested : Bool
  dispatched : Bool
  bodyCanceled : Bool
  methodOverridden : Bool
  deriving DecidableEq, Repr

/-- Symmetric violation observer shared identically by clean and reverted H7 transition systems. -/
def hcH7Violation (s : HeadOverrideState) : Bool :=
  (s.dispatched && decide (s.method = .head) && s.hasBodyStream && !s.bodyCanceled) ||
  (s.dispatched && (decide (s.method = .head) || decide (s.method = .options)) &&
    s.overrideRequested && s.methodOverridden)

/-- Initial pre-dispatch state for H7. -/
def hcH7Init (m : HttpMethod) (hasBody ovReq : Bool) (s : HeadOverrideState) : Prop :=
  s = { method := m, hasBodyStream := hasBody, overrideRequested := ovReq,
        dispatched := false, bodyCanceled := false, methodOverridden := false }

/-- Clean Hono v5.0.5 H7 operational dispatch step (`4da11eed` + `7b23ea05`):
    cancels response body on `HEAD` and forbids overriding `GET`/`HEAD`/`OPTIONS`. -/
inductive H7StepClean : HeadOverrideState → HeadOverrideState → Prop where
  | dispatch (s : HeadOverrideState) (hNotYet : s.dispatched = false) :
      H7StepClean s
        { method := s.method
          hasBodyStream := s.hasBodyStream
          overrideRequested := s.overrideRequested
          dispatched := true
          bodyCanceled := decide (s.method = .head) && s.hasBodyStream
          methodOverridden := s.overrideRequested && !hcMethodOverrideForbidden s.method }

/-- Clean H7 observed transition system (`ConstellationCore.BugCert.obsSys`). -/
def hcH7SysClean (m : HttpMethod) (hasBody ovReq : Bool) : TransSys (ObsState HeadOverrideState) :=
  obsSys (hcH7Init m hasBody ovReq) H7StepClean hcH7Violation

/-- Reverted H7 (`GHSA-mw99` + `7b23ea05`): drops response body without calling `cancel()`
    on `HEAD` AND overrides `HEAD`/`OPTIONS` because only `GET` is blocked. -/
inductive H7StepBuggy : HeadOverrideState → HeadOverrideState → Prop where
  | dispatchBuggy (s : HeadOverrideState) (hNotYet : s.dispatched = false) :
      H7StepBuggy s
        { method := s.method
          hasBodyStream := s.hasBodyStream
          overrideRequested := s.overrideRequested
          dispatched := true
          bodyCanceled := false
          methodOverridden := s.overrideRequested && !hcMethodOverrideForbiddenBuggy s.method }

/-- Buggy H7 observed transition system. -/
def hcH7SysBuggy (m : HttpMethod) (hasBody ovReq : Bool) : TransSys (ObsState HeadOverrideState) :=
  obsSys (hcH7Init m hasBody ovReq) H7StepBuggy hcH7Violation

/-- Executable H7 single-request evaluator for golden-vector emission. -/
def hcEvalH7Clean (m : HttpMethod) (hasBody ovReq : Bool) : HeadOverrideState :=
  { method := m
    hasBodyStream := hasBody
    overrideRequested := ovReq
    dispatched := true
    bodyCanceled := decide (m = .head) && hasBody
    methodOverridden := ovReq && !hcMethodOverrideForbidden m }

/-- Inverse RFC 4648 Base64 sextet decode (`none` on invalid byte). -/
def hcB64ValOfChar (b : Nat) : Option Nat :=
  if decide (65 ≤ b) && decide (b ≤ 90) then some (b - 65)
  else if decide (97 ≤ b) && decide (b ≤ 122) then some (b - 97 + 26)
  else if decide (48 ≤ b) && decide (b ≤ 57) then some (b - 48 + 52)
  else if decide (b = 43) then some 62
  else if decide (b = 47) then some 63
  else none

/-- Canonicality check for the 43rd Base64 character of a 32-byte (256-bit) HMAC-SHA256
    signature (`length = 44`, ending in `'='`): 32 bytes = 256 bits = 42*6 + 4 bits, so the
    last sextet (`43rd` char) carries 2 trailing padding bits that MUST be zero (`val % 4 = 0`),
    ensuring `btoa(atob(sig)) === sig` (`src/utils/cookie.ts: 990fd654bdb0`). -/
def hcB64TrailingSextetCanonical (lastSextetByte : Nat) : Bool :=
  match hcB64ValOfChar lastSextetByte with
  | none => false
  | some v => decide (v % 4 = 0)

/-- Checks whether a JSX `scriptNonce` byte can break out of `<script nonce="...">` (`"`, `'`, `<`, `>`). -/
def hcIsHtmlSpecialByte (b : Nat) : Bool :=
  decide (b = 34) || decide (b = 39) || decide (b = 60) || decide (b = 62)

/-- True iff `bs` contains at least one HTML-special byte. -/
def hcHasHtmlSpecial : List Nat → Bool
  | [] => false
  | b :: rest => hcIsHtmlSpecialByte b || hcHasHtmlSpecial rest

/-- HTML attribute escaper matching `src/utils/html.ts: escapeToBuffer` (`aeb5e626edf4`). -/
def hcEscapeHtmlBytes : List Nat → List Nat
  | [] => []
  | b :: rest =>
    if decide (b = 34) then [38, 113, 117, 111, 116, 59] ++ hcEscapeHtmlBytes rest       -- &quot;
    else if decide (b = 38) then [38, 97, 109, 112, 59] ++ hcEscapeHtmlBytes rest        -- &amp;
    else if decide (b = 39) then [38, 35, 51, 57, 59] ++ hcEscapeHtmlBytes rest          -- &#39;
    else if decide (b = 60) then [38, 108, 116, 59] ++ hcEscapeHtmlBytes rest            -- &lt;
    else if decide (b = 62) then [38, 103, 116, 59] ++ hcEscapeHtmlBytes rest            -- &gt;
    else b :: hcEscapeHtmlBytes rest

/-- Input record for Pillar P4 H8 (`verifySignature` canonical Base64 + `scriptNonce` escaping).
    Consumes `ConstellationCore.CryptoPrim.sha256Bytes` / `digestEq` for deterministic MAC binding. -/
structure H8CookieNonceInput where
  msgBytes : List Nat
  claimedDigest : Digest256
  lastB64Byte : Nat
  nonceBytes : List Nat
  scriptRendered : Bool
  deriving DecidableEq

/-- Output record for Pillar P4 H8 evaluation. -/
structure H8CookieNonceOutcome where
  macMatches : Bool
  b64Canonical : Bool
  nonceHasSpecial : Bool
  nonceEscaped : Bool
  cookieAccepted : Bool
  renderedNonceBytes : List Nat
  deriving DecidableEq, Repr

/-- Clean Hono v5.0.5 H8 evaluator (`990fd654` + `aeb5e626`): checks BOTH cryptographic digest
    equality (`ConstellationCore.CryptoPrim.digestEq`) AND canonical Base64 trailing bits, and
    escapes all HTML-special bytes in `scriptNonce`. -/
def hcEvalH8Clean (inp : H8CookieNonceInput) : H8CookieNonceOutcome :=
  let macOk := digestEq (sha256Bytes inp.msgBytes) inp.claimedDigest
  let canon := hcB64TrailingSextetCanonical inp.lastB64Byte
  let escaped := hcEscapeHtmlBytes inp.nonceBytes
  { macMatches := macOk
    b64Canonical := canon
    nonceHasSpecial := hcHasHtmlSpecial inp.nonceBytes
    nonceEscaped := !hcHasHtmlSpecial escaped
    cookieAccepted := macOk && canon
    renderedNonceBytes := escaped }

/-- Reverted H8 (`990fd654` + `aeb5e626`): omits `btoa(signatureBinStr) !== base64Signature`
    AND injects raw unescaped `scriptNonce` into `<script nonce="...">`. -/
def hcEvalH8Buggy (inp : H8CookieNonceInput) : H8CookieNonceOutcome :=
  let macOk := digestEq (sha256Bytes inp.msgBytes) inp.claimedDigest
  let canon := hcB64TrailingSextetCanonical inp.lastB64Byte
  { macMatches := macOk
    b64Canonical := canon
    nonceHasSpecial := hcHasHtmlSpecial inp.nonceBytes
    nonceEscaped := !hcHasHtmlSpecial inp.nonceBytes
    cookieAccepted := macOk
    renderedNonceBytes := inp.nonceBytes }

end HonoCodeCert.Spec.P4
