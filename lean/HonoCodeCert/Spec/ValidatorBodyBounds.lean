/-
  HonoCodeCert.Spec.ValidatorBodyBounds — Pillar P3 Tier-2 Models (H5, H6, M2)
  Models `validator()` linear O(n) Content-Type parsing and multi-media-type rejection (`H5`),
  plus `bodyLimit()` single-growing-buffer chunk-streaming transition system (`H6`, `M2`)
  directly consuming `ConstellationCore.Protocol` and `ConstellationCore.BugCert.ObsState`.
-/
import Vendor.ConstellationCoreSingle
import HonoCodeCert.Spec.SecuritySpec

namespace HonoCodeCert.Spec.P3

open HonoCodeCert.Spec
open ConstellationCore.Protocol
open ConstellationCore.BugCert

/-- Extracts the media-type prefix before the first `';'` (59) in a single linear pass
    (`src/validator/validator.ts: getMediaType`). -/
def hcExtractMediaType : List Nat → List Nat
  | [] => []
  | b :: rest =>
    if decide (b = 59) then []
    else b :: hcExtractMediaType rest

/-- Counts ASCII `'"'` (34) quote bytes in a `Content-Type` header. -/
def hcCountQuotes : List Nat → Nat
  | [] => 0
  | b :: rest => (if decide (b = 34) then 1 else 0) + hcCountQuotes rest

/-- Counts comma-separated media types inside the media-type segment before `';'`. -/
def hcCountCommas : List Nat → Nat
  | [] => 0
  | b :: rest => (if decide (b = 44) then 1 else 0) + hcCountCommas rest

/-- Exact media-type count in `getMediaType(contentType)`: `1 + countCommas(mediaType)`. -/
def hcMediaTypeCount (ct : List Nat) : Nat :=
  1 + hcCountCommas (hcExtractMediaType ct)

/-- Clean `getMediaType(contentType)` quote-handling step counter: scans bytes strictly up to
    the first `';'` (59) and halts immediately, ignoring all parameter quotes after `';'`
    (`GHSA-fp85-3h2p-83r3`, `src/validator/validator.ts:60`). -/
def hcQuoteScanStepsClean : List Nat → Nat
  | [] => 1
  | b :: rest =>
    if decide (b = 59) then 1
    else (if decide (b = 34) then 1 else 0) + hcQuoteScanStepsClean rest

/-- Input record for Pillar P3 H5 (`validator('json' | 'form')`) over full `Content-Type` header bytes. -/
structure H5ValidatorInput where
  rawHeaderBytes : List Nat   -- full Content-Type bytes (media type + optional `;` parameters)
  isJsonOrFormTarget : Bool
  schemaValid : Bool
  deriving DecidableEq, Repr

/-- Output record for Pillar P3 H5 `validator()` evaluation. -/
structure H5ValidatorOutcome where
  nQuotes : Nat
  steps : Nat
  mediaTypeCount : Nat
  validationRan : Bool
  requestAccepted : Bool
  deriving DecidableEq, Repr

/-- Clean Hono v5.0.5 `validator()` (`6a158d48` + `dd26925b`): inspects only `hcExtractMediaType`
    before `';'` via `hcQuoteScanStepsClean` (strictly linear in quotes, zero parameter regex
    backtracking) and rejects multi-media-type headers with HTTP 400. -/
def hcEvalH5Clean (inp : H5ValidatorInput) : H5ValidatorOutcome :=
  let nQ := hcCountQuotes inp.rawHeaderBytes
  let mtCount := hcMediaTypeCount inp.rawHeaderBytes
  let linearWork := hcQuoteScanStepsClean inp.rawHeaderBytes
  let multiMedia := decide (1 < mtCount)
  let rejected := inp.isJsonOrFormTarget && multiMedia
  let ran := !rejected
  let accepted := ran && inp.schemaValid
  { nQuotes := nQ
    steps := linearWork
    mediaTypeCount := mtCount
    validationRan := ran
    requestAccepted := accepted }

/-- Buggy H5 (`GHSA-fp85` + `GHSA-j3r2`): quadratic regex backtracking `n*(n+1)/2` over all
    unclosed quotes in `rawHeaderBytes` AND skips validation on multi-media-type headers. -/
def hcEvalH5Buggy (inp : H5ValidatorInput) : H5ValidatorOutcome :=
  let nQ := hcCountQuotes inp.rawHeaderBytes
  let mtCount := hcMediaTypeCount inp.rawHeaderBytes
  let quadWork := (nQ * (nQ + 1)) / 2
  let multiMedia := decide (1 < mtCount)
  let ran := !multiMedia
  { nQuotes := nQ
    steps := quadWork
    mediaTypeCount := mtCount
    validationRan := ran
    requestAccepted := true }

/-- Operational state for Pillar P3 H6 / M2 `bodyLimit()` chunked streaming middleware
    (`src/middleware/body-limit/index.ts`, `GHSA-39q9-qp46-w8xg`). -/
structure BodyLimitState where
  maxLimit : Nat
  totalReceived : Nat
  retainedBufCount : Nat
  peakRetainedBytes : Nat
  accepted : Bool
  deriving DecidableEq, Repr

/-- Symmetric violation observer shared identically by clean and reverted `bodyLimit` systems
    (anti-question-begging `ConstellationCore.BugCert.ObsState` pattern). -/
def hcBodyLimitViolation (s : BodyLimitState) : Bool :=
  decide (1 < s.retainedBufCount) ||
  decide (s.maxLimit < s.peakRetainedBytes) ||
  (decide (s.maxLimit < s.totalReceived) && s.accepted)

/-- Initial state before reading any request chunks. -/
def hcBodyLimitInit (limit : Nat) (s : BodyLimitState) : Prop :=
  s = { maxLimit := limit, totalReceived := 0, retainedBufCount := 0, peakRetainedBytes := 0, accepted := true }

/-- Clean Hono v5.0.5 `bodyLimit()` operational step: coalesces each incoming chunk into one
    growing buffer capped at `maxLimit`, rejecting immediately (`accepted := false`) when
    `s.totalReceived + chunkLen > s.maxLimit`. -/
inductive BodyLimitStepClean : BodyLimitState → BodyLimitState → Prop where
  | acceptChunk (s : BodyLimitState) (chunkLen : Nat)
      (hAcc : s.accepted = true)
      (hFit : s.totalReceived + chunkLen ≤ s.maxLimit) :
      BodyLimitStepClean s
        { maxLimit := s.maxLimit
          totalReceived := s.totalReceived + chunkLen
          retainedBufCount := 1
          peakRetainedBytes := s.totalReceived + chunkLen
          accepted := true }
  | rejectOverflow (s : BodyLimitState) (chunkLen : Nat)
      (hAcc : s.accepted = true)
      (hOver : s.maxLimit < s.totalReceived + chunkLen) :
      BodyLimitStepClean s
        { maxLimit := s.maxLimit
          totalReceived := s.totalReceived + chunkLen
          retainedBufCount := s.retainedBufCount
          peakRetainedBytes := s.peakRetainedBytes
          accepted := false }

/-- Clean `bodyLimit()` observed transition system (`ConstellationCore.BugCert.obsSys`). -/
def hcBodyLimitSysClean (limit : Nat) : TransSys (ObsState BodyLimitState) :=
  obsSys (hcBodyLimitInit limit) BodyLimitStepClean hcBodyLimitViolation

/-- Reverted H6 (`GHSA-39q9-qp46-w8xg`): pushes every incoming chunk onto `chunks[]`,
    growing `retainedBufCount` unboundedly (`s.retainedBufCount + 1`) even while total
    bytes remain within `maxLimit`. -/
inductive BodyLimitStepBuggyH6 : BodyLimitState → BodyLimitState → Prop where
  | pushChunk (s : BodyLimitState) (chunkLen : Nat)
      (hAcc : s.accepted = true)
      (hFit : s.totalReceived + chunkLen ≤ s.maxLimit) :
      BodyLimitStepBuggyH6 s
        { maxLimit := s.maxLimit
          totalReceived := s.totalReceived + chunkLen
          retainedBufCount := s.retainedBufCount + 1
          peakRetainedBytes := s.totalReceived + chunkLen
          accepted := true }

/-- Reverted H6 observed transition system. -/
def hcBodyLimitSysBuggyH6 (limit : Nat) : TransSys (ObsState BodyLimitState) :=
  obsSys (hcBodyLimitInit limit) BodyLimitStepBuggyH6 hcBodyLimitViolation

/-- Structural Mutant M2: skips `if (size > maxSize) return onError(c)` when streaming
    a chunked request without `Content-Length`, accepting oversized bodies. -/
inductive BodyLimitStepBuggyM2 : BodyLimitState → BodyLimitState → Prop where
  | acceptUnchecked (s : BodyLimitState) (chunkLen : Nat)
      (hAcc : s.accepted = true) :
      BodyLimitStepBuggyM2 s
        { maxLimit := s.maxLimit
          totalReceived := s.totalReceived + chunkLen
          retainedBufCount := 1
          peakRetainedBytes := s.totalReceived + chunkLen
          accepted := true }

/-- Mutant M2 observed transition system. -/
def hcBodyLimitSysBuggyM2 (limit : Nat) : TransSys (ObsState BodyLimitState) :=
  obsSys (hcBodyLimitInit limit) BodyLimitStepBuggyM2 hcBodyLimitViolation

/-- Executable chunk-stream fold matching `BodyLimitStepClean` for golden-vector emission. -/
def hcRunBodyLimitCleanAux (s : BodyLimitState) : List Nat → BodyLimitState
  | [] => s
  | c :: cs =>
    if s.accepted then
      if decide (s.totalReceived + c ≤ s.maxLimit) then
        hcRunBodyLimitCleanAux
          { maxLimit := s.maxLimit
            totalReceived := s.totalReceived + c
            retainedBufCount := 1
            peakRetainedBytes := s.totalReceived + c
            accepted := true } cs
      else
        { maxLimit := s.maxLimit
          totalReceived := s.totalReceived + c
          retainedBufCount := s.retainedBufCount
          peakRetainedBytes := s.peakRetainedBytes
          accepted := false }
    else s

/-- Top-level executable clean `bodyLimit()` chunk evaluator. -/
def hcRunBodyLimitClean (limit : Nat) (chunks : List Nat) : BodyLimitState :=
  hcRunBodyLimitCleanAux
    { maxLimit := limit, totalReceived := 0, retainedBufCount := 0, peakRetainedBytes := 0, accepted := true }
    chunks

end HonoCodeCert.Spec.P3
