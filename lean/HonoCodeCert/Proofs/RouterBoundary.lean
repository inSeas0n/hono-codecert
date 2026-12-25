/-
  HonoCodeCert.Proofs.RouterBoundary — Pillar P1 Proofs (H1, H2, M1)
  Pure-Init Lean 4.37.0 (0 sorry, 0 Classical.choice, 0 Quot.sound, axioms <= {propext}).
-/
import HonoCodeCert.Spec.RouterBoundary

namespace HonoCodeCert.Proofs.P1

open HonoCodeCert.Spec
open HonoCodeCert.Spec.P1
open ConstellationCore.ByteSec

/-- Helper: `hcNatListEq` is reflexive on all byte lists. -/
theorem hcNatListEq_refl : ∀ (xs : List Nat), hcNatListEq xs xs = true
  | [] => rfl
  | x :: rest => by
    unfold hcNatListEq
    have hx : decide (x = x) = true := decide_eq_true rfl
    rw [hx, hcNatListEq_refl rest]
    rfl

/-- Helper: `hcNatListEq` soundness (true implies list equality). -/
theorem hcNatListEq_sound : ∀ (xs ys : List Nat), hcNatListEq xs ys = true → xs = ys
  | [], [], _ => rfl
  | [], _ :: _, h => by cases h
  | _ :: _, [], h => by cases h
  | x :: xs, y :: ys, h => by
    unfold hcNatListEq at h
    cases hx : decide (x = y)
    · rw [hx] at h; cases h
    · rw [hx] at h
      have heq : x = y := of_decide_eq_true hx
      have hrest : xs = ys := hcNatListEq_sound xs ys h
      rw [heq, hrest]

/-- Universal Tier-1 soundness for Pillar P1 H1: clean Hono v5.0.5 routers satisfy
    `H1ProtoRouterSpec` on all inputs (`0` prototype pollution, rejects `__proto__`
    method/param and regex backreferences/named groups). -/
theorem h1_clean_satisfies_spec (inp : H1RouteInput) :
    let out := hcEvalH1Clean inp
    H1ProtoRouterSpec out.isProtoMethod out.isProtoParam out.hasRegexBackref
      out.routeAccepted out.protoPolluted := by
  dsimp only [hcEvalH1Clean, H1ProtoRouterSpec]
  refine ⟨?_, rfl⟩
  intro hBad
  cases hPM : hcNatListEq inp.methodName hcProtoBytes <;>
  cases hPP : hcHasProtoParamSegs inp.routeSegs <;>
  cases hBR : hcHasForbiddenRegexConstraint inp.regexConstraint
  · cases hBad with
    | inl h => rw [hPM] at h; cases h
    | inr h2 =>
      cases h2 with
      | inl h => rw [hPP] at h; cases h
      | inr h => rw [hBR] at h; cases h
  · rfl
  · rfl
  · rfl
  · rfl
  · rfl
  · rfl
  · rfl

/-- Clean `hcEvalH1Clean` rejects `"__proto__"` as an HTTP method on every router. -/
theorem h1_rejects_proto_method (inp : H1RouteInput)
    (hMethod : inp.methodName = hcProtoBytes) :
    (hcEvalH1Clean inp).routeAccepted = false ∧ (hcEvalH1Clean inp).protoPolluted = false := by
  have hspec := h1_clean_satisfies_spec inp
  refine ⟨hspec.1 (Or.inl ?_), hspec.2⟩
  dsimp only [hcEvalH1Clean]
  rw [hMethod]
  exact hcNatListEq_refl hcProtoBytes

/-- Clean `hcEvalH1Clean` rejects any route containing `":__proto__"` parameter segment. -/
theorem h1_rejects_proto_param (inp : H1RouteInput)
    (hParam : hcHasProtoParamSegs inp.routeSegs = true) :
    (hcEvalH1Clean inp).routeAccepted = false ∧ (hcEvalH1Clean inp).protoPolluted = false := by
  have hspec := h1_clean_satisfies_spec inp
  exact ⟨hspec.1 (Or.inr (Or.inl hParam)), hspec.2⟩

/-- Clean `hcEvalH1Clean` rejects any regex constraint with backreference or named group. -/
theorem h1_rejects_regex_backref (inp : H1RouteInput)
    (hBr : hcHasForbiddenRegexConstraint inp.regexConstraint = true) :
    (hcEvalH1Clean inp).routeAccepted = false ∧ (hcEvalH1Clean inp).protoPolluted = false := by
  have hspec := h1_clean_satisfies_spec inp
  exact ⟨hspec.1 (Or.inr (Or.inr hBr)), hspec.2⟩

/-- Stripping a single trailing `"/*"` recovers the exact mount prefix without dropping
    an extra segment (`GHSA-35wx-x9pq-979x`). -/
theorem hcStripSingleTrailingWildcard_exact (pfx : List Nat) :
    hcStripSingleTrailingWildcard (pfx ++ [47, 42]) = pfx := by
  unfold hcStripSingleTrailingWildcard
  rw [List.reverse_append]
  change (hcStripSingleTrailingWildcardRev (42 :: 47 :: pfx.reverse)).reverse = pfx
  unfold hcStripSingleTrailingWildcardRev
  exact List.reverse_reverse pfx

/-- Clean `getPath()` preserves the entire leading path on scheme-less URLs starting with `'/'`
    (`GHSA-mhwf-w6q6-q58w`). -/
theorem hcGetPathClean_preserves_schemeless (rest : List Nat) :
    hcGetPathClean (47 :: rest) = hcTakePathBytes (47 :: rest) := by
  unfold hcGetPathClean
  rfl

private theorem hcEvalH2Clean_firstDropped_false (u : List Nat) :
    (hcIsSchemelessUrl u && !hcNatListEq (hcGetPathClean u) (hcTakePathBytes u)) = false := by
  cases u with
  | nil => rfl
  | cons b rest =>
    change (decide (b = 47) && !hcNatListEq (hcGetPathClean (b :: rest)) (hcTakePathBytes (b :: rest))) = false
    cases hb : decide (b = 47)
    · rfl
    · have h47 : b = 47 := of_decide_eq_true hb
      subst h47
      rw [hcGetPathClean_preserves_schemeless rest, hcNatListEq_refl]
      rfl

private theorem hcEvalH2Clean_outsideScope_false (pfx : List Nat) (star : Bool) :
    (star && !hcNatListEq
      (if star then hcStripSingleTrailingWildcard (pfx ++ [47, 42]) else pfx)
      pfx) = false := by
  cases star
  · rfl
  · change (true && !hcNatListEq (hcStripSingleTrailingWildcard (pfx ++ [47, 42])) pfx) = false
    rw [hcStripSingleTrailingWildcard_exact pfx, hcNatListEq_refl]
    rfl

/-- Universal Tier-1 soundness for Pillar P1 H2 (`mount()` + `getPath()` prefix confinement),
    proved operationally from `hcGetPathClean_preserves_schemeless`,
    `hcStripSingleTrailingWildcard_exact`, and `hcNatListEq_refl`. -/
theorem h2_clean_satisfies_spec (inp : H2MountInput) :
    let out := hcEvalH2Clean inp
    H2MountGetPathSpec inp.mountTrailingStar (hcIsSchemelessUrl inp.requestUrl)
      inp.reqInProtectedPrefix out.firstSegDropped out.forwardedOutsideScope out.authMwExecuted := by
  dsimp only [hcEvalH2Clean, H2MountGetPathSpec]
  have hDrop : (hcIsSchemelessUrl inp.requestUrl &&
      !hcNatListEq (hcGetPathClean inp.requestUrl) (hcTakePathBytes inp.requestUrl)) = false :=
    hcEvalH2Clean_firstDropped_false inp.requestUrl
  have hOut : (inp.mountTrailingStar &&
      !hcNatListEq
        (if inp.mountTrailingStar then hcStripSingleTrailingWildcard (inp.mountPrefix ++ [47, 42]) else inp.mountPrefix)
        inp.mountPrefix) = false :=
    hcEvalH2Clean_outsideScope_false inp.mountPrefix inp.mountTrailingStar
  refine ⟨fun _ => hDrop, fun _ => hOut, fun hReq => ?_⟩
  rw [hReq, hDrop, hOut]
  rfl

/-- When `hcEvalH2Clean` allows a mounted path, the suffix after the stripped mount prefix
    contains zero `..` segments, zero `.` segments, zero `\` separators, and zero NUL bytes
    (`ConstellationCore.ByteSec`). -/
theorem h2_mounted_allowed_no_traversal (inp : H2MountInput)
    (hAllow : (hcEvalH2Clean inp).mountedAllowed = true) :
    let out := hcEvalH2Clean inp
    let rem := hcDropN out.effectivePrefix.length out.extractedPath
    hasDotDotSeg rem = false ∧ hcHasSingleDotSeg rem = false ∧
      (∀ b, b ∈ rem → b ≠ 92) ∧ (∀ b, b ∈ rem → b ≠ 0) := by
  dsimp only [hcEvalH2Clean] at hAllow ⊢
  let eff := if inp.mountTrailingStar then hcStripSingleTrailingWildcard (inp.mountPrefix ++ [47, 42]) else inp.mountPrefix
  let rem := hcDropN eff.length (hcGetPathClean inp.requestUrl)
  change (!inp.mountWildcardInSeg && !inp.mountDupParam &&
    isPrefixOf eff (hcGetPathClean inp.requestUrl) &&
    pathNormalizedSafe rem && !hcHasSingleDotSeg rem) = true at hAllow
  cases hW : inp.mountWildcardInSeg
  · cases hD : inp.mountDupParam
    · cases hP : isPrefixOf eff (hcGetPathClean inp.requestUrl)
      · rw [hW, hD, hP] at hAllow; cases hAllow
      · cases hS : pathNormalizedSafe rem
        · rw [hW, hD, hP, hS] at hAllow; cases hAllow
        · cases hDot : hcHasSingleDotSeg rem
          · exact ⟨pathNormalizedSafe_no_dotdot rem hS, rfl,
                   pathNormalizedSafe_no_backslash rem hS,
                   pathNormalizedSafe_no_null rem hS⟩
          · rw [hW, hD, hP, hS, hDot] at hAllow; cases hAllow
    · rw [hW, hD] at hAllow; cases hAllow
  · rw [hW] at hAllow; cases hAllow

end HonoCodeCert.Proofs.P1
