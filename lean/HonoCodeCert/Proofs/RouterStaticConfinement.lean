/-
  HonoCodeCert.Proofs.RouterStaticConfinement — Pillar P2 Proofs (H3, H4)
  Pure-Init Lean 4.37.0 (0 sorry, 0 Classical.choice, 0 Quot.sound, axioms <= {propext}).
-/
import HonoCodeCert.Spec.RouterStaticConfinement

namespace HonoCodeCert.Proofs.P2

open HonoCodeCert.Spec
open HonoCodeCert.Spec.P2
open ConstellationCore.ByteSec

/-- Clean `TrieRouter` matches identically to the canonical router specification (`GHSA-4g8q`, `GHSA-w7f3`). -/
theorem h3_trie_eq_canonical (inp : H3MatchInput) :
    hcTrieMatchClean inp = hcCanonicalMatch inp := by
  cases inp with
  | mk sh ts em lm bm =>
    cases sh <;> rfl

/-- Clean `LinearRouter` matches identically to the canonical router specification (`GHSA-wc4m`). -/
theorem h3_linear_eq_canonical (inp : H3MatchInput) :
    hcLinearMatchClean inp = hcCanonicalMatch inp := by
  cases inp with
  | mk sh ts em lm bm =>
    cases sh <;> rfl

/-- Clean `TrieRouter` and `LinearRouter` agree identically on all constrained/wildcard inputs. -/
theorem h3_trie_eq_linear (inp : H3MatchInput) :
    hcTrieMatchClean inp = hcLinearMatchClean inp := by
  rw [h3_trie_eq_canonical, h3_linear_eq_canonical]

/-- Universal Tier-1 soundness for Pillar P2 H3: `TrieRouter` and `LinearRouter` satisfy
    `H3RouterEquivSpec` and never match empty segments on middle wildcards. -/
theorem h3_clean_satisfies_spec (inp : H3MatchInput) :
    H3RouterEquivSpec inp.hasEmptyMidSeg (hcCanonicalMatch inp)
      (hcTrieMatchClean inp) (hcLinearMatchClean inp) := by
  refine ⟨h3_trie_eq_canonical inp, h3_linear_eq_canonical inp, ?_⟩
  intro hEmpty
  cases inp with
  | mk sh ts em lm bm =>
    dsimp only at hEmpty
    rw [hEmpty]
    cases sh <;> cases bm <;> cases ts <;> exact ⟨rfl, rfl⟩

/-- Middle wildcard route rejects empty segment on both `TrieRouter` and `LinearRouter`. -/
theorem h3_middle_wildcard_rejects_empty (ts lm bm : Bool) :
    let inp : H3MatchInput := ⟨.middleWildcard, ts, true, lm, bm⟩
    hcTrieMatchClean inp = false ∧ hcLinearMatchClean inp = false :=
  (h3_clean_satisfies_spec ⟨.middleWildcard, ts, true, lm, bm⟩).2.2 rfl

/-- Universal Tier-1 soundness for Pillar P2 H4: clean Hono v5.0.5 `serveStatic` satisfies
    `H4ServeStaticJailSpec` (at most 1 decode pass, rejects non-literal percent escapes,
    rejects escaping `rewriteRequestPath`, serves only root-confined paths). -/
theorem h4_clean_satisfies_spec (inp : H4StaticInput) :
    let out := hcEvalH4Clean inp
    H4ServeStaticJailSpec out.decodePasses out.hasRawPercent inp.allowPercentInPath
      out.onlyLiteralPercent out.rewriteEscapesRoot out.insideRoot out.pathServed := by
  dsimp only [hcEvalH4Clean, H4ServeStaticJailSpec]
  refine ⟨Nat.le_refl 1, ?_, ?_, ?_⟩
  · intro hPct hBad
    rw [hPct]
    cases hBad with
    | inl hNoAllow =>
      rw [hNoAllow]
      rfl
    | inr hNonLit =>
      rw [hNonLit]
      cases inp.allowPercentInPath <;> rfl
  · intro hEsc
    cases hConf : confinedUnderRoot inp.rootDir inp.rewrittenPath
    · rw [Bool.and_false]
    · rw [hConf] at hEsc
      cases hEsc
  · intro hServed
    cases hConf : confinedUnderRoot inp.rootDir inp.rewrittenPath
    · rw [hConf, Bool.and_false] at hServed
      cases hServed
    · rfl

/-- Every file served by `hcEvalH4Clean` is provably confined under `inp.rootDir` with
    zero `..` segments, zero backslashes, and zero NUL bytes (`ConstellationCore.ByteSec.confinedUnderRoot_sound`). -/
theorem h4_served_confined_under_root (inp : H4StaticInput)
    (hServed : (hcEvalH4Clean inp).pathServed = true) :
    pathNormalizedSafe (joinPath inp.rootDir inp.rewrittenPath) = true ∧
    isPrefixOf inp.rootDir (joinPath inp.rootDir inp.rewrittenPath) = true ∧
    (∀ b, b ∈ joinPath inp.rootDir inp.rewrittenPath → b ≠ 0 ∧ b ≠ 92) ∧
    hasDotDotSeg (joinPath inp.rootDir inp.rewrittenPath) = false := by
  have hInRoot : confinedUnderRoot inp.rootDir inp.rewrittenPath = true :=
    (h4_clean_satisfies_spec inp).2.2.2 hServed
  exact confinedUnderRoot_sound inp.rootDir inp.rewrittenPath hInRoot

/-- Under `allowPercentInPath = true`, any non-literal percent escape (`%2e`, `%61`, etc.)
    is strictly rejected by `hcEvalH4Clean` (`GHSA-74fm-fwc7-3fwp`). -/
theorem h4_rejects_nonliteral_percent (inp : H4StaticInput)
    (hPct : hcHasPercentByte inp.rawReqPath = true)
    (hNotLit : hcOnlyLiteralPercent25 inp.rawReqPath = false) :
    (hcEvalH4Clean inp).pathServed = false :=
  (h4_clean_satisfies_spec inp).2.1 hPct (Or.inr hNotLit)

end HonoCodeCert.Proofs.P2
