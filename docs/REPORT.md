# HonoCodeCert Technical Report: Pure-Init Lean 4.37.0 & Native Node TypeScript Real-Code Formal Verification of `honojs/hono` (`v5.0.5`)

**Author:** Jordan D. Endres (`Independent Researcher`, Madison, WI · ORCID `0009-0007-1081-324X` · `https://jordanendres.com`)  
**AI Verification Assistance:** Antigravity (`Gemini 4 Neon (XHigh)`) · **Date:** `2026-12-25` · **Release:** `v1.0.0`  
**Target Upstream:** `https://github.com/honojs/hono` tag `v5.0.5` (annotated tag object `7069a8a5248f9f3e259c52bf71acead0a9a63a4a`, commit `10314ab3bf8d90105a520dda1090aebeafc322e8`, `MIT`)  
**Vendored Shared Proof Canon:** `ConstellationCore v1.6.0` (`https://doi.org/10.5281/zenodo.25638756`, `246,695 B`, LF SHA-256 `aa3d18ed6de75b19050bd8e0b7acca3351fb356badb751b01542c44d2dffefe1`)

> **Non-Affiliation Notice:** Independent personal research by Jordan D. Endres. Zero affiliation with, endorsement by, or sponsorship from the Hono project, Yusuke Wada, Cloudflare Inc., Google LLC, Google DeepMind, Alphabet Inc., or Springer Nature / Nature Portfolio.

---

## 1. Executive Summary

`HonoCodeCert` delivers a machine-checked, Pure-`Init` Lean `4.37.0` [1] formal verification and non-vacuity `BugInjection/` disproof campaign targeting the zero-dependency TypeScript Web Standards framework `honojs/hono` pinned read-only at release tag `v5.0.5` (`commit 10314ab3bf8d90105a520dda1090aebeafc322e8`) [6]. Across `47` positive Pure-`Init` Lean modules (`46` project-owned + `1` verbatim vendored `ConstellationCoreSingle.lean v1.6.0` [7], `92/92` Lake jobs, `0` Mathlib, `0 sorry`, `0 native_decide`, `0 Classical.choice`, `0 Quot.sound`), the suite proves **`103` audited project-owned public theorems** (`94` zero-axiom `[]`, `9` `[propext]`) covering eight live-verified 2026 security advisories and hardening fixes (`H1`–`H8`) plus two structural mutants (`M1`–`M2`) across five formal pillars (`P1`–`P5`).

Every formal security model is empirically anchored against unmodified upstream TypeScript source (`third_party/hono/src/`, `27` LF-canonical SHA-256-locked files, `0` `node_modules` inside `third_party/`) using an origin-locked `esbuild` + Node.js `v26.14.0` harness (`harness/loader.ts`, `npx tsc --noEmit` `0` errors):

- **Live Differential Parity:** **`160 / 160`** Lean-emitted golden vectors (`20` per advisory `H1`–`H8`, `80` accept + `80` reject) achieve **`agreement_rate = 1.0`**, **`pearson_r = 1.0`**, **`max_abs_drift = 0.0`**, and `status = "CLEAR_PUBLIC_PATCHED_UPSTREAM"` (`auto_embargo_latched = false`, `64` live upstream `.ts` files bundled in memory).
- **Isolated `TemporaryDirectory()` CVE-Reintroduction:** **`10 / 10` `PASS_BUG_CAUGHT`** across all `8` historical reverse patches (`H1`–`H8`) and `2` structural mutants (`M1`–`M2`) via `rc trust-audit cve-reintro` with offline `npm ci --offline` hydration, fail-closed `TS_COMPILE_OR_IMPORT_ERROR_NOT_WITNESS` scrubbing, and `live_repo_unchanged = true`.
- **Palomar 5-Kernel Replay & Anti-Goodhart Dual TCB:** `52` headline theorems pinned in `lean/Challenge.lean` (`45 []`, `7 [propext]`) replay cleanly across `5/5` independent Lean `4.37.0` kernels (`con-leche`, `con-ron`, `lean-kernel-challenge`, `leanchecker-paranoid`, `nanoda_bin`), `10/10` lowercase negative controls (`lean/neg/neg_*.lean`) are rejected by the kernel (`rc = 1`), and the Tier-1 specification (`lean/HonoCodeCert/Spec/SecuritySpec.lean`, `64` LOC) occupies **`1.0637%`** (`<= 5.00%`) of `6,017` project-owned code LOC (`1.4480%` of `4,420` Lean+Python LOC; `0`-LOC delta on Lean+Python vs. `rc trust-audit boundary`; `0.6090%` across `10,509` full-repo LOC including `4,492` excluded vendored canon LOC).

---

## 2. Five-Pillar Formal Architecture & `ConstellationCore v1.6.0` Consumption

To verify all eight security domains without duplicating shared formal infrastructure, `HonoCodeCert` vendors `ConstellationCoreSingle.lean v1.6.0` [7] verbatim into `lean/Vendor/` and directly consumes **`7/12` pillars** (`BugCert`, `ByteSec`, `CertComb`, `CryptoPrim`, `PairwiseWitness`, `Protocol`, `WireJson`; `0` duplicate definitions under `rc trust-audit reuse-audit --require-core-pin --strict`). Prior to Lean mechanization, all ten invariant classes (`HN01`–`HN10`) and eight counterexamples (`W1`–`W8`) were cross-checked with the Z3 SMT solver [5].

### 2.1 Pillar-by-Pillar Security Invariants & Protocol Grounding

1. **Pillar P1 — Router Boundary & Mount Confinement (`Spec/RouterBoundary.lean`, `Proofs/RouterBoundary.lean`):**
   - **`H1` (`GHSA-656w-x92q-369m`, `9ead0de62465`, `03358245b739`):** Proves `HonoCodeCert.Proofs.P1.h1_clean_satisfies_spec`, `HonoCodeCert.Proofs.P1.h1_rejects_proto_method`, `HonoCodeCert.Proofs.P1.h1_rejects_proto_param`, and `HonoCodeCert.Proofs.P1.h1_rejects_regex_backref`: null-prototype method dispatch (`createNullObject()`), `hasProtoParam(path)` rejection across `TrieRouter`, `LinearRouter`, and `PatternRouter`, and regex backreference/named-group rejection eliminate `Object.prototype` pollution.
   - **`H2` (`GHSA-35wx-x9pq-979x`, `GHSA-mhwf-w6q6-q58w`):** Proves `HonoCodeCert.Proofs.P1.hcStripSingleTrailingWildcard_exact`, `HonoCodeCert.Proofs.P1.hcGetPathClean_preserves_schemeless`, `HonoCodeCert.Proofs.P1.h2_clean_satisfies_spec`, and `HonoCodeCert.Proofs.P1.h2_mounted_allowed_no_traversal` (consuming `ConstellationCore.ByteSec` path normalization), ensuring `mount()` preserves outer prefix confinement and `getPath()` never drops the first segment on scheme-less URLs.
2. **Pillar P2 — Cross-Router Equivalence & Static Root Jail (`Spec/RouterStaticConfinement.lean`, `Proofs/RouterStaticConfinement.lean`):**
   - **`H3` (`GHSA-4g8q-x826-x59j`, `GHSA-w7f3-43qv-6mx9`, `GHSA-wc4m-2pcm-27j4`):** Proves `HonoCodeCert.Proofs.P2.h3_trie_eq_canonical`, `HonoCodeCert.Proofs.P2.h3_linear_eq_canonical`, `HonoCodeCert.Proofs.P2.h3_trie_eq_linear`, `HonoCodeCert.Proofs.P2.h3_clean_satisfies_spec`, and `HonoCodeCert.Proofs.P2.h3_middle_wildcard_rejects_empty`, aligning `TrieRouter` and `LinearRouter` on constrained trailing-slash routes, middle wildcards, and longest alternation matches.
   - **`H4` (`GHSA-74fm-fwc7-3fwp`, `e15d4f63d233`):** Proves `HonoCodeCert.Proofs.P2.h4_clean_satisfies_spec`, `HonoCodeCert.Proofs.P2.h4_served_confined_under_root` (via `ConstellationCore.ByteSec.confinedUnderRoot_sound`), and `HonoCodeCert.Proofs.P2.h4_rejects_nonliteral_percent`, guaranteeing single-pass decoding under `allowPercentInPath` and root confinement after `rewriteRequestPath`.
3. **Pillar P3 — Validator Linearity & Streaming Body Bounds (`Spec/ValidatorBodyBounds.lean`, `Proofs/ValidatorBodyBounds.lean`):**
   - **`H5` (`GHSA-fp85-3h2p-83r3`, `GHSA-j3r2-rrfw-mq2r`):** Grounded in HTTP `Content-Type` media-type semantics [2], proves `HonoCodeCert.Proofs.P3.hc_linear_quote_bound`, `HonoCodeCert.Proofs.P3.h5_clean_satisfies_spec`, and `HonoCodeCert.Proofs.P3.h5_multi_media_rejected`, guaranteeing strictly linear work `steps <= 2 * nQuotes + 16` without quadratic unclosed-quote regex backtracking and HTTP `400` rejection of multi-media-type headers.
   - **`H6` (`GHSA-39q9-qp46-w8xg`):** Formalizes `bodyLimit()` as an observed transition system (`ConstellationCore.Protocol.TransSys` + `ConstellationCore.BugCert.ObsState`) with symmetric violation observers, proving `HonoCodeCert.Proofs.P3.h6_clean_obs_safe`, `HonoCodeCert.Proofs.P3.h6_clean_reachable_satisfies_spec`, `HonoCodeCert.Proofs.P3.h6_clean_received_epoch_mono`, and `HonoCodeCert.Proofs.P3.h6_exec_clean_satisfies_spec`: streaming chunks coalesce into at most one growing buffer capped at `maxLimit`.
4. **Pillar P4 — HTTP Method Semantics & Cookie/JSX Security (`Spec/HttpSemanticsCrypto.lean`, `Proofs/HttpSemanticsCrypto.lean`):**
   - **`H7` (`GHSA-mw99-gmf7-9h45`, `7b23ea055eae`):** Grounded in HTTP `HEAD` and `OPTIONS` semantics [2], proves `HonoCodeCert.Proofs.P4.h7_clean_obs_safe` and `HonoCodeCert.Proofs.P4.h7_clean_satisfies_spec`: `Hono` cancels any GET response body stream on `HEAD` requests and `methodOverride` forbids overriding `HEAD` and `OPTIONS`.
   - **`H8` (`990fd654bdb0`, `aeb5e626edf4`):** Grounded in RFC 4648 canonical Base64 encoding [3], RFC 6265 cookie state management [4], and HMAC-SHA256 authentication [8], proves `HonoCodeCert.Proofs.P4.h8_clean_satisfies_spec`, `HonoCodeCert.Proofs.P4.h8_noncanonical_b64_rejected`, `HonoCodeCert.Proofs.P4.h8_crypto_prim_nist_anchored` (consuming `ConstellationCore.CryptoPrim`), and `HonoCodeCert.Proofs.P4.hcEscapeHtmlBytes_no_special` (structural induction proving `scriptNonce` escaping removes `"`, `'`, `<`, `>`).
5. **Pillar P5 — Compositional Safety, Dual-TCB & Non-Vacuity (`Proofs/Compositional.lean`, `BugInjection/All.lean`):**
   - Proves the universal four-pillar capstone conjunction `HonoCodeCert.Proofs.Compositional.hn09_hono_four_pillar_crown`, Anti-Goodhart Dual-TCB dominance `HonoCodeCert.Proofs.Compositional.hn10_dual_tcb_dominance` and gaming refutation `HonoCodeCert.Proofs.Compositional.hn10_anti_goodhart_gaming_refuted`, pairwise disjointness of all ten witness slots `HonoCodeCert.Proofs.Compositional.pairwise_witness_slots_disjoint` (via `ConstellationCore.PairwiseWitness`), batch certification `HonoCodeCert.Proofs.Compositional.batch_pillar_flags_all_ok` (via `ConstellationCore.CertComb`), slice containment `HonoCodeCert.Proofs.Compositional.path_prefix_slice_safe` (via `ConstellationCore.ByteSec`), parity agreement `HonoCodeCert.Proofs.Compositional.parity_rows_exact_agreement` (via `ConstellationCore.BugCert`), and master ten-slot disproof `HonoCodeCert.BugInjection.all_ten_reversions_disproved`.

---

## 3. Exhaustive Per-Module Axiom Audit (`lean/VerifyAxioms.lean`)

All `103` public project-owned theorems are pinned via `#guard_msgs (whitespace := lax) in #print axioms` in `lean/VerifyAxioms.lean` with **`94` zero-axiom `[]`**, **`9` `[propext]`**, and **`0` occurrences of `Classical.choice`, `Quot.sound`, `sorryAx`, or `native_decide`**:

| Module Namespace | Public Theorems | Zero-Axiom `[]` | `[propext]` Only | Disallowed Axioms |
| :--- | :---: | :---: | :---: | :---: |
| `HonoCodeCert.Proofs.P1` | `10` | `8` | `2` | `0` |
| `HonoCodeCert.Proofs.P2` | `8` | `8` | `0` | `0` |
| `HonoCodeCert.Proofs.P3` | `11` | `9` | `2` | `0` |
| `HonoCodeCert.Proofs.P4` | `9` | `9` | `0` | `0` |
| `HonoCodeCert.Proofs.Compositional` | `8` | `7` | `1` | `0` |
| `HonoCodeCert.Spec.VectorSchema` | `2` | `1` | `1` | `0` |
| `HonoCodeCert.BugInjection.Historical.H1`–`H8` | `45` | `43` | `2` | `0` |
| `HonoCodeCert.BugInjection.Mutants.M1`–`M2` | `9` | `9` | `0` | `0` |
| `HonoCodeCert.BugInjection` (`All.lean`) | `1` | `0` | `1` | `0` |
| **Total Project-Owned Public Theorems** | **`103`** | **`94`** | **`9`** | **`0`** |

---

## 4. Live TypeScript Parity, Isolated CVE-Reintro & Disjoint Exports

1. **Origin-Locked Native Node TypeScript Parity (`160/160`, `r = 1.0`, `max_abs_drift = 0.0`):** `harness/loader.ts` bundles live `third_party/hono/src/**/*.ts` in memory via `esbuild` with a fail-closed `onResolve` `ORIGIN_LOCK_ERROR` guard rejecting any import escaping `third_party/hono/src/` or touching `node_modules`. `harness/test_parity.ts` executes all `160` golden vectors (`20` per advisory `H1`–`H8`, `80` accept + `80` reject) directly against `64` bundled upstream files (`loaded_hono_version = "5.0.5"`, `mismatch_count = 0`, `uncaught_exceptions = 0`).
2. **Isolated `TemporaryDirectory()` CVE-Reintroduction (`10/10 PASS_BUG_CAUGHT`):** Every reverse diff in `patches/{H1..H8,M1,M2}_revert.diff` passes `git -C third_party/hono apply --check` and executes inside an ephemeral `TemporaryDirectory()` managed by `rc trust-audit cve-reintro` (`live_repo_unchanged = true`). `scripts/run_ts_witness.py` hydrates `<TempDir>/harness/node_modules` offline via `npm ci --offline --no-audit --no-fund` and scrubs `WITNESS_*` tokens on any syntax/compile/import/runtime failure (`5/5` hard-negative scrubber self-tests passing).
3. **Public HF Export vs. Holdout Harbor `1.3` Seeds (`0` Overlap):** `artifacts/hf_bug_injection_export.json` emits `10` schema-homogeneous rows (`language = "typescript"`, `domain = "typescript_web_router_security"`, `auto_embargo_latched = false`), while `artifacts/codecert_bench_seeds.json` (`schema_version = "codecert-bench-seeds-v1.3"`) isolates `4` strictly disjoint `R1`–`R4` Harbor `1.3` seeds (`R1` `hono/proxy` `Expect`/`Connection` strip, `R2` `basicAuth`/`bearerAuth` `timingSafeEqual`, `R3` `cors` credentials origin guard, `R4` `hono/ssg` symlink confinement) passing read-only `audit_seeds.py --strict` with `0` overlaps and `0` errors.

---

## 5. References

1. Leonardo de Moura and Sebastian Ullrich, "The Lean 4 Theorem Prover and Programming Language," *Automated Deduction -- CADE 28*, Lecture Notes in Computer Science, vol. 12699, pp. 625–635, Springer, 2021. DOI: `10.1007/978-3-030-79876-5_37`.
2. Roy T. Fielding, Mark Nottingham, and Julian Reschke, "HTTP Semantics," IETF RFC 9110, June 2022. DOI: `10.17487/RFC9110`.
3. Simon Josefsson, "The Base16, Base32, and Base64 Data Encodings," IETF RFC 4648, October 2006. DOI: `10.17487/RFC4648`.
4. Adam Barth, "HTTP State Management Mechanism," IETF RFC 6265, April 2011. DOI: `10.17487/RFC6265`.
5. Leonardo de Moura and Nikolaj Bjørner, "Z3: An Efficient SMT Solver," *Tools and Algorithms for the Construction and Analysis of Systems (TACAS 2008)*, Lecture Notes in Computer Science, vol. 4963, pp. 337–340, Springer, 2008. DOI: `10.1007/978-3-540-78800-3_24`.
6. Yusuke Wada and Hono Contributors, "Hono: Web framework built on Web Standards (v5.0.5)," GitHub repository, 2026. URL: `https://github.com/honojs/hono`.
7. Jordan D. Endres, "ConstellationCore: Pure-Init Lean 4.37.0 12-Pillar Shared Proof Canon, ByteSec, AbstractEqSat, MemLayout, Consensus, WireJson, PairwiseWitness, BugCert, Offline Amalgamation & Binder-Modulo Proof Hypergraph," Version 1.6.0, Zenodo, 2026. DOI: `10.5281/zenodo.25638756`.
8. Hugo Krawczyk, Mihir Bellare, and Ran Canetti, "HMAC: Keyed-Hashing for Message Authentication," IETF RFC 2104, February 1997. DOI: `10.17487/RFC2104`.
