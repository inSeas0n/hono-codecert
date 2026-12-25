# Adversarial Deep Review Report — `#91 HonoCodeCert` (`v1.0.0`)

- **Target:** `hono-codecert` (`v1.0.0`) targeting `honojs/hono@v5.0.5` (tag object `7069a8a5248f9f3e259c52bf71acead0a9a63a4a`, commit `10314ab3bf8d90105a520dda1090aebeafc322e8`)
- **Audit Mode:** Strictly blind, read-only adversarial inspection + in-memory verification (`0` external writes)
- **Pass-1 Remediation:** All 3 High (`scripts/trust_audit.py` regex-literal lexer, `harness/loader.ts` POSIX `/` origin-lock filter, `harness/run_witness.ts` `H1` `TypeError` capture & fail-closed `rc = 2` runtime-error exit) and 5 Medium findings (`hcEvalH2Clean` / `hcEvalH5Clean` operational derivation, `H2` `/./` & payload parity, `H4` `GHSA-74fm` raw-`getPath` guard exercise, `Challenge.lean` axiom split sync, `H2`/`H5` revert coverage) were remediated and independently re-audited in Pass 2.
- **Overall Verdict:** **`PASS`** (`0` Critical, `0` High, `0` Medium; `0` unresolved Low after docstring polish)

---

## Severity-Grouped Findings (Pass 2)

### Critical (`0`)
None.

### High (`0`)
None.

### Medium (`0`)
None.

### Low (`0` Open; `2` Docstring Polish Items Resolved)
1. **Stale self-test count in `scripts/trust_audit.py` docstring (resolved):** Updated `run_self_tests()` docstring from `11` to `14` hard-negative checks (zero code-LOC change).
2. **Stale self-test count in `scripts/verify_all.py` module docstring (resolved):** Updated header docstring from `11/11` / `4/4` to `14/14` / `5/5` (zero code-LOC change).

### Info (`5`)
1. **`scripts/trust_audit.py` JS regex-prefix grammar note:** `strip_js_comments_and_literals()` uses `last_sig` plus a fail-closed EOF state invariant (`ValueError` -> audit violation), preventing silent trailing-code blinding; no files in `harness/` use braceless `if (...) /re/`.
2. **`harness/test_parity.ts` `H2-19` / `H2-20`:** Confirmed against upstream `src/router/reg-exp-router/node.ts:68-70` and `src/utils/mount.ts:58-60` that `/assets*` and `/:id/:id/*` match and trigger `createMountedRequest` throws (`400` via `app.onError`).
3. **`hcEvalH2Clean.mountedAllowed`:** Explicitly proves `hasDotDotSeg = false`, `hcHasSingleDotSeg = false`, zero `\`, and zero NUL bytes on `remPath`; all Lean theorems remain 100% sound.
4. **Minor `H5` quote-count parity detail & `H2_revert.diff` 1-line offset:** `H5-04`/`H5-05`/`H5-08` evaluate identically (`200`, linear scan), and all 10 `patches/*.diff` pass `git apply --check`.
5. **Disclosed `H3` abstraction:** `H3` (`lean/HonoCodeCert/Spec/RouterStaticConfinement.lean`) models `TrieRouter`/`LinearRouter` via semantic route-shape indicators, explicitly disclosed in `docs/TRUSTED_BASE.md` Section 3(3) and empirically anchored by `20/20` live parity vectors and `3/3` live `H3_revert.diff` clauses.

---

## Verification Matrix (All 5 Audit Dimensions + Pass-1 Closure)

| Dimension / Pass-1 Item | Status | Evidence & Verified Details |
| :--- | :---: | :--- |
| **1a. Tier-1 `SecuritySpec.lean`** | **PASS** | `64` stripped code LOC, `0` imports, `0` forbidden tokens, `8` predicates (`H1`–`H8`) + `2` types (`HttpMethod`, `RouterKind`), `0` orphaned predicates. |
| **1b. `hcEvalH2Clean` & `P1` Fidelity** | **PASS** | `firstSegDropped`, `forwardedOutsideScope`, and `authMwExecuted` operationally derived from `hcGetPathClean` + `hcStripSingleTrailingWildcard` (`0` constant stubs); `mountedAllowed` rejects `/./`, `mountWildcardInSeg`, `mountDupParam`, and traversal. `hcIsProtoParamSeg` uses `hcIsWordByte`; `hcGetPathClean` halts host scan before `?`/`#`. |
| **1c. `hcEvalH5Clean` & `hcDecodeOnce`** | **PASS** | `hcEvalH5Clean` wires `hcCountQuotes`, `hcMediaTypeCount`, and `hcQuoteScanStepsClean`; `hc_linear_quote_bound` proves `hcQuoteScanStepsClean ct <= 2 * hcCountQuotes ct + 16` by structural induction over `List Nat` (`[]` zero-axiom). `hcDecodeOnce` replaces literal `%25` only. |
| **1d. Axioms, Challenge, Neg & Core Pin** | **PASS** | `lean/VerifyAxioms.lean`: `103/103` exact match (`94 []`, `9 [propext]`). `lean/Challenge.lean`: `52/52` (`45 []`, `7 [propext]`), exact 1:1 with `comparator.json`, `comparator/hono.json`, and `formalization.yaml`. `0 sorry`/`Classical.choice`/`Quot.sound`/`native_decide`. `10/10` lowercase `lean/neg/neg_*.lean` ground `by decide` refutations. `ConstellationCoreSingle.lean v1.6.0` (`246,695 B`, LF SHA-256 exact) consumed across `7/12` pillars. |
| **1e. `EmitGoldenVectors.lean`** | **PASS** | Zero manual vector overrides; invokes `schemaTagDigest` matching `artifacts/golden_vectors.json` (`160` vectors: `80` accept / `80` reject). |
| **2a. `harness/loader.ts` Origin Lock** | **PASS** | `build.onResolve({ filter: /^[^.]/ })` intercepts `path.isAbsolute(args.path) || args.path.startsWith('/')` and bare external specifiers, enforcing `ORIGIN_LOCK_ERROR` inside `third_party/hono/src/`; exports `verifyOriginLockRejectsPosixAbsolute()`. |
| **2b. `harness/test_parity.ts` Parity** | **PASS** | `H2-11..20` send exact Lean-modeled payloads; `H4-11..14` use raw `getPath` (`!getContentCalled && notFoundCalled`), exercising `GHSA-74fm`. `160/160`, `agreement_rate = 1`, `pearson_r = 1`, `max_abs_drift = 0`, `64` bundled `.ts` files, `CLEAR_PUBLIC_PATCHED_UPSTREAM`. |
| **3a. Witness Runner & `H1`–`H8`, `M1`–`M2`** | **PASS** | `H1` Clause 1 catches `TypeError` before `finally`, logs `clause1:TrieRouter_proto_method_polluted_Object_prototype`, and runs Clauses 2 & 3 (`3/3`). `rc_cve_reintro_receipt.json`: `10/10 PASS_BUG_CAUGHT`, `0` duplicate `matched_tokens`, `0` volatile keys, `live_repo_unchanged = true`. Exact 4-way SHA-256 parity on all 10 `patches/*.diff`. |
| **3b. Fail-Closed Error Exit & Scrubber** | **PASS** | `harness/run_witness.ts` `main()` exits `rc = 2` with `UNEXPECTED_WITNESS_RUNTIME_ERROR` preserving `${err.name}: ${err.message}` without emitting `spec.token`; `scripts/run_ts_witness.py` scrubs and passes `5/5` self-tests. |
| **4. Regex-Aware Dual-TCB Auditor** | **PASS** | `scripts/trust_audit.py` handles regex literals (`/"/g`) + `${...}` templates + fail-closed EOF `ValueError`; trailing lines `677–816` of `harness/test_parity.ts` fully scanned. `14/14` self-tests PASS. `64 / 6,017 = 1.0637% <= 5.0%` (`1.4480%` Lean+Python `4,420`; `0`-LOC delta vs. `rc` on `7,089` Lean + `1,823` Python = `8,912`; `10,509` full-repo incl. `4,492` excluded vendor = `0.6090%`). |
| **5. Cross-Doc, CI, Exports & Hygiene** | **PASS** | Every key metric synchronized across all docs, metadata, SVGs, CI, tests, and artifacts. `27/27` upstream pins match; `0` `node_modules` in `third_party/hono`; `4/4` Harbor `1.3` seeds (`R1`–`R4`) strictly disjoint with live `v5.0.5` symbols; `0` CRLF, `0` BOM, `0` host-path leaks, `0` unallowlisted slugs, `0` volatile keys. |

---

## Final Recommendation

**`PASS` for release.** All High, Medium, and Low findings are closed and machine-verified.
