# Trusted Computing Base & Human-Audit Boundary (`docs/TRUSTED_BASE.md`)

`HonoCodeCert` partitions human-audited Tier-1 security specifications, line-anchored Tier-2
executable models, machine-checked Pure-`Init` Lean `4.37.0` proofs, origin-locked Native Node
TypeScript + Python verification harnesses, and vendored shared proof libraries under a strict
**post-freeze Anti-Goodhart Dual-TCB accounting contract** computed directly from
[`artifacts/trust_boundary_report.json`](../artifacts/trust_boundary_report.json) after freezing
all `.lean`, `.ts`, and `.py` source files.

## 1. Anti-Goodhart Dual-TCB Partition (`56` Frozen Code Files)

To prevent TCB denominator inflation ("Goodharting") via vendored shared libraries,
[`scripts/trust_audit.py`](../scripts/trust_audit.py) enforces **`anti_goodhart_vendor_excluded = true`**:
the verbatim vendored `ConstellationCore v1.6.0` canon (`4,492` stripped code LOC; `5,525` raw lines)
is **strictly excluded** from both the numerator and denominator of the project-owned Tier-1 audit
budget (`<= 5.00%`). Both the strict 4-strata project-owned partition and the 5-strata full-repository
sum are reported transparently below.

### 1.1 Strict 4-Strata Project-Owned Partition (`6,017` LOC across `55` Project Files)

| Stratum | Scope & Files | Code LOC | Share of Project LOC | Human Audit Role |
| :--- | :--- | :---: | :---: | :--- |
| **Stratum 1 — Tier-1 Security Spec** | [`lean/HonoCodeCert/Spec/SecuritySpec.lean`](../lean/HonoCodeCert/Spec/SecuritySpec.lean) (`1` file, `8` Tier-1 predicates covering `H1`–`H8`, `0` orphaned) | **64** | **1.0637%** (`<= 5.00%`) | Direct line-by-line human review (`1.4480%` of `4,420` Lean+Python LOC; `2.4644%` of `2,597` project Lean LOC; `0` imports, `0` forbidden holes) |
| **Stratum 2 — Tier-2 Executable Models** | `lean/HonoCodeCert/Spec/{RouterBoundary,RouterStaticConfinement,ValidatorBodyBounds,HttpSemanticsCrypto,VectorSchema}.lean` (`5` files) | **662** | **11.0022%** | Line-anchored semantic correspondence vs. pinned `v5.0.5` + `160/160` live Node TypeScript golden-vector parity |
| **Stratum 3 — Disjoint Lean Proofs** | `Proofs/*.lean` (`5` files), `BugInjection/{All,Historical/H1..H8/*,Mutants/M1..M2/*}.lean` (`31` files), `{HonoCodeCert,Challenge,VerifyAxioms,EmitGoldenVectors}.lean` (`4` files) (`40` files) | **1,871** | **31.0952%** | Machine-checked by **5/5** independent Lean `4.37.0` kernels (`103` project public theorems: `94 []`, `9 [propext]`; `0 sorry`, `0 native_decide`, `0 Classical.choice`, `0 Quot.sound`) |
| **Stratum 4 — Safe Host Code** | `4` strict TypeScript files (`1,597` LOC, `tsc --noEmit` `0` errors, `0` `@ts-ignore`) + `5` Python runner/audit/verifier/test files (`1,823` LOC, `ruff` + `ty` clean) (`9` files) | **3,420** | **56.8390%** | Live origin-locked Node TypeScript parity (`160/160`, `r = 1.0`), isolated `TemporaryDirectory()` CVE-reintro (`10/10`), deterministic replay & `19/19` hard-negative self-tests |
| **Project-Owned Disjoint Sum** | **`64 + 662 + 1,871 + 3,420 = 6,017` LOC (`55` project files)** | **6,017** | **100.0000%** | **Combined Tier-1 + Tier-2 manual audit surface: `726 / 6,017 = 12.0658%`** |

### 1.2 Full 5-Strata Repository Total (`10,509` LOC across `56` Code Files)

| Stratum | Scope & Files | Code LOC | Share of Full Repo | Audit Role |
| :--- | :--- | :---: | :---: | :--- |
| **Strata 1–4 — Project-Owned Code** | All `55` project-owned `.lean`, `.ts`, and `.py` files | **6,017** | **57.2557%** | Tier-1 (`64`), Tier-2 (`662`), Disjoint Proofs (`1,871`), Safe Host (`3,420`) |
| **Stratum 5 — Vendored Canon (Excluded from Tier-1 Denominator)** | [`lean/Vendor/ConstellationCoreSingle.lean`](../lean/Vendor/ConstellationCoreSingle.lean) (`ConstellationCore v1.6.0`, verbatim unmodified, `246,695 B`, `5,525` raw lines, Zenodo `10.5281/zenodo.25638756`) | **4,492** | **42.7443%** | SHA-256 pinned in [`artifacts/constellation_core_pin.json`](../artifacts/constellation_core_pin.json) (`aa3d18ed...efe1`); machine-checked under the same `5/5` Lean `4.37.0` kernels |
| **5-Strata Full-Repo Sum** | **`6,017 + 4,492 = 10,509` LOC (`56` frozen code files)** | **10,509** | **100.0000%** | **Full-repo Tier-1 ratio: `64 / 10,509 = 0.6090%`** (informational only; gate enforced strictly on `1.0637%` and `1.4480%`) |

- **Security Scans (`artifacts/trust_boundary_report.json`):** `violation_count = 0` across all `47` positive `.lean` files (`0` `sorry`/`sorryAx`/`admit`/`axiom`/`native_decide`), all `4` `.ts`/`.d.ts` harness files (regex-literal + `${...}` template-interpolation-aware lexer with fail-closed EOF state check rejecting `eval(`, `new Function(`, `execSync(`, `spawnSync(`, static/dynamic `child_process`/`vm`/`worker_threads` imports, `@ts-ignore`, `@ts-expect-error`), and all `5` `.py` files (Python AST + `tokenize` scanner rejecting `eval`/`exec`/`compile`/`__import__`/`os.system`/`os.popen`/`pickle.loads`/`shell=True`).
- **Hard-Negative Self-Tests (`14/14` Dual-TCB + `5/5` Witness Scrubber):** `anti_goodhart_vendor_excluded`, `reject_lean_sorry_after_double_dash_string`, `reject_lean_sorry_after_quote_char_literal`, `reject_lean_hole_after_primed_ident`, `reject_lean_admit_keyword`, `reject_lean_native_decide`, `reject_js_eval_after_slash_star_string_literal`, `reject_ts_template_interpolation_eval_and_new_function`, `reject_ts_child_process_and_allow_literal`, `reject_ts_suppression_comments`, `reject_python_eval_after_string_literal`, `reject_ts_eval_and_ignore_after_quote_regex_literal`, `reject_ts_dynamic_child_process_import`, `reject_python_from_import_and_shell_true`, plus `scrub_compile_error_token`, `scrub_origin_lock_error_token`, `preserve_genuine_witness_token`, `live_node_broken_ts_scrubbed`, and `scrub_unexpected_runtime_error_token`.

### 1.3 Exact Reconciliation vs. `rc trust-audit boundary`

Both [`scripts/trust_audit.py`](../scripts/trust_audit.py) (`artifacts/trust_boundary_report.json`) and
`rc trust-audit boundary . --exclude-dir third_party --exclude-dir neg --pretty`
([`artifacts/rc_trust_boundary_receipt.json`](../artifacts/rc_trust_boundary_receipt.json)) report
`0` `sorry`, `0` critical Lean holes, and `beta_audit = 0.0000%` (`PASS_BOUNDARY_WITHIN_BUDGET`),
with **exact `0`-LOC delta on Lean + Python**:

| Metric | `scripts/trust_audit.py` | `rc trust-audit boundary` | Exact Delta & Explanation |
| :--- | :---: | :---: | :--- |
| **Files Scanned** | `56` (`47` Lean + `4` `.ts` + `5` Python) | `52` (`47` Lean + `5` Python) | **`+4` files** — `scripts/trust_audit.py` additionally scans the `4` Safe-Host TypeScript files in `harness/` (`rc` scans Lean/Rust/Go/C/Python) |
| **Lean Code LOC (`47` files)** | `7,089` (`64 + 662 + 1,871 + 4,492`) | `7,089` (`machine_verified_loc`) | **`0` LOC delta** (exact Lean comment-stripping parity across all `47` Lean files) |
| **Safe Host Python LOC (`5` files)** | `1,823` | `1,823` (`safe_host_loc`) | **`0` LOC delta** (exact Python AST docstring-excluding parity across all `5` Python files) |
| **Lean + Python Subtotal (`52` files)** | `8,912` | `8,912` (`total_loc`) | **`0` LOC delta** (`tier1_ratio_lean_python_only_pct = 1.4480% <= 5.00%`) |
| **Safe Host TypeScript LOC (`4` files)** | `1,597` | `0` (not scanned by `rc`) | **`+1,597` LOC** — audited by `scripts/trust_audit.py` (regex + `${...}` template-aware scanner) + `npx tsc --noEmit` (`0` errors) |
| **Full-Repo Code LOC (`56` files)** | `10,509` | `8,912` (`total_loc`) | **`+1,597` LOC** (`+1,597` Safe-Host TypeScript LOC in `harness/`) |

## 2. Per-File Tier-2 Models & Safe Host Breakdown

### 2.1 Tier-2 Executable Models (`662` LOC across `5` Files)

| Tier-2 Model File | Code LOC | Pinned `v5.0.5` Source Anchor | Covered Cases |
| :--- | :---: | :--- | :--- |
| [`lean/HonoCodeCert/Spec/RouterBoundary.lean`](../lean/HonoCodeCert/Spec/RouterBoundary.lean) | **236** | `src/router/trie-router/{node,router}.ts`, `src/router/linear-router/router.ts`, `src/router/pattern-router/router.ts`, `src/utils/{url,mount}.ts`, `src/middleware/mount/index.ts` | `H1`, `H2`, `M1` |
| [`lean/HonoCodeCert/Spec/RouterStaticConfinement.lean`](../lean/HonoCodeCert/Spec/RouterStaticConfinement.lean) | **124** | `src/utils/url.ts`, `src/router/{trie,linear}-router/`, `src/middleware/serve-static/index.ts` | `H3`, `H4` |
| [`lean/HonoCodeCert/Spec/ValidatorBodyBounds.lean`](../lean/HonoCodeCert/Spec/ValidatorBodyBounds.lean) | **140** | `src/validator/validator.ts`, `src/middleware/body-limit/index.ts` | `H5`, `H6`, `M2` |
| [`lean/HonoCodeCert/Spec/HttpSemanticsCrypto.lean`](../lean/HonoCodeCert/Spec/HttpSemanticsCrypto.lean) | **129** | `src/hono-base.ts`, `src/middleware/method-override/index.ts`, `src/utils/cookie.ts`, `src/jsx/{streaming,components}.ts` | `H7`, `H8` |
| [`lean/HonoCodeCert/Spec/VectorSchema.lean`](../lean/HonoCodeCert/Spec/VectorSchema.lean) | **33** | Shared golden-vector JSON serializer consuming `ConstellationCore.WireJson` | `H1`–`H8` |
| **Tier-2 Subtotal** | **662** | **27 SHA-256-Locked Upstream Files (`artifacts/upstream_pin.json`)** | **`160 / 160` Parity (`r = 1.0`)** |

### 2.2 Safe Host Surface Breakdown (`3,420` LOC across `9` Files)

| File | Language | Code LOC | Verification Role |
| :--- | :---: | :---: | :--- |
| [`harness/ambient.d.ts`](../harness/ambient.d.ts) | TypeScript | **40** | Minimal ambient Node builtin declarations enabling `tsc --noEmit` with only `esbuild` + `typescript` |
| [`harness/loader.ts`](../harness/loader.ts) | TypeScript | **235** | Origin-locked in-memory `esbuild` bundler enforcing `ORIGIN_LOCK_ERROR` (incl. POSIX `/` guard) inside `third_party/hono/src/` |
| [`harness/run_witness.ts`](../harness/run_witness.ts) | TypeScript | **535** | Live `10/10` multi-clause `WITNESS_*` runner with scoped `uncaughtException` & fail-closed runtime-error exit (`rc = 2`) |
| [`harness/test_parity.ts`](../harness/test_parity.ts) | TypeScript | **787** | Live `160/160` differential parity runner driving unmodified `honojs/hono@v5.0.5` (`64` `.ts` files) |
| [`scripts/export_artifacts.py`](../scripts/export_artifacts.py) | Python | **637** | Deterministic generator for pins, `BugInjection/` metadata, HF export, Harbor seeds & `comparator.json` |
| [`scripts/run_ts_witness.py`](../scripts/run_ts_witness.py) | Python | **168** | Isolated `<TempDir>` offline `npm ci` hydrator + `TS_COMPILE_OR_IMPORT_ERROR_NOT_WITNESS` scrubber (`5/5` self-tests) |
| [`scripts/trust_audit.py`](../scripts/trust_audit.py) | Python | **578** | Anti-Goodhart Dual-TCB scanner (regex + `${...}` TS lexer, Lean lexer, Python AST) & `14/14` self-tests |
| [`scripts/verify_all.py`](../scripts/verify_all.py) | Python | **156** | Deterministic single-entrypoint `--strict` verifier (`--stop-file` / `--wall-budget-sec` `rc = 3`) |
| [`tests/test_hono.py`](../tests/test_hono.py) | Python | **284** | Fail-closed `pytest` suite locking pins, axioms, parity, 3-way patch hashes, Harbor seeds, TCB & hygiene |

## 3. Modeling Boundaries & Explicit Assumptions

1. **Lean `4.37.0` Kernel & Palomar Replay:** All `103` project public theorems (`94 []`, `9 [propext]`) and vendored `ConstellationCore v1.6.0` theorems compile in Pure-`Init` Lean `4.37.0` (`0` Mathlib, `0 sorryAx`, `0 native_decide`, `0 Classical.choice`, `0 Quot.sound`), and all `52` headline pins in `lean/Challenge.lean` (`45 []`, `7 [propext]`) replay across `5/5` independent kernels.
2. **Runtime & Bundler TCB:** We trust Node.js `v26.14.0`, V8, Web Crypto (`crypto.subtle`), Web Streams (`ReadableStream`), and `esbuild 0.28.0` in-memory TypeScript transpilation. `harness/loader.ts` enforces fail-closed `ORIGIN_LOCK_ERROR` containment (covering relative, bare, Windows-absolute, and POSIX `/` specifiers) strictly inside `third_party/hono/src/` and asserts `package.json` `name === "hono"` and `version === "5.0.5"`.
3. **Model-to-TypeScript Correspondence & Semantic-Indicator Abstractions:** Live differential parity (`160/160`, `r = 1.0`, `max_abs_drift = 0.0`) and `10/10` isolated `TemporaryDirectory()` CVE-reintroduction kills ground the Tier-2 Lean models empirically against unmodified `v5.0.5` source code, rather than providing a mechanized TypeScript-to-Lean compiler proof. In particular, `H3` (`Spec/RouterStaticConfinement.lean`) models `TrieRouter` and `LinearRouter` via semantic route-shape indicators (`H3MatchInput`) anchored by `20/20` live cross-router parity vectors and `3/3` live `H3_revert.diff` clauses, while `H5` (`patches/H5_revert.diff`) live-reverts `v5.0.5` back to `v5.0.3`'s `GHSA-fp85-3h2p-83r3` full-header quoted-comma regex (with `GHSA-j3r2` multi-media-type rejection verified by Lean proofs, `10` live reject parity vectors, and clean witness Clause 3).
4. **Scoped Invariants & Explicit Exclusions:** Formal proofs cover the exact patched security properties for `H1`–`H8` and `M1`–`M2`. Platform-specific runtime adapters (`@hono/node-server`, Cloudflare Workers, AWS Lambda, Deno, Bun), timing side channels, and the four holdout Harbor `1.3` seed surfaces (`R1` `proxy`, `R2` `basicAuth`/`bearerAuth`, `R3` `cors`, `R4` `ssg`) are excluded from Phase 1 proof scope.
