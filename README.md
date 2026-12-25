<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/hero-dark.svg">
    <source media="(prefers-color-scheme: light)" srcset="assets/hero-light.svg">
    <img alt="HonoCodeCert v1.0.0: Pure-Init Lean 4.37.0 and Native Node TypeScript Real-Code Formal Verification Suite for honojs/hono v5.0.5" src="assets/hero-light.svg" width="100%">
  </picture>
</p>

<!-- fleet:constellation:start -->
> **[@inSeas0n Research Constellation](https://github.com/inSeas0n)** · [Pillar III · Formal Verification & Silicon](https://jordanendres.com/systems) · Related: [`constellation-core`](https://doi.org/10.5281/zenodo.25638756) · [`undici-codecert`](https://doi.org/10.5281/zenodo.25631995) · [`urllib3-codecert`](https://doi.org/10.5281/zenodo.25482278) · [Agent Index](llms.txt) · [Security Policy](SECURITY.md)
<!-- fleet:constellation:end -->

# HonoCodeCert: Pure-Init Lean 4.37.0 & Native Node TypeScript Verification Suite for `honojs/hono` (`v5.0.5`)

[![Lean 4.37.0](https://img.shields.io/badge/Lean-4.37.0%20Pure--Init-1A73E8)](lean/lean-toolchain)
[![Palomar 5/5](https://img.shields.io/badge/Palomar-5%2F5%20Kernels-0D7A44)](comparator.json)
[![TS Parity](https://img.shields.io/badge/Node%20TS%20Parity-160%2F160%20(r%3D1.0)-7C3AED)](artifacts/parity_report.json)
[![CVE Reintro](https://img.shields.io/badge/TempDir%20CVE--Reintro-10%2F10%20Caught-0D7A44)](artifacts/rc_cve_reintro_receipt.json)
[![Dual TCB](https://img.shields.io/badge/Tier--1%20Dual%20TCB-1.0637%25-C5221F)](docs/TRUSTED_BASE.md)
[![DOI](https://zenodo.org/badge/DOI/10.5281/zenodo.25642334.svg)](https://doi.org/10.5281/zenodo.25642334)

Pure-`Init` Lean `4.37.0` (`0` Mathlib, `0 sorry`, `0 native_decide`, `0 Classical.choice`, `0 Quot.sound`)
real-code formal verification and `BugInjection/` disproof suite targeting **`honojs/hono`**
pinned read-only at **`v5.0.5`** (tag `7069a8a5`, commit `10314ab3bf8d90105a520dda1090aebeafc322e8`,
`MIT`, `0` `node_modules` in `third_party/`). Consumes verbatim **`ConstellationCore v1.6.0`**
(`10.5281/zenodo.25638756`) across `7/12` pillars (`BugCert`, `ByteSec`, `CertComb`, `CryptoPrim`,
`PairwiseWitness`, `Protocol`, `WireJson`) and drives unmodified upstream TypeScript via an
origin-locked `esbuild` + Node `v26.14.0` harness (`CLEAR_PUBLIC_PATCHED_UPSTREAM`).

## Key Verified Results

| Gate | Measured Result | Artifact |
| :--- | :--- | :--- |
| **Lean 4.37.0 (`lean/`)** | **92 / 92** jobs (`47` modules: `46` project + `1` vendored `Core v1.6.0`), **103** project public theorems (`94 []`, `9 [propext]`, `0` choice/`Quot.sound`/`sorryAx`) | [`VerifyAxioms.lean`](lean/VerifyAxioms.lean) |
| **Palomar 5-Kernel Replay** | **5 / 5 kernels** (`con-leche`, `con-ron`, `lean-kernel-challenge`, `leanchecker-paranoid`, `nanoda_bin`), **52** `#guard_msgs` pins (`45 []`, `7 [propext]`) | [`comparator.json`](comparator.json) |
| **Live Node TS Parity** | **160 / 160** vectors (`20`/advisory, `80` accept / `80` reject, `r = 1.0`, `max_abs_drift = 0.0`, `64` live Hono `.ts` files, `tsc --noEmit` `0` errors) | [`parity_report.json`](artifacts/parity_report.json) |
| **`BugInjection/` & CVE-Reintro** | **10 / 10** disproofs (`H1`–`H8` + `M1`–`M2`, `0 sorry`) + **10 / 10 `PASS_BUG_CAUGHT`** in isolated `TemporaryDirectory()` (`live_repo_unchanged = true`) | [`rc_cve_reintro_receipt.json`](artifacts/rc_cve_reintro_receipt.json) |
| **Anti-Goodhart Dual TCB** | **Tier-1:** `64` LOC (**`1.0637%`** `<= 5.00%` of `6,017` project LOC; `1.4480%` Lean+Py, `0`-LOC delta vs. `rc`) · **Vendor (`4,492`):** excl. (`10,509` full, `0.6090%`) | [`TRUSTED_BASE.md`](docs/TRUSTED_BASE.md) |
| **Controls & Exports** | **10 / 10** `lean/neg/neg_*.lean` fail (`rc = 1`); **14 / 14** `trust_audit` + **5 / 5** scrubber self-tests; **27** pinned files; **10** HF rows + **4** Harbor `1.3` seeds (`R1`–`R4`) | [`REPORT.md`](docs/REPORT.md) |

## `10 / 10` Certified Advisory & Mutant Matrix (`v5.0.5`)

| ID | Advisory / Commit | Target Upstream Surface (`third_party/hono/src/`) | Security Invariant | `WITNESS_*` Token (`10/10` Caught) |
| :---: | :--- | :--- | :--- | :--- |
| `H1` | `GHSA-656w-x92q-369m`, `9ead0de6`, `03358245` | `router/trie-router/{node,router}.ts`, `router/pattern-router/router.ts` | Reject `__proto__` method/param & regex backrefs (`0` prototype pollution) | `WITNESS_H1_PROTO_METHOD_AND_PARAM_POLLUTION` |
| `H2` | `GHSA-35wx-x9pq-979x`, `GHSA-mhwf-w6q6-q58w` | `utils/{url,mount}.ts`, `middleware/mount/index.ts` | Preserve `mount()` prefix confinement & scheme-less `getPath()` first segment | `WITNESS_H2_MOUNT_AND_GETPATH_PREFIX_BYPASS` |
| `H3` | `GHSA-4g8q`, `GHSA-w7f3`, `GHSA-wc4m` | `utils/url.ts`, `router/{trie,linear}-router/` | Consistent constrained trailing-slash, middle-wildcard & alternation match | `WITNESS_H3_ROUTER_MATCH_MISMATCH_BYPASS` |
| `H4` | `GHSA-74fm-fwc7-3fwp`, `e15d4f63` | `middleware/serve-static/index.ts` | Single URI decode under `allowPercentInPath` + post-`rewriteRequestPath` jail | `WITNESS_H4_SERVESTATIC_DOUBLE_DECODE_TRAVERSAL` |
| `H5` | `GHSA-fp85-3h2p-83r3`, `GHSA-j3r2-rrfw-mq2r` | `validator/validator.ts` | Linear $`O(n)`$ `Content-Type` quote scan & multi-media-type `400` rejection | `WITNESS_H5_VALIDATOR_MULTI_MEDIA_BYPASS` |
| `H6` | `GHSA-39q9-qp46-w8xg` | `middleware/body-limit/index.ts` | Single bounded growing buffer (`<= 1` retained buffer, no per-chunk RAM DoS) | `WITNESS_H6_BODYLIMIT_CHUNK_ARRAY_RETENTION` |
| `H7` | `GHSA-mw99-gmf7-9h45`, `7b23ea05` | `hono-base.ts`, `middleware/method-override/index.ts` | Cancel GET response body stream on `HEAD`; block `HEAD`/`OPTIONS` override | `WITNESS_H7_HEAD_BODY_LEAK_AND_METHOD_OVERRIDE` |
| `H8` | `990fd654bdb0`, `aeb5e626edf4` | `utils/cookie.ts`, `jsx/streaming.ts` | Canonical Base64 HMAC-SHA256 signed cookies + escaped JSX `scriptNonce` | `WITNESS_H8_COOKIE_B64_MALLEABILITY_AND_NONCE_XSS` |
| `M1` | Structural Mutant (`9ead0de6`) | `router/linear-router/router.ts` | Reject `/:__proto__` parameter registration in `LinearRouter` | `WITNESS_M1_LINEAR_ROUTER_PROTO_PARAM_MUTANT` |
| `M2` | Structural Mutant (`9aeb45b4`) | `middleware/body-limit/index.ts` | Enforce streaming `maxSize` cutoff (`413`) when `Content-Length` is absent | `WITNESS_M2_BODYLIMIT_CHUNKED_OVERFLOW_MUTANT` |

## Quick Local Verification (`0 B` GPU)

```powershell
# Run from the repository root (hono-codecert/)
$env:CUDA_VISIBLE_DEVICES = '-1'; $env:HIPPO_TELEMETRY = '0'; $env:CONNECTOME_DISABLE_LEDGER = '1'; $env:ELAN_NO_UPDATE = '1'; $env:PYTHONUTF8 = '1'
Push-Location lean; lake build; Pop-Location
Push-Location harness; npx --no-install tsc --noEmit; Pop-Location
node harness/test_parity.ts
node harness/run_witness.ts --case ALL
python -B scripts/trust_audit.py boundary --repo . --self-test --pretty
python -B scripts/verify_all.py --strict --pretty
uv run --no-project --with pytest pytest tests/ -v -p no:cacheprovider
```

## Attribution, Licensing & Non-Affiliation

- **Author:** Jordan D. Endres (`Independent Researcher`, Madison, WI · ORCID [`0009-0007-1081-324X`](https://orcid.org/0009-0007-1081-324X) · [`jordanendres.com`](https://jordanendres.com))
- **AI Verification Assistance:** Developed with AI assistance from **Gemini 4 Neon (XHigh)**; all Pure-`Init` Lean `4.37.0` proofs, `BugInjection/` disproofs, `lean/neg/` refutations, origin-locked Node TypeScript parity runs, isolated `TemporaryDirectory()` CVE-reintroduction checks, and `5/5` independent kernel replays were independently machine-verified.
- **Licenses:** Code: [`MIT`](LICENSE) · Data & receipts: [`CC0-1.0`](LICENSE-DATA-CC0) · Documentation: [`CC-BY-4.0`](LICENSE-DOCS-CC-BY-4.0). Upstream `honojs/hono` remains under `MIT`.
- **Affiliation Disclaimer:** Independent personal research by Jordan D. Endres; not affiliated with, endorsed by, or sponsored by the Hono project, Yusuke Wada, Cloudflare Inc., Google LLC, Google DeepMind, Alphabet Inc., or Springer Nature / Nature Portfolio.
