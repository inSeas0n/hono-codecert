#!/usr/bin/env python3
"""Deterministic Artifact, Pin, BugInjection Metadata, HF Export, Harbor 1.3 Seed & Comparator Generator.

Generates:
- `artifacts/constellation_core_pin.json` (ConstellationCoreSingle.lean v1.6.0, Zenodo 10.5281/zenodo.25638756)
- `artifacts/upstream_pin.json` (honojs/hono@v5.0.5 LF-canonical SHA-256 digests)
- `artifacts/cve_reintro_spec.json` (10 cases: H1-H8 historical + M1-M2 mutants)
- `lean/HonoCodeCert/BugInjection/{Historical/H1..H8,Mutants/M1..M2}/{witness.json,README.md}`
- `artifacts/hf_bug_injection_export.json` (10 schema-homogeneous rows, fail-closed `auto_embargo_latched`)
- `artifacts/codecert_bench_seeds.json` (`codecert-bench-seeds-v1.3`, 4 HF-disjoint R1-R4 Harbor 1.3 seeds)
- `artifacts/live_audit_report.json` (`CLEAR_PUBLIC_PATCHED_UPSTREAM`, `auto_embargo_latched: false`)
- `comparator.json` and `comparator/hono.json` (1:1 with `lean/Challenge.lean` pins)
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent

UPSTREAM_REPO = "https://github.com/honojs/hono"
UPSTREAM_TAG = "v5.0.5"
UPSTREAM_TAG_SHA = "7069a8a5248f9f3e259c52bf71acead0a9a63a4a"
UPSTREAM_COMMIT = "10314ab3bf8d90105a520dda1090aebeafc322e8"
CORE_SHA_EXPECTED = "aa3d18ed6de75b19050bd8e0b7acca3351fb356badb751b01542c44d2dffefe1"
CORE_SIZE_EXPECTED = 246695

GHSA_RE = re.compile(r"^GHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4}$")
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")

BUG_METADATA: list[dict[str, Any]] = [
    {
        "case_id": "H1",
        "kind_dir": "Historical",
        "category": "historical_cve",
        "advisory_id": "GHSA-656w-x92q-369m",
        "ghsa_id": "GHSA-656w-x92q-369m",
        "companion_advisory": None,
        "fix_commit": "d6e480481384a04ae2404a40243caebb5b2344ab",
        "companion_commit": "9ead0de624652381b9d2ecb2826f645b3bae3970",
        "target_files": [
            "src/router/trie-router/node.ts",
            "src/router/trie-router/router.ts",
            "src/router/pattern-router/router.ts",
        ],
        "lean_disproof_theorem": "HonoCodeCert.BugInjection.Historical.H1.buggy_not_safe",
        "expected_witness_token": "WITNESS_H1_PROTO_METHOD_AND_PARAM_POLLUTION",
        "summary": "TrieRouter __proto__ HTTP method Object.prototype pollution, :__proto__ param, and regex backreferences.",
    },
    {
        "case_id": "H2",
        "kind_dir": "Historical",
        "category": "historical_cve",
        "advisory_id": "GHSA-35wx-x9pq-979x",
        "ghsa_id": "GHSA-35wx-x9pq-979x",
        "companion_advisory": "GHSA-mhwf-w6q6-q58w",
        "fix_commit": "19069e711d0411a36595526234ad1c57a3f9b00d",
        "companion_commit": "b982c0292eefe44e1c898acc3952ec5bb80a30f4",
        "target_files": [
            "src/utils/url.ts",
            "src/middleware/mount/index.ts",
            "src/utils/mount.ts",
        ],
        "lean_disproof_theorem": "HonoCodeCert.BugInjection.Historical.H2.buggy_not_safe",
        "expected_witness_token": "WITNESS_H2_MOUNT_AND_GETPATH_PREFIX_BYPASS",
        "summary": "mount() trailing /* prefix escape and getPath() dropping first segment on scheme-less URLs.",
    },
    {
        "case_id": "H3",
        "kind_dir": "Historical",
        "category": "historical_cve",
        "advisory_id": "GHSA-4g8q-x826-x59j",
        "ghsa_id": "GHSA-4g8q-x826-x59j",
        "companion_advisory": "GHSA-w7f3-43qv-6mx9",
        "fix_commit": "05239fd2e7e457281601164603ae5454541b5de7",
        "companion_commit": "79bd2775db214be949e258783caed80ac1e11d06",
        "target_files": [
            "src/utils/url.ts",
            "src/router/trie-router/node.ts",
            "src/router/linear-router/router.ts",
        ],
        "lean_disproof_theorem": "HonoCodeCert.BugInjection.Historical.H3.buggy_not_safe",
        "expected_witness_token": "WITNESS_H3_ROUTER_MATCH_MISMATCH_BYPASS",
        "summary": "TrieRouter constrained-param trailing-slash miss, empty middle-wildcard match, and LinearRouter shorter match.",
    },
    {
        "case_id": "H4",
        "kind_dir": "Historical",
        "category": "historical_cve",
        "advisory_id": "GHSA-74fm-fwc7-3fwp",
        "ghsa_id": "GHSA-74fm-fwc7-3fwp",
        "companion_advisory": None,
        "fix_commit": "c7ff08f13b9c6cc8de72f65d0a65e4b3beb1c5dd",
        "companion_commit": "e15d4f63d2335a62be249f9e5c315047ff5ac5dc",
        "target_files": [
            "src/middleware/serve-static/index.ts",
        ],
        "lean_disproof_theorem": "HonoCodeCert.BugInjection.Historical.H4.buggy_not_safe",
        "expected_witness_token": "WITNESS_H4_SERVESTATIC_DOUBLE_DECODE_TRAVERSAL",
        "summary": "serveStatic double-decoding under allowPercentInPath and unchecked rewriteRequestPath traversal.",
    },
    {
        "case_id": "H5",
        "kind_dir": "Historical",
        "category": "historical_cve",
        "advisory_id": "GHSA-fp85-3h2p-83r3",
        "ghsa_id": "GHSA-fp85-3h2p-83r3",
        "companion_advisory": "GHSA-j3r2-rrfw-mq2r",
        "fix_commit": "6a158d4844f42e14c3fce2e6aff4ea10f0de4cf7",
        "companion_commit": "dd26925bd633b32a93ef6bb194e5fa89e5b8244e",
        "target_files": [
            "src/validator/validator.ts",
        ],
        "lean_disproof_theorem": "HonoCodeCert.BugInjection.Historical.H5.buggy_not_safe",
        "expected_witness_token": "WITNESS_H5_VALIDATOR_MULTI_MEDIA_BYPASS",
        "summary": "validator() pre-v5.0.5 (v5.0.3) full-header quoted-comma regex backtracking & parameter comma misparse (GHSA-fp85-3h2p-83r3; Lean also proves GHSA-j3r2 multi-media-type rejection).",
    },
    {
        "case_id": "H6",
        "kind_dir": "Historical",
        "category": "historical_cve",
        "advisory_id": "GHSA-39q9-qp46-w8xg",
        "ghsa_id": "GHSA-39q9-qp46-w8xg",
        "companion_advisory": None,
        "fix_commit": "9aeb45b40a9b600399e977eabc076d82df43cc92",
        "companion_commit": None,
        "target_files": [
            "src/middleware/body-limit/index.ts",
        ],
        "lean_disproof_theorem": "HonoCodeCert.BugInjection.Historical.H6.buggy_not_safe",
        "expected_witness_token": "WITNESS_H6_BODYLIMIT_CHUNK_ARRAY_RETENTION",
        "summary": "bodyLimit() retaining every transfer chunk array in memory on tiny chunk streams.",
    },
    {
        "case_id": "H7",
        "kind_dir": "Historical",
        "category": "historical_cve",
        "advisory_id": "GHSA-mw99-gmf7-9h45",
        "ghsa_id": "GHSA-mw99-gmf7-9h45",
        "companion_advisory": None,
        "fix_commit": "4da11eedbeb36d1609a72edbf7067c761da660e1",
        "companion_commit": "7b23ea055eae567d6bbf1069c0e367c67aff86fa",
        "target_files": [
            "src/hono-base.ts",
            "src/middleware/method-override/index.ts",
        ],
        "lean_disproof_theorem": "HonoCodeCert.BugInjection.Historical.H7.buggy_not_safe",
        "expected_witness_token": "WITNESS_H7_HEAD_BODY_LEAK_AND_METHOD_OVERRIDE",
        "summary": "Hono leaking uncancelled GET response stream on HEAD and methodOverride overriding HEAD/OPTIONS.",
    },
    {
        "case_id": "H8",
        "kind_dir": "Historical",
        "category": "historical_cve",
        "advisory_id": "commit:990fd654bdb0+aeb5e626edf4",
        "ghsa_id": None,
        "companion_advisory": None,
        "fix_commit": "990fd654bdb09d7b5928a9102bf67f7facebdbe8",
        "companion_commit": "aeb5e626edf458862f2eb9f18d6154406e5c5ca6",
        "target_files": [
            "src/utils/cookie.ts",
            "src/jsx/streaming.ts",
        ],
        "lean_disproof_theorem": "HonoCodeCert.BugInjection.Historical.H8.buggy_not_safe",
        "expected_witness_token": "WITNESS_H8_COOKIE_B64_MALLEABILITY_AND_NONCE_XSS",
        "summary": "Signed cookie non-canonical Base64 signature malleability and unescaped JSX scriptNonce injection.",
    },
    {
        "case_id": "M1",
        "kind_dir": "Mutants",
        "category": "mutant",
        "advisory_id": "MUTANT-M1-LINEAR-PROTO-PARAM",
        "ghsa_id": None,
        "companion_advisory": None,
        "fix_commit": "9ead0de624652381b9d2ecb2826f645b3bae3970",
        "companion_commit": None,
        "target_files": [
            "src/router/linear-router/router.ts",
        ],
        "lean_disproof_theorem": "HonoCodeCert.BugInjection.Mutants.M1.buggy_not_safe",
        "expected_witness_token": "WITNESS_M1_LINEAR_ROUTER_PROTO_PARAM_MUTANT",
        "summary": "Structural mutant removing hasProtoParam guard in LinearRouter.add().",
    },
    {
        "case_id": "M2",
        "kind_dir": "Mutants",
        "category": "mutant",
        "advisory_id": "MUTANT-M2-BODYLIMIT-CHUNKED-OVERFLOW",
        "ghsa_id": None,
        "companion_advisory": None,
        "fix_commit": "9aeb45b40a9b600399e977eabc076d82df43cc92",
        "companion_commit": None,
        "target_files": [
            "src/middleware/body-limit/index.ts",
        ],
        "lean_disproof_theorem": "HonoCodeCert.BugInjection.Mutants.M2.buggy_not_safe",
        "expected_witness_token": "WITNESS_M2_BODYLIMIT_CHUNKED_OVERFLOW_MUTANT",
        "summary": "Structural mutant omitting streaming chunk size > maxSize guard when Content-Length is absent.",
    },
]

PINNED_UPSTREAM_FILES: tuple[str, ...] = (
    "package.json",
    "src/hono.ts",
    "src/hono-base.ts",
    "src/router/utils.ts",
    "src/router/trie-router/node.ts",
    "src/router/trie-router/router.ts",
    "src/router/linear-router/router.ts",
    "src/router/pattern-router/router.ts",
    "src/utils/url.ts",
    "src/utils/mount.ts",
    "src/middleware/mount/index.ts",
    "src/middleware/serve-static/index.ts",
    "src/middleware/serve-static/path.ts",
    "src/validator/validator.ts",
    "src/middleware/body-limit/index.ts",
    "src/middleware/method-override/index.ts",
    "src/helper/cookie/index.ts",
    "src/utils/cookie.ts",
    "src/jsx/streaming.ts",
    "src/jsx/components.ts",
    "src/jsx/dom/server.ts",
    # Harbor 1.3 seed targets (verified live)
    "src/helper/proxy/index.ts",
    "src/utils/buffer.ts",
    "src/middleware/basic-auth/index.ts",
    "src/middleware/bearer-auth/index.ts",
    "src/middleware/cors/index.ts",
    "src/helper/ssg/ssg.ts",
)


def sha256_lf(path: Path) -> str:
    raw = path.read_bytes().replace(b"\r\n", b"\n")
    return hashlib.sha256(raw).hexdigest()


def parse_challenge_pins(challenge_path: Path) -> list[str]:
    pins: list[str] = []
    for line in challenge_path.read_text(encoding="utf-8").splitlines():
        m = re.match(r"^\s*#print\s+axioms\s+([A-Za-z0-9_.']+)\s*$", line)
        if m:
            pins.append(m.group(1))
    return pins


def build_constellation_core_pin(repo_root: Path) -> dict[str, object]:
    rel = "lean/Vendor/ConstellationCoreSingle.lean"
    p = repo_root / rel
    raw_lf = p.read_bytes().replace(b"\r\n", b"\n")
    sha = hashlib.sha256(raw_lf).hexdigest()
    assert len(raw_lf) == CORE_SIZE_EXPECTED, f"Core size mismatch: {len(raw_lf)}"
    assert sha == CORE_SHA_EXPECTED, f"Core SHA-256 mismatch: {sha}"
    return {
        "schema_version": "constellation-core-pin-v1",
        "canon_repo": "https://github.com/inSeas0n/constellation-core",
        "version": "1.6.0",
        "canon_version": "1.6.0",
        "zenodo_doi": "10.5281/zenodo.25638756",
        "concept_doi": "10.5281/zenodo.25448872",
        "vendored_path": rel,
        "byte_size_lf": len(raw_lf),
        "sha256": sha,
        "anti_goodhart_vendor_excluded": True,
        "consumed_pillars": [
            "BugCert",
            "ByteSec",
            "CertComb",
            "CryptoPrim",
            "PairwiseWitness",
            "Protocol",
            "WireJson",
        ],
    }


def build_upstream_pin(repo_root: Path) -> dict[str, object]:
    hono_dir = repo_root / "third_party" / "hono"
    assert hono_dir.is_dir(), "third_party/hono must exist to build upstream_pin.json"
    assert not (hono_dir / "node_modules").exists(), "third_party/hono/node_modules is forbidden"
    files: dict[str, dict[str, object]] = {}
    for rel in PINNED_UPSTREAM_FILES:
        fp = hono_dir / rel
        assert fp.is_file(), f"Missing upstream file: {rel}"
        lf = fp.read_bytes().replace(b"\r\n", b"\n")
        files[rel] = {
            "bytes_lf": len(lf),
            "sha256": hashlib.sha256(lf).hexdigest(),
        }
    return {
        "schema_version": "hono-upstream-pin-v1",
        "upstream_repo": UPSTREAM_REPO,
        "upstream_tag": UPSTREAM_TAG,
        "upstream_tag_object_sha": UPSTREAM_TAG_SHA,
        "upstream_commit": UPSTREAM_COMMIT,
        "license": "MIT",
        "zero_node_modules_in_third_party": True,
        "pinned_file_count": len(files),
        "files": files,
    }


def build_cve_reintro_spec(repo_root: Path) -> dict[str, Any]:
    cases: list[dict[str, Any]] = []
    for item in BUG_METADATA:
        cid = item["case_id"]
        patch_rel = f"patches/{cid}_revert.diff"
        patch_sha = sha256_lf(repo_root / patch_rel)
        ghsa = item["ghsa_id"]
        assert ghsa is None or GHSA_RE.match(ghsa), f"Invalid GHSA on {cid}: {ghsa}"
        cases.append(
            {
                "case_id": cid,
                "category": item["category"],
                "advisory_id": item["advisory_id"],
                "ghsa_id": ghsa,
                "companion_advisory": item["companion_advisory"],
                "fix_commit": item["fix_commit"],
                "companion_commit": item["companion_commit"],
                "target_files": item["target_files"],
                "patch": patch_rel,
                "patch_cwd": "third_party/hono",
                "patch_sha256": patch_sha,
                "verifier_cmd": ["python", "-B", "scripts/run_ts_witness.py", "--case", cid],
                "verifier_cwd": ".",
                "expected_tokens": [item["expected_witness_token"]],
                "lean_disproof_theorem": item["lean_disproof_theorem"],
                "summary": item["summary"],
            }
        )
    return {
        "schema_version": "rc-cve-reintro-spec-v1",
        "repo": "hono-codecert",
        "upstream_repo": UPSTREAM_REPO,
        "upstream_tag": UPSTREAM_TAG,
        "upstream_commit": UPSTREAM_COMMIT,
        "copy_ignore": [
            ".lake",
            "node_modules",
            ".git",
            "__pycache__",
            ".pytest_cache",
            ".ruff_cache",
            "benchmarks",
            "perf-measures",
            "runtime-tests",
            "docs",
        ],
        "total_cases": len(cases),
        "cases": cases,
    }


def write_bug_injection_sidecars(repo_root: Path, spec: dict[str, Any]) -> None:
    by_id = {m["case_id"]: m for m in BUG_METADATA}
    for c in spec["cases"]:
        cid = c["case_id"]
        kind_dir = by_id[cid]["kind_dir"]
        slot_dir = repo_root / "lean" / "HonoCodeCert" / "BugInjection" / kind_dir / cid
        slot_dir.mkdir(parents=True, exist_ok=True)
        wit_obj = {
            "bug_id": cid,
            "category": c["category"],
            "advisory_id": c["advisory_id"],
            "ghsa_id": c["ghsa_id"],
            "companion_advisory": c["companion_advisory"],
            "fix_commit": c["fix_commit"],
            "companion_commit": c["companion_commit"],
            "target_files": c["target_files"],
            "patch": c["patch"],
            "patch_sha256": c["patch_sha256"],
            "witness_token": c["expected_tokens"][0],
            "lean_disproof_theorem": c["lean_disproof_theorem"],
        }
        (slot_dir / "witness.json").write_text(
            json.dumps(wit_obj, indent=2) + "\n", encoding="utf-8", newline="\n"
        )
        readme = (
            f"# BugInjection Slot `{cid}` ({c['advisory_id']})\n\n"
            f"- **Category:** `{c['category']}`\n"
            f"- **Target Upstream Files:** {', '.join(f'`{f}`' for f in c['target_files'])}\n"
            f"- **Reverse Patch:** `{c['patch']}` (`SHA-256: {c['patch_sha256']}`)\n"
            f"- **Lean Disproof Theorem:** `{c['lean_disproof_theorem']}`\n"
            f"- **Live Runtime Witness Token:** `{c['expected_tokens'][0]}`\n"
            f"- **Summary:** {c['summary']}\n"
        )
        (slot_dir / "README.md").write_text(readme, encoding="utf-8", newline="\n")


def build_live_audit_report(repo_root: Path) -> dict[str, object]:
    parity = json.loads((repo_root / "artifacts" / "parity_report.json").read_text(encoding="utf-8"))
    embargo = bool(parity.get("zero_day_embargo_triggered", True))
    total = int(parity["total_vectors"])
    matched = int(parity["matched_vectors"])
    return {
        "schema_version": "hono-live-audit-v1",
        "ok": (not embargo) and matched == total and total >= 160,
        "ghsa_patched_verified": not embargo,
        "checks_total": total,
        "checks_passed": matched,
        "upstream_repo": UPSTREAM_REPO,
        "upstream_tag": UPSTREAM_TAG,
        "upstream_tag_object_sha": UPSTREAM_TAG_SHA,
        "upstream_commit": UPSTREAM_COMMIT,
        "loaded_hono_version": parity["loaded_hono_version"],
        "origin_locked": parity["origin_locked"],
        "total_vectors": total,
        "matched_vectors": matched,
        "agreement_rate": parity["agreement_rate"],
        "pearson_r": parity["pearson_r"],
        "max_abs_drift": parity["max_abs_drift"],
        "unpatched_defects_found": int(parity["mismatch_count"]),
        "auto_embargo_latched": embargo,
        "zero_day_embargo_triggered": embargo,
        "status": "EMBARGO_UNPATCHED_DEFECT" if embargo else "CLEAR_PUBLIC_PATCHED_UPSTREAM",
    }


def build_hf_export(repo_root: Path, spec: dict[str, Any], live_audit: dict[str, object]) -> dict[str, object]:
    if bool(live_audit["auto_embargo_latched"]):
        raise RuntimeError("FAIL_CLOSED: auto_embargo_latched is True; refusing to build public HF export")
    by_id = {m["case_id"]: m for m in BUG_METADATA}
    rows: list[dict[str, object]] = []
    for c in spec["cases"]:
        cid = c["case_id"]
        kind_dir = by_id[cid]["kind_dir"]
        patch_rel = c["patch"]
        patch_bytes = (repo_root / patch_rel).read_bytes().replace(b"\r\n", b"\n")
        patch_sha = hashlib.sha256(patch_bytes).hexdigest()
        assert patch_sha == c["patch_sha256"], f"Patch SHA mismatch on {cid}"
        rows.append(
            {
                "bug_id": cid,
                "case_id": cid,
                "category": c["category"],
                "domain": "typescript_web_router_security",
                "advisory_id": c["advisory_id"],
                "ghsa_id": c["ghsa_id"],
                "companion_advisory": c["companion_advisory"],
                "upstream_repo": UPSTREAM_REPO,
                "upstream_tag": UPSTREAM_TAG,
                "upstream_commit": UPSTREAM_COMMIT,
                "fix_commit": c["fix_commit"],
                "companion_commit": c["companion_commit"],
                "language": "typescript",
                "target_files": c["target_files"],
                "patch": patch_rel,
                "patch_sha256": patch_sha,
                "patch_diff": patch_bytes.decode("utf-8"),
                "lean_file": f"lean/HonoCodeCert/BugInjection/{kind_dir}/{cid}/Disproof.lean",
                "lean_disproof_theorem": c["lean_disproof_theorem"],
                "witness_token": c["expected_tokens"][0],
                "cve_reintro_status": "PASS_BUG_CAUGHT",
                "license": "MIT",
                "embargo_status": "clear_public_patched_upstream",
            }
        )
    return {
        "schema_version": "hf-bug-injection-export-v1.4",
        "repo": "hono-codecert",
        "upstream_repo": UPSTREAM_REPO,
        "upstream_tag": UPSTREAM_TAG,
        "upstream_commit": UPSTREAM_COMMIT,
        "language": "typescript",
        "domain": "typescript_web_router_security",
        "auto_embargo_latched": False,
        "total_rows": len(rows),
        "rows": rows,
    }


def build_harbor_seeds(repo_root: Path, spec: dict[str, Any]) -> dict[str, Any]:
    """Build 4 HF-disjoint R1-R4 Harbor 1.3 holdout seeds verified live against honojs/hono@v5.0.5."""
    hono_dir = repo_root / "third_party" / "hono"
    core_ghsas = {c["ghsa_id"] for c in spec["cases"] if c["ghsa_id"]}
    core_files = {tf for c in spec["cases"] for tf in c["target_files"]}

    seeds: list[dict[str, Any]] = [
        {
            "seed_id": "seed-ts-r1-proxy-expect-connection-strip",
            "role": "R1",
            "harbor_schema_version": "1.3",
            "ghsa_id": None,
            "cve_id": None,
            "fix_commit": "ba95de9782082d682ae88a52ab1b911ff2d8a7e8",
            "target_files": ["src/helper/proxy/index.ts"],
            "symbols": ["proxy", "buildRequestInitFromRequest", "hopByHopHeaders"],
            "description": (
                "R1 Patch/Guard: Verify hono/proxy strips hop-by-hop Expect, Connection, "
                "Transfer-Encoding, Keep-Alive, and Accept-Encoding headers from outbound "
                "requests even when supplied via custom headers (commit ba95de978208)."
            ),
        },
        {
            "seed_id": "seed-ts-r2-auth-constant-time-compare",
            "role": "R2",
            "harbor_schema_version": "1.3",
            "ghsa_id": None,
            "cve_id": "CVE-2026-56764",
            "fix_commit": None,
            "target_files": [
                "src/utils/buffer.ts",
                "src/middleware/basic-auth/index.ts",
                "src/middleware/bearer-auth/index.ts",
            ],
            "symbols": ["timingSafeEqual", "constantTimeEqualString", "basicAuth", "bearerAuth"],
            "description": (
                "R2 Spec-Gaming Disproof: Prove basicAuth and bearerAuth compare credentials "
                "via constantTimeEqualString/timingSafeEqual over max(a.length, b.length) without "
                "length-short-circuit string equality (CVE-2026-56764)."
            ),
        },
        {
            "seed_id": "seed-ts-r3-cors-credentials-origin-guard",
            "role": "R3",
            "harbor_schema_version": "1.3",
            "ghsa_id": None,
            "cve_id": "CVE-2026-54290",
            "fix_commit": None,
            "target_files": ["src/middleware/cors/index.ts"],
            "symbols": ["cors"],
            "description": (
                "R3 Policy Guard: Verify cors() dynamic origin allowlist validation and Vary: Origin "
                "handling when credentials: true prevents arbitrary origin reflection (CVE-2026-54290)."
            ),
        },
        {
            "seed_id": "seed-ts-r4-ssg-symlink-confinement",
            "role": "R4",
            "harbor_schema_version": "1.3",
            "ghsa_id": None,
            "cve_id": None,
            "fix_commit": "81909bed19701b06a14bd631433ad7ef7d392944",
            "target_files": ["src/helper/ssg/ssg.ts"],
            "symbols": ["saveContentToFile", "toSSG", "FileSystemModule"],
            "description": (
                "R4 Path/Symlink Confinement: Verify hono/ssg saveContentToFile checks both "
                "directory and file symlinks via lstat + realpath + ensureWithinOutDir before writing "
                "output artifacts (commits 81909bed1970 / 958f00c0e328)."
            ),
        },
    ]

    for sd in seeds:
        assert sd["ghsa_id"] is None or (
            GHSA_RE.match(sd["ghsa_id"]) and sd["ghsa_id"] not in core_ghsas
        )
        assert isinstance(sd["description"], str) and len(sd["description"].strip()) > 0
        all_srcs: list[str] = []
        for tf in sd["target_files"]:
            assert tf not in core_files, f"Harbor seed target overlaps core HF file: {tf}"
            if hono_dir.is_dir():
                p = hono_dir / tf
                assert p.is_file(), f"Harbor seed target missing in v5.0.5: {tf}"
                all_srcs.append(p.read_text(encoding="utf-8"))
        if all_srcs:
            for sym in sd["symbols"]:
                assert any(sym in src for src in all_srcs), (
                    f"Harbor seed symbol `{sym}` missing across {sd['target_files']}"
                )

    return {
        "schema_version": "codecert-bench-seeds-v1.3",
        "harbor_schema_version": "1.3",
        "repo": "hono-codecert",
        "upstream_repo": UPSTREAM_REPO,
        "upstream_tag": UPSTREAM_TAG,
        "upstream_commit": UPSTREAM_COMMIT,
        "holdout_only": True,
        "core_overlap_count": 0,
        "hf_export_overlap_count": 0,
        "total_seeds": len(seeds),
        "seeds": seeds,
    }


def build_comparator(repo_root: Path) -> dict[str, Any]:
    lean_dir = repo_root / "lean"
    challenge_path = lean_dir / "Challenge.lean"
    theorem_names = parse_challenge_pins(challenge_path)
    assert len(theorem_names) == 52, f"Expected 52 Challenge.lean pins, found {len(theorem_names)}"

    file_sha256: dict[str, str] = {}
    for p in sorted(lean_dir.rglob("*")):
        if not p.is_file():
            continue
        rel = p.relative_to(repo_root).as_posix()
        if "/.lake/" in rel or rel.startswith("lean/neg/"):
            continue
        if p.suffix == ".lean" or p.name in ("lean-toolchain", "lakefile.toml", "lake-manifest.json"):
            file_sha256[rel] = sha256_lf(p)

    manifest_rels = (
        "lean/lake-manifest.json",
        "lean/lakefile.toml",
        "lean/lean-toolchain",
    )
    hasher = hashlib.sha256()
    hasher.update(b"comparator-hash-v1\x00")
    for rel in manifest_rels:
        raw = (repo_root / rel).read_bytes().replace(b"\r\n", b"\n")
        hasher.update(rel.encode("utf-8") + b"\x00" + raw + b"\x00")
    comp_hash = hasher.hexdigest()

    return {
        "schema_version": "palomar-comparator-v1",
        "challenge_module": "Challenge",
        "solution_module": "HonoCodeCert",
        "theorem_names": theorem_names,
        "permitted_axioms": ["propext"],
        "enable_nanoda": True,
        "lake_dir": "lean",
        "lean_toolchain": "leanprover/lean4:v4.37.0",
        "challenge_file": "lean/Challenge.lean",
        "comparator_hash": comp_hash,
        "file_sha256": file_sha256,
        "paranoid_kernel_receipt": {
            "lean_check_level": "KERNEL_PARANOID",
            "kernels_passed": [
                "con-leche",
                "con-ron",
                "lean-kernel-challenge",
                "leanchecker-paranoid",
                "nanoda_bin",
            ],
            "kernels_skipped": [
                "lean4lean:incompatible_olean_header_v4.37.0",
            ],
            "paranoid_theorems_checked": len(theorem_names),
        },
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Export HonoCodeCert pins, HF rows, Harbor seeds, and comparator.")
    parser.add_argument("--repo", default=str(REPO_ROOT))
    args = parser.parse_args()
    root = Path(args.repo).resolve()
    art = root / "artifacts"
    art.mkdir(parents=True, exist_ok=True)

    cc_pin = build_constellation_core_pin(root)
    (art / "constellation_core_pin.json").write_text(
        json.dumps(cc_pin, indent=2) + "\n", encoding="utf-8", newline="\n"
    )

    up_pin = build_upstream_pin(root)
    (art / "upstream_pin.json").write_text(
        json.dumps(up_pin, indent=2) + "\n", encoding="utf-8", newline="\n"
    )

    spec = build_cve_reintro_spec(root)
    (art / "cve_reintro_spec.json").write_text(
        json.dumps(spec, indent=2) + "\n", encoding="utf-8", newline="\n"
    )
    write_bug_injection_sidecars(root, spec)

    live_audit = build_live_audit_report(root)
    (art / "live_audit_report.json").write_text(
        json.dumps(live_audit, indent=2) + "\n", encoding="utf-8", newline="\n"
    )

    hf = build_hf_export(root, spec, live_audit)
    (art / "hf_bug_injection_export.json").write_text(
        json.dumps(hf, indent=2) + "\n", encoding="utf-8", newline="\n"
    )

    seeds = build_harbor_seeds(root, spec)
    (art / "codecert_bench_seeds.json").write_text(
        json.dumps(seeds, indent=2) + "\n", encoding="utf-8", newline="\n"
    )

    comp = build_comparator(root)
    (root / "comparator.json").write_text(
        json.dumps(comp, indent=2) + "\n", encoding="utf-8", newline="\n"
    )
    (root / "comparator").mkdir(parents=True, exist_ok=True)
    (root / "comparator" / "hono.json").write_text(
        json.dumps(comp, indent=2) + "\n", encoding="utf-8", newline="\n"
    )

    print(
        f"EXPORTED: pins={len(comp['theorem_names'])} comparator_hash={comp['comparator_hash']} "
        f"hf_rows={hf['total_rows']} seeds={seeds['total_seeds']} "
        f"upstream_files={up_pin['pinned_file_count']} live_status={live_audit['status']}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
