#!/usr/bin/env python3
"""End-to-end verification test suite for HonoCodeCert (`honojs/hono v5.0.5`)."""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
HONO_ROOT = REPO_ROOT / "third_party" / "hono"
HARNESS_DIR = REPO_ROOT / "harness"

# Strictly SHIPPED_ZENODO public CodeCert slugs + this repository (allowlist leak firewall)
ALLOWED_PUBLIC_CODECERT_SLUGS = frozenset({
    "hono-codecert",
    "undici-codecert",
    "vite-codecert",
    "urllib3-codecert",
    "rustls-codecert",
    "libcrux-codecert",
    "wasmtime-codecert",
})

WORKSTATION_PATH_RE = re.compile(
    r"(?:[A-Za-z]:[/\\](?:Us" + r"ers|Anti" + r"gravity)"
    + r"|App" + r"Data[/\\]Lo" + r"cal[/\\]Te" + r"mp)",
    re.IGNORECASE,
)
CODECERT_SLUG_RE = re.compile(r"\b[a-z0-9_-]+-codecert\b")


def sha256_lf(path: Path) -> str:
    return hashlib.sha256(path.read_bytes().replace(b"\r\n", b"\n")).hexdigest()


def test_harness_minimal_deps_and_upstream_pin() -> None:
    assert not (REPO_ROOT / "node_modules").exists()
    pkg = json.loads((HARNESS_DIR / "package.json").read_text(encoding="utf-8"))
    all_deps = set(pkg.get("dependencies", {}).keys()) | set(pkg.get("devDependencies", {}).keys())
    assert all_deps == {"esbuild", "typescript"}, f"Unexpected harness deps: {all_deps}"
    assert (HARNESS_DIR / "package-lock.json").is_file()

    up_pin = json.loads((REPO_ROOT / "artifacts" / "upstream_pin.json").read_text(encoding="utf-8"))
    assert up_pin["upstream_tag"] == "v5.0.5"
    assert up_pin["upstream_tag_object_sha"] == "7069a8a5248f9f3e259c52bf71acead0a9a63a4a"
    assert up_pin["upstream_commit"] == "10314ab3bf8d90105a520dda1090aebeafc322e8"
    assert up_pin["pinned_file_count"] == 27
    if HONO_ROOT.is_dir():
        nm_dirs = [p for p in HONO_ROOT.rglob("node_modules") if p.is_dir()]
        assert nm_dirs == [], f"Unexpected node_modules inside third_party/hono: {nm_dirs}"
        for rel, meta in up_pin["files"].items():
            assert sha256_lf(HONO_ROOT / rel) == meta["sha256"], f"Upstream SHA-256 mismatch: {rel}"


def test_constellation_core_v160_vendor_pin() -> None:
    pin = json.loads((REPO_ROOT / "artifacts" / "constellation_core_pin.json").read_text(encoding="utf-8"))
    assert pin["version"] == "1.6.0"
    assert pin["zenodo_doi"] == "10.5281/zenodo.25638756"
    assert pin["anti_goodhart_vendor_excluded"] is True
    assert len(pin["consumed_pillars"]) == 7
    vendor = REPO_ROOT / pin["vendored_path"]
    assert vendor.is_file()
    raw_lf = vendor.read_bytes().replace(b"\r\n", b"\n")
    assert len(raw_lf) == 246695
    assert hashlib.sha256(raw_lf).hexdigest() == pin["sha256"]


def test_neg_controls_strictly_lowercase_ntfs_safe() -> None:
    neg_dir = REPO_ROOT / "lean" / "neg"
    names = sorted(p.name for p in neg_dir.glob("*.lean"))
    assert len(names) == 10
    assert [n for n in names if n.startswith("Neg")] == []
    assert all(n.startswith("neg_") for n in names)


def test_verify_axioms_challenge_and_comparator_pins() -> None:
    va_text = (REPO_ROOT / "lean" / "VerifyAxioms.lean").read_text(encoding="utf-8")
    ch_text = (REPO_ROOT / "lean" / "Challenge.lean").read_text(encoding="utf-8")
    va_infos = [ln for ln in va_text.splitlines() if ln.strip().startswith("/-- info:")]
    ch_infos = [ln for ln in ch_text.splitlines() if ln.strip().startswith("/-- info:")]
    assert len(va_infos) == 103
    assert len(ch_infos) == 52
    zero_ax = sum(1 for ln in va_infos if "does not depend on any axioms" in ln)
    propext_ax = sum(1 for ln in va_infos if "depends on axioms: [propext]" in ln)
    assert zero_ax == 94 and propext_ax == 9
    ch_zero = sum(1 for ln in ch_infos if "does not depend on any axioms" in ln)
    ch_propext = sum(1 for ln in ch_infos if "depends on axioms: [propext]" in ln)
    assert ch_zero == 45 and ch_propext == 7
    for ln in va_infos + ch_infos:
        assert "Classical.choice" not in ln
        assert "Quot.sound" not in ln
        assert "sorryAx" not in ln
        assert "native_decide" not in ln

    comp = json.loads((REPO_ROOT / "comparator.json").read_text(encoding="utf-8"))
    comp_mirror = json.loads((REPO_ROOT / "comparator" / "hono.json").read_text(encoding="utf-8"))
    assert comp == comp_mirror
    ch_pins = [
        m.group(1)
        for ln in ch_text.splitlines()
        if (m := re.match(r"^\s*#print\s+axioms\s+([A-Za-z0-9_.']+)\s*$", ln))
    ]
    assert comp["theorem_names"] == ch_pins
    assert comp["lake_dir"] == "lean"
    assert comp["solution_module"] == "HonoCodeCert"
    assert comp["permitted_axioms"] == ["propext"]
    assert comp["enable_nanoda"] is True


def test_patches_apply_check_and_three_way_sha256_parity() -> None:
    spec = json.loads((REPO_ROOT / "artifacts" / "cve_reintro_spec.json").read_text(encoding="utf-8"))
    hf = json.loads((REPO_ROOT / "artifacts" / "hf_bug_injection_export.json").read_text(encoding="utf-8"))
    assert len(spec["cases"]) == 10
    assert hf["total_rows"] == 10
    assert hf["language"] == "typescript"
    assert hf["domain"] == "typescript_web_router_security"
    assert hf["auto_embargo_latched"] is False
    git_exe = shutil.which("git") or "git"

    first_keys = set(hf["rows"][0].keys())
    for case, row in zip(spec["cases"], hf["rows"], strict=True):
        assert set(row.keys()) == first_keys, f"Schema drift in HF row {row['bug_id']}"
        assert case["case_id"] == row["case_id"] == row["bug_id"]
        assert case["expected_tokens"][0] == row["witness_token"]
        patch_path = REPO_ROOT / case["patch"]
        assert patch_path.is_file()
        disk_sha = sha256_lf(patch_path)
        diff_sha = hashlib.sha256(row["patch_diff"].replace("\r\n", "\n").encode("utf-8")).hexdigest()
        assert case["patch_sha256"] == row["patch_sha256"] == disk_sha == diff_sha
        if HONO_ROOT.is_dir():
            chk = subprocess.run(
                [git_exe, "-C", str(HONO_ROOT), "apply", "--check", str(patch_path)],
                capture_output=True,
                text=True,
                check=False,
            )
            assert chk.returncode == 0, f"git apply --check failed for {case['case_id']}: {chk.stderr}"


def test_harbor_seeds_disjoint_and_live_symbols() -> None:
    seeds = json.loads((REPO_ROOT / "artifacts" / "codecert_bench_seeds.json").read_text(encoding="utf-8"))
    spec = json.loads((REPO_ROOT / "artifacts" / "cve_reintro_spec.json").read_text(encoding="utf-8"))
    core_files = {tf for c in spec["cases"] for tf in c["target_files"]}
    core_ghsas = {c["ghsa_id"] for c in spec["cases"] if c["ghsa_id"]}
    assert seeds["schema_version"] == "codecert-bench-seeds-v1.3"
    assert seeds["core_overlap_count"] == 0
    assert seeds["hf_export_overlap_count"] == 0
    assert seeds["total_seeds"] == 4
    assert [s["role"] for s in seeds["seeds"]] == ["R1", "R2", "R3", "R4"]
    for sd in seeds["seeds"]:
        assert isinstance(sd.get("description"), str) and len(sd["description"].strip()) > 0
        assert sd["ghsa_id"] is None or sd["ghsa_id"] not in core_ghsas
        all_srcs: list[str] = []
        for tf in sd["target_files"]:
            assert tf not in core_files
            if HONO_ROOT.is_dir():
                all_srcs.append((HONO_ROOT / tf).read_text(encoding="utf-8"))
        if all_srcs:
            for sym in sd["symbols"]:
                assert any(sym in src for src in all_srcs), f"Symbol `{sym}` missing in {sd['seed_id']}"


def test_dual_tcb_boundary_and_self_tests() -> None:
    proc = subprocess.run(
        [sys.executable, "-B", "scripts/trust_audit.py", "boundary", "--repo", ".", "--self-test"],
        cwd=str(REPO_ROOT),
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stdout + proc.stderr
    rep = json.loads(proc.stdout)
    assert rep["ok"] is True
    assert rep["anti_goodhart_vendor_excluded"] is True
    assert rep["violation_count"] == 0
    assert rep["strata_4_project_owned"]["tier1_ratio_project_pct"] <= 5.0
    assert rep["strata_4_project_owned"]["tier1_ratio_lean_python_only_pct"] <= 5.0
    assert rep["self_test"]["ok"] is True
    assert rep["self_test"]["passed_checks"] == 14


def test_witness_scrubber_self_test() -> None:
    proc = subprocess.run(
        [sys.executable, "-B", "scripts/run_ts_witness.py", "--self-test"],
        cwd=str(REPO_ROOT),
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stdout + proc.stderr
    res = json.loads(proc.stdout)
    assert res["ok"] is True
    assert all(res["checks"].values())


@pytest.mark.skipif(
    not (HONO_ROOT.is_dir() and (HARNESS_DIR / "node_modules").is_dir()),
    reason="third_party/hono or harness/node_modules not present",
)
def test_live_tsc_parity_160_and_clean_witnesses() -> None:
    npx_exe = shutil.which("npx.cmd") or shutil.which("npx") or "npx"
    node_exe = shutil.which("node") or "node"
    env = dict(os.environ)
    env["NO_PROXY"] = "127.0.0.1,localhost"
    env["CUDA_VISIBLE_DEVICES"] = "-1"

    p_tsc = subprocess.run(
        [npx_exe, "--no-install", "tsc", "--noEmit"],
        cwd=str(HARNESS_DIR),
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert p_tsc.returncode == 0, p_tsc.stdout + p_tsc.stderr

    p_par = subprocess.run(
        [node_exe, "harness/test_parity.ts"],
        cwd=str(REPO_ROOT),
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert p_par.returncode == 0, p_par.stdout + p_par.stderr
    par = json.loads(p_par.stdout)
    assert par["origin_locked"] is True
    assert par["loaded_hono_version"] == "5.0.5"
    assert par["total_vectors"] == 160
    assert par["checked_vectors"] == 160
    assert par["matched_vectors"] == 160
    assert par["agreement_rate"] == 1
    assert par["pearson_r"] == 1
    assert par["max_abs_drift"] == 0
    assert par["zero_day_embargo_triggered"] is False

    p_wit = subprocess.run(
        [node_exe, "harness/run_witness.ts", "--case", "ALL"],
        cwd=str(REPO_ROOT),
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert p_wit.returncode == 0, p_wit.stdout + p_wit.stderr
    for cid in ("H1", "H2", "H3", "H4", "H5", "H6", "H7", "H8", "M1", "M2"):
        assert f"PASS_CLEAN_{cid}" in p_wit.stdout


def test_verify_all_stop_file_checkpoint() -> None:
    with tempfile.TemporaryDirectory() as td:
        sf = Path(td) / "stop.flag"
        sf.write_text("stop\n", encoding="utf-8")
        proc = subprocess.run(
            [sys.executable, "-B", "scripts/verify_all.py", "--stop-file", str(sf)],
            cwd=str(REPO_ROOT),
            capture_output=True,
            text=True,
            check=False,
        )
        assert proc.returncode == 3


def test_no_host_path_or_embargo_leaks_and_no_volatile_json_keys() -> None:
    skip_dirs = {
        ".git",
        ".lake",
        "third_party",
        "node_modules",
        "__pycache__",
        ".pytest_cache",
        ".ruff_cache",
        ".venv",
    }
    for p in sorted(REPO_ROOT.rglob("*")):
        if not p.is_file() or any(part in skip_dirs for part in p.relative_to(REPO_ROOT).parts):
            continue
        if p.suffix.lower() not in {
            ".md", ".json", ".yaml", ".yml", ".toml", ".py", ".ts", ".lean", ".txt", ".cff", ".svg", ".diff"
        }:
            continue
        text = p.read_text(encoding="utf-8")
        rel = p.relative_to(REPO_ROOT).as_posix()
        assert WORKSTATION_PATH_RE.search(text) is None, f"Workstation path leak in {rel}"
        for m in CODECERT_SLUG_RE.finditer(text):
            assert m.group(0) in ALLOWED_PUBLIC_CODECERT_SLUGS, f"Unallowlisted slug `{m.group(0)}` in {rel}"
        if p.suffix.lower() == ".json" and rel.startswith("artifacts/"):
            data = json.loads(text)
            if isinstance(data, dict):
                for vkey in ("elapsed_sec", "duration_sec", "generated_utc"):
                    assert vkey not in data, f"Volatile key `{vkey}` in {rel}"


def test_cross_doc_counts_and_report_theorem_names_locked() -> None:
    gv = json.loads((REPO_ROOT / "artifacts" / "golden_vectors.json").read_text(encoding="utf-8"))
    assert gv["total_vectors"] == 160
    va_text = (REPO_ROOT / "lean" / "VerifyAxioms.lean").read_text(encoding="utf-8")
    verified_thms = {
        m.group(1)
        for ln in va_text.splitlines()
        if (m := re.match(r"^\s*#print\s+axioms\s+([A-Za-z0-9_.']+)\s*$", ln))
    }
    for rel in ("README.md", "llms.txt", "docs/REPORT.md", "formalization.yaml"):
        fp = REPO_ROOT / rel
        if fp.is_file():
            txt = fp.read_text(encoding="utf-8")
            assert "160" in txt, f"Golden vector count 160 missing in {rel}"
            assert "103" in txt, f"Project public theorem count 103 missing in {rel}"
    report_p = REPO_ROOT / "docs" / "REPORT.md"
    if report_p.is_file():
        rtxt = report_p.read_text(encoding="utf-8")
        for m in re.finditer(r"`(HonoCodeCert\.(?:Proofs|BugInjection|Spec)\.[A-Za-z0-9_.']+)`", rtxt):
            sym = m.group(1)
            leaf = sym.rsplit(".", 1)[-1]
            if leaf != "lean" and not leaf[0].isupper() and not leaf.startswith("hc"):
                assert sym in verified_thms, f"Stale/unverified theorem `{sym}` cited in docs/REPORT.md"
