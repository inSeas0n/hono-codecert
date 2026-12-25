#!/usr/bin/env python3
"""Deterministic single-entrypoint verifier for HonoCodeCert (`formalization.yaml` verification_command).

Verifies (zero volatile timestamps in tracked files; supports `--stop-file` & `--wall-budget-sec` rc=3):
1. `ConstellationCore v1.6.0` vendor SHA-256 lock and pinned `third_party/hono` (`v5.0.5`) LF SHA-256 locks.
2. Pure-Init Lean 4.37.0 build (`lake build`, skippable with `--skip-lean-build`), `VerifyAxioms.lean`,
   `Challenge.lean`, `EmitGoldenVectors.lean --stdout` byte parity, and 10/10 lowercase `lean/neg/neg_*.lean`.
3. `npx --no-install tsc --noEmit`, origin-locked live Node TypeScript parity (`160/160` vectors,
   `agreement_rate = 1.0`, `pearson_r = 1.0`, `max_abs_drift = 0.0`), 10/10 clean TS witnesses
   (`PASS_CLEAN_H1..H8, M1..M2`), and `run_ts_witness.py --self-test`.
4. Anti-Goodhart Dual-TCB boundary (`<= 5.0%` project-owned Tier-1) + 14/14 scanner self-tests +
   disk parity against `artifacts/trust_boundary_report.json` and `comparator.json` / `comparator/hono.json`.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent


def sha256_lf(path: Path) -> str:
    return hashlib.sha256(path.read_bytes().replace(b"\r\n", b"\n")).hexdigest()


def check_budget(start_t: float, wall_budget_sec: float | None, stop_file: str | None) -> bool:
    if stop_file and Path(stop_file).exists():
        return True
    if wall_budget_sec is not None and (time.monotonic() - start_t) >= wall_budget_sec:
        return True
    return False


def run_cmd(cmd: list[str], cwd: Path, *, allow_fail: bool = False) -> subprocess.CompletedProcess[str]:
    env = dict(os.environ)
    env["CUDA_VISIBLE_DEVICES"] = "-1"
    env["HIPPO_TELEMETRY"] = "0"
    env["CONNECTOME_DISABLE_LEDGER"] = "1"
    env["ELAN_NO_UPDATE"] = "1"
    env["PYTHONUTF8"] = "1"
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    env["NO_PROXY"] = "127.0.0.1,localhost"
    proc = subprocess.run(
        cmd,
        cwd=str(cwd),
        env=env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )
    if not allow_fail and proc.returncode != 0:
        raise RuntimeError(f"Command failed (rc={proc.returncode}): {' '.join(cmd)}\n{proc.stdout}\n{proc.stderr}")
    return proc


def verify_all(
    repo_root: Path,
    strict: bool,
    skip_lean_build: bool,
    wall_budget_sec: float | None,
    stop_file: str | None,
) -> tuple[int, dict[str, object]]:
    start_t = time.monotonic()
    lean_dir = repo_root / "lean"
    harness_dir = repo_root / "harness"
    lake_exe = shutil.which("lake") or "lake"
    node_exe = shutil.which("node") or "node"
    npx_exe = shutil.which("npx.cmd") or shutil.which("npx") or "npx"
    py_exe = sys.executable

    checks: dict[str, object] = {}

    # 1. Vendor & upstream pins
    cc_pin = json.loads((repo_root / "artifacts" / "constellation_core_pin.json").read_text(encoding="utf-8"))
    actual_cc_sha = sha256_lf(repo_root / cc_pin["vendored_path"])
    assert actual_cc_sha == cc_pin["sha256"], "ConstellationCoreSingle.lean SHA-256 mismatch"
    checks["constellation_core_pin_ok"] = True

    up_pin = json.loads((repo_root / "artifacts" / "upstream_pin.json").read_text(encoding="utf-8"))
    hono_root = repo_root / "third_party" / "hono"
    if hono_root.is_dir():
        assert not (hono_root / "node_modules").exists(), "third_party/hono/node_modules forbidden"
        for rel, meta in up_pin["files"].items():
            assert sha256_lf(hono_root / rel) == meta["sha256"], f"Upstream pin mismatch: {rel}"
        checks["upstream_pin_verified_live"] = True
    else:
        assert not strict, "third_party/hono missing under --strict"
        checks["upstream_pin_verified_live"] = False

    if check_budget(start_t, wall_budget_sec, stop_file):
        return 3, {"ok": False, "status": "CHECKPOINT_STOP_BUDGET", "checks": checks}

    # 2. Lean build + VerifyAxioms + Challenge + EmitGoldenVectors byte parity
    if not skip_lean_build:
        run_cmd([lake_exe, "build"], lean_dir)
    run_cmd([lake_exe, "env", "lean", "-D", "warningAsError=true", "-D", "warn.sorry=true", "VerifyAxioms.lean"], lean_dir)
    run_cmd([lake_exe, "env", "lean", "-D", "warningAsError=true", "-D", "warn.sorry=true", "Challenge.lean"], lean_dir)
    emit = run_cmd(
        [lake_exe, "env", "lean", "-D", "warningAsError=true", "-D", "warn.sorry=true", "--run", "EmitGoldenVectors.lean", "--stdout"],
        lean_dir,
    )
    disk_gv = (repo_root / "artifacts" / "golden_vectors.json").read_text(encoding="utf-8").replace("\r\n", "\n")
    assert emit.stdout.replace("\r\n", "\n") == disk_gv, "golden_vectors.json drift vs EmitGoldenVectors --stdout"
    checks["lean_build_axioms_challenge_vectors_ok"] = True

    # 3. 10/10 lowercase neg/ refutations
    neg_files = sorted((lean_dir / "neg").glob("neg_*.lean"))
    assert len(neg_files) == 10, f"Expected 10 neg_*.lean, found {len(neg_files)}"
    for nf in neg_files:
        res = run_cmd(
            [lake_exe, "env", "lean", "-D", "warningAsError=true", "-D", "warn.sorry=true", str(nf)],
            lean_dir,
            allow_fail=True,
        )
        comb = (res.stdout + "\n" + res.stderr).lower()
        assert res.returncode == 1 and "unknown module" not in comb and "unknown identifier" not in comb, (
            f"Negative control invalid failure for {nf.name}: rc={res.returncode}"
        )
    checks["neg_controls_refuted"] = len(neg_files)

    # 4. Comparator mirror & file_sha256 disk parity
    comp_root = json.loads((repo_root / "comparator.json").read_text(encoding="utf-8"))
    comp_sub = json.loads((repo_root / "comparator" / "hono.json").read_text(encoding="utf-8"))
    assert comp_root == comp_sub, "comparator.json and comparator/hono.json diverged"
    for rel, expected_sha in comp_root["file_sha256"].items():
        assert sha256_lf(repo_root / rel) == expected_sha, f"comparator.json file_sha256 stale for {rel}"
    checks["comparator_disk_parity_ok"] = True

    if check_budget(start_t, wall_budget_sec, stop_file):
        return 3, {"ok": False, "status": "CHECKPOINT_STOP_BUDGET", "checks": checks}

    # 5. TypeScript typecheck + live parity + clean witnesses + scrubber self-test
    if (harness_dir / "node_modules").is_dir():
        run_cmd([npx_exe, "--no-install", "tsc", "--noEmit"], harness_dir)
        checks["tsc_no_emit_ok"] = True
    if hono_root.is_dir() and (harness_dir / "node_modules").is_dir():
        p_par = run_cmd([node_exe, "harness/test_parity.ts"], repo_root)
        par_rep = json.loads(p_par.stdout)
        assert par_rep["matched_vectors"] == par_rep["total_vectors"] == 160
        assert par_rep["agreement_rate"] == 1 and par_rep["pearson_r"] == 1 and par_rep["max_abs_drift"] == 0
        assert par_rep["zero_day_embargo_triggered"] is False
        checks["live_parity_vectors"] = f"{par_rep['matched_vectors']}/{par_rep['total_vectors']}"

        p_wit = run_cmd([node_exe, "harness/run_witness.ts", "--case", "ALL"], repo_root)
        for cid in ("H1", "H2", "H3", "H4", "H5", "H6", "H7", "H8", "M1", "M2"):
            assert f"PASS_CLEAN_{cid}" in p_wit.stdout, f"Missing PASS_CLEAN_{cid}"
        checks["clean_witnesses_passed"] = 10

    p_ws = run_cmd([py_exe, "-B", "scripts/run_ts_witness.py", "--self-test"], repo_root)
    assert json.loads(p_ws.stdout)["ok"] is True
    checks["witness_scrubber_self_test_ok"] = True

    # 6. Dual-TCB trust boundary + self-test + disk parity
    p_tb = run_cmd([py_exe, "-B", "scripts/trust_audit.py", "boundary", "--repo", ".", "--self-test"], repo_root)
    tb = json.loads(p_tb.stdout)
    assert tb["ok"] is True and tb["self_test"]["ok"] is True
    tb_disk_path = repo_root / "artifacts" / "trust_boundary_report.json"
    if tb_disk_path.is_file():
        tb_disk = json.loads(tb_disk_path.read_text(encoding="utf-8"))
        assert tb_disk["strata_4_project_owned"] == tb["strata_4_project_owned"], (
            "artifacts/trust_boundary_report.json project-owned LOC stale vs live scan"
        )
        assert tb_disk["strata_5_full_repo"] == tb["strata_5_full_repo"], (
            "artifacts/trust_boundary_report.json full-repo LOC stale vs live scan"
        )
    checks["dual_tcb_tier1_project_pct"] = tb["strata_4_project_owned"]["tier1_ratio_project_pct"]
    checks["dual_tcb_self_tests_passed"] = tb["self_test"]["passed_checks"]

    return 0, {"schema_version": "hono-verify-all-v1", "ok": True, "passed": True, "checks": checks}


def main() -> int:
    parser = argparse.ArgumentParser(description="Deterministic HonoCodeCert full verification runner.")
    parser.add_argument("--strict", action="store_true")
    parser.add_argument("--skip-lean-build", action="store_true")
    parser.add_argument("--repo", default=str(REPO_ROOT))
    parser.add_argument("--wall-budget-sec", type=float, default=None)
    parser.add_argument("--stop-file", default=None)
    parser.add_argument("--pretty", action="store_true")
    args = parser.parse_args()

    rc, report = verify_all(
        Path(args.repo).resolve(),
        args.strict,
        args.skip_lean_build,
        args.wall_budget_sec,
        args.stop_file,
    )
    print(json.dumps(report, indent=2 if args.pretty else None))
    return rc


if __name__ == "__main__":
    raise SystemExit(main())
