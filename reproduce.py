"""
Single-command reproducibility runner for BDT-ARX.

Runs all Python verification suites, builds & executes the C99 constant-time
port (if gcc is on PATH), and builds & executes all 6 Rust release binaries
(if cargo is on PATH). Prints a crisp pass/fail summary and exits non-zero
if any executed step fails.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent


def run_step(label: str, cmd: list[str], cwd: Path = ROOT, env: dict | None = None) -> bool:
    print(f"\n=== [{label}] ===")
    print("  $", " ".join(cmd))
    t0 = time.perf_counter()
    proc = subprocess.run(cmd, cwd=str(cwd), env=env)
    dt = time.perf_counter() - t0
    ok = proc.returncode == 0
    print(f"  -> {'PASS' if ok else 'FAIL'} ({dt:.2f}s, exit={proc.returncode})")
    return ok


def main() -> int:
    results: list[tuple[str, bool | None]] = []

    py = sys.executable
    py_scripts = [
        "bdt_spn.py",
        "bdt_hierarchy.py",
        "cryptanalysis_suite.py",
        "bdt_gf256_bench.py",
        "bdt_aead.py",
        "benchmark_vs_standards.py",
    ]
    for script in py_scripts:
        ok = run_step(f"Python: {script}", [py, script], cwd=ROOT)
        results.append((script, ok))

    # C99 port (optional if gcc is unavailable)
    gcc = shutil.which("gcc")
    if gcc:
        c_dir = ROOT / "c_port"
        exe = c_dir / ("bdt_aead.exe" if os.name == "nt" else "bdt_aead")
        built = run_step(
            "C99: compile",
            [gcc, "-O3", "-std=c99", "-Wall", "-Wextra", "bdt_aead.c", "-o", str(exe)],
            cwd=c_dir,
        )
        if built:
            ran = run_step("C99: bdt_aead", [str(exe)], cwd=c_dir)
            results.append(("c_port/bdt_aead", ran))
        else:
            results.append(("c_port/bdt_aead", False))
    else:
        print("\n=== [C99: skipped (gcc not on PATH)] ===")
        results.append(("c_port/bdt_aead", None))

    # Rust port (optional if cargo is unavailable)
    cargo = shutil.which("cargo")
    if cargo:
        r_dir = ROOT / "rust_port"
        built = run_step("Rust: build --release", [cargo, "build", "--release", "--locked"], cwd=r_dir)
        if built:
            for bin_name in (
                "bdt-arx",
                "bdt_fast",
                "apples_to_apples",
                "bdt_arx",
                "bdt_arx_v2",
                "cryptanalysis",
                "cryptanalysis_turbo",
            ):
                ok = run_step(
                    f"Rust: {bin_name}",
                    [cargo, "run", "--release", "--locked", "--bin", bin_name],
                    cwd=r_dir,
                )
                results.append((f"rust:{bin_name}", ok))
            # Formal analysis (uses freshly built bdt_arx_v2 binary)
            for script in (
                "formal_analysis/differential_bound.py",
                "formal_analysis/nist_sp800_22_extended.py",
            ):
                ok = run_step(f"Formal: {script}", [py, script], cwd=ROOT)
                results.append((script, ok))
        else:
            results.append(("rust:build", False))
    else:
        print("\n=== [Rust: skipped (cargo not on PATH)] ===")
        results.append(("rust_port/*", None))

    print("\n" + "=" * 54)
    print("BDT-ARX REPRODUCIBILITY SUMMARY")
    print("=" * 54)
    failed = 0
    for name, ok in results:
        tag = "SKIP" if ok is None else ("PASS" if ok else "FAIL")
        if ok is False:
            failed += 1
        print(f"  [{tag}] {name}")
    print("=" * 54)
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
