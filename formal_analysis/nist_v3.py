"""Run the NIST SP 800-22 subset (8 tests / 9 p-values) on 1,000,000 live BDT-ARX-16 v0.3 bits."""

from __future__ import annotations

import subprocess
from pathlib import Path
import numpy as np

import nist_sp800_22_extended as nist

ROOT = Path(__file__).resolve().parent.parent
BIN_WIN = ROOT / "rust_port" / "target" / "release" / "bdt_arx_v3.exe"
BIN_UNIX = ROOT / "rust_port" / "target" / "release" / "bdt_arx_v3"


def main() -> int:
    exe = BIN_WIN if BIN_WIN.exists() else BIN_UNIX
    proc = subprocess.run([str(exe), "--dump-bits"], check=True, capture_output=True)
    bits = np.unpackbits(np.frombuffer(proc.stdout, dtype=np.uint8))[:1_000_000]
    p_s1, p_s2 = nist.test_serial(bits, m=2)
    rows = [
        ("1. Monobit Frequency", nist.test_monobit(bits)),
        ("2. Block Frequency (M=128)", nist.test_block_frequency(bits, 128)),
        ("3. Runs", nist.test_runs(bits)),
        ("4. Longest Run of Ones (M=10000)", nist.test_longest_run_ones(bits)),
        ("5. Cumulative Sums (Forward)", nist.test_cumsum(bits, True)),
        ("6. Cumulative Sums (Backward)", nist.test_cumsum(bits, False)),
        ("7. Approximate Entropy (m=2)", nist.test_approx_entropy(bits, 2)),
        ("8a. Serial (m=2, p1)", p_s1),
        ("8b. Serial (m=2, p2)", p_s2),
    ]
    print(f"=== NIST SP 800-22 Subset: BDT-ARX-16 v0.3 ({len(bits):,} live bits) ===")
    all_ok = True
    for name, pval in rows:
        ok = pval >= 0.01
        all_ok = all_ok and ok
        print(f"  {name:<34} | {pval:>8.4f} | {'PASS' if ok else 'FAIL'}")
    print(f"Overall: {'ALL 8 tests / 9 p-values PASS' if all_ok else 'SOME FAILED'}")
    return 0 if all_ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
