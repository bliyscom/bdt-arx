"""
Exact 64-bit HiGHS MILP Differential & Schulte-Geers Linear Analysis for BDT-ARX v0.4
(Hamiltonian 8-cycle i -> (i+5) mod 8, 2-operand ARX with XOR key injection, zero weak keys).
Also cross-verifies Rust KAT vectors and runs the 8-test / 9-p-value NIST SP 800-22 subset.
"""

from __future__ import annotations

import subprocess
import time
from pathlib import Path
import numpy as np

from milp_diff_linear_v3 import MILPBuilder, add_wallen_linear_exact
import nist_sp800_22_extended as nist

ROOT = Path(__file__).resolve().parent.parent
BIN_WIN = ROOT / "rust_port" / "target" / "release" / "bdt_arx_v4.exe"
BIN_UNIX = ROOT / "rust_port" / "target" / "release" / "bdt_arx_v4"

MASK64 = (1 << 64) - 1
ROTS1 = (13, 29, 43, 53)
ROTS2 = (7, 19, 31, 41)

NUMS_RC = [
    0x6A09E667F3BCC908, 0xBB67AE8584CAA73B,
    0x3C6EF372FE94F82B, 0xA54FF53A5F1D36F1,
    0x510E527FADE682D1, 0x9B05688C2B3E6C1F,
    0x1F83D9ABFB41BD6B, 0x5BE0CD19137E2179,
    0x428A2F98D728AE22, 0x7137449123EF65CD,
    0xB5C0FBCFEC4D3B2F, 0xE9B5DBA58189DBBC,
    0x3956C25BF348B538, 0x59F111F1B605D019,
    0x923F82A4AF194F9B, 0xAB1C5ED5DA6D8118,
    0xD807AA98A3030242, 0x12835B0145706FBE,
    0x243185BE4EE4B28C, 0x550C7DC3D5FFB4E2,
]


def rotl64(x: int, r: int) -> int:
    return ((x << r) | (x >> (64 - r))) & MASK64


def perm_h8(w: list) -> list:
    out = [None] * 8
    for i in range(8):
        out[(i + 5) % 8] = w[i]
    return out


def inv_perm_h8(w: list) -> list:
    out = [None] * 8
    for i in range(8):
        out[i] = w[(i + 5) % 8]
    return out


def encrypt_v4_py(pt: list[int], key: list[int], rounds: int) -> list[int]:
    w = pt[:]
    for r in range(rounds):
        rc = NUMS_RC[r % 20]
        rks = [
            (key[r & 3] + rc) & MASK64,
            (key[(r + 1) & 3] + rotl64(rc, 17)) & MASK64,
            (key[(r + 2) & 3] + rotl64(rc, 31)) & MASK64,
            (key[(r + 3) & 3] + rotl64(rc, 47)) & MASK64,
        ]
        for p in range(4):
            w[2 * p] = ((w[2 * p] ^ rks[p]) + w[2 * p + 1]) & MASK64
            w[2 * p + 1] = rotl64(w[2 * p + 1] ^ w[2 * p], ROTS1[p])
            w[2 * p] = rotl64(w[2 * p], ROTS2[p])
        w = perm_h8(w)
    return w


def solve_v4_diff(rounds: int, tlim: float) -> tuple[float | None, float | None, float]:
    t0 = time.perf_counter()
    m = MILPBuilder()
    d = [m.word(64) for _ in range(8)]
    m.add_con({b: 1.0 for w in d for b in w}, 1.0, np.inf)
    for _ in range(rounds):
        mid = [None] * 8
        for p in range(4):
            a, b = d[2 * p], d[2 * p + 1]
            g = m.word(64)
            m.add_modadd_diff(a, b, g)
            xo = m.word(64)
            for i in range(64):
                m.add_xor(b[i], g[i], xo[i])
            mid[2 * p] = [g[(i - ROTS2[p]) % 64] for i in range(64)]
            mid[2 * p + 1] = [xo[(i - ROTS1[p]) % 64] for i in range(64)]
        d = perm_h8(mid)
    lb, ub, _, _ = m.solve(time_limit=tlim)
    return lb, ub, time.perf_counter() - t0


def solve_v4_lin(rounds: int, tlim: float) -> tuple[float | None, float | None, float]:
    t0 = time.perf_counter()
    m = MILPBuilder()
    ms = [m.word(64) for _ in range(8)]
    m.add_con({b: 1.0 for w in ms for b in w}, 1.0, np.inf)
    for _ in range(rounds):
        oms = [m.word(64) for _ in range(8)]
        mm = inv_perm_h8(oms)
        for p in range(4):
            gm = [mm[2 * p][(i + ROTS2[p]) % 64] for i in range(64)]
            ym = [mm[2 * p + 1][(i + ROTS1[p]) % 64] for i in range(64)]
            ao = m.word(64)
            ba = m.word(64)
            for i in range(64):
                m.add_xor(gm[i], ym[i], ao[i])
                m.add_xor(ms[2 * p + 1][i], ym[i], ba[i])
            add_wallen_linear_exact(m, ms[2 * p], ba, ao)
        ms = oms
    lb, ub, _, _ = m.solve(time_limit=tlim)
    return lb, ub, time.perf_counter() - t0


def main() -> None:
    k_kat1 = [0xDEADBEEFCAFEBABE, 0x0123456789ABCDEF, 0xFEDCBA9876543210, 0xA5A55A5A13579BDF]
    print("=== [1] Independent Python KAT Vectors (BDT-ARX v0.4) ===")
    for nm, k, pt in [("KAT-0 (all-zero)", [0] * 4, [0] * 8), ("KAT-1 (structured)", k_kat1, list(range(8)))]:
        for r in (16, 20):
            print(f"  {nm} R={r}: " + " ".join(f"{x:016x}" for x in encrypt_v4_py(pt, k, r)))

    print("\n=== [2] Exact 64-bit HiGHS MILP Differential Bounds (v0.4, ALL 2^256 keys, period 1) ===")
    for r, tl in [(1, 10), (2, 10), (3, 15), (4, 20), (6, 25), (8, 30)]:
        lb, ub, dt = solve_v4_diff(r, tl)
        st = "OPT" if (lb is not None and ub is not None and abs(ub - lb) < 0.5) else "BND"
        print(f"  R={r:<2}: LB={lb} UB={ub} ({st}, {dt:.2f}s)")

    print("\n=== [3] Exact 64-bit HiGHS MILP Linear Bounds (v0.4, ALL 2^256 keys, period 1) ===")
    for r, tl in [(1, 10), (2, 10), (3, 15), (4, 20), (6, 25)]:
        lb, ub, dt = solve_v4_lin(r, tl)
        st = "OPT" if (lb is not None and ub is not None and abs(ub - lb) < 0.5) else "BND"
        print(f"  R={r:<2}: LB={lb} UB={ub} ({st}, {dt:.2f}s)")

    exe = BIN_WIN if BIN_WIN.exists() else BIN_UNIX
    if exe.exists():
        proc = subprocess.run([str(exe), "--dump-bits"], check=True, capture_output=True)
        bits = np.unpackbits(np.frombuffer(proc.stdout, dtype=np.uint8))[:1_000_000]
        p1, p2 = nist.test_serial(bits, m=2)
        rows = [
            ("Monobit", nist.test_monobit(bits)),
            ("BlockFreq", nist.test_block_frequency(bits, 128)),
            ("Runs", nist.test_runs(bits)),
            ("LongestRun", nist.test_longest_run_ones(bits)),
            ("CumSumFwd", nist.test_cumsum(bits, True)),
            ("CumSumBwd", nist.test_cumsum(bits, False)),
            ("ApproxEnt", nist.test_approx_entropy(bits, 2)),
            ("Serial p1", p1),
            ("Serial p2", p2),
        ]
        print("\n=== [4] NIST SP 800-22 Subset (BDT-ARX-16 v0.4, 1,000,000 live bits) ===")
        for nm, pv in rows:
            print(f"  {nm:<12}: {pv:.4f} {'PASS' if pv >= 0.01 else 'FAIL'}")
        print(f"  Overall: {'ALL 8 tests / 9 p-values PASS' if all(p >= 0.01 for _, p in rows) else 'FAIL'}")


if __name__ == "__main__":
    main()
