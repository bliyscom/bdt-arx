"""
Independent Python KAT cross-verification, NIST SP 800-22 (8 tests / 9 p-values
on 1,000,000 live bits), and exact 64-bit Z3 SMT LINEAR lower bounds for BDT-ARX v0.5 (Mix2).
"""

from __future__ import annotations

import subprocess
import time
from pathlib import Path
import numpy as np
from z3 import BitVec, BitVecVal, Extract, LShR, Or, RotateLeft, Solver, ZeroExt, sat, unsat

import nist_sp800_22_extended as nist
from test_v05_candidates import enc_v05, bv_popcount64, ZERO64, ROTS1, ROTS2, inv_perm_h8

ROOT = Path(__file__).resolve().parent.parent
BIN_WIN = ROOT / "rust_port" / "target" / "release" / "bdt_arx_v5.exe"
BIN_UNIX = ROOT / "rust_port" / "target" / "release" / "bdt_arx_v5"


# Exact linear transpose (L^T) of mix_fwd(a, taps=2):
# Forward Stage A: o1[p] = a[2p+1] ^ rotl(a[2p+2], 11) ^ rotl(a[2p+4], 23)
# Forward Stage B: o2[p] = o1[2p]  ^ rotl(o1[2p+3], 17) ^ rotl(o1[2p+5], 37)
# Transpose reverses order (B^T then A^T) and flips rotation direction (rotr):
#   B^T: odd[q]  ^= rotr(even_mask whose Stage B uses odd[q], rot)
#     even p uses (2p+3)%8 with 17  =>  odd (2p+3)%8 gets rotr(even 2p, 17)
#     even p uses (2p+5)%8 with 37  =>  odd (2p+5)%8 gets rotr(even 2p, 37)
#   A^T: even[q] ^= rotr(odd_mask whose Stage A uses even[q], rot)
#     odd (2p+1) uses (2p+2)%8 with 11 => even (2p+2)%8 gets rotr(odd 2p+1, 11)
#     odd (2p+1) uses (2p+4)%8 with 23 => even (2p+4)%8 gets rotr(odd 2p+1, 23)
def mix2_lin_transpose(m: list):
    rl = RotateLeft
    o = m[:]
    # B^T: even -> odd (using inverse rotations: 64-17, 64-37)
    for p in range(4):
        ep = o[2 * p]
        o[(2 * p + 3) % 8] = o[(2 * p + 3) % 8] ^ rl(ep, 64 - 17)
        o[(2 * p + 5) % 8] = o[(2 * p + 5) % 8] ^ rl(ep, 64 - 37)
    # A^T: odd -> even (using inverse rotations: 64-11, 64-23)
    for p in range(4):
        op = o[2 * p + 1]
        o[(2 * p + 2) % 8] = o[(2 * p + 2) % 8] ^ rl(op, 64 - 11)
        o[(2 * p + 4) % 8] = o[(2 * p + 4) % 8] ^ rl(op, 64 - 23)
    return o


def check_lin_v5(max_r: int = 4, timeout_s: int = 45):
    print(f"\n=== [3] Exact 64-bit Z3 SMT LINEAR Bounds (BDT-ARX v0.5-Mix2, R=2..{max_r}) ===")
    opts = {1: 0}
    for r in range(2, max_r + 1):
        lb = max(opts.get(k, 0) + opts.get(r - k, 0) for k in range(1, r))
        w = lb
        while True:
            s = Solver()
            s.set("timeout", timeout_s * 1000)
            s.set("threads", 4)
            ms = [BitVec(f"m0_{i}", 64) for i in range(8)]
            s.add(Or([x != ZERO64 for x in ms]))
            rcosts = []
            for rnd in range(r):
                oms = [BitVec(f"m{rnd+1}_{i}", 64) for i in range(8)]
                mm_perm = inv_perm_h8(oms)
                mm = mix2_lin_transpose(mm_perm)
                pcs = []
                for p in range(4):
                    gm = RotateLeft(mm[2 * p], 64 - ROTS2[p])
                    ym = RotateLeft(mm[2 * p + 1], 64 - ROTS1[p])
                    ao = gm ^ ym
                    ba = ms[2 * p + 1] ^ ym
                    u = ms[2 * p]
                    x = u ^ ba ^ ao
                    t = x
                    t = t ^ LShR(t, 1)
                    t = t ^ LShR(t, 2)
                    t = t ^ LShR(t, 4)
                    t = t ^ LShR(t, 8)
                    t = t ^ LShR(t, 16)
                    t = t ^ LShR(t, 32)
                    z = LShR(t, 1)
                    s.add(((~z) & ((u ^ ba) | (u ^ ao))) == ZERO64)
                    pcs.append(bv_popcount64(z))
                rcosts.append(pcs[0] + pcs[1] + pcs[2] + pcs[3])
                ms = oms
            for k, bk in opts.items():
                if k < r and bk > 0:
                    for st in range(r - k + 1):
                        s.add(sum(rcosts[st : st + k]) >= bk)
            s.add(sum(rcosts) <= w)
            t0 = time.perf_counter()
            res = s.check()
            dt = time.perf_counter() - t0
            if res == unsat:
                print(f"  R={r} w<={w:2d}: UNSAT ({dt:5.2f}s) -> OPT_lin>={w+1}", flush=True)
                opts[r] = w + 1
                w += 1
            elif res == sat:
                mdl = s.model()
                rws = [mdl.eval(c).as_long() for c in rcosts]
                tw = sum(rws)
                print(f"  R={r} w<={w:2d}: SAT   ({dt:5.2f}s) -> EXACT OPT_lin({r})={tw}  per-round={rws}", flush=True)
                opts[r] = tw
                break
            else:
                print(f"  R={r} w<={w:2d}: TIMEOUT ({dt:5.2f}s) -> PROVED LB_lin({r})>={w}", flush=True)
                opts[r] = w
                break
    return opts


def main():
    print("=== [1] Independent Python KAT Cross-Check (BDT-ARX v0.5-Mix2) ===")
    k1 = [0xDEADBEEFCAFEBABE, 0x0123456789ABCDEF, 0xFEDCBA9876543210, 0xA5A55A5A13579BDF]
    for nm, k, pt in [("KAT-0", [0] * 4, [0] * 8), ("KAT-1", k1, list(range(8)))]:
        for r in (16, 20):
            out = enc_v05(pt, k, r, taps=2)
            print(f"  {nm} R={r}: " + " ".join(f"{x:016x}" for x in out))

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
        print("\n=== [2] NIST SP 800-22 Subset (BDT-ARX-16 v0.5, 1,000,000 live bits) ===")
        for nm, pv in rows:
            print(f"  {nm:<12}: {pv:.4f} {'PASS' if pv >= 0.01 else 'FAIL'}")
        print(f"  Overall: {'ALL 8 tests / 9 p-values PASS' if all(p >= 0.01 for _, p in rows) else 'FAIL'}")

    check_lin_v5(max_r=4, timeout_s=45)


if __name__ == "__main__":
    main()
