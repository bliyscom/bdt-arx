"""
Exact 64-bit Z3 SMT + Matsui Cut Prover for BDT-ARX v0.4
(Hamiltonian 8-cycle pi_5: i -> (i+5) mod 8, XOR-keyed 2-operand ARX).

Uses exact Lipmaa-Moriai xdp+ and Wallen xlp+ over 64-bit BitVecs with
sound Matsui contiguous-subround lower-bound cuts:
    For every contiguous window [a..a+k) in [0..R): sum(w[a:a+k]) >= OPT[k].

Unlike LP-relaxation MILP, Z3 bit-blasts directly to CDCL SAT (no 0.5 LP gap).
Every UNSAT result for total_weight <= w proves OPT(R) >= w + 1 for ALL 2^256 keys.
"""

from __future__ import annotations

import sys
import time
from z3 import (
    BitVec,
    BitVecVal,
    Bool,
    Extract,
    PbLe,
    RotateLeft,
    Solver,
    Sum,
    ZeroExt,
    Or,
    sat,
    unsat,
    unknown,
)

MASK64 = (1 << 64) - 1
ROTS1 = (13, 29, 43, 53)
ROTS2 = (7, 19, 31, 41)
LOW63 = BitVecVal((1 << 63) - 1, 64)
ZERO64 = BitVecVal(0, 64)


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


def bv_eq(a, b, c):
    return (~a ^ b) & (~a ^ c)


def bv_popcount64(x):
    # Compact SWAR popcount tree in BitVec(8)
    m1 = BitVecVal(0x5555555555555555, 64)
    m2 = BitVecVal(0x3333333333333333, 64)
    m4 = BitVecVal(0x0F0F0F0F0F0F0F0F, 64)
    x = x - ((x >> 1) & m1)
    x = (x & m2) + ((x >> 2) & m2)
    x = (x + (x >> 4)) & m4
    x = x + (x >> 8)
    x = x + (x >> 16)
    x = x + (x >> 32)
    return ZeroExt(8, Extract(7, 0, x))


def build_diff_solver(rounds: int, max_w: int, opt_table: dict[int, int], timeout_ms: int = 120_000):
    s = Solver()
    s.set("timeout", timeout_ms)
    s.set("threads", 4)

    d = [BitVec(f"d0_{i}", 64) for i in range(8)]
    s.add(Or([w != ZERO64 for w in d]))

    rcosts = []
    d_in = [d]
    for r in range(rounds):
        mid = [None] * 8
        pcosts = []
        for p in range(4):
            a, b = d[2 * p], d[2 * p + 1]
            g = BitVec(f"g_{r}_{p}", 64)
            # Exact Lipmaa-Moriai xdp+ validity:
            # eq(a<<1, b<<1, g<<1) & (a ^ b ^ g ^ (b<<1)) == 0
            eq_mask = bv_eq(a << 1, b << 1, g << 1)
            s.add((eq_mask & (a ^ b ^ g ^ (b << 1))) == ZERO64)
            # Active bits (0..62): ~eq(a, b, g) & LOW63
            act = (~bv_eq(a, b, g)) & LOW63
            pcosts.append(bv_popcount64(act))
            xo = b ^ g
            mid[2 * p] = RotateLeft(g, ROTS2[p])
            mid[2 * p + 1] = RotateLeft(xo, ROTS1[p])
        rc = ZeroExt(0, pcosts[0] + pcosts[1] + pcosts[2] + pcosts[3])
        rcosts.append(rc)
        d = perm_h8(mid)
        d_in.append(d)

    # Sound Matsui contiguous sub-round lower-bound cuts
    for k, bk in opt_table.items():
        if k < rounds and bk > 0:
            for start in range(rounds - k + 1):
                s.add(sum(rcosts[start : start + k]) >= bk)

    total = sum(rcosts)
    s.add(total <= max_w)
    return s, d_in, rcosts, total


def build_lin_solver(rounds: int, max_w: int, opt_table: dict[int, int], timeout_ms: int = 120_000):
    s = Solver()
    s.set("timeout", timeout_ms)
    s.set("threads", 4)

    ms = [BitVec(f"m0_{i}", 64) for i in range(8)]
    s.add(Or([w != ZERO64 for w in ms]))

    rcosts = []
    m_in = [ms]
    for r in range(rounds):
        oms = [BitVec(f"m{r+1}_{i}", 64) for i in range(8)]
        mm = inv_perm_h8(oms)
        pcosts = []
        for p in range(4):
            gm = RotateLeft(mm[2 * p], 64 - ROTS2[p])
            ym = RotateLeft(mm[2 * p + 1], 64 - ROTS1[p])
            ao = gm ^ ym
            ba = ms[2 * p + 1] ^ ym
            u = ms[2 * p]
            # Exact Wallen carry-mask automaton over z[63]=0, z[i-1] = z[i]^u[i]^v[i]^w[i]
            # Vectorized: z_vec satisfies z_vec = ((z_vec ^ u ^ ba ^ ao) >> 1) with MSB=0!
            # Equivalently, z = LShR(z ^ u ^ ba ^ ao, 1) -> since strictly top-down, Z3 handles it cleanly.
            z = BitVec(f"z_{r}_{p}", 64)
            # Build exact suffix-parity vector: s[i] = parity of (u^ba^ao) over bits [63..i]
            from z3 import LShR
            x = u ^ ba ^ ao
            # Exact prefix-XOR from MSB down to LSB:
            t = x
            t = t ^ LShR(t, 1)
            t = t ^ LShR(t, 2)
            t = t ^ LShR(t, 4)
            t = t ^ LShR(t, 8)
            t = t ^ LShR(t, 16)
            t = t ^ LShR(t, 32)
            # z[63] = 0, z[i] = suffix_xor[i+1] = LShR(t, 1)
            s.add(z == LShR(t, 1))
            # Validity: whenever z[i] == 0, u[i] == ba[i] == ao[i]
            s.add(((~z) & ((u ^ ba) | (u ^ ao))) == ZERO64)
            pcosts.append(bv_popcount64(z))
        rc = pcosts[0] + pcosts[1] + pcosts[2] + pcosts[3]
        rcosts.append(rc)
        ms = oms
        m_in.append(ms)

    for k, bk in opt_table.items():
        if k < rounds and bk > 0:
            for start in range(rounds - k + 1):
                s.add(sum(rcosts[start : start + k]) >= bk)

    total = sum(rcosts)
    s.add(total <= max_w)
    return s, m_in, rcosts, total


def prove_mode(mode: str, max_rounds: int, timeout_s: int = 90):
    print(f"\n================ EXACT 64-BIT Z3 PROVER: BDT-ARX v0.4 {mode.upper()} ================")
    opt_table: dict[int, int] = {1: 0}
    build = build_diff_solver if mode == "diff" else build_lin_solver

    for r in range(2, max_rounds + 1):
        # Start probing from the best known sub-additive lower bound
        lb = 0
        for k in range(1, r):
            lb = max(lb, opt_table.get(k, 0) + opt_table.get(r - k, 0))
        print(f"\n--- R={r} (initial sub-additive LB={lb}) ---", flush=True)
        w = lb
        found = False
        t_start = time.perf_counter()
        while time.perf_counter() - t_start < timeout_s * 3:
            rem_ms = int(timeout_s * 1000)
            s, states, rcosts, total = build(r, w, opt_table, timeout_ms=rem_ms)
            t0 = time.perf_counter()
            res = s.check()
            dt = time.perf_counter() - t0
            if res == unsat:
                print(f"  weight <= {w:2d}: UNSAT  ({dt:6.2f}s)  ==> PROVED OPT({r}) >= {w + 1}", flush=True)
                opt_table[r] = w + 1  # tightened valid lower bound for subsequent rounds
                w += 1
            elif res == sat:
                mdl = s.model()
                tw = mdl.eval(total).as_long()
                rws = [mdl.eval(rc).as_long() for rc in rcosts]
                d0 = [mdl.eval(x).as_long() for x in states[0]]
                print(f"  weight <= {w:2d}: SAT    ({dt:6.2f}s)  ==> EXACT OPT({r}) = {tw}  per-round={rws}", flush=True)
                print(f"    witness[0] = " + " ".join(f"{x:016x}" for x in d0), flush=True)
                opt_table[r] = tw
                found = True
                break
            else:
                print(f"  weight <= {w:2d}: UNKNOWN/TIMEOUT ({dt:6.2f}s)  ==> PROVED LB({r}) >= {w}", flush=True)
                opt_table[r] = w
                break
        if not found and r not in opt_table:
            opt_table[r] = lb

    print(f"\nSummary {mode.upper()} bounds (ALL 2^256 keys): {opt_table}")
    return opt_table


if __name__ == "__main__":
    mode = sys.argv[1] if len(sys.argv) > 1 else "both"
    mr = int(sys.argv[2]) if len(sys.argv) > 2 else 6
    tl = int(sys.argv[3]) if len(sys.argv) > 3 else 60
    if mode in ("diff", "both"):
        prove_mode("diff", mr, tl)
    if mode in ("lin", "both"):
        prove_mode("lin", mr, tl)
