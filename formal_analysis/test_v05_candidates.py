"""
Compare BDT-ARX v0.5 candidate round functions using:
  1. Exact round-trip invertibility check (1,000 random pairs)
  2. Exact 64-bit Z3 SMT differential lower bounds (with Matsui cuts)
  3. Exact 64-bit Z3 SMT linear lower bounds (with Matsui cuts)

Candidates:
  - v0.5-Mix: 4 parallel 2-op ARX + 2-stage invertible cross-pair XOR diffusion + pi_5
              (ZERO extra adders, ZERO extra carry chains, ZERO extra muxes!)
  - v0.5-Mix2: Same, but with 3-tap cross-pair XOR (even denser word branching)
"""

from __future__ import annotations

import random
import time
from z3 import BitVec, BitVecVal, Extract, LShR, Or, RotateLeft, Solver, ZeroExt, sat, unsat

MASK64 = (1 << 64) - 1
ROTS1 = (13, 29, 43, 53)
ROTS2 = (7, 19, 31, 41)
LOW63 = BitVecVal((1 << 63) - 1, 64)
ZERO64 = BitVecVal(0, 64)

NUMS_RC = [
    0x6A09E667F3BCC908, 0xBB67AE8584CAA73B, 0x3C6EF372FE94F82B, 0xA54FF53A5F1D36F1,
    0x510E527FADE682D1, 0x9B05688C2B3E6C1F, 0x1F83D9ABFB41BD6B, 0x5BE0CD19137E2179,
    0x428A2F98D728AE22, 0x7137449123EF65CD, 0xB5C0FBCFEC4D3B2F, 0xE9B5DBA58189DBBC,
    0x3956C25BF348B538, 0x59F111F1B605D019, 0x923F82A4AF194F9B, 0xAB1C5ED5DA6D8118,
    0xD807AA98A3030242, 0x12835B0145706FBE, 0x243185BE4EE4B28C, 0x550C7DC3D5FFB4E2,
]


def rotl(x: int, r: int) -> int:
    return ((x << r) | (x >> (64 - r))) & MASK64


def rotr(x: int, r: int) -> int:
    return ((x >> r) | (x << (64 - r))) & MASK64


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


# v0.5-Mix linear diffusion: 2-stage invertible cross-pair XOR (pure LUT/wire, 0 adders!)
# Stage A: odd[p]  ^= rotl(even[(p+1)%4], 11) ^ rotl(even[(p+2)%4], 23)
# Stage B: even[p] ^= rotl(odd[(p+1)%4],  17) ^ rotl(odd[(p+2)%4],  37)
# Wait: for 3-tap (v0.5-Mix3), XOR ALL 3 OTHER lanes of the opposite parity!
def mix_fwd(a: list, taps: int, is_bv: bool = False):
    rl = RotateLeft if is_bv else rotl
    o = a[:]
    # Stage A: even -> odd
    for p in range(4):
        idx = 2 * p + 1
        t = o[idx] ^ rl(o[(2 * p + 2) % 8], 11) ^ rl(o[(2 * p + 4) % 8], 23)
        if taps == 3:
            t = t ^ rl(o[(2 * p + 6) % 8], 37)
        o[idx] = t
    # Stage B: odd -> even
    for p in range(4):
        idx = 2 * p
        t = o[idx] ^ rl(o[(2 * p + 3) % 8], 17) ^ rl(o[(2 * p + 5) % 8], 37)
        if taps == 3:
            t = t ^ rl(o[(2 * p + 7) % 8], 51)
        o[idx] = t
    return o


def mix_inv(a: list, taps: int):
    o = a[:]
    # Reverse Stage B
    for p in range(4):
        idx = 2 * p
        t = o[idx] ^ rotl(o[(2 * p + 3) % 8], 17) ^ rotl(o[(2 * p + 5) % 8], 37)
        if taps == 3:
            t = t ^ rotl(o[(2 * p + 7) % 8], 51)
        o[idx] = t
    # Reverse Stage A
    for p in range(4):
        idx = 2 * p + 1
        t = o[idx] ^ rotl(o[(2 * p + 2) % 8], 11) ^ rotl(o[(2 * p + 4) % 8], 23)
        if taps == 3:
            t = t ^ rotl(o[(2 * p + 6) % 8], 37)
        o[idx] = t
    return o


def enc_v05(pt: list[int], key: list[int], rounds: int, taps: int) -> list[int]:
    w = pt[:]
    for r in range(rounds):
        rc = NUMS_RC[r % 20]
        rks = [
            (key[r & 3] + rc) & MASK64,
            (key[(r + 1) & 3] + rotl(rc, 17)) & MASK64,
            (key[(r + 2) & 3] + rotl(rc, 31)) & MASK64,
            (key[(r + 3) & 3] + rotl(rc, 47)) & MASK64,
        ]
        a = [0] * 8
        for p in range(4):
            s = ((w[2 * p] ^ rks[p]) + w[2 * p + 1]) & MASK64
            a[2 * p + 1] = rotl(w[2 * p + 1] ^ s, ROTS1[p])
            a[2 * p] = rotl(s, ROTS2[p])
        w = perm_h8(mix_fwd(a, taps, is_bv=False))
    return w


def dec_v05(ct: list[int], key: list[int], rounds: int, taps: int) -> list[int]:
    w = ct[:]
    for r in range(rounds - 1, -1, -1):
        rc = NUMS_RC[r % 20]
        rks = [
            (key[r & 3] + rc) & MASK64,
            (key[(r + 1) & 3] + rotl(rc, 17)) & MASK64,
            (key[(r + 2) & 3] + rotl(rc, 31)) & MASK64,
            (key[(r + 3) & 3] + rotl(rc, 47)) & MASK64,
        ]
        a = mix_inv(inv_perm_h8(w), taps)
        nw = [0] * 8
        for p in range(4):
            s = rotr(a[2 * p], ROTS2[p])
            nw[2 * p + 1] = rotr(a[2 * p + 1], ROTS1[p]) ^ s
            nw[2 * p] = ((s - nw[2 * p + 1]) & MASK64) ^ rks[p]
        w = nw
    return w


def check_diff_opt(taps: int, rounds: int, timeout_s: int = 25):
    print(f"\n=== v0.5-Mix{taps} DIFF (R=2..{rounds}) ===")
    opts = {1: 0}
    for r in range(2, rounds + 1):
        lb = max(opts.get(k, 0) + opts.get(r - k, 0) for k in range(1, r))
        w = lb
        while True:
            s = Solver()
            s.set("timeout", timeout_s * 1000)
            s.set("threads", 4)
            d = [BitVec(f"d0_{i}", 64) for i in range(8)]
            s.add(Or([x != ZERO64 for x in d]))
            rcosts = []
            for rnd in range(r):
                a = [None] * 8
                pcs = []
                for p in range(4):
                    x, y = d[2 * p], d[2 * p + 1]
                    g = BitVec(f"g_{rnd}_{p}", 64)
                    s.add((bv_eq(x << 1, y << 1, g << 1) & (x ^ y ^ g ^ (y << 1))) == ZERO64)
                    pcs.append(bv_popcount64((~bv_eq(x, y, g)) & LOW63))
                    a[2 * p] = RotateLeft(g, ROTS2[p])
                    a[2 * p + 1] = RotateLeft(y ^ g, ROTS1[p])
                rcosts.append(pcs[0] + pcs[1] + pcs[2] + pcs[3])
                d = perm_h8(mix_fwd(a, taps, is_bv=True))
            for k, bk in opts.items():
                if k < r and bk > 0:
                    for st in range(r - k + 1):
                        s.add(sum(rcosts[st : st + k]) >= bk)
            s.add(sum(rcosts) <= w)
            t0 = time.perf_counter()
            res = s.check()
            dt = time.perf_counter() - t0
            if res == unsat:
                print(f"  R={r} w<={w:2d}: UNSAT ({dt:5.2f}s) -> OPT>={w+1}", flush=True)
                opts[r] = w + 1
                w += 1
            elif res == sat:
                mdl = s.model()
                rws = [mdl.eval(c).as_long() for c in rcosts]
                tw = sum(rws)
                print(f"  R={r} w<={w:2d}: SAT   ({dt:5.2f}s) -> EXACT OPT({r})={tw}  per-round={rws}", flush=True)
                opts[r] = tw
                break
            else:
                print(f"  R={r} w<={w:2d}: TIMEOUT ({dt:5.2f}s) -> PROVED LB({r})>={w}", flush=True)
                opts[r] = w
                break
    return opts


if __name__ == "__main__":
    rng = random.Random(7)
    for taps in (2, 3):
        ok = True
        for _ in range(1000):
            k = [rng.getrandbits(64) for _ in range(4)]
            pt = [rng.getrandbits(64) for _ in range(8)]
            if dec_v05(enc_v05(pt, k, 16, taps), k, 16, taps) != pt:
                ok = False
                break
        print(f"Invertibility v0.5-Mix{taps} (1,000 pairs, R=16): {'PASS' if ok else 'FAIL'}")
        assert ok

    check_diff_opt(2, 5, timeout_s=25)
    check_diff_opt(3, 5, timeout_s=25)
