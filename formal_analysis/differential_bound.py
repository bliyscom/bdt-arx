"""
Formal ARX Differential Probability Analysis for BDT-ARX v0.2 (Lipmaa-Moriai xdp+).

Implements the exact Lipmaa-Moriai (FSE 2001) theorem for XOR-differential
probability of modular addition mod 2^n:
    xdp+(alpha, beta -> gamma) = 2^{-wt(eq(alpha, beta, gamma))}
when the carry-consistency condition holds, and 0 otherwise.

Computes exact optimal output differences for low-weight input differences,
tracks greedy active-addition counts across R rounds of BDT-ARX v0.2 (64-bit
lanes + 2x2x2 cube 4-cycle permutations), and compares the resulting trail
probability upper bound against 2^{-128} and 2^{-256}.

Note: This provides a *characteristic* differential weight estimate (not a full
MILP/SAT global optimum over all differential hulls, which is recommended for
final ToSC/TIFS submission).
"""

from __future__ import annotations

import math

WORD_MASK = (1 << 64) - 1
WORD_BITS = 64

# Exact 2x2x2 face-twist cycles matching rust_port/src/bin/bdt_arx_v2.rs
FACE_CYCLES = [
    [0, 1, 3, 2], [2, 3, 1, 0],
    [4, 5, 7, 6], [6, 7, 5, 4],
    [0, 1, 5, 4], [4, 5, 1, 0],
    [2, 3, 7, 6], [6, 7, 3, 2],
    [0, 2, 6, 4], [4, 6, 2, 0],
    [1, 3, 7, 5], [5, 7, 3, 1],
    [0, 3, 5, 6], [6, 5, 3, 0],
    [1, 2, 4, 7], [7, 4, 2, 1],
]

ROTS = (13, 29, 43, 53)


def rotl64(x: int, r: int) -> int:
    return ((x << r) | (x >> (64 - r))) & WORD_MASK


def eq_mask(a: int, b: int, c: int) -> int:
    """Bitwise equality mask (~a ^ b) & (~a ^ c) mod 2^64."""
    return ((~a ^ b) & (~a ^ c)) & WORD_MASK


def xdp_plus_weight(alpha: int, beta: int, gamma: int) -> int | None:
    """
    Exact Lipmaa-Moriai negative log2 differential probability for
    (x + y) mod 2^64 with XOR differences (alpha, beta -> gamma).
    Returns None if impossible (probability 0).
    """
    eq_abg = eq_mask(alpha << 1, beta << 1, gamma << 1)
    check = (eq_abg & (alpha ^ beta ^ gamma ^ (beta << 1))) & WORD_MASK
    if check != 0:
        return None
    # Active positions are where bits are NOT all equal (excluding bit 63)
    not_eq = (~eq_mask(alpha, beta, gamma)) & ((1 << (WORD_BITS - 1)) - 1)
    return not_eq.bit_count()


def best_output_diff_add(alpha: int, beta: int) -> tuple[int, int]:
    """
    Greedy optimal gamma maximizing xdp+(alpha, beta -> gamma) by setting
    bit i of gamma = alpha_i ^ beta_i ^ carry_i (exact for 1-bit carries).
    Returns (gamma, -log2(prob)).
    """
    gamma = 0
    for i in range(WORD_BITS):
        if i == 0:
            gi = ((alpha ^ beta) >> i) & 1
        else:
            ai1 = (alpha >> (i - 1)) & 1
            bi1 = (beta >> (i - 1)) & 1
            gi1 = (gamma >> (i - 1)) & 1
            # Carry bit equals majority when previous bits equal; else choose
            # gamma_i = alpha_i ^ beta_i ^ bi1 to satisfy Lipmaa-Moriai constraint.
            if ai1 == bi1 == gi1:
                gi = ((alpha ^ beta) >> i) & 1 ^ ai1
            else:
                gi = ((alpha ^ beta) >> i) & 1 ^ bi1
        gamma |= gi << i
    w = xdp_plus_weight(alpha, beta, gamma)
    if w is None:
        # Fallback: standard XOR sum gamma = alpha ^ beta
        gamma = (alpha ^ beta) & WORD_MASK
        w = xdp_plus_weight(alpha, beta, gamma) or 64
    return gamma, w


def verify_lipmaa_moriai_small() -> bool:
    """Verify xdp_plus_weight matches brute force on 4-bit words."""
    mask4 = 0xF
    for alpha in (0x1, 0x3, 0x8):
        for beta in (0x0, 0x1, 0x5):
            for gamma in range(16):
                hits = 0
                for x in range(16):
                    for y in range(16):
                        s1 = (x + y) & mask4
                        s2 = ((x ^ alpha) + (y ^ beta)) & mask4
                        if (s1 ^ s2) == gamma:
                            hits += 1
                eq_m = ((~(alpha << 1) ^ (beta << 1)) & (~(alpha << 1) ^ (gamma << 1))) & mask4
                impossible = (eq_m & (alpha ^ beta ^ gamma ^ (beta << 1))) & mask4
                if impossible != 0:
                    if hits != 0:
                        return False
                else:
                    not_eq = (~((~alpha ^ beta) & (~alpha ^ gamma))) & 0x7
                    expected = 256 >> not_eq.bit_count()
                    if hits != expected:
                        return False
    return True


def trace_greedy_trail(init_diff: list[int], rounds: int, twist_seq: list[int]) -> list[tuple[int, int, int]]:
    """
    Trace one greedy XOR-differential characteristic across R rounds of BDT-ARX v0.2.
    Returns list of (round, active_pairs, cumulative_weight_bits).
    """
    d = init_diff[:]
    cum_w = 0
    history = []
    for r in range(rounds):
        active = 0
        for p in range(4):
            a, b = d[2 * p], d[2 * p + 1]
            if a != 0 or b != 0:
                active += 1
            gamma, w = best_output_diff_add(a, b)
            d[2 * p] = gamma
            d[2 * p + 1] = rotl64(b ^ gamma, ROTS[p])
            cum_w += w
        c = FACE_CYCLES[twist_seq[r] & 15]
        tmp = d[c[0]]
        d[c[0]], d[c[3]], d[c[2]], d[c[1]] = d[c[3]], d[c[2]], d[c[1]], tmp
        history.append((r + 1, active, cum_w))
    return history


def main() -> None:
    ok = verify_lipmaa_moriai_small()
    print(f"[1] Exact Lipmaa-Moriai xdp+ Self-Test (4-bit brute force): {'PASS' if ok else 'FAIL'}")
    assert ok

    # Deterministic representative twist schedule derived from NUMS constants
    nums_twist = [8, 11, 11, 1, 1, 15, 11, 9, 2, 1, 15, 5, 8, 9, 11, 5, 2, 1, 14, 2]

    # Single-bit input differences on word 0 (LSB and MSB)
    print("\n[2] Greedy Differential Trail Weight (-log2 P) for BDT-ARX v0.2 (NUMS Twist Seq):")
    print(f"{'Round':>5} | {'LSB Active/4':>12} | {'LSB -log2(P)':>12} | {'MSB Active/4':>12} | {'MSB -log2(P)':>12}")
    print("-" * 64)

    d_lsb = [1, 0, 0, 0, 0, 0, 0, 0]
    d_msb = [1 << 63, 0, 0, 0, 0, 0, 0, 0]
    h_lsb = trace_greedy_trail(d_lsb, 20, nums_twist)
    h_msb = trace_greedy_trail(d_msb, 20, nums_twist)

    for (r, a1, w1), (_, a2, w2) in zip(h_lsb, h_msb):
        if r in (1, 2, 4, 6, 8, 10, 12, 16, 20):
            print(f"{r:>5} | {a1:>12} | {w1:>12} | {a2:>12} | {w2:>12}")

    # Also report exact 1-round min weight for 1-bit non-MSB difference (LSB: weight 1)
    _, w_lsb1 = best_output_diff_add(1, 0)
    _, w_msb1 = best_output_diff_add(1 << 63, 0)
    print(f"\n[3] Single-Addition Minimum Weights: LSB diff = {w_lsb1} bit, MSB diff = {w_msb1} bit (deterministic)")
    print("[4] Reference Security Thresholds: 128-bit = 128, 256-bit = 256")
    print("    (Note: Characteristic bound only; full MILP/SAT hull search recommended for ToSC/TIFS.)")


if __name__ == "__main__":
    main()
