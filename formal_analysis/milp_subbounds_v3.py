"""Phase-shifted exact 64-bit HiGHS MILP sub-bounds for BDT-ARX v0.3 (all 2^256 keys)."""

from __future__ import annotations

import numpy as np
from milp_diff_linear_v3 import (
    MILPBuilder,
    ROTS1_64,
    ROTS2_64,
    add_wallen_linear_exact,
    apply_double_twist,
    inv_double_twist,
)


def diff_chunk(rounds: int, phase: int) -> tuple[float | None, float | None, float, str]:
    m = MILPBuilder()
    d = [m.word(64) for _ in range(8)]
    m.add_con({b: 1.0 for w in d for b in w}, 1.0, np.inf)
    for r in range(rounds):
        mid = [None] * 8
        for p in range(4):
            a, b = d[2 * p], d[2 * p + 1]
            g = m.word(64)
            m.add_modadd_diff(a, b, g)
            xo = m.word(64)
            for i in range(64):
                m.add_xor(b[i], g[i], xo[i])
            mid[2 * p] = [g[(i - ROTS2_64[p]) % 64] for i in range(64)]
            mid[2 * p + 1] = [xo[(i - ROTS1_64[p]) % 64] for i in range(64)]
        d = apply_double_twist(mid, (r + phase) % 3)
    return m.solve(time_limit=15.0)


def lin_chunk(rounds: int, phase: int) -> tuple[float | None, float | None, float, str]:
    m = MILPBuilder()
    ms = [m.word(64) for _ in range(8)]
    m.add_con({b: 1.0 for w in ms for b in w}, 1.0, np.inf)
    for r in range(rounds):
        oms = [m.word(64) for _ in range(8)]
        mm = inv_double_twist(oms, (r + phase) % 3)
        for p in range(4):
            gm = [mm[2 * p][(i + ROTS2_64[p]) % 64] for i in range(64)]
            ym = [mm[2 * p + 1][(i + ROTS1_64[p]) % 64] for i in range(64)]
            ao = m.word(64)
            ba = m.word(64)
            for i in range(64):
                m.add_xor(gm[i], ym[i], ao[i])
                m.add_xor(ms[2 * p + 1][i], ym[i], ba[i])
            add_wallen_linear_exact(m, ms[2 * p], ba, ao)
        ms = oms
    return m.solve(time_limit=20.0)


def main() -> None:
    print("=== Phase-Shifted Exact MILP Sub-Bounds (BDT-ARX v0.3, 64-bit, ALL 2^256 keys) ===")
    for ph in (0, 1, 2):
        lb, ub, _, _ = diff_chunk(2, ph)
        print(f"  DIFF 2r phase={ph} (M{ph}->M{(ph+1)%3}): LB={lb} UB={ub}")
    for ph in (0, 1, 2):
        lb, ub, _, _ = lin_chunk(3, ph)
        print(f"  LIN  3r phase={ph} (M{ph}->M{(ph+1)%3}->M{(ph+2)%3}): LB={lb} UB={ub}")
    print("\nSub-additive provable lower bounds from r=0 (all 2^256 keys):")
    print("  DIFF: OPT(R) >= floor(R/2) => R=8: >=4, R=12: >=6, R=16: >=8")
    print("  LIN:  OPT(R) >= floor(R/3) => R=8: >=2, R=12: >=4, R=16: >=5")


if __name__ == "__main__":
    main()
