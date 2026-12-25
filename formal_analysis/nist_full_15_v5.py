"""
Full 15-test NIST SP 800-22 Rev. 1a statistical test suite evaluated on
1,000,000 live keystream bits from compiled BDT-ARX-16 v0.5 (Mix2, CTR mode).

Includes the 8 previously implemented tests plus all 7 remaining tests:
  9. Discrete Fourier Transform (Spectral)
 10. Non-Overlapping Template Matching (m=9, template 000000001)
 11. Overlapping Template Matching (m=9, all-ones)
 12. Binary Matrix Rank (32x32 over GF(2))
 13. Maurer's Universal Statistical (L=7, Q=1280; NIST-valid for n >= 904,960)
 14. Linear Complexity (M=500, Berlekamp-Massey over GF(2))
 15. Random Excursions (x=-4..+4, excl. 0) & Random Excursions Variant

Threshold: p >= 0.01 (NIST SP 800-22 alpha = 0.01).
"""

from __future__ import annotations

import math
import subprocess
from pathlib import Path
import numpy as np
from scipy.special import erfc, gammaincc

import nist_sp800_22_extended as base

ROOT = Path(__file__).resolve().parent.parent
BIN_WIN = ROOT / "rust_port" / "target" / "release" / "bdt_arx_v5.exe"
BIN_UNIX = ROOT / "rust_port" / "target" / "release" / "bdt_arx_v5"


def test_dft(bits: np.ndarray) -> float:
    n = len(bits)
    x = 2.0 * bits.astype(np.float64) - 1.0
    s = np.fft.fft(x)
    m = np.abs(s[: n // 2])
    t = math.sqrt(math.log(1.0 / 0.05) * n)
    n0 = 0.95 * (n / 2.0)
    n1 = float(np.sum(m < t))
    d = (n1 - n0) / math.sqrt(n * 0.95 * 0.05 / 4.0)
    return float(erfc(abs(d) / math.sqrt(2.0)))


def test_non_overlapping_template(bits: np.ndarray, m: int = 9, N: int = 8) -> float:
    n = len(bits)
    M = n // N
    tmpl = np.array([0, 0, 0, 0, 0, 0, 0, 0, 1], dtype=np.uint8)
    mu = (M - m + 1) / (2.0 ** m)
    var = M * (1.0 / (2.0 ** m) - (2.0 * m - 1.0) / (2.0 ** (2 * m)))
    chi2 = 0.0
    for blk in range(N):
        seg = bits[blk * M : (blk + 1) * M]
        w = 0
        i = 0
        limit = M - m + 1
        while i < limit:
            if np.array_equal(seg[i : i + m], tmpl):
                w += 1
                i += m
            else:
                i += 1
        chi2 += ((w - mu) ** 2) / var
    return float(gammaincc(N / 2.0, chi2 / 2.0))


def test_overlapping_template(bits: np.ndarray, m: int = 9, M: int = 1032) -> float:
    n = len(bits)
    N = n // M
    # Standard NIST SP 800-22 Rev. 1a probabilities for K=5, m=9, M=1032
    pi = np.array([0.364091, 0.185659, 0.139381, 0.100571, 0.070432, 0.139865])
    counts = np.zeros(6, dtype=np.float64)
    ones = np.ones(m, dtype=np.uint8)
    for blk in range(N):
        seg = bits[blk * M : (blk + 1) * M]
        w = 0
        for i in range(M - m + 1):
            if np.array_equal(seg[i : i + m], ones):
                w += 1
        counts[min(w, 5)] += 1
    chi2 = float(np.sum(((counts - N * pi) ** 2) / (N * pi)))
    return float(gammaincc(5.0 / 2.0, chi2 / 2.0))


def _gf2_rank32(rows: list[int]) -> int:
    # Fast 32-bit integer Gaussian elimination over GF(2)
    r = 0
    arr = rows[:]
    for col in range(31, -1, -1):
        mask = 1 << col
        piv = -1
        for i in range(r, 32):
            if arr[i] & mask:
                piv = i
                break
        if piv == -1:
            continue
        arr[r], arr[piv] = arr[piv], arr[r]
        pr = arr[r]
        for i in range(32):
            if i != r and (arr[i] & mask):
                arr[i] ^= pr
        r += 1
        if r == 32:
            break
    return r


def test_binary_matrix_rank(bits: np.ndarray) -> float:
    # 32x32 matrices -> 1024 bits each
    n = len(bits)
    N = n // 1024
    # Pack each 32-bit row into a Python int using numpy
    mat_bits = bits[: N * 1024].reshape(N, 32, 32)
    powers = (1 << np.arange(31, -1, -1, dtype=np.uint64)).astype(np.uint64)
    fm = fm1 = 0
    for k in range(N):
        rows = [int(x) for x in (mat_bits[k].astype(np.uint64) * powers).sum(axis=1)]
        rk = _gf2_rank32(rows)
        if rk == 32:
            fm += 1
        elif rk == 31:
            fm1 += 1
    frest = N - fm - fm1
    p32, p31, pr = 0.2888, 0.5776, 0.1336
    chi2 = (
        ((fm - N * p32) ** 2) / (N * p32)
        + ((fm1 - N * p31) ** 2) / (N * p31)
        + ((frest - N * pr) ** 2) / (N * pr)
    )
    return float(math.exp(-chi2 / 2.0))


def test_maurers_universal(bits: np.ndarray, L: int = 7, Q: int = 1280) -> float:
    # NIST SP 800-22 table for L=7
    expected_val = 6.1962507
    variance = 3.125
    n = len(bits)
    n_blocks = n // L
    K = n_blocks - Q
    assert K > 0
    # Convert L-bit blocks to ints
    b = bits[: n_blocks * L].reshape(n_blocks, L)
    powers = (1 << np.arange(L - 1, -1, -1, dtype=np.int32))
    vals = (b * powers).sum(axis=1)
    T = np.zeros(1 << L, dtype=np.int64)
    for i in range(Q):
        T[vals[i]] = i + 1
    s = 0.0
    for i in range(Q, Q + K):
        v = vals[i]
        s += math.log2((i + 1) - T[v])
        T[v] = i + 1
    fn = s / K
    # NIST c(L, K) factor
    c = 0.7 - 0.8 / L + (4.0 + 32.0 / L) * (K ** (-3.0 / L)) / 15.0
    sigma = c * math.sqrt(variance / K)
    return float(erfc(abs((fn - expected_val) / (math.sqrt(2.0) * sigma))))


def _berlekamp_massey_bitint(block_bits: np.ndarray) -> int:
    # Classic Berlekamp-Massey over GF(2) using arbitrary-precision Python ints
    n = len(block_bits)
    c = 1
    b = 1
    L = 0
    m = -1
    for i in range(n):
        # discrepancy d = s[i] ^ parity((c >> 1) & reversed s)
        d = int(block_bits[i])
        t_c = c >> 1
        j = 1
        while t_c:
            if t_c & 1:
                d ^= int(block_bits[i - j])
            t_c >>= 1
            j += 1
        if d:
            tmp = c
            c ^= b << (i - m)
            if 2 * L <= i:
                L = i + 1 - L
                m = i
                b = tmp
    return L


def test_linear_complexity(bits: np.ndarray, M: int = 500) -> float:
    n = len(bits)
    N = n // M
    mu = M / 2.0 + (9.0 + ((-1) ** (M + 1))) / 36.0 - (M / 3.0 + 2.0 / 9.0) / (2.0 ** M)
    pi = np.array([0.010417, 0.03125, 0.125, 0.5, 0.25, 0.0625, 0.020833])
    v = np.zeros(7, dtype=np.float64)
    sign = 1.0 if (M % 2 == 0) else -1.0
    for blk in range(N):
        L = _berlekamp_massey_bitint(bits[blk * M : (blk + 1) * M])
        T = sign * (L - mu) + 2.0 / 9.0
        if T <= -2.5:
            v[0] += 1
        elif T <= -1.5:
            v[1] += 1
        elif T <= -0.5:
            v[2] += 1
        elif T <= 0.5:
            v[3] += 1
        elif T <= 1.5:
            v[4] += 1
        elif T <= 2.5:
            v[5] += 1
        else:
            v[6] += 1
    chi2 = float(np.sum(((v - N * pi) ** 2) / (N * pi)))
    return float(gammaincc(3.0, chi2 / 2.0))


def test_random_excursions_both(bits: np.ndarray) -> tuple[float, int, float]:
    # Returns (min_p_excursions, num_cycles, min_p_variant)
    x = 2 * bits.astype(np.int8) - 1
    s = np.concatenate(([0], np.cumsum(x, dtype=np.int32), [0]))
    zeros = np.where(s == 0)[0]
    J = len(zeros) - 1
    if J < 500:
        return (float("nan"), J, float("nan"))

    # NIST SP 800-22 pi_k(|x|) table for |x|=1..4, k=0..5
    pi_tbl = {
        1: np.array([0.5000, 0.2500, 0.1250, 0.0625, 0.0312, 0.0312]),
        2: np.array([0.7500, 0.0625, 0.0469, 0.0352, 0.0264, 0.0791]),
        3: np.array([0.8333, 0.0278, 0.0231, 0.0193, 0.0161, 0.0804]),
        4: np.array([0.8750, 0.0156, 0.0137, 0.0120, 0.0105, 0.0733]),
    }
    p_exc = []
    for st in (-4, -3, -2, -1, 1, 2, 3, 4):
        vk = np.zeros(6, dtype=np.float64)
        for c in range(J):
            cyc = s[zeros[c] + 1 : zeros[c + 1]]
            cnt = int(np.sum(cyc == st))
            vk[min(cnt, 5)] += 1
        pi = pi_tbl[abs(st)]
        chi2 = float(np.sum(((vk - J * pi) ** 2) / (J * pi)))
        p_exc.append(float(gammaincc(5.0 / 2.0, chi2 / 2.0)))

    # Random Excursions Variant (states -9..-1, +1..+9)
    p_var = []
    for st in list(range(-9, 0)) + list(range(1, 10)):
        xi = int(np.sum(s[1:-1] == st))
        denom = math.sqrt(2.0 * J * (4.0 * abs(st) - 2.0))
        p_var.append(float(erfc(abs(xi - J) / denom)))

    return (min(p_exc), J, min(p_var))


def main() -> None:
    exe = BIN_WIN if BIN_WIN.exists() else BIN_UNIX
    proc = subprocess.run([str(exe), "--dump-bits"], check=True, capture_output=True)
    bits = np.unpackbits(np.frombuffer(proc.stdout, dtype=np.uint8))[:1_000_000]
    print(f"=== FULL 15-TEST NIST SP 800-22 Rev. 1a (BDT-ARX-16 v0.5, {len(bits):,} live bits) ===")

    p1, p2 = base.test_serial(bits, m=2)
    results = [
        (" 1. Monobit Frequency", base.test_monobit(bits)),
        (" 2. Block Frequency (M=128)", base.test_block_frequency(bits, 128)),
        (" 3. Runs", base.test_runs(bits)),
        (" 4. Longest Run (M=10000)", base.test_longest_run_ones(bits)),
        (" 5. Cumulative Sums (Fwd)", base.test_cumsum(bits, True)),
        (" 6. Cumulative Sums (Bwd)", base.test_cumsum(bits, False)),
        (" 7. Approximate Entropy (m=2)", base.test_approx_entropy(bits, 2)),
        (" 8a. Serial (m=2, p1)", p1),
        (" 8b. Serial (m=2, p2)", p2),
        (" 9. DFT Spectral", test_dft(bits)),
        ("10. Non-Overlapping Tmpl (m=9)", test_non_overlapping_template(bits, 9, 8)),
        ("11. Overlapping Tmpl (m=9)", test_overlapping_template(bits, 9, 1032)),
        ("12. Binary Matrix Rank (32x32)", test_binary_matrix_rank(bits)),
        ("13. Maurer's Universal (L=7)", test_maurers_universal(bits, 7, 1280)),
        ("14. Linear Complexity (M=500)", test_linear_complexity(bits, 500)),
    ]
    pe, J, pv = test_random_excursions_both(bits)
    results.append((f"15a. Random Exc. min(8 states), J={J}", pe))
    results.append((f"15b. Random Exc. Var. min(18 states)", pv))

    passed = 0
    for name, pval in results:
        ok = (not math.isnan(pval)) and (pval >= 0.01)
        if ok:
            passed += 1
        st = "N/A (J<500)" if math.isnan(pval) else ("PASS" if ok else "FAIL")
        print(f"  {name:<38}: {pval:.4f}  {st}", flush=True)
    print(f"\nSUMMARY: {passed} / {len(results)} p-values PASS (threshold alpha = 0.01)")


if __name__ == "__main__":
    main()
