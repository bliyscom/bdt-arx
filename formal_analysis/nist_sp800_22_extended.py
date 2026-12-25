"""
Extended NIST SP 800-22 Statistical Test Suite (8 Core Tests, 1,000,000 Bits)
on Live BDT-ARX-16 v0.2 Output.

Executes the compiled Rust binary `bdt_arx_v2 --dump-bits` to stream 1,000,000
live ciphertext bits (125,000 bytes) and evaluates:
  1. Monobit Frequency Test
  2. Frequency Test Within a Block (M = 128)
  3. Runs Test
  4. Longest Run of Ones in a Block (M = 10,000)
  5. Cumulative Sums (Forward)
  6. Cumulative Sums (Backward)
  7. Approximate Entropy Test (m = 2)
  8. Serial Test (m = 2, p_val1 & p_val2)

Pass threshold per NIST SP 800-22 Rev. 1a: p-value >= 0.01.
"""

from __future__ import annotations

import math
import subprocess
from pathlib import Path

import numpy as np
from scipy.special import erfc, gammaincc

ROOT = Path(__file__).resolve().parent.parent
BIN_WIN = ROOT / "rust_port" / "target" / "release" / "bdt_arx_v2.exe"
BIN_UNIX = ROOT / "rust_port" / "target" / "release" / "bdt_arx_v2"


def get_bits(n_bits: int = 1_000_000) -> np.ndarray:
    exe = BIN_WIN if BIN_WIN.exists() else BIN_UNIX
    if not exe.exists():
        raise FileNotFoundError(f"Build first: cargo build --release --bin bdt_arx_v2 (missing {exe})")
    proc = subprocess.run([str(exe), "--dump-bits"], check=True, capture_output=True)
    raw = np.frombuffer(proc.stdout, dtype=np.uint8)
    bits = np.unpackbits(raw)[:n_bits]
    assert len(bits) == n_bits, f"Expected {n_bits} bits, got {len(bits)}"
    return bits


def test_monobit(bits: np.ndarray) -> float:
    n = len(bits)
    s_obs = abs(int(bits.sum()) * 2 - n) / math.sqrt(n)
    return float(erfc(s_obs / math.sqrt(2.0)))


def test_block_frequency(bits: np.ndarray, M: int = 128) -> float:
    N = len(bits) // M
    blocks = bits[: N * M].reshape(N, M)
    pi = blocks.mean(axis=1)
    chi2 = 4.0 * M * float(np.sum((pi - 0.5) ** 2))
    return float(gammaincc(N / 2.0, chi2 / 2.0))


def test_runs(bits: np.ndarray) -> float:
    n = len(bits)
    pi = float(bits.mean())
    if abs(pi - 0.5) >= 2.0 / math.sqrt(n):
        return 0.0
    v_obs = int(np.sum(bits[1:] != bits[:-1])) + 1
    num = abs(v_obs - 2.0 * n * pi * (1.0 - pi))
    den = 2.0 * math.sqrt(2.0 * n) * pi * (1.0 - pi)
    return float(erfc(num / den))


def test_longest_run_ones(bits: np.ndarray) -> float:
    # NIST SP 800-22 parameters for n >= 750,000 (M = 10,000, K = 6)
    M = 10_000
    N = len(bits) // M
    v = np.zeros(7, dtype=np.int64)
    for i in range(N):
        blk = bits[i * M : (i + 1) * M]
        max_run = cur = 0
        for b in blk:
            if b:
                cur += 1
                if cur > max_run:
                    max_run = cur
            else:
                cur = 0
        if max_run <= 10:
            v[0] += 1
        elif max_run >= 16:
            v[6] += 1
        else:
            v[max_run - 10] += 1
    pi = np.array([0.0882, 0.2092, 0.2483, 0.1933, 0.1208, 0.0675, 0.0727])
    chi2 = float(np.sum(((v - N * pi) ** 2) / (N * pi)))
    return float(gammaincc(3.0, chi2 / 2.0))


def test_cumsum(bits: np.ndarray, forward: bool = True) -> float:
    n = len(bits)
    x = bits.astype(np.int8) * 2 - 1
    if not forward:
        x = x[::-1]
    z = int(np.max(np.abs(np.cumsum(x))))
    sqrt_n = math.sqrt(n)

    def norm_cdf(t: float) -> float:
        return 0.5 * (1.0 + math.erf(t / math.sqrt(2.0)))

    s1 = 0.0
    k_start = int(math.floor((-n / z + 1.0) / 4.0))
    k_end = int(math.floor((n / z - 1.0) / 4.0))
    for k in range(k_start, k_end + 1):
        s1 += norm_cdf((4 * k + 1) * z / sqrt_n) - norm_cdf((4 * k - 1) * z / sqrt_n)

    s2 = 0.0
    k_start2 = int(math.floor((-n / z - 3.0) / 4.0))
    k_end2 = int(math.floor((n / z - 1.0) / 4.0))
    for k in range(k_start2, k_end2 + 1):
        s2 += norm_cdf((4 * k + 3) * z / sqrt_n) - norm_cdf((4 * k + 1) * z / sqrt_n)

    return float(max(0.0, min(1.0, 1.0 - s1 + s2)))


def _psi2_counts(bits: np.ndarray, m: int) -> np.ndarray:
    n = len(bits)
    ext = np.concatenate([bits, bits[: m - 1]])
    vals = np.zeros(n, dtype=np.int32)
    for j in range(m):
        vals = (vals << 1) | ext[j : j + n]
    return np.bincount(vals, minlength=1 << m).astype(np.float64)


def test_approx_entropy(bits: np.ndarray, m: int = 2) -> float:
    n = len(bits)
    c_m = _psi2_counts(bits, m) / n
    c_m1 = _psi2_counts(bits, m + 1) / n
    phi_m = float(np.sum(c_m[c_m > 0] * np.log(c_m[c_m > 0])))
    phi_m1 = float(np.sum(c_m1[c_m1 > 0] * np.log(c_m1[c_m1 > 0])))
    apen = phi_m - phi_m1
    chi2 = 2.0 * n * (math.log(2.0) - apen)
    return float(gammaincc(1 << (m - 1), chi2 / 2.0))


def test_serial(bits: np.ndarray, m: int = 2) -> tuple[float, float]:
    n = len(bits)

    def psi2(k: int) -> float:
        if k == 0:
            return 0.0
        cnt = _psi2_counts(bits, k)
        return float((1 << k) / n * np.sum(cnt * cnt) - n)

    del1 = psi2(m) - psi2(m - 1)
    del2 = psi2(m) - 2.0 * psi2(m - 1) + psi2(m - 2)
    p1 = float(gammaincc(1 << (m - 2), del1 / 2.0))
    p2 = float(gammaincc(max(1, 1 << (m - 3)) if m >= 3 else 0.5, del2 / 2.0))
    return p1, p2


def main() -> int:
    bits = get_bits(1_000_000)
    print(f"=== Extended NIST SP 800-22 Suite: BDT-ARX-16 v0.2 ({len(bits):,} live bits) ===")
    print(f"{'Test Name':<34} | {'p-value':>9} | {'Status':>6}")
    print("-" * 57)

    p_s1, p_s2 = test_serial(bits, m=2)
    rows = [
        ("1. Monobit Frequency", test_monobit(bits)),
        ("2. Block Frequency (M=128)", test_block_frequency(bits, 128)),
        ("3. Runs", test_runs(bits)),
        ("4. Longest Run of Ones (M=10000)", test_longest_run_ones(bits)),
        ("5. Cumulative Sums (Forward)", test_cumsum(bits, True)),
        ("6. Cumulative Sums (Backward)", test_cumsum(bits, False)),
        ("7. Approximate Entropy (m=2)", test_approx_entropy(bits, 2)),
        ("8a. Serial (m=2, p1)", p_s1),
        ("8b. Serial (m=2, p2)", p_s2),
    ]
    all_ok = True
    for name, pval in rows:
        ok = pval >= 0.01
        if not ok:
            all_ok = False
        print(f"{name:<34} | {pval:>9.4f} | {'PASS' if ok else 'FAIL':>6}")
    print("-" * 57)
    print(f"Overall (threshold p >= 0.01): {'ALL 8 tests / 9 p-values PASS' if all_ok else 'SOME FAILED'}")
    return 0 if all_ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
