"""
Statistical & Cryptanalytic Test Suite for HierarchicalRubikCipher (3->4->5).

Runs:
  1. Exact Bijectivity / Edge-Case Round-Trip (500 random + 0x00, 0xFF, 0xAA/55)
  2. Differential Bit-Bias Test (fixed key, 1,000 pairs -> max |P(flip) - 0.5|)
  3. Chi-Square Byte Uniformity Test (df=255, pass threshold chi2 < 310.46 at p=0.01)
  4. Lag-1 Ciphertext Byte Autocorrelation (ideal: 0.0000)
  5. Fixed-Plaintext Bit Balance (all-0x00 and all-0xFF across 100 random keys)
  6. Throughput & Latency Benchmark (ms/block, KB/s)
"""

from __future__ import annotations

import time
import numpy as np
from scipy.stats import chisquare

from rubik_hierarchy import HierarchicalRubikCipher


def main() -> None:
    cipher = HierarchicalRubikCipher(orders=(3, 4, 5), twists_per_level=4)
    rng = np.random.default_rng(12345)

    print("=== Cryptanalysis & Statistical Suite: Hierarchical Rubik (3->4->5, T=4/lvl) ===")
    print(f"Plaintext block: {cipher.block_size} bytes | Ciphertext: {cipher.out_size} Z_257 symbols\n")

    # 1. Bijectivity / Edge Cases
    edge_pts = [
        np.zeros(cipher.block_size, dtype=np.uint8),
        np.full(cipher.block_size, 255, dtype=np.uint8),
        np.array([0xAA if i % 2 == 0 else 0x55 for i in range(cipher.block_size)], dtype=np.uint8),
    ]
    max_err = 0
    for pt in edge_pts:
        key = rng.bytes(32)
        rec = cipher.decrypt(cipher.encrypt(pt, key), key)
        max_err = max(max_err, int(np.abs(rec.astype(int) - pt.astype(int)).max()))
    for _ in range(500):
        pt = rng.integers(0, 256, size=cipher.block_size, dtype=np.uint8)
        key = rng.bytes(32)
        rec = cipher.decrypt(cipher.encrypt(pt, key), key)
        max_err = max(max_err, int(np.abs(rec.astype(int) - pt.astype(int)).max()))
    print(f"[1] Bijectivity (500 random + 3 edge cases): max_err = {max_err} -> {'PASS' if max_err == 0 else 'FAIL'}")

    # 2. Differential bit-bias test (fixed key, flip bit 0 of byte 0 across 1,000 plaintexts)
    fixed_key = rng.bytes(32)
    n_diff = 1000
    out_bits = cipher.out_size * 8
    flip_counts = np.zeros(out_bits, dtype=np.float64)
    for _ in range(n_diff):
        pt = rng.integers(0, 256, size=cipher.block_size, dtype=np.uint8)
        pt2 = pt.copy()
        pt2[0] ^= 0x01
        c1 = (cipher.encrypt(pt, fixed_key) % 256).astype(np.uint8)
        c2 = (cipher.encrypt(pt2, fixed_key) % 256).astype(np.uint8)
        flip_counts += np.unpackbits(np.bitwise_xor(c1, c2))
    probs = flip_counts / n_diff
    max_dev = float(np.abs(probs - 0.5).max())
    mean_p = float(probs.mean())
    # 3-sigma bound for Binomial(1000, 0.5) is ~0.047; with 784 bits max dev ~0.06
    print(
        f"[2] Differential Bias (1,000 pairs, fixed key): mean_P(flip) = {mean_p:.4f}, "
        f"max |P-0.5| = {max_dev:.4f} -> {'PASS' if max_dev < 0.08 else 'WARN'}"
    )

    # 3. Chi-square symbol uniformity over native Z_257 (avoids 256 mod 256 -> 0 bias)
    ct_sym_list = []
    ct_byte_list = []
    for _ in range(500):
        pt = rng.integers(0, 256, size=cipher.block_size, dtype=np.uint8)
        key = rng.bytes(32)
        raw = cipher.encrypt(pt, key)
        ct_sym_list.append(raw)
        ct_byte_list.append((raw % 256).astype(np.uint8))
    sym_stream = np.concatenate(ct_sym_list)
    counts_257 = np.bincount(sym_stream, minlength=257)
    chi2_257, p_257 = chisquare(counts_257)
    stream = np.concatenate(ct_byte_list)
    counts_256 = np.bincount(stream, minlength=256)
    chi2_256, p_256 = chisquare(counts_256)
    print(
        f"[3a] Chi-Square Uniformity (Z_257 native, {len(sym_stream)} syms, df=256): "
        f"chi2 = {chi2_257:.2f}, p = {p_257:.4f} -> {'PASS' if p_257 > 0.01 else 'FAIL'}"
    )
    print(
        f"[3b] Chi-Square Uniformity (%256 truncated, note 256->0 fold): "
        f"chi2 = {chi2_256:.2f}, p = {p_256:.4f} (expected bias on byte 0)"
    )

    s_f = stream.astype(np.float64)
    s_f = s_f - s_f.mean()
    autocorr = float(np.dot(s_f[:-1], s_f[1:]) / np.dot(s_f, s_f))
    print(
        f"[4] Lag-1 Autocorrelation: r = {autocorr:+.5f} -> "
        f"{'PASS' if abs(autocorr) < 0.02 else 'WARN'}"
    )

    # 5. Fixed-plaintext bit balance (all-0x00 and all-0xFF)
    for label, val in (("all-0x00", 0), ("all-0xFF", 255)):
        pt = np.full(cipher.block_size, val, dtype=np.uint8)
        ones = []
        for _ in range(100):
            ct = (cipher.encrypt(pt, rng.bytes(32)) % 256).astype(np.uint8)
            ones.append(np.unpackbits(ct).mean())
        mean_one = float(np.mean(ones))
        print(
            f"[5] Fixed-PT Bit Balance ({label}, 100 keys): P(bit=1) = {mean_one:.4f} -> "
            f"{'PASS' if abs(mean_one - 0.5) < 0.015 else 'WARN'}"
        )

    # 6. Throughput benchmark
    pt = rng.integers(0, 256, size=cipher.block_size, dtype=np.uint8)
    key = rng.bytes(32)
    n_bench = 500
    t0 = time.perf_counter()
    for _ in range(n_bench):
        cipher.encrypt(pt, key)
    elapsed = time.perf_counter() - t0
    ms_per_blk = (elapsed / n_bench) * 1000.0
    kb_per_s = (n_bench * cipher.block_size / 1024.0) / elapsed
    print(f"[6] Throughput (pure Python/NumPy): {ms_per_blk:.3f} ms/block ({kb_per_s:.2f} KB/s)")


if __name__ == "__main__":
    main()
