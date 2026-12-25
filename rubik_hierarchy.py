"""
Hierarchical Multi-Level BDT-ARX / Cubic Cipher (Pure Group + Prime-Field Arithmetic).

Explores the user's two core ideas WITHOUT any AES S-box:
  1. Multi-level abstraction: 3x3x3 (26) -> 4x4x4 (56) -> 5x5x5 (98) nested
     bijective lifting with non-commuting face twists at each scale.
  2. Prime-field / discrete-derivative cubie states: each cubie holds a residue
     in Z_p (prime p = 257, or byte-safe affine+modular map mod 256 / 257) mixed
     with invertible discrete finite differences (first & second derivatives
     along the cube's surface cycle: Delta s, Delta^2 s).

Verifies exact lossless reversibility (Max Err = 0) and measures Plaintext SAC,
Key SAC, and Shannon Entropy across ablations.
"""

from __future__ import annotations

import hashlib
import time
import numpy as np

from rubik_spn import build_cube_permutations, shannon_entropy

PRIME = 257  # Fermat prime: invertible for all nonzero elements mod 257


def mod_inv(a: int, p: int = PRIME) -> int:
    return pow(int(a) % p, p - 2, p)


class HierarchicalRubikCipher:
    """
    Exact reversible cipher chaining cube orders (e.g., [3, 4, 5]) over Z_p
    with discrete finite-difference mixing (no AES S-box).
    """

    def __init__(self, orders: tuple[int, ...] = (3, 4, 5), twists_per_level: int = 4) -> None:
        self.orders = orders
        self.twists_per_level = twists_per_level
        self.levels = []
        for k in orders:
            moves, inv_moves, _ = build_cube_permutations(k)
            self.levels.append((k, len(moves[0]), moves, inv_moves))
        self.block_size = self.levels[0][1]  # 26 for k=3
        self.out_size = self.levels[-1][1]   # 98 for k=5

    def _derive_level_params(self, key: bytes, level_idx: int, n_nodes: int):
        """Derive twist sequence, invertible multiplier a (gcd(a,p)=1), shift b, and pad."""
        seed = hashlib.sha256(key + level_idx.to_bytes(4, "big")).digest()
        rng = np.random.default_rng(int.from_bytes(seed[:8], "big"))
        twists = rng.integers(0, 18, size=self.twists_per_level).tolist()
        # Nonzero multipliers in Z_p (guaranteed invertible since p is prime)
        mult = rng.integers(1, PRIME, size=n_nodes, dtype=np.int64)
        inv_mult = np.array([mod_inv(int(a), PRIME) for a in mult], dtype=np.int64)
        shift = rng.integers(0, PRIME, size=n_nodes, dtype=np.int64)
        pad = rng.integers(0, PRIME, size=n_nodes, dtype=np.int64)
        return twists, mult, inv_mult, shift, pad

    @staticmethod
    def _deriv_mix_fwd(s: np.ndarray) -> np.ndarray:
        """
        Invertible discrete-derivative (1st & 2nd difference) mix over Z_p.
        Causal update preserves exact backward invertibility with zero data loss.
        """
        out = s.copy()
        n = len(out)
        for i in range(1, n):
            d1 = out[i - 1]
            d2 = (out[i - 1] - out[i - 2]) % PRIME if i >= 2 else 0
            # Nonlinear prime-field term: quadratic residue (d1 * d1) + d2
            out[i] = (out[i] + d1 + d2 + (d1 * d1)) % PRIME
        return out

    @staticmethod
    def _deriv_mix_inv(s: np.ndarray) -> np.ndarray:
        out = s.copy()
        n = len(out)
        for i in range(n - 1, 0, -1):
            d1 = out[i - 1]
            d2 = (out[i - 1] - out[i - 2]) % PRIME if i >= 2 else 0
            out[i] = (out[i] - d1 - d2 - (d1 * d1)) % PRIME
        return out

    def encrypt(self, plaintext: np.ndarray, key: bytes) -> np.ndarray:
        """Encrypt 1D uint8 array of length block_size into Z_p array of length out_size."""
        s = plaintext.astype(np.int64) % PRIME
        for lvl_idx, (k, n_nodes, moves, _) in enumerate(self.levels):
            twists, mult, _, shift, pad = self._derive_level_params(key, lvl_idx, n_nodes)
            # Bijective lift: embed smaller state into larger cube with key-derived pad
            if len(s) < n_nodes:
                lifted = pad.copy()
                lifted[: len(s)] = s
                s = lifted
            # Prime-field affine transform (invertible mod p)
            s = (s * mult + shift) % PRIME
            # Twist + discrete-derivative nonlinear mixing
            for m in twists:
                s = self._deriv_mix_fwd(s)
                s = s[moves[m]]
        return s

    def decrypt(self, ciphertext: np.ndarray, key: bytes) -> np.ndarray:
        """Exact lossless inverse of encrypt()."""
        s = ciphertext.astype(np.int64).copy()
        for lvl_idx in range(len(self.levels) - 1, -1, -1):
            k, n_nodes, _, inv_moves = self.levels[lvl_idx]
            twists, _, inv_mult, shift, _ = self._derive_level_params(key, lvl_idx, n_nodes)
            for m in reversed(twists):
                s = s[inv_moves[m]]
                s = self._deriv_mix_inv(s)
            s = ((s - shift) * inv_mult) % PRIME
            # Project back down to previous level's exact size
            prev_len = self.levels[lvl_idx - 1][1] if lvl_idx > 0 else self.block_size
            s = s[:prev_len]
        return s.astype(np.uint8)


def hamming_symbols_bits(a: np.ndarray, b: np.ndarray) -> float:
    """Bit-level Hamming difference % over 8-bit view (lower 8 bits of Z_257 residues)."""
    ab = (a % 256).astype(np.uint8)
    bb = (b % 256).astype(np.uint8)
    return float(np.unpackbits(np.bitwise_xor(ab, bb)).mean() * 100.0)


def eval_hierarchical(cipher: HierarchicalRubikCipher, n_trials: int = 120) -> dict[str, float]:
    rng = np.random.default_rng(42)
    max_err = 0
    pt_flips, key_flips = [], []
    ct_pool = []

    for _ in range(n_trials):
        pt = rng.integers(0, 256, size=cipher.block_size, dtype=np.uint8)
        key = rng.bytes(32)
        ct = cipher.encrypt(pt, key)
        rec = cipher.decrypt(ct, key)
        max_err = max(max_err, int(np.abs(rec.astype(int) - pt.astype(int)).max()))
        ct_pool.append((ct % 256).astype(np.uint8))

        # Flip 1 plaintext bit
        pt2 = pt.copy()
        bi = int(rng.integers(0, cipher.block_size))
        pt2[bi] ^= 1 << int(rng.integers(0, 8))
        pt_flips.append(hamming_symbols_bits(ct, cipher.encrypt(pt2, key)))

        # Flip 1 key bit
        kb = bytearray(key)
        ki = int(rng.integers(0, len(kb)))
        kb[ki] ^= 1 << int(rng.integers(0, 8))
        key_flips.append(hamming_symbols_bits(ct, cipher.encrypt(pt, bytes(kb))))

    pt = rng.integers(0, 256, size=cipher.block_size, dtype=np.uint8)
    key = rng.bytes(32)
    t0 = time.perf_counter()
    for _ in range(200):
        cipher.encrypt(pt, key)
    bps = 200.0 / max(time.perf_counter() - t0, 1e-9)

    return {
        "max_err": max_err,
        "pt_sac": float(np.mean(pt_flips)),
        "key_sac": float(np.mean(key_flips)),
        "entropy": shannon_entropy(np.concatenate(ct_pool)),
        "bps": bps,
    }


def main() -> None:
    print("Hierarchical Multi-Level Rubik Cipher (NO AES S-box, Prime Field Z_257 + Derivatives)")
    print(
        f"{'Hierarchy':<24} | {'Out':>4} | {'Err':>3} | {'PT SAC %':>8} | "
        f"{'Key SAC %':>9} | {'Entropy':>7} | {'Enc/s':>7}"
    )
    print("-" * 80)

    configs = [
        ("3x3 (T=4)", (3,), 4),
        ("3x3 -> 4x4 (T=4/lvl)", (3, 4), 4),
        ("3x3 -> 4x4 -> 5x5", (3, 4, 5), 4),
        ("3 -> 4 -> 5 (T=6/lvl)", (3, 4, 5), 6),
    ]
    for label, orders, t_lvl in configs:
        c = HierarchicalRubikCipher(orders=orders, twists_per_level=t_lvl)
        m = eval_hierarchical(c, n_trials=120)
        print(
            f"{label:<24} | {c.out_size:>4} | {m['max_err']:>3} | {m['pt_sac']:>7.2f}% | "
            f"{m['key_sac']:>8.2f}% | {m['entropy']:>7.4f} | {m['bps']:>7.0f}"
        )
    print("-" * 80)
    print("Ideal targets: Err = 0, PT SAC = 50.00%, Key SAC = 50.00%, Entropy = 8.0000")


if __name__ == "__main__":
    main()
