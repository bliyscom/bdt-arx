"""
Rubik-SPN: Lightweight Reversible Symmetric Block Cipher Prototype.

Uses the k x k x k Rubik's cube exterior surface graph (e.g., k=3 -> 26 bytes
= 208-bit block; k=4 -> 56 bytes = 448-bit block) as the P-layer (permutation
and edge-coupled diffusion) inside a Substitution-Permutation Network (SPN):

  Round r = 1..R:
    1. AddRoundKey  (XOR with SHA-256-derived round key)
    2. SubBytes     (standard AES 8-bit S-box for nonlinear confusion)
    3. CubeMix      (reversible XOR diffusion along cube edges: forward sequential)
    4. RubikTwist   (key-derived reversible permutation from the 18-move face group)

Decryption applies the exact inverse in reverse order:
    InvRubikTwist -> InvCubeMix -> InvSubBytes -> AddRoundKey.

Compares:
  A. Pure Rubik Twist (permutation only) -> demonstrates weak avalanche.
  B. Full Rubik-SPN (rounds R = 1, 2, 4, 8) -> measures exact decrypt,
     Strict Avalanche Criterion (SAC), key sensitivity, Shannon entropy, and speed.

NOTE: Research prototype for cryptographic exploration; not audited for production.
"""

from __future__ import annotations

import hashlib
import math
import os
import time
import numpy as np

# Standard AES S-box (256 entries)
AES_SBOX = np.array([
    0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76,
    0xca,0x82,0xc9,0x7d,0xfa,0x59,0x47,0xf0,0xad,0xd4,0xa2,0xaf,0x9c,0xa4,0x72,0xc0,
    0xb7,0xfd,0x93,0x26,0x36,0x3f,0xf7,0xcc,0x34,0xa5,0xe5,0xf1,0x71,0xd8,0x31,0x15,
    0x04,0xc7,0x23,0xc3,0x18,0x96,0x05,0x9a,0x07,0x12,0x80,0xe2,0xeb,0x27,0xb2,0x75,
    0x09,0x83,0x2c,0x1a,0x1b,0x6e,0x5a,0xa0,0x52,0x3b,0xd6,0xb3,0x29,0xe3,0x2f,0x84,
    0x53,0xd1,0x00,0xed,0x20,0xfc,0xb1,0x5b,0x6a,0xcb,0xbe,0x39,0x4a,0x4c,0x58,0xcf,
    0xd0,0xef,0xaa,0xfb,0x43,0x4d,0x33,0x85,0x45,0xf9,0x02,0x7f,0x50,0x3c,0x9f,0xa8,
    0x51,0xa3,0x40,0x8f,0x92,0x9d,0x38,0xf5,0xbc,0xb6,0xda,0x21,0x10,0xff,0xf3,0xd2,
    0xcd,0x0c,0x13,0xec,0x5f,0x97,0x44,0x17,0xc4,0xa7,0x7e,0x3d,0x64,0x5d,0x19,0x73,
    0x60,0x81,0x4f,0xdc,0x22,0x2a,0x90,0x88,0x46,0xee,0xb8,0x14,0xde,0x5e,0x0b,0xdb,
    0xe0,0x32,0x3a,0x0a,0x49,0x06,0x24,0x5c,0xc2,0xd3,0xac,0x62,0x91,0x95,0xe4,0x79,
    0xe7,0xc8,0x37,0x6d,0x8d,0xd5,0x4e,0xa9,0x6c,0x56,0xf4,0xea,0x65,0x7a,0xae,0x08,
    0xba,0x78,0x25,0x2e,0x1c,0xa6,0xb4,0xc6,0xe8,0xdd,0x74,0x1f,0x4b,0xbd,0x8b,0x8a,
    0x70,0x3e,0xb5,0x66,0x48,0x03,0xf6,0x0e,0x61,0x35,0x57,0xb9,0x86,0xc1,0x1d,0x9e,
    0xe1,0xf8,0x98,0x11,0x69,0xd9,0x8e,0x94,0x9b,0x1e,0x87,0xe9,0xce,0x55,0x28,0xdf,
    0x8c,0xa1,0x89,0x0d,0xbf,0xe6,0x42,0x68,0x41,0x99,0x2d,0x0f,0xb0,0x54,0xbb,0x16,
], dtype=np.uint8)

AES_INV_SBOX = np.argsort(AES_SBOX).astype(np.uint8)


def build_cube_permutations(k: int) -> tuple[list[np.ndarray], list[np.ndarray], list[list[int]]]:
    """Return 18 face-rotation index permutations, their inverses, and neighbor lists."""
    coords = []
    for x in range(k):
        for y in range(k):
            for z in range(k):
                if x in (0, k - 1) or y in (0, k - 1) or z in (0, k - 1):
                    coords.append((x, y, z))
    n = len(coords)
    c2i = {c: i for i, c in enumerate(coords)}
    m = k - 1

    base = []
    for axis in (0, 1, 2):
        for val in (0, m):
            perm = np.arange(n, dtype=np.int32)
            for i, (a, b, c) in enumerate(coords):
                if (a, b, c)[axis] != val:
                    continue
                if axis == 0:
                    nc = (a, m - c, b)
                elif axis == 1:
                    nc = (c, b, m - a)
                else:
                    nc = (m - b, a, c)
                perm[c2i[nc]] = i
            base.append(perm)

    moves = []
    for p in base:
        moves.append(p)
    for p in base:
        moves.append(np.argsort(p).astype(np.int32))
    for p in base:
        moves.append(p[p])

    inv_moves = [np.argsort(p).astype(np.int32) for p in moves]

    # Neighbor list along Manhattan distance 1 (restricted to j < i for exact causal invertibility)
    prev_neighbors = []
    for i, (x1, y1, z1) in enumerate(coords):
        nb = [
            j for j, (x2, y2, z2) in enumerate(coords)
            if j < i and abs(x1 - x2) + abs(y1 - y2) + abs(z1 - z2) == 1
        ]
        prev_neighbors.append(nb)

    return moves, inv_moves, prev_neighbors


class RubikSPN:
    def __init__(self, k: int = 3, rounds: int = 8) -> None:
        self.k = k
        self.rounds = rounds
        self.moves, self.inv_moves, self.prev_nb = build_cube_permutations(k)
        self.block_size = len(self.prev_nb)

    def _expand_key(self, key: bytes) -> tuple[list[np.ndarray], list[int]]:
        """Derive per-round keys and face-twist move indices using SHA-256."""
        round_keys = []
        twist_seq = []
        for r in range(self.rounds):
            buf = b""
            ctr = 0
            while len(buf) < self.block_size + 4:
                buf += hashlib.sha256(key + r.to_bytes(4, "big") + ctr.to_bytes(4, "big")).digest()
                ctr += 1
            round_keys.append(np.frombuffer(buf[: self.block_size], dtype=np.uint8).copy())
            move_id = int.from_bytes(buf[self.block_size : self.block_size + 4], "big") % len(self.moves)
            twist_seq.append(move_id)
        return round_keys, twist_seq

    def _cube_mix_fwd(self, state: np.ndarray) -> np.ndarray:
        """Exact invertible in-place XOR diffusion along cube edges."""
        s = state.copy()
        for i in range(self.block_size):
            acc = 0
            for j in self.prev_nb[i]:
                acc ^= int(s[j])
            s[i] ^= acc
        return s

    def _cube_mix_inv(self, state: np.ndarray) -> np.ndarray:
        """Exact inverse of _cube_mix_fwd (iterate backward)."""
        s = state.copy()
        for i in range(self.block_size - 1, -1, -1):
            acc = 0
            for j in self.prev_nb[i]:
                acc ^= int(s[j])
            s[i] ^= acc
        return s

    def encrypt_pure_twist(self, plaintext: np.ndarray, key: bytes) -> np.ndarray:
        _, twist_seq = self._expand_key(key)
        s = plaintext.copy()
        for m in twist_seq:
            s = s[self.moves[m]]
        return s

    def decrypt_pure_twist(self, ciphertext: np.ndarray, key: bytes) -> np.ndarray:
        _, twist_seq = self._expand_key(key)
        s = ciphertext.copy()
        for m in reversed(twist_seq):
            s = s[self.inv_moves[m]]
        return s

    def encrypt(self, plaintext: np.ndarray, key: bytes) -> np.ndarray:
        rkeys, twist_seq = self._expand_key(key)
        s = plaintext.copy()
        for r in range(self.rounds):
            s = np.bitwise_xor(s, rkeys[r])
            s = AES_SBOX[s]
            s = self._cube_mix_fwd(s)
            s = s[self.moves[twist_seq[r]]]
        return s

    def decrypt(self, ciphertext: np.ndarray, key: bytes) -> np.ndarray:
        rkeys, twist_seq = self._expand_key(key)
        s = ciphertext.copy()
        for r in range(self.rounds - 1, -1, -1):
            s = s[self.inv_moves[twist_seq[r]]]
            s = self._cube_mix_inv(s)
            s = AES_INV_SBOX[s]
            s = np.bitwise_xor(s, rkeys[r])
        return s


def hamming_bits(a: np.ndarray, b: np.ndarray) -> int:
    return int(np.unpackbits(np.bitwise_xor(a, b)).sum())


def shannon_entropy(data: np.ndarray) -> float:
    counts = np.bincount(data, minlength=256).astype(np.float64)
    probs = counts[counts > 0] / counts.sum()
    return float(-(probs * np.log2(probs)).sum())


def eval_cipher(cipher: RubikSPN, n_trials: int = 200, pure: bool = False) -> dict[str, float]:
    rng = np.random.default_rng(0)
    total_bits = cipher.block_size * 8
    max_err = 0
    pt_flips, key_flips = [], []
    ct_pool = []

    enc = cipher.encrypt_pure_twist if pure else cipher.encrypt
    dec = cipher.decrypt_pure_twist if pure else cipher.decrypt

    for _ in range(n_trials):
        pt = rng.integers(0, 256, size=cipher.block_size, dtype=np.uint8)
        key = rng.bytes(32)
        ct = enc(pt, key)
        rec = dec(ct, key)
        max_err = max(max_err, int(np.abs(rec.astype(int) - pt.astype(int)).max()))
        ct_pool.append(ct)

        # Flip 1 random plaintext bit
        pt2 = pt.copy()
        bi = int(rng.integers(0, cipher.block_size))
        pt2[bi] ^= 1 << int(rng.integers(0, 8))
        pt_flips.append(hamming_bits(ct, enc(pt2, key)) / total_bits * 100.0)

        # Flip 1 random key bit
        kb = bytearray(key)
        ki = int(rng.integers(0, len(kb)))
        kb[ki] ^= 1 << int(rng.integers(0, 8))
        key_flips.append(hamming_bits(ct, enc(pt, bytes(kb))) / total_bits * 100.0)

    # Throughput
    pt = rng.integers(0, 256, size=cipher.block_size, dtype=np.uint8)
    key = rng.bytes(32)
    t0 = time.perf_counter()
    for _ in range(1000):
        enc(pt, key)
    elapsed = time.perf_counter() - t0
    bps = 1000.0 / max(elapsed, 1e-9)

    return {
        "max_err": max_err,
        "sac_pt": float(np.mean(pt_flips)),
        "sac_key": float(np.mean(key_flips)),
        "entropy": shannon_entropy(np.concatenate(ct_pool)),
        "blocks_per_s": bps,
    }


def main() -> None:
    print("Rubik-SPN Cryptographic Evaluation (k=3, 26-byte / 208-bit block, 200 trials)")
    print(
        f"{'Variant':<26} | {'Err':>3} | {'PT SAC %':>8} | {'Key SAC %':>9} | "
        f"{'Entropy':>7} | {'Blocks/s':>9}"
    )
    print("-" * 78)

    configs = [
        ("Pure Rubik Twist (R=8)", RubikSPN(k=3, rounds=8), True),
        ("Rubik-SPN (R=1)", RubikSPN(k=3, rounds=1), False),
        ("Rubik-SPN (R=2)", RubikSPN(k=3, rounds=2), False),
        ("Rubik-SPN (R=4)", RubikSPN(k=3, rounds=4), False),
        ("Rubik-SPN (R=8)", RubikSPN(k=3, rounds=8), False),
    ]
    for label, cipher, pure in configs:
        m = eval_cipher(cipher, n_trials=200, pure=pure)
        print(
            f"{label:<26} | {m['max_err']:>3} | {m['sac_pt']:>7.2f}% | "
            f"{m['sac_key']:>8.2f}% | {m['entropy']:>7.4f} | {m['blocks_per_s']:>9.0f}"
        )
    print("-" * 78)
    print("Ideal targets: Err = 0, PT SAC = 50.00%, Key SAC = 50.00%, Entropy = 8.0000")


if __name__ == "__main__":
    main()
