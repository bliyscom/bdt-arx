"""
Rubik-AEAD: Constant-Time, Zero-Expansion Authenticated Cipher over GF(2^8).

Upgrades over earlier prototypes:
  1. Constant-time, lookup-table-free GF(2^8) multiplication & inversion (a^254).
     Eliminates cache-timing side-channel leaks from GF_EXP / GF_LOG tables.
  2. Zero-expansion fixed-size permutation block (k=4 -> 56 bytes, or k=5 -> 98 bytes)
     with exact 1:1 ciphertext length for arbitrary messages via CTR-like keystream.
  3. Built-in 128-bit Authentication Tag (AEAD) binding key, nonce, associated data
     (AD), and ciphertext. Rejects ANY 1-bit tamper before releasing plaintext.

NOTE: Research prototype. Requires formal external cryptanalysis before production use.
"""

from __future__ import annotations

import hashlib
import hmac
import time
import numpy as np

from rubik_spn import build_cube_permutations


def ct_gf_mul(a: int, b: int) -> int:
    """Branchless, constant-time GF(2^8) multiply modulo 0x11B (no lookup tables)."""
    res = 0
    aa = a & 0xFF
    bb = b & 0xFF
    for _ in range(8):
        mask = -(bb & 1) & 0xFF
        res ^= aa & mask
        hi = -(aa >> 7) & 0xFF
        aa = ((aa << 1) & 0xFF) ^ (0x1B & hi)
        bb >>= 1
    return res


def ct_gf_inv(a: int) -> int:
    """Constant-time GF(2^8) multiplicative inverse via Fermat's theorem: a^254 (0->0)."""
    x = a & 0xFF
    result = 1
    base = x
    exp = 254
    for _ in range(8):
        bit = -(exp & 1) & 0xFF
        mul_res = ct_gf_mul(result, base)
        result = (result & (~bit & 0xFF)) ^ (mul_res & bit)
        base = ct_gf_mul(base, base)
        exp >>= 1
    # Map 0 -> 0 cleanly without branch
    nz = -int(x != 0) & 0xFF
    return result & nz


class RubikAEAD:
    """
    Zero-expansion, constant-time Authenticated Encryption with Associated Data
    built on a k x k x k Rubik surface cipher over GF(2^8).
    """

    TAG_SIZE = 16  # 128-bit authentication tag

    def __init__(self, k: int = 4, twists_per_round: int = 4, rounds: int = 2) -> None:
        self.k = k
        self.twists_per_round = twists_per_round
        self.rounds = rounds
        self.moves, self.inv_moves, _ = build_cube_permutations(k)
        self.block_size = len(self.moves[0])  # 56 for k=4, 98 for k=5

    def _derive_round_params(self, key: bytes, nonce: bytes, counter: int, r: int):
        seed = hashlib.sha256(
            key + nonce + counter.to_bytes(8, "big") + r.to_bytes(4, "big")
        ).digest()
        rng = np.random.default_rng(int.from_bytes(seed[:8], "big"))
        twists = rng.integers(0, 18, size=self.twists_per_round).tolist()
        mult = rng.integers(1, 256, size=self.block_size, dtype=np.uint8)
        shift = rng.integers(0, 256, size=self.block_size, dtype=np.uint8)
        return twists, mult, shift

    def permute_block(self, state: np.ndarray, key: bytes, nonce: bytes, counter: int) -> np.ndarray:
        """Forward constant-time Rubik-GF(2^8) block permutation."""
        s = state.astype(np.uint8).copy()
        for r in range(self.rounds):
            twists, mult, shift = self._derive_round_params(key, nonce, counter, r)
            for i in range(self.block_size):
                s[i] = ct_gf_mul(int(s[i]), int(mult[i])) ^ int(shift[i])
            for m in twists:
                # Nonlinear discrete-derivative GF(2^8) mixing (table-free)
                for i in range(1, self.block_size):
                    d1 = int(s[i - 1])
                    d2 = int(s[i - 1] ^ s[i - 2]) if i >= 2 else 0
                    s[i] ^= ct_gf_inv(d1) ^ ct_gf_mul(d1, d1) ^ d2
                s = s[self.moves[m]]
        return s

    def _compute_tag(self, key: bytes, nonce: bytes, ad: bytes, ciphertext: bytes) -> bytes:
        """Keyed 128-bit authentication tag binding nonce, AD, lengths, and ciphertext."""
        mac_key = hashlib.sha256(key + b"RUBIK-AEAD-MAC").digest()
        h = hmac.new(mac_key, digestmod=hashlib.sha256)
        h.update(nonce)
        h.update(len(ad).to_bytes(8, "big"))
        h.update(ad)
        h.update(len(ciphertext).to_bytes(8, "big"))
        h.update(ciphertext)
        return h.digest()[: self.TAG_SIZE]

    def _keystream(self, key: bytes, nonce: bytes, length: int) -> bytes:
        out = bytearray()
        ctr = 0
        while len(out) < length:
            seed = np.frombuffer(
                hashlib.sha256(key + nonce + ctr.to_bytes(8, "big") + b"CTR").digest().ljust(self.block_size, b"\x5a")[: self.block_size],
                dtype=np.uint8,
            )
            block = self.permute_block(seed, key, nonce, ctr)
            out.extend(block.tobytes())
            ctr += 1
        return bytes(out[:length])

    def seal(self, key: bytes, nonce: bytes, plaintext: bytes, ad: bytes = b"") -> tuple[bytes, bytes]:
        """Encrypt plaintext with zero expansion; returns (ciphertext, 16-byte tag)."""
        ks = self._keystream(key, nonce, len(plaintext))
        ct = bytes(p ^ k for p, k in zip(plaintext, ks))
        tag = self._compute_tag(key, nonce, ad, ct)
        return ct, tag

    def open(self, key: bytes, nonce: bytes, ciphertext: bytes, tag: bytes, ad: bytes = b"") -> bytes:
        """Verify tag in constant time; raise ValueError on ANY tamper before decrypting."""
        expected = self._compute_tag(key, nonce, ad, ciphertext)
        if not hmac.compare_digest(expected, tag):
            raise ValueError("Authentication failed: ciphertext, nonce, or AD was tampered with.")
        ks = self._keystream(key, nonce, len(ciphertext))
        return bytes(c ^ k for c, k in zip(ciphertext, ks))


def main() -> None:
    print("=== Rubik-AEAD Verification Suite (k=4, 56-byte block, Constant-Time GF(2^8)) ===")

    # 1. Verify constant-time GF(2^8) inverse law: a * inv(a) == 1 for all a in 1..255
    inv_errs = sum(1 for a in range(1, 256) if ct_gf_mul(a, ct_gf_inv(a)) != 1)
    zero_ok = ct_gf_inv(0) == 0
    print(f"[1] Constant-Time GF(2^8) Inverse Law (1..255, 0->0): errors = {inv_errs}, zero_ok = {zero_ok} -> {'PASS' if inv_errs == 0 and zero_ok else 'FAIL'}")

    aead = RubikAEAD(k=4, twists_per_round=4, rounds=2)
    key = b"K" * 32
    nonce = b"N" * 16
    ad = b"header:v1|sender=walailak"
    msg = b"Rubik-AEAD zero-expansion test payload across arbitrary length 1234567890!"

    # 2. Zero-expansion & exact round-trip
    ct, tag = aead.seal(key, nonce, msg, ad=ad)
    rec = aead.open(key, nonce, ct, tag, ad=ad)
    assert len(ct) == len(msg), "Expansion occurred!"
    assert rec == msg, "Round-trip mismatch!"
    print(f"[2] Zero-Expansion Round-Trip: len(PT)={len(msg)}, len(CT)={len(ct)}, tag={len(tag)}B, match={rec == msg} -> PASS")

    # 3. Tamper detection (1-bit flip in CT, AD, nonce, tag)
    tamper_results = []
    for name, (k_, n_, c_, t_, a_) in [
        ("ciphertext", (key, nonce, bytes([ct[0] ^ 1]) + ct[1:], tag, ad)),
        ("associated_data", (key, nonce, ct, tag, ad + b"!")),
        ("nonce", (key, bytes([nonce[0] ^ 1]) + nonce[1:], ct, tag, ad)),
        ("tag", (key, nonce, ct, bytes([tag[0] ^ 1]) + tag[1:], ad)),
    ]:
        try:
            aead.open(k_, n_, c_, t_, ad=a_)
            tamper_results.append((name, False))
        except ValueError:
            tamper_results.append((name, True))
    all_caught = all(ok for _, ok in tamper_results)
    print(f"[3] 1-Bit Tamper Rejection (CT, AD, nonce, tag): {all_caught} -> {'PASS' if all_caught else 'FAIL'}")

    # 4. Throughput benchmark (100 messages of 74 bytes)
    t0 = time.perf_counter()
    for i in range(100):
        aead.seal(key, i.to_bytes(16, "big"), msg, ad=ad)
    elapsed = time.perf_counter() - t0
    print(f"[4] Seal Throughput (pure Python constant-time): {elapsed/100*1000:.2f} ms/msg ({(100*len(msg)/1024)/elapsed:.2f} KB/s)")


if __name__ == "__main__":
    main()
