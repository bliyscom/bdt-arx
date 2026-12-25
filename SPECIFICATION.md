# Rubik-AEAD Specification and Reduced-Round Cryptanalysis Challenge

**Version:** 0.1 (Research Draft)  
**Author:** Babey Dimla Tonny (Center of Excellence in Eco-informatics, School of Science, Walailak University)  
**Repository:** `https://github.com/bliyscom/rubik-net-crypto`

> **Security Warning:** This is an experimental, unaudited cryptographic primitive published for academic review and cryptanalysis. Do **not** use it to protect production secrets.

---

## 1. Overview
Rubik-AEAD is a family of constant-time, lookup-table-free symmetric ciphers that use the exterior surface permutation group of a `k x k x k` Rubik's cube (`k=3`: 26 bytes; `k=4`: 56 bytes; `k=5`: 98 bytes) as a key-driven reversible permutation layer (`P-layer`), paired with either:
- **Finite-Field Mode (`Rubik-AEAD-GF256`):** Exact `GF(2^8)` arithmetic modulo `x^8 + x^4 + x^3 + x + 1` (`0x11B`) with branchless Fermat inversion (`a^254`) and discrete finite-difference mixing.
- **High-Speed ARX Mode (`Rubik-AEAD-Fast`):** Branchless 64-bit Add-Rotate-XOR mixing across 7 `u64` lanes (56 bytes, `k=4`).

An expanding hierarchical variant (`rubik_hierarchy.py`, `3x3 -> 4x4 -> 5x5`) is also provided for research into nested non-commuting cube scales over `Z_257` and `GF(2^8)`.

---

## 2. Cube Surface Topology and 18-Move Generator Set
For cube order `k >= 3`, the surface state consists of all integer coordinates `(x, y, z) in {0, ..., k-1}^3` touching at least one outer face (`x, y, z in {0, k-1}`), ordered lexicographically, yielding `V(k) = k^3 - (k-2)^3` byte positions (`V(3) = 26`, `V(4) = 56`, `V(5) = 98`).

For each axis `a in {0, 1, 2}` and outer face `val in {0, k-1}`, define the `90`-degree clockwise coordinate map (`m = k - 1`):
- `a = 0`: `(x, y, z) -> (x, m - z, y)`
- `a = 1`: `(x, y, z) -> (z, y, m - x)`
- `a = 2`: `(x, y, z) -> (m - y, x, z)`

Including the 6 inverses (`-90` degrees) and 6 half-turns (`180` degrees) yields the 18 exact permutation matrices `G = {P_0, ..., P_17}`, each satisfying `P_m^T P_m = I_V`.

---

## 3. Round Specifications

### 3.1 `Rubik-AEAD-GF256` (Reference Constant-Time Mode, `k=4`, 56-byte block)
For round `r = 0, ..., R-1`:
1. **Subkey Derivation:** Derive per-round twist indices `m`, nonzero multipliers `mult[i] in {1..255}`, and shifts `shift[i] in {0..255}` from `(key, nonce, counter, r)` via SHA-256.
2. **Affine Layer (GF(2^8)):** `s[i] <- ct_gf_mul(s[i], mult[i]) ^ shift[i]` for `i = 0..55` (branchless, no lookup tables).
3. **Nonlinear Discrete-Derivative Mix + Twist (`T = 4` times per round):**
   - For `i = 1..55`:
     `d1 = s[i-1]`, `d2 = s[i-1] ^ s[i-2]` (for `i >= 2`, else `0`),
     `s[i] ^= ct_gf_inv(d1) ^ ct_gf_mul(d1, d1) ^ d2` (where `ct_gf_inv(0) = 0`).
   - Apply permutation: `s <- P_m(s)`.

### 3.2 `Rubik-AEAD-Fast` (ARX Mode, `k=4`, 56 bytes = `7 x u64`)
For round `r = 0, ..., R-1` (`R = 4` default):
1. Interpret `s` as 7 little-endian `u64` words `w[0..6]`.
2. For `i = 0..6`, `j = (i + 1) mod 7`:
   - `w[i] = w[i] + w[j] + rotl64(rk, 9*i)`
   - `w[j] = rotl64(w[j] ^ w[i], 13 + 3*i)`
   - `w[i] = w[i] + w[(i + 3) mod 7]`
3. Apply key-derived face rotation `s <- P_m(s)`.

### 3.3 AEAD Framing (`rubik_aead.py`)
- **Encryption:** Zero-expansion CTR-mode XOR with `len(CT) == len(PT)`.
- **Authentication:** 128-bit truncated HMAC-SHA256 tag binding `nonce || len(AD) || AD || len(CT) || CT`, verified in constant time (`hmac.compare_digest`) prior to decryption.

---

## 4. Verified Experimental Benchmarks

### 4.1 Statistical & Cryptanalytic Checks
| Primitive | Bijectivity | PT SAC % | Key SAC % | Raw-Byte Chi2 `p` | Monobit `p` | Runs `p` |
|---|---|---:|---:|---:|---:|---:|
| Pure Rubik Twist (`R=8`) | `0` err | `0.48%` | `34.88%` | - | - | - |
| `Rubik-SPN` (`AES S-box, R=8`) | `0` err | `46.20%` | `49.92%` | - | - | - |
| `Hierarchical 3->4->5` (`Z_257`) | `0` err | **`50.07%`** | **`49.99%`** | `0.7123` (native) | - | - |
| `Hierarchical 3->4->5` (`GF(2^8)`) | `0` err | `~50%` | `~50%` | **`0.9385`** | **`0.6745`** | **`0.5877`** |

### 4.2 Throughput Comparison (Same Machine)
| Cipher | Throughput | Notes |
|---|---:|---|
| `AES-256-GCM` (OpenSSL / AES-NI) | `5,353.8 MB/s` | Hardware AES-NI silicon |
| `ChaCha20-Poly1305` (OpenSSL) | `1,843.6 MB/s` | Hand-written assembly SIMD |
| **`Rubik-AEAD-Fast` (Rust LTO, ARX)** | **`508.77 MB/s`** | Pure scalar Rust, zero tables/SIMD (`47.45%` PT SAC) |
| `Rubik-AEAD` (Rust LTO, `GF(2^8)`) | `1.16 MB/s` | Constant-time `a^254` scalar (`Chi2 p = 0.2581`) |
| `Rubik-AEAD` (C99 `-O3`, `GF(2^8)`) | `1.11 MB/s` | Constant-time `a^254` scalar (`425x` vs. Python) |
| `Rubik-AEAD` (Python, `GF(2^8)`) | `2.61 KB/s` | Reference implementation |

### 4.3 Empirical Cryptanalysis on Reduced-Round `Rubik-AEAD-Fast` (`cryptanalysis.rs`)
| Attack | `R = 1` | `R = 2` | `R = 4` (Default) |
|---|---|---|---|
| Differential (`100K` pairs, `e_0`) | `max|P-0.5| = 0.5000` (broken) | `max|P-0.5| = 0.5000` (broken) | **`mean = 0.5000, max|P-0.5| = 0.0053`** (resistant) |
| Linear Bias (`50K` pairs) | `max|corr| = 0.0147` | `max|corr| = 0.0171` | **`max|corr| = 0.0155`** (resistant) |
| Related-Key (`50K` pairs, `key^1`) | `max|P-0.5| = 0.3466` (broken) | `max|P-0.5| = 0.0087` | **`max|P-0.5| = 0.0065`** (resistant) |
| Integral Cube (`4-bit`, 16 pts) | `49/56` zero bytes | `13/56` zero bytes | **`0/56` zero bytes** (resistant) |
| Integral Cube (`8-bit`, 256 pts) | `46/56` zero bytes | `10/56` zero bytes | **`0/56` zero bytes** (resistant) |

*Security margin note:* `R = 1` and `R = 2` are cleanly broken by differential and integral cube attacks, while all tested biases vanish by `R = 4` (matching ideal sampling noise `O(1/sqrt(N))`). A conservative deployment recommendation uses `R >= 8` (at least `2x` the empirical diffusion horizon) with a cryptographic PRF replacing `xorshift64*`.

---

## 5. Open Reduced-Round Cryptanalysis Challenge
External cryptographers are explicitly invited to analyze and break reduced-round instances of `Rubik-AEAD-GF256` and `Rubik-AEAD-Fast` (`R = 1, 2, 3`):

1. **Differential / Boomerang Trails:** Identify high-probability differential characteristics passing through the causal discrete-derivative layer (`s[i] ^= inv(d1) ^ d1^2 ^ d2`) and `P_m`.
2. **Linear Approximations:** Bound the maximum linear bias across `R = 2` and `R = 4` rounds of `Rubik-AEAD-Fast`.
3. **Algebraic / Groebner-Basis Attacks:** Measure the algebraic degree growth of `ct_gf_inv(d1) ^ d1^2` under key-dependent face rotations.
4. **Known-Key / Related-Key Distinguishers:** Test the `xorshift64*` subkey schedule in the C/Rust ports (intended to be replaced by a cryptographic PRF such as SHAKE256/BLAKE3 in any hardened version).

---

## 6. Explicit Non-Claims
- Passing statistical tests (`Chi2`, Monobit, Runs, SAC) does **not** prove cryptographic security.
- No formal proof of post-quantum resistance is claimed for symmetric `Rubik-AEAD` beyond standard Grover bounds (halving effective key length).
- The `xorshift64*` PRG in `c_port/` and `rust_port/` is strictly for benchmarking speed; it is **not** a cryptographic key schedule.
