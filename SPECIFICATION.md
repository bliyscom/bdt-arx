# BDT-ARX Specification and Reduced-Round Cryptanalysis Challenge

**Version:** 0.1.0 (Research Draft)  
**Author:** Babey Dimla Tonny (Center of Excellence in Eco-informatics, School of Science, Walailak University, Nakhon Si Thammarat, Thailand)  
**Repository:** `https://github.com/bliyscom/bdt-arx`  
**License:** MIT (see `LICENSE`)

> **Security Warning:** BDT-ARX is an experimental, unaudited cryptographic primitive published for academic review and cryptanalysis. Do **not** use it to protect production secrets. See `SECURITY.md`.

---

## 1. Overview
**BDT-ARX** is a family of constant-time, lookup-table-free symmetric cryptographic primitives built on exact reversible permutations of a `k x k x k` cube (`k=2`: 8 `u64` corner registers / 64 bytes; `k=3`: 26 bytes; `k=4`: 56 bytes; `k=5`: 98 bytes), paired with either:
- **`BDT-ARX-16` / `BDT-ARX-20` (`rubik_turbo.rs`):** Flagship register-native `2x2x2` cube cipher (`64 B = 8 x u64`), zero byte copies, zero integer division, parallel ARX halves.
- **`Rubik-AEAD-Fast` (`rubik_fast.rs`):** `k=4` (56-byte / `7 x u64`) ARX cipher with the full 18-move `4x4x4` face-rotation generator set.
- **`Rubik-AEAD-GF256` (`rubik_aead.py`, `c_port/`, `rust_port/src/main.rs`):** Byte-aligned finite-field `GF(2^8)` (`0x11B`) mode using branchless Fermat inversion (`a^254`) and discrete finite-difference mixing.
- **`Hierarchical 3->4->5` (`rubik_hierarchy.py`, `rubik_gf256_bench.py`):** Expanding multi-level cubic cipher nesting `26 -> 56 -> 98` surface cubies with zero external S-boxes.

---

## 2. Cube Surface Topology and Permutation Generators
For cube order `k >= 3`, the exterior surface consists of all integer coordinates `(x, y, z) in {0, ..., k-1}^3` touching at least one outer face (`x, y, z in {0, k-1}`), ordered lexicographically, yielding `V(k) = k^3 - (k-2)^3` positions (`V(2) = 8`, `V(3) = 26`, `V(4) = 56`, `V(5) = 98`).

For each axis `a in {0, 1, 2}` and outer face `val in {0, k-1}`, define the `90`-degree clockwise coordinate map (`m = k - 1`):
- `a = 0`: `(x, y, z) -> (x, m - z, y)`
- `a = 1`: `(x, y, z) -> (z, y, m - x)`
- `a = 2`: `(x, y, z) -> (m - y, x, z)`

Including the 6 inverses (`-90` degrees) and 6 half-turns (`180` degrees) gives the 18 exact permutation matrices `G = {P_0, ..., P_17}`, each satisfying `P_m^T P_m = I_V`.

---

## 3. Round Specifications

### 3.1 `BDT-ARX-R` (`R = 16` or `R = 20`, Flagship Register-Native `2x2x2` Mode)
State is `w[0..7]`, eight 64-bit unsigned words (64 bytes = 512 bits) representing the 8 corner vertices of a `2x2x2` cube (`000` to `111`). Define 16 exact 4-cycle permutations (`FACE_CYCLES[0..15]`): the 12 directed `+/-90`-degree rotations across the 6 faces plus 4 diagonal double-twists (`[0,3,5,6]`, `[6,5,3,0]`, `[1,2,4,7]`, `[7,4,2,1]`).

For each round `r = 0, ..., R-1`:
1. **Round-key update (benchmark PRG):**
   `k ^= k >> 12; k ^= k << 25; k ^= k >> 27; rk = k * 0x2545F4914F6CDD1D (mod 2^64)`.
   *(In any hardened build, replace `xorshift64*` with a cryptographic PRF such as BLAKE3 or SHAKE256.)*
2. **Parallel ARX half-rounds (high ILP, zero tables):**
   - `w[0] += w[1] + rk`, `w[2] += w[3] + rotl64(rk, 17)`, `w[4] += w[5] + rotl64(rk, 31)`, `w[6] += w[7] + rotl64(rk, 47)`
   - `w[1] = rotl64(w[1] ^ w[0], 13)`, `w[3] = rotl64(w[3] ^ w[2], 29)`, `w[5] = rotl64(w[5] ^ w[4], 43)`, `w[7] = rotl64(w[7] ^ w[6], 53)`
3. **Register-native 4-cycle cube permutation (zero division, zero byte copies):**
   Select `c = FACE_CYCLES[rk & 15]` and rotate `(w[c[0]], w[c[1]], w[c[2]], w[c[3]])`.

### 3.2 `Rubik-AEAD-Fast` (`k=4`, 56 bytes = `7 x u64`, `R = 4` default)
For round `r = 0, ..., R-1`:
1. Interpret `s` as 7 little-endian `u64` words `w[0..6]`.
2. For `i = 0..6`, `j = (i + 1) mod 7`:
   - `w[i] = w[i] + w[j] + rotl64(rk, 9*i)`
   - `w[j] = rotl64(w[j] ^ w[i], 13 + 3*i)`
   - `w[i] = w[i] + w[(i + 3) mod 7]`
3. Apply key-derived `4x4x4` face rotation `s <- P_m(s)` (`m in 0..17`).

### 3.3 `Rubik-AEAD-GF256` (`k=4`, 56-byte block, Reference Constant-Time Mode)
For round `r = 0, ..., R-1`:
1. **Subkey Derivation:** Derive per-round twist indices `m`, nonzero multipliers `mult[i] in {1..255}`, and shifts `shift[i] in {0..255}` from `(key, nonce, counter, r)` via SHA-256.
2. **Affine Layer (`GF(2^8)`):** `s[i] <- ct_gf_mul(s[i], mult[i]) ^ shift[i]` for `i = 0..55` (branchless, lookup-table-free).
3. **Nonlinear Discrete-Derivative Mix + Twist (`T = 4` times per round):**
   - For `i = 1..55`: `d1 = s[i-1]`, `d2 = s[i-1] ^ s[i-2]` (for `i >= 2`, else `0`), `s[i] ^= ct_gf_inv(d1) ^ ct_gf_mul(d1, d1) ^ d2` (`ct_gf_inv(0) = 0`).
   - Apply permutation: `s <- P_m(s)`.

### 3.4 AEAD Framing (`rubik_aead.py`)
- **Encryption:** Zero-expansion CTR-mode XOR (`len(CT) == len(PT)`).
- **Authentication:** 128-bit truncated HMAC-SHA256 tag binding `nonce || len(AD) || AD || len(CT) || CT`, verified in constant time (`hmac.compare_digest`) prior to decryption.

---

## 4. Verified Experimental Benchmarks

### 4.1 Statistical & Cryptanalytic Checks (Python Suites)
| Primitive | Bijectivity | PT SAC % | Key SAC % | Raw-Byte Chi2 `p` | Monobit `p` | Runs `p` |
|---|---|---:|---:|---:|---:|---:|
| Pure Rubik Twist (`R=8`) | `0` err | `0.48%` | `34.88%` | - | - | - |
| `Rubik-SPN` (`AES S-box, R=8`) | `0` err | `46.20%` | `49.92%` | - | - | - |
| `Hierarchical 3->4->5` (`Z_257`) | `0` err | `50.07%` | `49.99%` | `0.7123` (native) | - | - |
| `Hierarchical 3->4->5` (`GF(2^8)`) | `0` err | `~50%` | `~50%` | `0.9385` | `0.6745` | `0.5877` |

### 4.2 OpenSSL Production Baseline Comparison (Same Machine)
| Cipher | Throughput | Notes |
|---|---:|---|
| `AES-256-GCM` (OpenSSL / AES-NI) | `4,906.7 - 5,353.8 MB/s` | Dedicated AES-NI silicon |
| `ChaCha20-Poly1305` (OpenSSL) | `1,843.6 - 2,064.5 MB/s` | Hand-written SIMD assembly |
| `Rubik-AEAD-Fast` (Rust LTO, ARX, `R=4`) | `506.02 - 508.77 MB/s` | Pure scalar Rust, zero tables/SIMD (`47.45%` PT SAC) |
| `Rubik-AEAD` (Rust LTO, `GF(2^8)`) | `1.16 MB/s` | Constant-time `a^254` scalar (`Chi2 p = 0.2581`) |
| `Rubik-AEAD` (C99 `-O3`, `GF(2^8)`) | `1.11 MB/s` | Constant-time `a^254` scalar (`425x` vs. Python) |
| `Rubik-AEAD` (Python, `GF(2^8)`) | `2.61 KB/s` | Reference implementation |

### 4.3 Apples-to-Apples Pure Scalar Rust Benchmark (No SIMD, No AES-NI, No Tables)
Same CPU, same compiler (`rustc 1.101.0 --release`, LTO), zero lookup tables:

| Cipher (Pure Scalar Rust) | Block | Throughput | Blocks/s | vs. Scalar `AES-256` |
|---|---:|---:|---:|---:|
| `AES-256` (CT, no AES-NI) | 16 B | `0.81 MB/s` | `53,367` | `1x` |
| `Rubik-AEAD` (`GF(2^8)`, `a^254`) | 56 B | `1.16 MB/s` | `21,684` | `1.4x` |
| `Rubik-AEAD-Fast` (`k=4`, `R=8`) | 56 B | `239.74 MB/s` | `4,489,076` | `296x` |
| `Rubik-AEAD-Fast` (`k=4`, `R=4`) | 56 B | `498.08 MB/s` | `9,326,366` | `615x` |
| `ChaCha20` (20 rounds, no SIMD) | 64 B | `510.89 - 519.17 MB/s` | `8,370,442` | `641x` |
| **`BDT-ARX-20` (`rubik_turbo`, `R=20`)** | 64 B | **`552.25 MB/s`** | `~9,048,000` | **`682x`** |
| **`BDT-ARX-16` (`rubik_turbo`, `R=16`)** | 64 B | **`674.46 MB/s`** | `~11,050,000` | **`833x`** |
| `ChaCha8` (8 rounds, no SIMD) | 64 B | `1,255.82 - 1,276.90 MB/s` | `20,575,391` | `1,576x` |

### 4.4 Empirical Cryptanalysis on Reduced-Round `Rubik-AEAD-Fast` (`cryptanalysis.rs`)
| Attack | `R = 1` | `R = 2` | `R = 4` (Default) |
|---|---|---|---|
| Differential (`100K` pairs, `e_0`) | `max|P-0.5| = 0.5000` (broken) | `max|P-0.5| = 0.5000` (broken) | `mean = 0.5000, max|P-0.5| = 0.0053` (pass) |
| Linear Bias (`50K` pairs) | `max|corr| = 0.0147` | `max|corr| = 0.0171` | `max|corr| = 0.0155` (pass) |
| Related-Key (`50K` pairs, `key^1`) | `max|P-0.5| = 0.3466` (broken) | `max|P-0.5| = 0.0087` | `max|P-0.5| = 0.0065` (pass) |
| Integral Cube (`4-bit`, 16 pts) | `49/56` zero bytes | `13/56` zero bytes | `0/56` zero bytes (pass) |
| Integral Cube (`8-bit`, 256 pts) | `46/56` zero bytes | `10/56` zero bytes | `0/56` zero bytes (pass) |

### 4.5 Empirical Cryptanalysis on `BDT-ARX` / `Rubik-Turbo` (`cryptanalysis_turbo.rs`)
| Attack | `R = 8` (`1,399.59 MB/s`) | `R = 12` (`930.97 MB/s`) | `R = 16` (`674.46 MB/s`) | `R = 20` (`552.25 MB/s`) |
|---|---|---|---|---|
| Differential (`100K` pairs, `e_0`) | `max|P-0.5| = 0.4860` (broken) | `max|P-0.5| = 0.0216` (borderline) | `mean = 0.5000, max|P-0.5| = 0.0055` (pass) | `mean = 0.5000, max|P-0.5| = 0.0053` (pass) |
| Linear Bias (`50K` pairs) | `max|corr| = 0.0135` (pass) | `max|corr| = 0.0157` (pass) | `max|corr| = 0.0132` (pass) | `max|corr| = 0.0142` (pass) |
| Related-Key (`50K` pairs, `key^1`) | `max|P-0.5| = 0.0089` (pass) | `max|P-0.5| = 0.0070` (pass) | `max|P-0.5| = 0.0066` (pass) | `max|P-0.5| = 0.0061` (pass) |
| Integral Cube (`4-bit`, 16 pts) | `7/64` zero bytes (broken) | `0/64` zero bytes (pass) | `0/64` zero bytes (pass) | `0/64` zero bytes (pass) |
| Integral Cube (`8-bit`, 256 pts) | `0/64` zero bytes (pass) | `0/64` zero bytes (pass) | `0/64` zero bytes (pass) | `0/64` zero bytes (pass) |

*Security margin note:* `BDT-ARX-16` and `BDT-ARX-20` clear all five empirical attacks tested, matching ideal `O(1/sqrt(N))` sampling noise while remaining faster than pure scalar `ChaCha20` (`510.89 MB/s`).

---

## 5. Open Reduced-Round Cryptanalysis Challenge
External cryptographers are explicitly invited to analyze and break reduced-round instances of `BDT-ARX` (`R = 8, 10, 12`), `Rubik-AEAD-Fast` (`R = 1, 2, 3`), and `Rubik-AEAD-GF256`:

1. **Differential / Boomerang Trails:** Identify high-probability trails via MILP/SAT solvers across the parallel ARX half-rounds and 4-cycle cube permutation (or the causal `GF(2^8)` discrete-derivative layer).
2. **Linear Approximations:** Bound the maximum linear hull correlation across `R = 12, 16, 20` rounds of `BDT-ARX`.
3. **Algebraic / Groebner-Basis Attacks:** Measure algebraic degree growth of `ct_gf_inv(d1) ^ d1^2` and modular addition carry chains under key-dependent face rotations.
4. **Key-Schedule / Related-Key Analysis:** Audit replacements for the `xorshift64*` benchmark PRG (e.g., BLAKE3, SHAKE256, or fixed-constant key schedule).

---

## 6. Explicit Non-Claims
- Passing statistical and empirical attack suites does **not** constitute a formal security proof.
- No post-quantum advantage is claimed for symmetric `BDT-ARX` beyond standard Grover bounds (halving effective key length).
- The `xorshift64*` PRG in `c_port/` and `rust_port/` is strictly for repeatable throughput benchmarking and is **not** a cryptographic key schedule.
- The FPGA throughput figures in `hw/README.md` are analytical clock-rate projections, not post-synthesis silicon measurements.
