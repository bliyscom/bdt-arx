# BDT-ARX Specification and Reduced-Round Cryptanalysis Challenge

**Version:** 0.1.0 (Research Draft)  
**Author:** Babey Dimla Tonny (Center of Excellence in Eco-informatics, School of Science, Walailak University, Nakhon Si Thammarat, Thailand)  
**Repository:** `https://github.com/bliyscom/bdt-arx`  
**License:** MIT (see `LICENSE`)

> **Security Warning:** BDT-ARX is an experimental, unaudited cryptographic primitive published for academic review and cryptanalysis. Do **not** use it to protect production secrets. See `SECURITY.md`.

---

## 1. Overview
**BDT-ARX** is a family of constant-time, lookup-table-free symmetric cryptographic primitives built on exact reversible permutations of a `k x k x k` cube (`k=2`: 8 `u64` corner registers / 64 bytes; `k=3`: 26 bytes; `k=4`: 56 bytes; `k=5`: 98 bytes), paired with either:
- **`BDT-ARX-16` / `BDT-ARX-20` (`bdt_arx.rs`):** Flagship register-native `2x2x2` cube cipher (`64 B = 8 x u64`), zero byte copies, zero integer division, parallel ARX halves.
- **`BDT-ARX-Fast` (`bdt_fast.rs`):** `k=4` (56-byte / `7 x u64`) ARX cipher with the full 18-move `4x4x4` face-rotation generator set.
- **`BDT-ARX-GF256` (`bdt_aead.py`, `c_port/`, `rust_port/src/main.rs`):** Byte-aligned finite-field `GF(2^8)` (`0x11B`) mode using branchless Fermat inversion (`a^254`) and discrete finite-difference mixing.
- **`Hierarchical 3->4->5` (`bdt_hierarchy.py`, `bdt_gf256_bench.py`):** Expanding multi-level cubic cipher nesting `26 -> 56 -> 98` surface cubies with zero external S-boxes.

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

### 3.2 `BDT-ARX-Fast` (`k=4`, 56 bytes = `7 x u64`, `R = 4` default)
For round `r = 0, ..., R-1`:
1. Interpret `s` as 7 little-endian `u64` words `w[0..6]`.
2. For `i = 0..6`, `j = (i + 1) mod 7`:
   - `w[i] = w[i] + w[j] + rotl64(rk, 9*i)`
   - `w[j] = rotl64(w[j] ^ w[i], 13 + 3*i)`
   - `w[i] = w[i] + w[(i + 3) mod 7]`
3. Apply key-derived `4x4x4` face rotation `s <- P_m(s)` (`m in 0..17`).

### 3.3 `BDT-ARX-GF256` (`k=4`, 56-byte block, Reference Constant-Time Mode)
For round `r = 0, ..., R-1`:
1. **Subkey Derivation:** Derive per-round twist indices `m`, nonzero multipliers `mult[i] in {1..255}`, and shifts `shift[i] in {0..255}` from `(key, nonce, counter, r)` via SHA-256.
2. **Affine Layer (`GF(2^8)`):** `s[i] <- ct_gf_mul(s[i], mult[i]) ^ shift[i]` for `i = 0..55` (branchless, lookup-table-free).
3. **Nonlinear Discrete-Derivative Mix + Twist (`T = 4` times per round):**
   - For `i = 1..55`: `d1 = s[i-1]`, `d2 = s[i-1] ^ s[i-2]` (for `i >= 2`, else `0`), `s[i] ^= ct_gf_inv(d1) ^ ct_gf_mul(d1, d1) ^ d2` (`ct_gf_inv(0) = 0`).
   - Apply permutation: `s <- P_m(s)`.

### 3.4 AEAD Framing (`bdt_aead.py`)
- **Encryption:** Zero-expansion CTR-mode XOR (`len(CT) == len(PT)`).
- **Authentication:** 128-bit truncated HMAC-SHA256 tag binding `nonce || len(AD) || AD || len(CT) || CT`, verified in constant time (`hmac.compare_digest`) prior to decryption.

---

## 4. Verified Experimental Benchmarks

### 4.1 Statistical & Cryptanalytic Checks (Python Suites)
| Primitive | Bijectivity | PT SAC % | Key SAC % | Raw-Byte Chi2 `p` | Monobit `p` | Runs `p` |
|---|---|---:|---:|---:|---:|---:|
| Pure Cube Twist (`R=8`) | `0` err | `0.48%` | `34.88%` | - | - | - |
| `BDT-SPN` (`AES S-box, R=8`) | `0` err | `46.20%` | `49.92%` | - | - | - |
| `Hierarchical 3->4->5` (`Z_257`) | `0` err | `50.07%` | `49.99%` | `0.7123` (native) | - | - |
| `Hierarchical 3->4->5` (`GF(2^8)`) | `0` err | `~50%` | `~50%` | `0.9385` | `0.6745` | `0.5877` |

### 4.2 OpenSSL Production Baseline Comparison (Same Machine)
| Cipher | Throughput | Notes |
|---|---:|---|
| `AES-256-GCM` (OpenSSL / AES-NI) | `4,906.7 - 5,353.8 MB/s` | Dedicated AES-NI silicon |
| `ChaCha20-Poly1305` (OpenSSL) | `1,843.6 - 2,064.5 MB/s` | Hand-written SIMD assembly |
| `BDT-ARX-Fast` (Rust LTO, ARX, `R=4`) | `506.02 - 508.77 MB/s` | Pure scalar Rust, zero tables/SIMD (`47.45%` PT SAC) |
| `BDT-ARX-AEAD` (Rust LTO, `GF(2^8)`) | `1.16 MB/s` | Constant-time `a^254` scalar (`Chi2 p = 0.2581`) |
| `BDT-ARX-AEAD` (C99 `-O3`, `GF(2^8)`) | `1.11 MB/s` | Constant-time `a^254` scalar (`425x` vs. Python) |
| `BDT-ARX-AEAD` (Python, `GF(2^8)`) | `2.61 KB/s` | Reference implementation |

### 4.3 Apples-to-Apples Pure Scalar Rust Benchmark (No SIMD, No AES-NI, No Tables)
Same CPU, same compiler (`rustc 1.101.0 --release`, LTO), zero lookup tables:

| Cipher (Pure Scalar Rust) | Block | Throughput | Blocks/s | vs. Scalar `AES-256` |
|---|---:|---:|---:|---:|
| `AES-256` (CT, no AES-NI) | 16 B | `0.81 MB/s` | `53,367` | `1x` |
| `BDT-ARX-AEAD` (`GF(2^8)`, `a^254`) | 56 B | `1.16 MB/s` | `21,684` | `1.4x` |
| `BDT-ARX-Fast` (`k=4`, `R=8`) | 56 B | `239.74 MB/s` | `4,489,076` | `296x` |
| `BDT-ARX-Fast` (`k=4`, `R=4`) | 56 B | `498.08 MB/s` | `9,326,366` | `615x` |
| `ChaCha20` (20 rounds, no SIMD) | 64 B | `510.89 - 519.17 MB/s` | `8,370,442` | `641x` |
| **`BDT-ARX-20` (`bdt_arx`, `R=20`)** | 64 B | **`552.25 MB/s`** | `~9,048,000` | **`682x`** |
| **`BDT-ARX-16` (`bdt_arx`, `R=16`)** | 64 B | **`674.46 MB/s`** | `~11,050,000` | **`833x`** |
| `ChaCha8` (8 rounds, no SIMD) | 64 B | `1,255.82 - 1,276.90 MB/s` | `20,575,391` | `1,576x` |

### 4.4 Empirical Cryptanalysis on Reduced-Round `BDT-ARX-Fast` (`cryptanalysis.rs`)
| Attack | `R = 1` | `R = 2` | `R = 4` (Default) |
|---|---|---|---|
| Differential (`100K` pairs, `e_0`) | `max|P-0.5| = 0.5000` (broken) | `max|P-0.5| = 0.5000` (broken) | `mean = 0.5000, max|P-0.5| = 0.0053` (pass) |
| Linear Bias (`50K` pairs) | `max|corr| = 0.0147` | `max|corr| = 0.0171` | `max|corr| = 0.0155` (pass) |
| Related-Key (`50K` pairs, `key^1`) | `max|P-0.5| = 0.3466` (broken) | `max|P-0.5| = 0.0087` | `max|P-0.5| = 0.0065` (pass) |
| Integral Cube (`4-bit`, 16 pts) | `49/56` zero bytes | `13/56` zero bytes | `0/56` zero bytes (pass) |
| Integral Cube (`8-bit`, 256 pts) | `46/56` zero bytes | `10/56` zero bytes | `0/56` zero bytes (pass) |

### 4.5 Empirical Cryptanalysis on `BDT-ARX` / `BDT-ARX` (`cryptanalysis_turbo.rs`)
| Attack | `R = 8` (`1,399.59 MB/s`) | `R = 12` (`930.97 MB/s`) | `R = 16` (`674.46 MB/s`) | `R = 20` (`552.25 MB/s`) |
|---|---|---|---|---|
| Differential (`100K` pairs, `e_0`) | `max|P-0.5| = 0.4860` (broken) | `max|P-0.5| = 0.0216` (borderline) | `mean = 0.5000, max|P-0.5| = 0.0055` (pass) | `mean = 0.5000, max|P-0.5| = 0.0053` (pass) |
| Linear Bias (`50K` pairs) | `max|corr| = 0.0135` (pass) | `max|corr| = 0.0157` (pass) | `max|corr| = 0.0132` (pass) | `max|corr| = 0.0142` (pass) |
| Related-Key (`50K` pairs, `key^1`) | `max|P-0.5| = 0.0089` (pass) | `max|P-0.5| = 0.0070` (pass) | `max|P-0.5| = 0.0066` (pass) | `max|P-0.5| = 0.0061` (pass) |
| Integral Cube (`4-bit`, 16 pts) | `7/64` zero bytes (broken) | `0/64` zero bytes (pass) | `0/64` zero bytes (pass) | `0/64` zero bytes (pass) |
| Integral Cube (`8-bit`, 256 pts) | `0/64` zero bytes (pass) | `0/64` zero bytes (pass) | `0/64` zero bytes (pass) | `0/64` zero bytes (pass) |

*Security margin note:* `BDT-ARX-16` and `BDT-ARX-20` clear all five empirical attacks tested, matching ideal `O(1/sqrt(N))` sampling noise while remaining faster than pure scalar `ChaCha20` (`510.89 MB/s`).

### 4.6 Incremental Upgrade: `BDT-ARX v0.2` (NUMS 256-bit Key Schedule + 4-Way ILP, `bdt_arx_v2.rs`)
Replaces `xorshift64*` with Nothing-Up-My-Sleeve (NUMS) round constants (fractional parts of `sqrt(primes)`, SHA-256 style) mixed with a 256-bit key (`[u64; 4]`) and adds a 4-way parallel interleaved implementation (zero hand-written asm, zero lookup tables):

| Variant (64B block, Pure Rust) | `MB/s` | `Blocks/s` | `R=16/20` Attacks |
|---|---:|---:|---|
| `BDT-ARX-16 v0.1` (`xorshift64*` scalar) | `679.40` | `11,131,234` | `PASS (5/5)` |
| `BDT-ARX-16 v0.2` (NUMS 256b scalar) | `641.24` | `10,506,094` | `PASS (5/5)` |
| **`BDT-ARX-16 v0.2` (NUMS 256b 4-way ILP)** | **`1,148.76`** | **`18,821,262`** | **`PASS (5/5)`** (`1.69x` vs. v0.1) |
| `BDT-ARX-20 v0.1` (`xorshift64*` scalar) | `553.12` | `9,062,330` | `PASS (5/5)` |
| `BDT-ARX-20 v0.2` (NUMS 256b scalar) | `511.10` | `8,373,838` | `PASS (5/5)` |
| **`BDT-ARX-20 v0.2` (NUMS 256b 4-way ILP)** | **`871.97`** | **`14,286,306`** | **`PASS (5/5)`** (`1.58x` vs. v0.1) |

### 4.7 Formal ARX Differential Analysis (`formal_analysis/differential_bound.py`)
Exact Lipmaa-Moriai (`xdp+`, self-tested by 4-bit brute force) greedy characteristic trail weights on `BDT-ARX v0.2` (single-bit LSB/MSB input differences):
- `R = 1`: active `1/4`, `-log2(P) = 1 / 0`
- `R = 4`: active `4/4` (full saturation), `-log2(P) = 22 / 18`
- `R = 8`: active `4/4`, `-log2(P) = 267 / 234`
- `R = 12`: active `4/4`, `-log2(P) = 996 / 949`
- `R = 16`: active `4/4`, `-log2(P) = 1,755 / 1,688`
- `R = 20`: active `4/4`, `-log2(P) = 2,518 / 2,452`

*(Greedy single-characteristic bound only.)*

Global **Z3 SMT** minimum-weight search over **all** non-zero input differences (`formal_analysis/z3_differential_bound.py`, 16-bit scaled 8-lane model, exact Lipmaa-Moriai constraints, scaled rotations `(3,7,11,13)`):
- `R = 1`: global min `0` (`0.13s`)
- `R = 2`: global min `0` (`0.31s`)
- `R = 3`: global min `1` (`2.50s`)
- `R = 4`: global min `2` (`9.52s`)
- `R = 5`: global min `4` (`43.32s`)

This exposes a classic MSB carry-free propagation weakness at low round counts (weight `0` through modular addition when unbranched), justifying `R = 16/20` in `v0.2` and motivating multi-twist or inter-pair diffusion in any future `v0.3`.

### 4.8 NIST SP 800-22 Subset on `1,000,000` Live `BDT-ARX-16 v0.2` Bits
All **8 tests / 9 `p`-values** pass (`p >= 0.01`): Monobit (`0.9299`), Block Frequency (`0.9979`), Runs (`0.8745`), Longest Run of Ones (`0.2026`), Cumulative Sums Forward (`0.9718`) & Backward (`0.9938`), Approximate Entropy (`0.5566`), and Serial `p1` (`0.9841`) / `p2` (`0.8760`).

### 4.9 Known Full-Round Weak-Key Break (`BDT-ARX v0.2`, Found by 64-bit Z3)
For all **`2^240` keys** satisfying `K_i == 0 (mod 16)` for `i = 0..3`, `(rk0 ^ rc) mod 16 = 0` for every round `r`, permanently fixing `FACE_CYCLES[0] = [0,1,3,2]` and decoupling `{w0..w3}` from `{w4..w7}` with **probability 1 for all `R`** (verified `1,000/1,000` at `R=20` for `K_zero`, `200/200` on random upper-60-bit weak keys, plus `1,000/1,000` for the `R=4` trail `dw1 = 2^63`).

### 4.10 Verified Yosys 0.52 Xilinx 7-Series Synthesis (`ROUNDS=16`, CI Run `51746006000`)
| Module | Est. LCs | Total LUTs | `FDCE` FFs | `CARRY4` | `MUXF7 / F8` | I/O Pins | BRAM / DSP |
|---|---:|---:|---:|---:|---:|---:|---:|
| `bdt_arx_v2_core` (`hw/bdt_arx_v2.v`) | `4,529` | `5,452` | `1,031` | `82` | `750 / 221` | `1,284` | `0 / 0` |
| `bdt_arx_v3_core` (`hw/bdt_arx_v3.v`) | — | `3,938` | `1,033` | `66` | `1,263 / 559` | `1,284` | `0 / 0` |
| **`bdt_arx_v3_stream` (`hw/bdt_arx_v3.v`, 64-bit bus)** | **`2,550`** | **`2,873`** | **`1,804`** | **`67`** | **`369 / 0`** | **`135`** | **`0 / 0`** |

### 4.11 `BDT-ARX v0.3` (Hardened Revision — Zero Weak Keys)
Replaces the single key-dependent 4-cycle twist with deterministic alternating full-cube cross-half double-twists (`M0 -> M1 -> M2`, period `3`) plus zero-gate even-lane rotations `ROTS2 = (7, 19, 31, 41)`:
- **Weak-key immunity (`R=12`, former `2^240` class):** **`0/1,000` decoupled** (vs. `1,000/1,000` in `v0.2`).
- **Invertibility (`R=8, 12, 16`):** `10,000/10,000` random pairs each — **PASS**.
- **Exact 64-bit Z3 (`ALL 2^256` keys):** `R=1: 0`, **`R=2: 1`** (eliminated `v0.2`'s probability-1 2-round trail); scaled 16-bit Z3: `R=1: 0, R=2: 1, R=3: 1, R=4: 3`.
- **Unified 7-trial Rust benchmark (`bdt_arx_v3.rs`):** `BDT-ARX-16 v0.3` 4-way: **`900.34 MB/s`** `[755.17, 915.02]` reg / **`543.81 MB/s`** `[511.27, 571.45]` 1 MiB CTR (vs. scalar `ChaCha20`: `521.82` / `385.16 MB/s`). `BDT-ARX-12 v0.3` 4-way: `1,151.60` reg / `627.07` CTR.
- **16-key strengthened attacks (`R=16`, recommended default):** `MK-Diff=0.0028`, `RK-MSB=0.0039`, `RK-Cancel=0.0041`, `Rot(<<<1)=0.0035`, `Lin(50K)=0.0160`, **`MK-Cube=0.25(1) / 0.25(2)`** (exact ideal `64/256 = 0.25`).
- **NIST SP 800-22 subset (`1,000,000` live `BDT-ARX-16 v0.3` bits, `formal_analysis/nist_v3.py`):** **ALL 8 tests / 9 `p`-values PASS** (`0.1768–0.9959`).
- **Exact 64-bit HiGHS MILP Differential & Linear Bounds (`milp_diff_linear_v3.py`, `milp_subbounds_v3.py`, ALL `2^256` keys):**
  - Differential `xdp+`: `R=1: 0.0` (OPT), `R=2: 1.0` (OPT, all 3 phases), `R=3: UB<=2.0`, `R=4: UB<=4.0`, `R=6: UB<=7.0`; sub-additive proof **`OPT_diff(R) >= floor(R/2)`** (`R=8: >=4, R=12: >=6, R=16: >=8`).
  - Linear `xlp+` (`-log2|corr|`): `R=1: 0.0` (OPT), `R=2: 0.0` (OPT), `R=3: 1.0` (OPT for `phase=0,1`; **`0.0` for `phase=2`!**), `R=4: UB<=2.0`; sub-additive proof **`OPT_lin(R) >= floor(R/3)`** (`R=8: >=2, R=12: >=4, R=16: >=5`).
- **Real Lattice ECP5-85F Place-and-Route (`nextpnr-ecp5`, CI Run `51747270400`):** **`F_max = 89.33 MHz`** (`3.62 ns` logic + `7.58 ns` routing = `11.20 ns`), `4,930/83,640` `TRELLIS_COMB` (`5.9%`), `1,804` `TRELLIS_FF` (`2.2%`), `135` `TRELLIS_IO` (`37.0%`), `0` BRAMs, `0` DSPs -> **`336.3 MB/s` (`2.69 Gbps`)** core-only / **`173.2 MB/s` (`1.39 Gbps`)** full 64-bit streaming bus.

### 4.12 `BDT-ARX v0.4` (Latest Flagship — Zero-Mux Hamiltonian 8-Cycle + 2-Operand ARX)
Replaces `v0.3`'s 3-mode twist + 3-operand adder with fixed single Hamiltonian 8-cycle `dst[(i + 5) % 8] = src[i]` (orbit `[0,5,2,7,4,1,6,3]`, crosses halves and flips parity on all 8/8 edges) and XOR-key injection `w[2p] = (w[2p] ^ rk_p) + w[2p+1]`:
- **Invertibility (`R=12,16,20`):** `10,000/10,000` PASS | **Weak-key immunity:** `0/1,000` decoupled | **KATs:** Python/Rust bit-for-bit.
- **Rust 7-trial median (`bdt_arx_v4.rs`):** `BDT-ARX-16 v0.4`: **`961.57 MB/s`** scalar, **`1,278.57 MB/s`** 4-way reg (`2.52×` scalar `ChaCha20`), **`585.74 MB/s`** 1 MiB CTR (`1.52×`). `BDT-ARX-20 v0.4`: `777.34` scalar, **`1,049.88`** 4-way reg, `474.80` CTR.
- **16-key attacks (`R=16`):** `MK-Diff=0.0024`, `RK-MSB=0.0038`, `RK-Cancel=0.0033`, `Rot=0.0041`, `Lin=0.0149`, `MK-Cube=0.12(1)/0.25(1)`.
- **NIST SP 800-22 (`10^6` live `BDT-ARX-16 v0.4` bits):** **ALL 8 tests / 9 `p`-values PASS** (`0.1963–0.7898`).
- **Exact 64-bit HiGHS MILP (`milp_v4.py`, period `1`, all `2^256` keys):** `DIFF`: `R=1: 0, R=2: 1.0 (OPT), R=3: UB<=3, R=4: UB<=3, R=6: UB<=5` (`>= floor(R/2)`); `LIN`: `R=1: 0, R=2: 0,` **`R=3: 1.0 (OPT in 0.71s, zero holes!)`**, `R=4: UB<=3` (`>= floor(R/3)`).
- **Xilinx 7-series Yosys 0.52 (`bdt_arx_v4_stream`, CI `51749395016`):** **`2,060` LUTs (`-62.2%` vs. `v0.2`)**, **`0` `MUXF7`**, **`0` `MUXF8`**, `1,802` `FDCE`, `131` `CARRY4`, `135` pins, `0` BRAM/DSP.
- **Head-to-head Lattice ECP5-85F P&R (`nextpnr-ecp5`, CI `51749395016`):**
  - `bdt_arx_v4_stream`: **`2,891` `COMB`**, **`96.37 MHz`** (`4.06+6.32 ns`), **`362.8 MB/s` (`2.90 Gbps`)** core / `186.9 MB/s` stream (**`125.5 MB/s/kLUT`**)
  - `ref_chacha20_stream` (RFC 8439 verified): `3,227` `COMB`, `1,546` `FF`, `58.59 MHz` (`7.56+9.51 ns`), `178.6 MB/s` (`1.43 Gbps`) core (`55.3 MB/s/kLUT`)
  - `ref_ascon128_stream`: `2,046` `COMB`, `219.93 MHz` (`1.25+3.29 ns`), `676.7 MB/s` (`5.41 Gbps`) core / `382.5 MB/s` stream (`330.7 MB/s/kLUT`)

---

## 5. Open Reduced-Round Cryptanalysis Challenge
External cryptographers are explicitly invited to analyze and break reduced-round instances of `BDT-ARX` (`R = 8, 10, 12`), `BDT-ARX-Fast` (`R = 1, 2, 3`), and `BDT-ARX-GF256`:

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
