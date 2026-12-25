# BDT-ARX

Constant-time, lookup-table-free symmetric cryptographic primitives built on cubic (`2x2x2`–`5x5x5`) permutation routing paired with ARX and finite-field (`GF(2^8)` / `Z_257`) arithmetic.

> **Security Warning:** `BDT-ARX v0.2` has a **known full-round weak-key break** (`2^240` keys with `K_i == 0 mod 16`). **`BDT-ARX v0.3`** eliminates this break (`0/1,000` decoupled) using deterministic cross-half double-twists + dual rotations, and is still an **experimental, unaudited** research primitive — do **not** use for production secrets. See [`SECURITY.md`](SECURITY.md) and [`paper/bdt_arx.pdf`](paper/bdt_arx.pdf).

## Headline Results (Pure Portable Rust, Same Machine, No SIMD / No AES-NI / No Tables)
| Cipher | Block | Reg Med MB/s | 1 MiB CTR MB/s | Weak Keys | 16-Key Attacks (`R=16`) |
|---|---:|---:|---:|---|---|
| `AES-256` (CT, no AES-NI) | 16 B | `0.81` | — | — | — |
| `ChaCha20` (20 r, no SIMD) | 64 B | `521.82` | `385.16` | none | pass |
| `BDT-ARX-16 v0.2` (4-way) | 64 B | `1,176.72` | `588.63` | **`2^240` BROKEN** | pass (non-weak) |
| **`BDT-ARX-12 v0.3`** (4-way) | 64 B | **`1,151.60`** | **`627.07`** | **none** | biased (`0.0591`) |
| **`BDT-ARX-16 v0.3`** (4-way, default) | 64 B | **`900.34`** | **`543.81`** | **none** | **PASS (all 6, cube `0.25/0.25`)** |

See [`SPECIFICATION.md`](SPECIFICATION.md) for the complete OpenSSL (`AES-256-GCM`, `ChaCha20-Poly1305`), C99, Python, and analytical FPGA comparison tables.

## Repository Structure
| Path | Description |
|---|---|
| `SPECIFICATION.md` | Formal specification, verified tables, non-claims, and open cryptanalysis challenge |
| `SECURITY.md` | Non-production status and vulnerability/break disclosure policy |
| `CITATION.cff` / `LICENSE` | Citation metadata and MIT license |
| `reproduce.py` | Single-command cross-platform runner for all Python, C99, and Rust suites |
| `.github/workflows/ci.yml` | CI workflow compiling and verifying Python, C99 (`-Wall -Wextra`), and Rust (`--release`) |
| `bdt_spn.py` | Baseline SPN (`AES S-box` + `CubeMix` + 18-move Rubik P-layer) vs. pure permutation |
| `bdt_hierarchy.py` | Multi-level `3x3 -> 4x4 -> 5x5` cipher over `Z_257` with discrete derivatives (no AES S-box) |
| `cryptanalysis_suite.py` | Bijectivity, differential bias, chi-square, autocorrelation, and fixed-PT balance tests |
| `bdt_gf256_bench.py` | Byte-aligned `GF(2^8)` (`0x11B`) suite fixing `% 256` fold bias |
| `bdt_aead.py` | Constant-time, table-free zero-expansion AEAD (`128`-bit HMAC-SHA256 tag) |
| `benchmark_vs_standards.py` | Head-to-head comparison vs. OpenSSL `AES-256-GCM` and `ChaCha20-Poly1305` |
| `c_port/bdt_aead.c` | Zero-dependency constant-time C99 port (`1.11 MB/s`, `gcc -O3 -std=c99 -Wall -Wextra`) |
| `rust_port/src/main.rs` | Zero-dependency constant-time Rust `GF(2^8)` port (`1.16 MB/s`) |
| `rust_port/src/bin/bdt_fast.rs` | `k=4` (56B) ARX + 18-move face-twist cipher (`508.77 MB/s`, `47.45%` PT SAC) |
| `rust_port/src/bin/bdt_arx.rs` | Register-native `BDT-ARX` (`k=2`, `8 x u64`) vs. scalar `ChaCha8`/`ChaCha20` |
| `rust_port/src/bin/apples_to_apples.rs` | Pure scalar Rust comparison: `AES-256` vs. `ChaCha20` vs. `ChaCha8` vs. `BDT-ARX-Fast` |
| `rust_port/src/bin/cryptanalysis.rs` | Reduced-round attack suite on `BDT-ARX-Fast` (`R = 1, 2, 4`) |
| `rust_port/src/bin/cryptanalysis_turbo.rs` | Full 5-attack suite on `BDT-ARX` v0.1 (`R = 8, 12, 16, 20`) |
| `rust_port/src/bin/bdt_arx_v2.rs` | **v0.2 incremental upgrade**: NUMS 256-bit key schedule + 4-way ILP (`1,148.76 MB/s`) + 5-attack check |
| `formal_analysis/differential_bound.py` | Exact Lipmaa-Moriai (`xdp+`) greedy characteristic trail analysis (`R = 1..20`) |
| `formal_analysis/z3_differential_bound.py` | Global Z3 SMT minimum-weight differential search (`R = 1..5`, 16-bit scaled lanes) |
| `formal_analysis/z3_exact_64bit.py` | Exact 64-bit Z3 search (`ROTS=13,29,43,53`) + Python KAT cross-check (discovers `2^240` weak-key break) |
| `formal_analysis/nist_sp800_22_extended.py` | NIST SP 800-22 subset (**8 tests / 9 p-values PASS**) on `1,000,000` live `BDT-ARX-16 v0.2` bits |
| `rust_port/src/bin/unified_bench.rs` | Single-binary 7-trial benchmark (`BDT-ARX-16 v0.2`: `1,143.44 MB/s` reg, `588.63 MB/s` 1 MiB CTR XOR) |
| `rust_port/src/bin/cryptanalysis_v2_strong.rs` | 16-key `MK-Diff`, `RK-MSB`, `RK-Cancel`, `Rot(<<<1)`, `MK-Cube`, invertibility & KAT vectors |
| `rust_port/src/bin/bdt_arx_v3.rs` | **`BDT-ARX v0.3`** (zero weak keys, cross-half double-twists, dual rotations, KATs, 7-trial bench, 16-key attacks) |
| `formal_analysis/z3_v3_64bit.py` | Exact 64-bit & 16-bit Z3 audit + Python KAT cross-check for `v0.3` (`R=2: min_weight = 1` for all `2^256` keys) |
| `formal_analysis/nist_v3.py` | NIST SP 800-22 subset (**8 tests / 9 p-values PASS**) on `1,000,000` live `BDT-ARX-16 v0.3` bits |
| `formal_analysis/milp_diff_linear_v3.py` | HiGHS MILP exact 64-bit differential & Schulte-Geers linear bounds (`R=1..16`, brute-force self-tested) |
| `formal_analysis/milp_subbounds_v3.py` | Phase-shifted exact MILP sub-bounds (`DIFF >= floor(R/2)`, `LIN >= floor(R/3)`, catches 3r `phase=2` linear `0`) |
| `hw/bdt_arx_v3.v` | `v0.3` core + 64-bit streaming wrapper (Xilinx: `2,550` LCs / `2,873` LUTs; **ECP5-85F P&R `F_max = 89.33 MHz`**) |
| `hw/bdt_arx.v` / `hw/bdt_arx_v2.v` | Earlier cores (`v0.2`: `4,529` LCs, `5,452` LUTs, `1,284` pins) |
| `paper/bdt_arx.tex` / `paper/bdt_arx.pdf` | Preprint covering `v0.2` audit, `2^240` weak-key break, **`v0.3` fix**, Z3 proofs, and Yosys synthesis |

## Reproducing Everything
```bash
pip install -r requirements.txt
python reproduce.py
```

`reproduce.py` runs all Python tests, builds and executes `c_port/bdt_aead.c` (if `gcc` is available), and builds and runs all 6 Rust release binaries via `cargo` (locked by `rust_port/Cargo.lock` for deterministic builds).
