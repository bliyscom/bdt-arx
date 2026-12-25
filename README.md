# BDT-ARX

Constant-time, lookup-table-free symmetric cryptographic primitives built on cubic (`2x2x2`–`5x5x5`) permutation routing paired with ARX and finite-field (`GF(2^8)` / `Z_257`) arithmetic.

> **Security Status:** `BDT-ARX v0.2` has a **known `2^240` weak-key break**. **`BDT-ARX v0.4`** (Hamiltonian 8-cycle `i -> (i+5) mod 8` + 2-operand `XOR`-key ARX) eliminates both the weak-key class and `v0.3`'s 3-round linear hole, beats `ChaCha20` on both pure Rust CPU and Lattice ECP5-85F FPGA, and remains an **experimental, unaudited** research primitive — do **not** use for production secrets. See [`SECURITY.md`](SECURITY.md) and [`paper/bdt_arx.pdf`](paper/bdt_arx.pdf).

## Headline Results (Same CPU / Same Lattice ECP5-85F FPGA Flow)
| Cipher | Rust Reg MB/s | Rust CTR MB/s | ECP5 `COMB` | ECP5 `F_max` | ECP5 Core MB/s | Weak Keys |
|---|---:|---:|---:|---:|---:|---|
| `ChaCha20` (RFC 8439 KAT-verified) | `507.36` | `386.36` | `3,227` | `58.59 MHz` | `178.6` | none |
| `Ascon-128` (`p^12`, 40B) | — | — | `2,046` | `219.93 MHz` | `676.7` | none |
| `BDT-ARX-16 v0.3` | `900.34` | `543.81` | `4,930` | `89.33 MHz` | `336.3` | none |
| **`BDT-ARX-16 v0.4`** | **`1,278.57`** | **`585.74`** | **`2,891`** | **`96.37 MHz`** | **`362.8`** | **none (`0/1,000`)** |
| **`BDT-ARX-20 v0.4`** | **`1,049.88`** | **`474.80`** | — | — | — | **none (`0/1,000`)** |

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
| `rust_port/src/bin/bdt_arx_v4.rs` | **`BDT-ARX v0.4`** (Hamiltonian 8-cycle, 2-operand ARX, `1,278.57 MB/s` 4-way, KATs, 16-key attacks) |
| `formal_analysis/milp_v4.py` | Exact 64-bit HiGHS MILP `v0.4` (`LIN OPT(3)=1` all rounds) + Python KAT check + NIST (`8/8` PASS) |
| `hw/bdt_arx_v4.v` | **`v0.4` streaming core** (Xilinx: **`2,060` LUTs, `0` `MUXF7/8`**; ECP5: **`96.37 MHz`, `362.8 MB/s`**) |
| `hw/ref_chacha20.v` / `hw/ref_ascon128.v` | Reference RTL cores for apples-to-apples Lattice ECP5-85F `nextpnr-ecp5` comparison |
| `rust_port/src/bin/bdt_arx_v3.rs` | `BDT-ARX v0.3` (zero weak keys, cross-half double-twists, dual rotations, KATs, 7-trial bench, 16-key attacks) |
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
