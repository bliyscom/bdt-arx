# BDT-ARX

Constant-time, lookup-table-free symmetric cryptographic primitives built on cubic (`2x2x2`–`5x5x5`) permutation routing paired with ARX and finite-field (`GF(2^8)` / `Z_257`) arithmetic.

> **Security Warning (Known Break):** Exact 64-bit Z3 self-audit discovered a **full-round weak-key break on `BDT-ARX v0.2`**: all `2^240` keys with `K_i == 0 (mod 16)` decouple lanes `{0..3}` and `{4..7}` permanently with probability `1`. Experimental research artifact only — do **not** use for production secrets. See [`SECURITY.md`](SECURITY.md) and [`paper/bdt_arx.pdf`](paper/bdt_arx.pdf).

## Headline Results (Pure Scalar Rust, Same CPU, No SIMD / No AES-NI / No Tables)
| Cipher | Block | Throughput | Diff (`100K`) | Linear (`50K`) | Rel-Key (`50K`) | Integral (`4/8b`) |
|---|---:|---:|---|---|---|---|
| `AES-256` (CT, no AES-NI) | 16 B | `0.81 MB/s` | - | - | - | - |
| `ChaCha20` (20 r, no SIMD) | 64 B | `510.89 MB/s` | pass | pass | pass | pass |
| **`BDT-ARX-20`** (`R=20`) | 64 B | **`552.25 MB/s`** | `0.5000 / 0.0053` | `0.0142` | `0.0061` | `0/64, 0/64` |
| **`BDT-ARX-16`** (`R=16`, v0.1 scalar) | 64 B | **`674.46 MB/s`** | `0.5000 / 0.0055` | `0.0132` | `0.0066` | `0/64, 0/64` |
| **`BDT-ARX-16 v0.2`** (NUMS 256b, 4-way ILP) | 64 B | **`1,148.76 MB/s`** | `0.5000 / 0.0067` | `0.0149` | `0.0066` | `0/1` (pass) |
| **`BDT-ARX-20 v0.2`** (NUMS 256b, 4-way ILP) | 64 B | **`871.97 MB/s`** | `0.5001 / 0.0049` | `0.0143` | `0.0067` | `0/1` (pass) |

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
| `hw/bdt_arx.v` / `hw/bdt_arx_v2.v` | Synthesizable Verilog-2001 cores (`bdt_arx_v2_core`: Yosys 0.52 = `4,529` LCs, `5,452` LUTs, `1,031` FFs, `0` BRAMs) |
| `paper/bdt_arx.tex` / `paper/bdt_arx.pdf` | Revised self-audit preprint (unified bench, KATs, 16-key attacks, weak-key break, Yosys synthesis) |

## Reproducing Everything
```bash
pip install -r requirements.txt
python reproduce.py
```

`reproduce.py` runs all Python tests, builds and executes `c_port/bdt_aead.c` (if `gcc` is available), and builds and runs all 6 Rust release binaries via `cargo` (locked by `rust_port/Cargo.lock` for deterministic builds).
