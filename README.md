# Rubik-Net for Cryptography

Exploratory workspace developing standalone, reversible cryptographic primitives built on the `k x k x k` Rubik's cube exterior surface graph (`k=3`: 26 nodes; `k=4`: 56 nodes; `k=5`: 98 nodes) and finite-field arithmetic.

> **Note:** Research prototypes for benchmarking, formal analysis, and publication. Not yet independently audited for production deployment.

## Files
| File | Description |
|---|---|
| `SPECIFICATION.md` | **Formal specification, verified tables, non-claims, and open reduced-round cryptanalysis challenge** (`R = 1, 2, 3`) |
| `rubik_spn.py` | Baseline SPN cipher (`AES S-box` + `CubeMix` + 18-move Rubik P-layer) vs. pure permutation (`0.48%` -> `46.20%` SAC) |
| `rubik_hierarchy.py` | Multi-level `3x3 -> 4x4 -> 5x5` cipher over `Z_257` with discrete derivatives (no AES S-box; `50.07%` PT SAC, `49.99%` Key SAC) |
| `cryptanalysis_suite.py` | Bijectivity, differential bias, chi-square (`Z_257` `p = 0.7123`), autocorrelation, and fixed-PT balance tests |
| `rubik_gf256_bench.py` | Byte-aligned `GF(2^8)` (`0x11B`) upgrade fixing `% 256` fold bias (`chi2 = 221.12, p = 0.9385`, Monobit `p = 0.6745`, Runs `p = 0.5877`) |
| `rubik_aead.py` | **Constant-time, lookup-table-free `Rubik-AEAD`**: zero expansion (`len(CT) == len(PT)`), 128-bit tag, 1-bit tamper rejection (`2.61 KB/s`) |
| `c_port/rubik_aead.c` | **Zero-dependency C99 constant-time port**: zero warnings (`-Wall -Wextra`), **`1.11 MB/s` (`20,790 blocks/s`)** — **425x faster** than Python |
| `rust_port/src/main.rs` | **Zero-dependency Rust constant-time port (`GF(2^8)` `a^254`)**: **`1.16 MB/s` (`21,684 blocks/s`)** — **444x faster** than Python (`rustc 1.101.0`, LTO) |
| `rust_port/src/bin/rubik_fast.rs` | **Constant-time ARX + `k=4` Rubik face-twist variant (Rust)**: **`508.77 MB/s` (`9.53M blocks/s`)**, `47.45%` PT SAC — **~4x behind OpenSSL ChaCha20 with zero SIMD/assembly** |
| `rust_port/src/bin/cryptanalysis.rs` | **Native Rust reduced-round attack suite (`R = 1, 2, 4`)**: differential (100K pairs), linear bias (50K), related-key (50K), and 4/8-bit integral cube tests |
| `rust_port/src/bin/apples_to_apples.rs` | **True apples-to-apples pure scalar Rust benchmark** (NO SIMD, NO AES-NI, NO tables): **`Rubik-AEAD-Fast` `498.08 MB/s` (`9.33M blks/s`) vs. `ChaCha20` `519.17 MB/s` vs. `AES-256` `0.81 MB/s`** |
| `rust_port/src/bin/rubik_turbo.rs` | **Zero-handicap register-native `2x2x2` `Rubik-Turbo` (64B = `8 x u64`)**: **`R=16` (`674.46 MB/s`) & `R=20` (`552.25 MB/s`)** beat scalar `ChaCha20` (`510.89 MB/s`) |
| `rust_port/src/bin/cryptanalysis_turbo.rs` | **Full attack suite on `Rubik-Turbo` (`R = 8, 12, 16, 20`)**: **`R=16` and `R=20` pass ALL 5 attacks (5/5)** with `mean_P = 0.5000`, `0/64` integral zero-bytes |

## Running
```bash
python rubik_spn.py
python rubik_hierarchy.py
python cryptanalysis_suite.py
python rubik_gf256_bench.py
python rubik_aead.py
```
