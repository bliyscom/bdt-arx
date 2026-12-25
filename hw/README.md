# BDT-ARX-Fast Hardware Core (Verilog-2001)

Synthesizable Verilog core (`bdt_arx.v`) and 250 MHz testbench (`tb_bdt_arx.v`) for the `k=4` (56-byte / 448-bit) ARX + cube face-twist cipher.

## Why Silicon Fits BDT-ARX-Fast
- **Face twists = pure wiring:** zero logic gates, zero latency.
- **64-bit rotations = pure wiring:** zero logic gates.
- **No S-boxes / lookup tables:** inherently constant-time and immune to cache-timing attacks.

## Throughput Summary (Software Measured vs. Silicon Analytical)
| Implementation | Throughput | Notes |
|---|---:|---|
| `BDT-ARX-AEAD` (Python, `GF(2^8)`) | `2.61 KB/s` | Measured on CPU |
| `BDT-ARX-AEAD` (C99 `-O3`, `GF(2^8)`) | `1.11 MB/s` | Measured on CPU |
| `BDT-ARX-AEAD` (Rust LTO, `GF(2^8)`) | `1.16 MB/s` | Measured on CPU |
| `BDT-ARX-Fast` (Rust LTO, ARX) | `508.77 MB/s` | Measured on CPU (scalar, no SIMD) |
| `ChaCha20-Poly1305` (OpenSSL asm) | `1,843.6 MB/s` | Measured on CPU (SIMD) |
| `AES-256-GCM` (OpenSSL / AES-NI) | `5,353.8 MB/s` | Measured on CPU (silicon) |
| **`BDT-ARX-Fast` (FPGA iterative, R=4 @ 250 MHz)** | **`~3,500 MB/s` (28 Gbps)** | Analytical (`56 B / 4 cycles * 250 MHz`) |
| **`BDT-ARX-Fast` (FPGA 4-stage pipeline @ 250 MHz)** | **`~14,000 MB/s` (112 Gbps)** | Analytical (`56 B / 1 cycle * 250 MHz`) |

## Verified Yosys 0.52 Xilinx 7-Series Synthesis (`ROUNDS=16`, CI Run `51749395016`)
| Module | Est. LCs | Total LUTs | `FDCE` FFs | `CARRY4` | `MUXF7 / F8` | I/O Pins | BRAM / DSP |
|---|---:|---:|---:|---:|---:|---:|---:|
| `bdt_arx_v2_core` (`hw/bdt_arx_v2.v`, weak keys) | `4,529` | `5,452` | `1,031` | `82` | `750 / 221` | `1,284` | `0 / 0` |
| `bdt_arx_v3_stream` (`hw/bdt_arx_v3.v`, 64-bit bus) | `2,550` | `2,873` | `1,804` | `67` | `369 / 0` | `135` | `0 / 0` |
| **`bdt_arx_v4_stream` (`hw/bdt_arx_v4.v`, zero-mux H8)** | — | **`2,060`** | **`1,802`** | **`131`** | **`0 / 0`** | **`135`** | **`0 / 0`** |

- `bdt_arx_v4_stream` cuts total Xilinx LUTs by **62.2%** vs. `v0.2` (`5,452 -> 2,060`) and eliminates **100%** of both `MUXF7` and `MUXF8` wide muxes (`0 / 0`).

## Head-to-Head Lattice ECP5-85F Place-and-Route (`nextpnr-ecp5`, CI Run `51751375209`, `CABGA381`, speed `8`)
All 3 streaming RTL cores verified bit-for-bit in `iverilog` (`hw/tb_verify_all.v`: **0 failures** vs. `BDT-ARX v0.4` KAT-0/1, RFC 8439 Section 2.3.2 `ChaCha20`, and `Ascon-128` `p^12(0)` / `p^12(0..4)`):

| Core (64-bit Streaming) | Block | Core Cyc | `COMB` | `FF` | Pins | `F_max` | Crit. Path (L+R) | Core MB/s (Gbps) | MB/s / kLUT |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `ref_chacha20_stream` (`ChaCha20`) | 64 B | 21 | `3,227` | `1,546` | `135` | `58.59 MHz` | `7.56+9.51 ns` | `178.6` (`1.43`) | `55.3` |
| `bdt_arx_v3_stream` (`BDT-16 v0.3`) | 64 B | 17 | `4,930` | `1,804` | `135` | `89.33 MHz` | `3.62+7.58 ns` | `336.3` (`2.69`) | `68.2` |
| **`bdt_arx_v4_stream` (`BDT-16 v0.4`)** | **64 B** | **17** | **`2,891`** | **`1,802`** | **`135`** | **`96.37 MHz`** | **`4.06+6.32 ns`** | **`362.8` (`2.90`)** | **`125.5`** |
| `ref_ascon128_stream` (`Ascon-128`) | 40 B | 13 | `2,046` | `649` | `134` | `219.93 MHz` | `1.25+3.29 ns` | `676.7` (`5.41`) | `330.7` |

*(All 4 cores use **`0` BRAMs and `0` DSPs**. `BDT-ARX-16 v0.4` beats RFC 8439-verified `ChaCha20` by **1.64× `F_max`**, **2.03× core throughput**, **-10.4% LUTs**, and **2.27× MB/s/kLUT** on the exact same FPGA flow. Carry-free bitsliced `Ascon-128` leads on FPGA as expected.)*

*Note: Both Xilinx 7-series Yosys resource counts and Lattice ECP5-85F `nextpnr-ecp5` P&R timing above are real tool measurements (`CHECK`: 0 problems). Table rows below remain historical/analytical context.*
