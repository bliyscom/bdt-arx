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

## Verified Yosys 0.52 Xilinx 7-Series Synthesis (`ROUNDS=16`, CI Run `51746006000`)
| Module | Est. LCs | Total LUTs | `FDCE` FFs | `CARRY4` | `MUXF7 / F8` | I/O Pins | BRAM / DSP |
|---|---:|---:|---:|---:|---:|---:|---:|
| `bdt_arx_v2_core` (`hw/bdt_arx_v2.v`, weak keys) | `4,529` | `5,452` | `1,031` | `82` | `750 / 221` | `1,284` | `0 / 0` |
| `bdt_arx_v3_core` (`hw/bdt_arx_v3.v`) | — | `3,938` | `1,033` | `66` | `1,263 / 559` | `1,284` | `0 / 0` |
| **`bdt_arx_v3_stream` (`hw/bdt_arx_v3.v`, 64-bit bus)** | **`2,550`** | **`2,873`** | **`1,804`** | **`67`** | **`369 / 0`** | **`135`** | **`0 / 0`** |

- `bdt_arx_v3_stream` slashes total LUTs by **47.3%** (`5,452 -> 2,873`), removes **100%** of `MUXF8` primitives, and cuts top-level pins by **89.5%** (`1,284 -> 135`: `70 IBUF + 65 OBUF`), fitting small Artix-7 devices.
- Core latency: `ROUNDS + 1` cycles (`17` at `R=16`, `21` at `R=20`). Streaming wrapper adds `4` key-load + `8` block-load + `8` output-read cycles (`64`-bit bus).

## Real Place-and-Route Timing: Lattice ECP5-85F (`nextpnr-ecp5`, CI Run `51747270400`)
Placed and routed `bdt_arx_v3_stream` (`ROUNDS=16`, `CABGA381`, speed grade `8`, constraint `50 MHz`):
- **Achieved `F_max`:** **`89.33 MHz`** (`89.3336 MHz`, `PASS` at `50.00 MHz`)
- **Critical path (`clk -> clk`):** **`11.20 ns`** (`3.62 ns` logic / `32.3%` + `7.58 ns` routing / `67.7%`)
- **Utilization:** `4,930 / 83,640` `TRELLIS_COMB` (`5.9%`), `1,804 / 83,640` `TRELLIS_FF` (`2.2%`), `135 / 365` `TRELLIS_IO` (`37.0%`), **`0 / 208` `DP16KD` (BRAM)**, **`0 / 156` `MULT18X18D` (DSP)**
- **Real P&R throughput at `89.33 MHz`:**
  - Core-only (`17` cycles / `64 B`): **`336.3 MB/s` (`2.69 Gbps`)**
  - Full 64-bit streaming bus (`33` cycles / `64 B`, key preloaded): **`173.2 MB/s` (`1.39 Gbps`)**

*Note: Both Xilinx 7-series Yosys resource counts and Lattice ECP5-85F `nextpnr-ecp5` P&R timing above are real tool measurements (`CHECK`: 0 problems). Table rows below remain historical/analytical context.*
