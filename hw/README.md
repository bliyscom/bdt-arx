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

## Verified Yosys 0.52 Xilinx 7-Series Synthesis (`bdt_arx_v2_core`, `ROUNDS=16`, `NUMS_RC[0..19]` Fixed)
Synthesized in GitHub Actions CI (run `51744571102`, `CHECK`: 0 problems, 2.85s CPU, 179.08 MB RAM) via:
```bash
yosys -p "read_verilog hw/bdt_arx_v2.v; synth_xilinx -top bdt_arx_v2_core -flatten; stat"
```
- **Estimated Logic Cells (LCs):** `4,529`
- **Total LUTs (`LUT1`–`LUT6`):** `5,452` (`LUT6`: `2,212`, `LUT5`: `903`, `LUT4`: `631`, `LUT3`: `783`, `LUT2`: `749`, `LUT1`: `174`)
- **Flip-Flops (`FDCE`):** `1,031` | **Total latency:** `ROUNDS + 1` cycles (`17` at `R=16`, `21` at `R=20`)
- **Carry Chains (`CARRY4`):** `82`
- **Wide Muxes:** `750 MUXF7`, `221 MUXF8`
- **Inverters (`INV`):** `1,032`
- **I/O Buffers:** `771 IBUF`, `513 OBUF`, `1 BUFG` (raw top-level ports; add AXI/streaming wrapper for small FPGAs)
- **Memories / BRAM Bits:** `0` (`0` bits)
- **Total Cells:** `9,854` (`4,074` wires, `16,918` wire bits)

*Note: Resource counts above are real post-synthesis Yosys measurements. FPGA/ASIC throughput rows below are analytical clock-rate estimates pending place-and-route static timing analysis. Simulate `bdt_arx.v` with `iverilog -o sim bdt_arx.v tb_bdt_arx.v && vvp sim`.*
