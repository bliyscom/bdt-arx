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

*Note: FPGA/ASIC rows are analytical clock-rate estimates, not yet synthesized on physical silicon. Simulate with `iverilog -o sim bdt_arx.v tb_bdt_arx.v && vvp sim`.*
