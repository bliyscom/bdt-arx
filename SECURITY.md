# Security Policy

## Research Status
**BDT-ARX is an experimental, unaudited research primitive.** It has **not** undergone formal third-party cryptographic evaluation (e.g., MILP/SAT trail bounds, algebraic/Groebner-basis proofs, side-channel power analysis, or NIST SP 800-22 / BigCrush certification).

Do **not** deploy any primitive in this repository to protect production secrets, credentials, financial data, or sensitive communications. Use established, audited standards such as **AES-256-GCM** or **ChaCha20-Poly1305** for production systems.

## Reporting Cryptanalytic Breaks & Vulnerabilities
External cryptanalysis of reduced-round and full-round instances (`BDT-ARX-16`, `BDT-ARX-20`, `Rubik-AEAD-GF256`, `Rubik-AEAD-Fast`) is strongly encouraged.

Please report findings—including differential/linear/integral/algebraic distinguishers, key-recovery attacks, or constant-time violations—by opening a GitHub issue or security advisory in `bliyscom/bdt-arx` with:
- Exact variant and round count (`R`)
- Reproducible proof-of-concept script or parameters
- Observed bias/probability and sample count (`N`)

Verified breaks will be acknowledged and added directly to `SPECIFICATION.md`.
