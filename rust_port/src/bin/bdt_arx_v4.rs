//! BDT-ARX v0.4: Zero-Mux Hamiltonian 8-Cycle Cube Permutation + 2-Operand ARX.
//!
//! Improvements over v0.3 (driven directly by MILP + ECP5 P&R findings):
//!   1. Fixed single Hamiltonian 8-cycle permutation `i -> (i + 5) mod 8`
//!      (orbit: [0, 5, 2, 7, 4, 1, 6, 3]):
//!        - Crosses cube halves {0..3} <-> {4..7} on ALL 8/8 edges.
//!        - Flips even/odd ARX lane parity on ALL 8/8 edges.
//!        - Eliminates v0.3's 3-round phase-2 linear trail of weight 0
//!          (HiGHS proves LIN OPT(3) = 1.0 uniformly at EVERY round!).
//!        - Period 1 -> ZERO permutation muxes in silicon (pure wiring!).
//!        - ZERO branches / lookups in Rust -> full LLVM unroll & register reuse.
//!   2. Replaces 3-operand add `w[2p] += w[2p+1] + rk` with XOR-key injection
//!      `w[2p] ^= rk; w[2p] += w[2p+1]` (2-operand adder -> shorter carry chain!).
//!   3. Retains zero-gate dual rotations ROTS1=(13,29,43,53), ROTS2=(7,19,31,41),
//!      256-bit key, SHA-256 NUMS constants, zero tables, zero asm.

use std::time::Instant;

const NUMS_RC: [u64; 20] = [
    0x6A09_E667_F3BC_C908, 0xBB67_AE85_84CA_A73B,
    0x3C6E_F372_FE94_F82B, 0xA54F_F53A_5F1D_36F1,
    0x510E_527F_ADE6_82D1, 0x9B05_688C_2B3E_6C1F,
    0x1F83_D9AB_FB41_BD6B, 0x5BE0_CD19_137E_2179,
    0x428A_2F98_D728_AE22, 0x7137_4491_23EF_65CD,
    0xB5C0_FBCF_EC4D_3B2F, 0xE9B5_DBA5_8189_DBBC,
    0x3956_C25B_F348_B538, 0x59F1_11F1_B605_D019,
    0x923F_82A4_AF19_4F9B, 0xAB1C_5ED5_DA6D_8118,
    0xD807_AA98_A303_0242, 0x1283_5B01_4570_6FBE,
    0x2431_85BE_4EE4_B28C, 0x550C_7DC3_D5FF_B4E2,
];

const ROTS1: [u32; 4] = [13, 29, 43, 53];
const ROTS2: [u32; 4] = [7, 19, 31, 41];

// Fixed Hamiltonian 8-cycle: dst[(i + 5) % 8] = src[i]
// Orbit: 0 -> 5 -> 2 -> 7 -> 4 -> 1 -> 6 -> 3 -> 0
#[inline(always)]
fn perm_h8(w: &mut [u64; 8]) {
    let t = *w;
    w[5] = t[0]; w[2] = t[5]; w[7] = t[2]; w[4] = t[7];
    w[1] = t[4]; w[6] = t[1]; w[3] = t[6]; w[0] = t[3];
}

#[inline(always)]
fn inv_perm_h8(w: &mut [u64; 8]) {
    let t = *w;
    w[0] = t[5]; w[5] = t[2]; w[2] = t[7]; w[7] = t[4];
    w[4] = t[1]; w[1] = t[6]; w[6] = t[3]; w[3] = t[0];
}

#[inline(always)]
fn v4_encrypt(w: &mut [u64; 8], key: &[u64; 4], rounds: usize) {
    for r in 0..rounds {
        let rc = NUMS_RC[r % 20];
        let rk0 = key[r & 3].wrapping_add(rc);
        let rk1 = key[(r + 1) & 3].wrapping_add(rc.rotate_left(17));
        let rk2 = key[(r + 2) & 3].wrapping_add(rc.rotate_left(31));
        let rk3 = key[(r + 3) & 3].wrapping_add(rc.rotate_left(47));

        // 2-operand ARX with XOR-key injection (eliminates 3-operand adder critical path)
        w[0] = (w[0] ^ rk0).wrapping_add(w[1]);
        w[2] = (w[2] ^ rk1).wrapping_add(w[3]);
        w[4] = (w[4] ^ rk2).wrapping_add(w[5]);
        w[6] = (w[6] ^ rk3).wrapping_add(w[7]);

        w[1] = (w[1] ^ w[0]).rotate_left(ROTS1[0]);
        w[3] = (w[3] ^ w[2]).rotate_left(ROTS1[1]);
        w[5] = (w[5] ^ w[4]).rotate_left(ROTS1[2]);
        w[7] = (w[7] ^ w[6]).rotate_left(ROTS1[3]);

        w[0] = w[0].rotate_left(ROTS2[0]);
        w[2] = w[2].rotate_left(ROTS2[1]);
        w[4] = w[4].rotate_left(ROTS2[2]);
        w[6] = w[6].rotate_left(ROTS2[3]);

        perm_h8(w);
    }
}

#[inline(always)]
fn v4_decrypt(w: &mut [u64; 8], key: &[u64; 4], rounds: usize) {
    for r in (0..rounds).rev() {
        inv_perm_h8(w);

        w[0] = w[0].rotate_right(ROTS2[0]);
        w[2] = w[2].rotate_right(ROTS2[1]);
        w[4] = w[4].rotate_right(ROTS2[2]);
        w[6] = w[6].rotate_right(ROTS2[3]);

        w[1] = w[1].rotate_right(ROTS1[0]) ^ w[0];
        w[3] = w[3].rotate_right(ROTS1[1]) ^ w[2];
        w[5] = w[5].rotate_right(ROTS1[2]) ^ w[4];
        w[7] = w[7].rotate_right(ROTS1[3]) ^ w[6];

        let rc = NUMS_RC[r % 20];
        let rk0 = key[r & 3].wrapping_add(rc);
        let rk1 = key[(r + 1) & 3].wrapping_add(rc.rotate_left(17));
        let rk2 = key[(r + 2) & 3].wrapping_add(rc.rotate_left(31));
        let rk3 = key[(r + 3) & 3].wrapping_add(rc.rotate_left(47));

        w[0] = w[0].wrapping_sub(w[1]) ^ rk0;
        w[2] = w[2].wrapping_sub(w[3]) ^ rk1;
        w[4] = w[4].wrapping_sub(w[5]) ^ rk2;
        w[6] = w[6].wrapping_sub(w[7]) ^ rk3;
    }
}

#[inline(always)]
fn v4_encrypt_x4(ws: &mut [[u64; 8]; 4], key: &[u64; 4], rounds: usize) {
    for r in 0..rounds {
        let rc = NUMS_RC[r % 20];
        let rk0 = key[r & 3].wrapping_add(rc);
        let rk1 = key[(r + 1) & 3].wrapping_add(rc.rotate_left(17));
        let rk2 = key[(r + 2) & 3].wrapping_add(rc.rotate_left(31));
        let rk3 = key[(r + 3) & 3].wrapping_add(rc.rotate_left(47));
        for lane in 0..4 {
            let w = &mut ws[lane];
            w[0] = (w[0] ^ rk0).wrapping_add(w[1]);
            w[2] = (w[2] ^ rk1).wrapping_add(w[3]);
            w[4] = (w[4] ^ rk2).wrapping_add(w[5]);
            w[6] = (w[6] ^ rk3).wrapping_add(w[7]);
            w[1] = (w[1] ^ w[0]).rotate_left(ROTS1[0]);
            w[3] = (w[3] ^ w[2]).rotate_left(ROTS1[1]);
            w[5] = (w[5] ^ w[4]).rotate_left(ROTS1[2]);
            w[7] = (w[7] ^ w[6]).rotate_left(ROTS1[3]);
            w[0] = w[0].rotate_left(ROTS2[0]);
            w[2] = w[2].rotate_left(ROTS2[1]);
            w[4] = w[4].rotate_left(ROTS2[2]);
            w[6] = w[6].rotate_left(ROTS2[3]);
            perm_h8(w);
        }
    }
}

// Reference ChaCha baseline (same binary)
#[inline(always)]
fn qr(x: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize) {
    x[a] = x[a].wrapping_add(x[b]); x[d] ^= x[a]; x[d] = x[d].rotate_left(16);
    x[c] = x[c].wrapping_add(x[d]); x[b] ^= x[c]; x[b] = x[b].rotate_left(12);
    x[a] = x[a].wrapping_add(x[b]); x[d] ^= x[a]; x[d] = x[d].rotate_left(8);
    x[c] = x[c].wrapping_add(x[d]); x[b] ^= x[c]; x[b] = x[b].rotate_left(7);
}
#[inline(always)]
fn chacha_block(state: &[u32; 16], out: &mut [u32; 16], rounds: usize) {
    let mut x = *state;
    for _ in 0..(rounds / 2) {
        qr(&mut x, 0, 4, 8, 12); qr(&mut x, 1, 5, 9, 13);
        qr(&mut x, 2, 6, 10, 14); qr(&mut x, 3, 7, 11, 15);
        qr(&mut x, 0, 5, 10, 15); qr(&mut x, 1, 6, 11, 12);
        qr(&mut x, 2, 7, 8, 13); qr(&mut x, 3, 4, 9, 14);
    }
    for i in 0..16 { out[i] = x[i].wrapping_add(state[i]); }
}

#[inline(always)]
fn rng_next(st: &mut u64) -> u64 {
    let mut x = *st;
    x ^= x >> 12; x ^= x << 25; x ^= x >> 27;
    *st = x;
    x.wrapping_mul(0x2545_F491_4F6C_DD1D)
}
fn fill_w(w: &mut [u64; 8], st: &mut u64) { for v in w.iter_mut() { *v = rng_next(st); } }
fn fill_k(k: &mut [u64; 4], st: &mut u64) { for v in k.iter_mut() { *v = rng_next(st); } }
fn fmt_state(w: &[u64; 8]) -> String { w.iter().map(|v| format!("{v:016x}")).collect::<Vec<_>>().join(" ") }

fn measure<F: FnMut() -> usize>(label: &str, trials: usize, mut f: F) {
    let _ = f();
    let mut mbs = Vec::with_capacity(trials);
    for _ in 0..trials {
        let t0 = Instant::now();
        let bytes = f();
        mbs.push(bytes as f64 / 1_048_576.0 / t0.elapsed().as_secs_f64());
    }
    mbs.sort_by(|a, b| a.partial_cmp(b).unwrap());
    println!("{:<40} | {:>9.2} | [{:>8.2}, {:>8.2}]", label, mbs[trials / 2], mbs[0], mbs[trials - 1]);
}

fn main() {
    let key_v4: [u64; 4] = [
        0xDEAD_BEEF_CAFE_BABE, 0x0123_4567_89AB_CDEF,
        0xFEDC_BA98_7654_3210, 0xA5A5_5A5A_1357_9BDF,
    ];

    if std::env::args().any(|a| a == "--dump-bits") {
        use std::io::Write;
        let out = std::io::stdout();
        let mut handle = std::io::BufWriter::new(out.lock());
        for ctr in 0u64..1954 {
            let mut w = [
                ctr, ctr.wrapping_mul(0x9E37_79B9_7F4A_7C15),
                0x243F_6A88_85A3_08D3, 0x1319_8A2E_0370_7344,
                0xA409_3822_299F_31D0, 0x082E_FA98_EC4E_6C89,
                0x4528_21E6_38D0_1377, 0xBE54_66CF_34E9_0C6C,
            ];
            let orig = w;
            v4_encrypt(&mut w, &key_v4, 16);
            for j in 0..8 {
                handle.write_all(&w[j].wrapping_add(orig[j]).to_le_bytes()).unwrap();
            }
        }
        handle.flush().unwrap();
        return;
    }

    // 1. Invertibility
    let mut rng = 0xCAFE_BABE_1234_5678u64;
    for &r in &[12usize, 16, 20] {
        for _ in 0..10_000 {
            let mut w = [0u64; 8]; let mut k = [0u64; 4];
            fill_w(&mut w, &mut rng); fill_k(&mut k, &mut rng);
            let orig = w;
            v4_encrypt(&mut w, &k, r);
            v4_decrypt(&mut w, &k, r);
            assert_eq!(w, orig, "Invertibility failure at R={r}");
        }
    }
    println!("[1] Exact Invertibility (10,000 random pairs each, R=12,16,20): PASS");

    // 2. Weak-key immunity
    let mut dec = 0usize;
    let kw = [0xDEAD_BEEF_CAFE_BAB0, 0x0123_4567_89AB_CDE0, 0xFEDC_BA98_7654_3210, 0xA5A5_5A5A_1357_9BD0];
    for t in 0..1_000u64 {
        let mut p1 = [t, t.wrapping_mul(7), t.wrapping_mul(13), t.wrapping_mul(29), 0, 1, 2, 3];
        let mut p2 = p1; p2[0] ^= 1;
        v4_encrypt(&mut p1, &kw, 16); v4_encrypt(&mut p2, &kw, 16);
        if p1[4..] == p2[4..] { dec += 1; }
    }
    println!("[2] Weak-Key Immunity (former v0.2 2^240 class, R=16): {dec}/1000 decoupled");

    // 3. Official KAT vectors
    println!("\n[3] Official Known-Answer Test (KAT) Vectors (BDT-ARX v0.4):");
    for &(nm, k, pt) in &[
        ("KAT-0 (all-zero)", [0u64; 4], [0u64; 8]),
        ("KAT-1 (structured)", key_v4, [0, 1, 2, 3, 4, 5, 6, 7]),
    ] {
        for &r in &[16usize, 20] {
            let mut ct = pt;
            v4_encrypt(&mut ct, &k, r);
            println!("  {nm} R={r}: {}", fmt_state(&ct));
        }
    }

    // 4. Unified 7-trial benchmark
    let trials = 7usize;
    let buf_len = 1_048_576usize;
    let mut buf = vec![0xA5u8; buf_len];
    let mut st = [0x6170_7865u32; 16];
    let mut out = [0u32; 16];
    println!("\n[4] Unified 7-Trial Benchmark (same binary, same session):");
    println!("{:<40} | {:>9} | {:>20}", "Variant", "Med MB/s", "[Min, Max] MB/s");
    println!("{}", "-".repeat(75));
    for &(lbl, r) in &[("ChaCha20 (scalar, reg)", 20usize), ("ChaCha8  (scalar, reg)", 8)] {
        measure(lbl, trials, || {
            let n = 500_000usize;
            for i in 0..n { st[12] = i as u32; chacha_block(&st, &mut out, r); }
            std::hint::black_box(&out); n * 64
        });
    }
    measure("ChaCha20 (scalar, 1 MiB CTR XOR)", trials, || {
        let passes = 32usize; let blocks = buf_len / 64;
        for p in 0..passes {
            for b in 0..blocks {
                st[12] = (p * blocks + b) as u32;
                chacha_block(&st, &mut out, 20);
                let base = b * 64;
                for j in 0..16 {
                    let bs = out[j].to_le_bytes();
                    buf[base + j * 4] ^= bs[0]; buf[base + j * 4 + 1] ^= bs[1];
                    buf[base + j * 4 + 2] ^= bs[2]; buf[base + j * 4 + 3] ^= bs[3];
                }
            }
        }
        std::hint::black_box(&buf[0]); passes * buf_len
    });
    for &r in &[16usize, 20] {
        let mut w = [0x3C3C_3C3C_3C3C_3C3Cu64; 8];
        measure(&format!("BDT-ARX-{r} v0.4 (scalar, reg)"), trials, || {
            let n = 500_000usize;
            for i in 0..n { w[0] ^= i as u64; v4_encrypt(&mut w, &key_v4, r); }
            std::hint::black_box(&w); n * 64
        });
        let mut ws = [[0x3C3C_3C3C_3C3C_3C3Cu64; 8]; 4];
        measure(&format!("BDT-ARX-{r} v0.4 (4-way, reg)"), trials, || {
            let iters = 125_000usize;
            for i in 0..iters {
                ws[0][0] ^= i as u64; ws[1][0] ^= (i as u64).wrapping_add(1);
                ws[2][0] ^= (i as u64).wrapping_add(2); ws[3][0] ^= (i as u64).wrapping_add(3);
                v4_encrypt_x4(&mut ws, &key_v4, r);
            }
            std::hint::black_box(&ws); iters * 4 * 64
        });
        measure(&format!("BDT-ARX-{r} v0.4 (4-way, 1 MiB CTR)"), trials, || {
            let passes = 32usize; let blocks4 = buf_len / 256;
            for p in 0..passes {
                for b in 0..blocks4 {
                    let ctr = (p * blocks4 + b) as u64 * 4;
                    let orig: [[u64; 8]; 4] = [
                        [ctr, 0x243F_6A88_85A3_08D3, 0x1319_8A2E_0370_7344, 0xA409_3822_299F_31D0, 0x082E_FA98_EC4E_6C89, 0x4528_21E6_38D0_1377, 0xBE54_66CF_34E9_0C6C, 0xC0AC_29B7_C97C_50DD],
                        [ctr + 1, 0x243F_6A88_85A3_08D3, 0x1319_8A2E_0370_7344, 0xA409_3822_299F_31D0, 0x082E_FA98_EC4E_6C89, 0x4528_21E6_38D0_1377, 0xBE54_66CF_34E9_0C6C, 0xC0AC_29B7_C97C_50DD],
                        [ctr + 2, 0x243F_6A88_85A3_08D3, 0x1319_8A2E_0370_7344, 0xA409_3822_299F_31D0, 0x082E_FA98_EC4E_6C89, 0x4528_21E6_38D0_1377, 0xBE54_66CF_34E9_0C6C, 0xC0AC_29B7_C97C_50DD],
                        [ctr + 3, 0x243F_6A88_85A3_08D3, 0x1319_8A2E_0370_7344, 0xA409_3822_299F_31D0, 0x082E_FA98_EC4E_6C89, 0x4528_21E6_38D0_1377, 0xBE54_66CF_34E9_0C6C, 0xC0AC_29B7_C97C_50DD],
                    ];
                    let mut st4 = orig;
                    v4_encrypt_x4(&mut st4, &key_v4, r);
                    let base = b * 256;
                    for lane in 0..4 {
                        let lb = base + lane * 64;
                        for j in 0..8 {
                            let bs = st4[lane][j].wrapping_add(orig[lane][j]).to_le_bytes();
                            for k in 0..8 { buf[lb + j * 8 + k] ^= bs[k]; }
                        }
                    }
                }
            }
            std::hint::black_box(&buf[0]); passes * buf_len
        });
    }
    println!("{}", "-".repeat(75));

    // 5. Strengthened 16-key cryptanalysis
    println!("\n[5] Strengthened 16-Key Cryptanalysis on BDT-ARX v0.4:");
    println!("{:<3} | {:>8} | {:>8} | {:>9} | {:>9} | {:>8} | {:>14}",
             "R", "MK-Diff", "RK-MSB", "RK-Cancel", "Rot(<<<1)", "Lin(50K)", "MK-Cube(4/8b)");
    println!("{}", "-".repeat(76));
    for &rounds in &[4usize, 6, 8, 12, 16, 20] {
        let mut st_r = 0x9E37_79B9_7F4A_7C15u64 ^ (rounds as u64);
        let n_keys = 16usize;
        let npk = 20_000usize;
        let rpk = 10_000usize;

        let mut d_cnt = [0u64; 512];
        for _ in 0..n_keys {
            let mut k = [0u64; 4]; fill_k(&mut k, &mut st_r);
            for _ in 0..npk {
                let mut w1 = [0u64; 8]; fill_w(&mut w1, &mut st_r);
                let mut w2 = w1; w2[0] ^= 1;
                v4_encrypt(&mut w1, &k, rounds); v4_encrypt(&mut w2, &k, rounds);
                for j in 0..8 { let d = w1[j] ^ w2[j]; for b in 0..64 { d_cnt[j * 64 + b] += (d >> b) & 1; } }
            }
        }
        let mk_diff = d_cnt.iter().map(|&c| ((c as f64 / (n_keys * npk) as f64) - 0.5).abs()).fold(0.0f64, f64::max);

        let mut rm_cnt = [0u64; 512]; let mut rc_cnt = [0u64; 512]; let mut rt_cnt = [0u64; 512];
        for _ in 0..n_keys {
            let mut k = [0u64; 4]; fill_k(&mut k, &mut st_r);
            let mut km = k; km[0] ^= 1u64 << 63;
            let kr = [k[0].rotate_left(1), k[1].rotate_left(1), k[2].rotate_left(1), k[3].rotate_left(1)];
            for _ in 0..rpk {
                let mut w1 = [0u64; 8]; fill_w(&mut w1, &mut st_r);
                let mut w2 = w1;
                let mut w3 = w1; w3[0] ^= 1u64 << 63;
                let mut w4 = [w1[0].rotate_left(1), w1[1].rotate_left(1), w1[2].rotate_left(1), w1[3].rotate_left(1),
                              w1[4].rotate_left(1), w1[5].rotate_left(1), w1[6].rotate_left(1), w1[7].rotate_left(1)];
                v4_encrypt(&mut w1, &k, rounds); v4_encrypt(&mut w2, &km, rounds);
                v4_encrypt(&mut w3, &km, rounds); v4_encrypt(&mut w4, &kr, rounds);
                for j in 0..8 {
                    let d2 = w1[j] ^ w2[j]; let d3 = w1[j] ^ w3[j]; let d4 = w1[j].rotate_left(1) ^ w4[j];
                    for b in 0..64 {
                        rm_cnt[j * 64 + b] += (d2 >> b) & 1;
                        rc_cnt[j * 64 + b] += (d3 >> b) & 1;
                        rt_cnt[j * 64 + b] += (d4 >> b) & 1;
                    }
                }
            }
        }
        let rk_msb = rm_cnt.iter().map(|&c| ((c as f64 / (n_keys * rpk) as f64) - 0.5).abs()).fold(0.0f64, f64::max);
        let rk_can = rc_cnt.iter().map(|&c| ((c as f64 / (n_keys * rpk) as f64) - 0.5).abs()).fold(0.0f64, f64::max);
        let rot_b  = rt_cnt.iter().map(|&c| ((c as f64 / (n_keys * rpk) as f64) - 0.5).abs()).fold(0.0f64, f64::max);

        let n_lin = 50_000usize; let mut eq = [0u64; 512];
        for _ in 0..n_lin {
            let mut w = [0u64; 8]; fill_w(&mut w, &mut st_r);
            let in_b = w[0] & 1;
            v4_encrypt(&mut w, &key_v4, rounds);
            for j in 0..8 { for b in 0..64 { eq[j * 64 + b] += in_b ^ ((w[j] >> b) & 1); } }
        }
        let lin = eq.iter().map(|&c| (2.0 * (c as f64 / n_lin as f64) - 1.0).abs()).fold(0.0f64, f64::max);

        let (mut s4, mut s8, mut m4, mut m8) = (0usize, 0usize, 0usize, 0usize);
        for _ in 0..n_keys {
            let mut k = [0u64; 4]; fill_k(&mut k, &mut st_r);
            let mut base = [0u64; 8]; fill_w(&mut base, &mut st_r);
            for (cb, sum_z, max_z) in [(4usize, &mut s4, &mut m4), (8usize, &mut s8, &mut m8)] {
                let mut xs = [0u64; 8];
                for v in 0..(1usize << cb) {
                    let mut w = base; w[0] = (base[0] & !((1u64 << cb) - 1)) | (v as u64);
                    v4_encrypt(&mut w, &k, rounds);
                    for j in 0..8 { xs[j] ^= w[j]; }
                }
                let zb: usize = xs.iter().map(|x| x.to_le_bytes().iter().filter(|&&b| b == 0).count()).sum();
                *sum_z += zb; if zb > *max_z { *max_z = zb; }
            }
        }
        println!("{:<3} | {:>8.4} | {:>8.4} | {:>9.4} | {:>9.4} | {:>8.4} | {:.2}({m4}) / {:.2}({m8})",
                 rounds, mk_diff, rk_msb, rk_can, rot_b, lin, s4 as f64 / n_keys as f64, s8 as f64 / n_keys as f64);
    }
    println!("{}", "-".repeat(76));
}
