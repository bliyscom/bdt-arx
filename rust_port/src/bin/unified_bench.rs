//! Unified Single-Binary Benchmark Harness for BDT-ARX v0.1 / v0.2 vs. Scalar Baselines.
//!
//! Fixes benchmark methodology critiques:
//!   - All ciphers execute in ONE binary, ONE thermal session, after warmup.
//!   - Reports MEDIAN [MIN, MAX] MB/s across 7 timed trials per variant.
//!   - Measures BOTH register-only throughput AND real 1 MiB CTR buffer XOR encryption
//!     (with Davies-Meyer feedforward) so memory traffic is accounted for.

use std::time::Instant;

const FACE_CYCLES: [[usize; 4]; 16] = [
    [0, 1, 3, 2], [2, 3, 1, 0],
    [4, 5, 7, 6], [6, 7, 5, 4],
    [0, 1, 5, 4], [4, 5, 1, 0],
    [2, 3, 7, 6], [6, 7, 3, 2],
    [0, 2, 6, 4], [4, 6, 2, 0],
    [1, 3, 7, 5], [5, 7, 3, 1],
    [0, 3, 5, 6], [6, 5, 3, 0],
    [1, 2, 4, 7], [7, 4, 2, 1],
];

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
    for i in 0..16 {
        out[i] = x[i].wrapping_add(state[i]);
    }
}

#[inline(always)]
fn ct_gf_mul(mut a: u8, mut b: u8) -> u8 {
    let mut res = 0u8;
    for _ in 0..8 {
        res ^= a & 0u8.wrapping_sub(b & 1);
        a = (a << 1) ^ (0x1B & 0u8.wrapping_sub(a >> 7));
        b >>= 1;
    }
    res
}

#[inline(always)]
fn ct_aes_sbox(a: u8) -> u8 {
    let mut r = 1u8;
    let mut base = a;
    let mut exp = 254u8;
    for _ in 0..8 {
        let bit = 0u8.wrapping_sub(exp & 1);
        let p = ct_gf_mul(r, base);
        r = (r & !bit) ^ (p & bit);
        base = ct_gf_mul(base, base);
        exp >>= 1;
    }
    let inv = r & 0u8.wrapping_sub(((a | 0u8.wrapping_sub(a)) >> 7) & 1);
    inv ^ inv.rotate_left(1) ^ inv.rotate_left(2) ^ inv.rotate_left(3) ^ inv.rotate_left(4) ^ 0x63
}

#[inline(always)]
fn aes256_block_scalar(s: &mut [u8; 16], rkeys: &[[u8; 16]; 15]) {
    for i in 0..16 { s[i] ^= rkeys[0][i]; }
    for r in 1..=14 {
        for b in s.iter_mut() { *b = ct_aes_sbox(*b); }
        let t = *s;
        s[1] = t[5]; s[5] = t[9]; s[9] = t[13]; s[13] = t[1];
        s[2] = t[10]; s[6] = t[14]; s[10] = t[2]; s[14] = t[6];
        s[3] = t[15]; s[7] = t[3]; s[11] = t[7]; s[15] = t[11];
        if r < 14 {
            for col in 0..4 {
                let c = col * 4;
                let (a0, a1, a2, a3) = (s[c], s[c+1], s[c+2], s[c+3]);
                let x = a0 ^ a1 ^ a2 ^ a3;
                s[c]   ^= x ^ ct_gf_mul(a0 ^ a1, 2);
                s[c+1] ^= x ^ ct_gf_mul(a1 ^ a2, 2);
                s[c+2] ^= x ^ ct_gf_mul(a2 ^ a3, 2);
                s[c+3] ^= x ^ ct_gf_mul(a3 ^ a0, 2);
            }
        }
        for i in 0..16 { s[i] ^= rkeys[r][i]; }
    }
}

#[inline(always)]
fn bdt_arx_v1(w: &mut [u64; 8], rk_init: u64, rounds: usize) {
    let mut k = rk_init;
    for _ in 0..rounds {
        k ^= k >> 12;
        k ^= k << 25;
        k ^= k >> 27;
        let rk = k.wrapping_mul(0x2545_F491_4F6C_DD1D);
        w[0] = w[0].wrapping_add(w[1]).wrapping_add(rk);
        w[2] = w[2].wrapping_add(w[3]).wrapping_add(rk.rotate_left(17));
        w[4] = w[4].wrapping_add(w[5]).wrapping_add(rk.rotate_left(31));
        w[6] = w[6].wrapping_add(w[7]).wrapping_add(rk.rotate_left(47));
        w[1] = (w[1] ^ w[0]).rotate_left(13);
        w[3] = (w[3] ^ w[2]).rotate_left(29);
        w[5] = (w[5] ^ w[4]).rotate_left(43);
        w[7] = (w[7] ^ w[6]).rotate_left(53);
        let c = &FACE_CYCLES[(rk as usize) & 15];
        let tmp = w[c[0]];
        w[c[0]] = w[c[3]];
        w[c[3]] = w[c[2]];
        w[c[2]] = w[c[1]];
        w[c[1]] = tmp;
    }
}

#[inline(always)]
fn bdt_arx_v2(w: &mut [u64; 8], key: &[u64; 4], rounds: usize) {
    for r in 0..rounds {
        let rc = NUMS_RC[r % NUMS_RC.len()];
        let rk0 = key[r & 3].wrapping_add(rc);
        let rk1 = key[(r + 1) & 3].wrapping_add(rc.rotate_left(17));
        let rk2 = key[(r + 2) & 3].wrapping_add(rc.rotate_left(31));
        let rk3 = key[(r + 3) & 3].wrapping_add(rc.rotate_left(47));
        w[0] = w[0].wrapping_add(w[1]).wrapping_add(rk0);
        w[2] = w[2].wrapping_add(w[3]).wrapping_add(rk1);
        w[4] = w[4].wrapping_add(w[5]).wrapping_add(rk2);
        w[6] = w[6].wrapping_add(w[7]).wrapping_add(rk3);
        w[1] = (w[1] ^ w[0]).rotate_left(13);
        w[3] = (w[3] ^ w[2]).rotate_left(29);
        w[5] = (w[5] ^ w[4]).rotate_left(43);
        w[7] = (w[7] ^ w[6]).rotate_left(53);
        let c = &FACE_CYCLES[((rk0 ^ rc) as usize) & 15];
        let tmp = w[c[0]];
        w[c[0]] = w[c[3]];
        w[c[3]] = w[c[2]];
        w[c[2]] = w[c[1]];
        w[c[1]] = tmp;
    }
}

#[inline(always)]
fn bdt_arx_v2_x4(ws: &mut [[u64; 8]; 4], key: &[u64; 4], rounds: usize) {
    for r in 0..rounds {
        let rc = NUMS_RC[r % NUMS_RC.len()];
        let rk0 = key[r & 3].wrapping_add(rc);
        let rk1 = key[(r + 1) & 3].wrapping_add(rc.rotate_left(17));
        let rk2 = key[(r + 2) & 3].wrapping_add(rc.rotate_left(31));
        let rk3 = key[(r + 3) & 3].wrapping_add(rc.rotate_left(47));
        let c = &FACE_CYCLES[((rk0 ^ rc) as usize) & 15];
        for lane in 0..4 {
            let w = &mut ws[lane];
            w[0] = w[0].wrapping_add(w[1]).wrapping_add(rk0);
            w[2] = w[2].wrapping_add(w[3]).wrapping_add(rk1);
            w[4] = w[4].wrapping_add(w[5]).wrapping_add(rk2);
            w[6] = w[6].wrapping_add(w[7]).wrapping_add(rk3);
            w[1] = (w[1] ^ w[0]).rotate_left(13);
            w[3] = (w[3] ^ w[2]).rotate_left(29);
            w[5] = (w[5] ^ w[4]).rotate_left(43);
            w[7] = (w[7] ^ w[6]).rotate_left(53);
            let tmp = w[c[0]];
            w[c[0]] = w[c[3]];
            w[c[3]] = w[c[2]];
            w[c[2]] = w[c[1]];
            w[c[1]] = tmp;
        }
    }
}

fn stats(mut vals: Vec<f64>) -> (f64, f64, f64) {
    vals.sort_by(|a, b| a.partial_cmp(b).unwrap());
    (vals[0], vals[vals.len() / 2], vals[vals.len() - 1])
}

fn measure<F: FnMut() -> usize>(label: &str, trials: usize, mut f: F) {
    // 1 warmup trial
    let _ = f();
    let mut mbs = Vec::with_capacity(trials);
    for _ in 0..trials {
        let t0 = Instant::now();
        let bytes = f();
        let dt = t0.elapsed().as_secs_f64();
        mbs.push(bytes as f64 / 1_048_576.0 / dt);
    }
    let (mn, med, mx) = stats(mbs);
    println!("{:<40} | {:>9.2} | [{:>8.2}, {:>8.2}]", label, med, mn, mx);
}

fn main() {
    let trials = 7usize;
    let key_v1: u64 = 0xDEAD_BEEF_CAFE_BABE;
    let key_v2: [u64; 4] = [
        0xDEAD_BEEF_CAFE_BABE,
        0x0123_4567_89AB_CDEF,
        0xFEDC_BA98_7654_3210,
        0xA5A5_5A5A_1357_9BDF,
    ];
    let buf_len = 1_048_576usize; // 1 MiB
    let mut buf = vec![0xA5u8; buf_len];

    println!("=== Unified Single-Binary Pure Scalar Rust Benchmark (7 trials, same session) ===");
    println!("{:<40} | {:>9} | {:>20}", "Variant", "Med MB/s", "[Min, Max] MB/s");
    println!("{}", "-".repeat(75));

    // AES-256 CT
    let rkeys = [[0x5Au8; 16]; 15];
    let mut aes_blk = [0x3Cu8; 16];
    measure("AES-256 (scalar CT, no AES-NI, reg)", trials, || {
        let n = 30_000usize;
        for i in 0..n {
            aes_blk[0] ^= i as u8;
            aes256_block_scalar(&mut aes_blk, &rkeys);
        }
        std::hint::black_box(&aes_blk);
        n * 16
    });

    // ChaCha20 / ChaCha8 scalar reg + CTR 1 MiB
    let mut st = [0x6170_7865u32; 16];
    let mut out = [0u32; 16];
    for &(lbl, r) in &[("ChaCha20 (scalar, reg)", 20usize), ("ChaCha8  (scalar, reg)", 8)] {
        measure(lbl, trials, || {
            let n = 500_000usize;
            for i in 0..n {
                st[12] = i as u32;
                chacha_block(&st, &mut out, r);
            }
            std::hint::black_box(&out);
            n * 64
        });
    }
    measure("ChaCha20 (scalar, 1 MiB CTR XOR)", trials, || {
        let passes = 32usize;
        let blocks = buf_len / 64;
        for p in 0..passes {
            for b in 0..blocks {
                st[12] = (p * blocks + b) as u32;
                chacha_block(&st, &mut out, 20);
                let base = b * 64;
                for j in 0..16 {
                    let bytes = out[j].to_le_bytes();
                    buf[base + j * 4] ^= bytes[0];
                    buf[base + j * 4 + 1] ^= bytes[1];
                    buf[base + j * 4 + 2] ^= bytes[2];
                    buf[base + j * 4 + 3] ^= bytes[3];
                }
            }
        }
        std::hint::black_box(&buf[0]);
        passes * buf_len
    });

    // BDT-ARX v0.1 & v0.2
    for &r in &[16usize, 20] {
        let mut w = [0x3C3C_3C3C_3C3C_3C3Cu64; 8];
        measure(&format!("BDT-ARX-{r} v0.1 (scalar, reg)"), trials, || {
            let n = 500_000usize;
            for i in 0..n {
                bdt_arx_v1(&mut w, key_v1 ^ (i as u64), r);
            }
            std::hint::black_box(&w);
            n * 64
        });
        measure(&format!("BDT-ARX-{r} v0.2 (NUMS scalar, reg)"), trials, || {
            let n = 500_000usize;
            for i in 0..n {
                w[0] ^= i as u64;
                bdt_arx_v2(&mut w, &key_v2, r);
            }
            std::hint::black_box(&w);
            n * 64
        });
        let mut ws = [[0x3C3C_3C3C_3C3C_3C3Cu64; 8]; 4];
        measure(&format!("BDT-ARX-{r} v0.2 (NUMS 4-way, reg)"), trials, || {
            let iters = 125_000usize;
            for i in 0..iters {
                ws[0][0] ^= i as u64;
                ws[1][0] ^= (i as u64).wrapping_add(1);
                ws[2][0] ^= (i as u64).wrapping_add(2);
                ws[3][0] ^= (i as u64).wrapping_add(3);
                bdt_arx_v2_x4(&mut ws, &key_v2, r);
            }
            std::hint::black_box(&ws);
            iters * 4 * 64
        });
        // Real 1 MiB CTR buffer XOR with Davies-Meyer feedforward (4-way ILP)
        measure(&format!("BDT-ARX-{r} v0.2 (4-way, 1 MiB CTR XOR)"), trials, || {
            let passes = 32usize;
            let blocks4 = buf_len / 256;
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
                    bdt_arx_v2_x4(&mut st4, &key_v2, r);
                    let base = b * 256;
                    for lane in 0..4 {
                        let lb = base + lane * 64;
                        for j in 0..8 {
                            let bs = st4[lane][j].wrapping_add(orig[lane][j]).to_le_bytes();
                            for k in 0..8 {
                                buf[lb + j * 8 + k] ^= bs[k];
                            }
                        }
                    }
                }
            }
            std::hint::black_box(&buf[0]);
            passes * buf_len
        });
    }
    println!("{}", "-".repeat(75));
}
