//! Rubik-Turbo: Zero-Handicap Register-Native 2x2x2 Cube Cipher (64B = 8 x u64).
//!
//! Fixes all 3 scalar CPU handicaps of Rubik-AEAD-Fast:
//!   1. Zero byte packing/unpacking: state lives strictly in 8 x u64 registers (64B).
//!   2. Zero integer division (% 18): uses 1-cycle multiply-shift/mask (& 15).
//!   3. Zero byte-copy loop: applies exact 2x2x2 cube face-twist 4-cycles directly
//!      on the 8 corner u64 registers + parallel independent ARX halves (ILP).

use std::time::Instant;

// Exact 2x2x2 cube face-twist 4-cycles over 8 vertices (000..111)
// 12 directed moves (6 faces x {+90, -90}) + 4 opposite/diagonal double-twists = 16 moves
const FACE_CYCLES: [[usize; 4]; 16] = [
    [0, 1, 3, 2], [2, 3, 1, 0], // Left  (x=0) +/-90
    [4, 5, 7, 6], [6, 7, 5, 4], // Right (x=1) +/-90
    [0, 1, 5, 4], [4, 5, 1, 0], // Down  (y=0) +/-90
    [2, 3, 7, 6], [6, 7, 3, 2], // Up    (y=1) +/-90
    [0, 2, 6, 4], [4, 6, 2, 0], // Back  (z=0) +/-90
    [1, 3, 7, 5], [5, 7, 3, 1], // Front (z=1) +/-90
    [0, 3, 5, 6], [6, 5, 3, 0], // Diagonal twist A
    [1, 2, 4, 7], [7, 4, 2, 1], // Diagonal twist B
];

#[inline(always)]
fn rubik_turbo_block(w: &mut [u64; 8], rk_init: u64, rounds: usize) {
    let mut k = rk_init;
    for _ in 0..rounds {
        // Fast constant-time subkey step (no division)
        k ^= k >> 12;
        k ^= k << 25;
        k ^= k >> 27;
        let rk = k.wrapping_mul(0x2545_F491_4F6C_DD1D);

        // Two independent parallel ARX halves across all 8 corner registers (high ILP)
        w[0] = w[0].wrapping_add(w[1]).wrapping_add(rk);
        w[2] = w[2].wrapping_add(w[3]).wrapping_add(rk.rotate_left(17));
        w[4] = w[4].wrapping_add(w[5]).wrapping_add(rk.rotate_left(31));
        w[6] = w[6].wrapping_add(w[7]).wrapping_add(rk.rotate_left(47));

        w[1] = (w[1] ^ w[0]).rotate_left(13);
        w[3] = (w[3] ^ w[2]).rotate_left(29);
        w[5] = (w[5] ^ w[4]).rotate_left(43);
        w[7] = (w[7] ^ w[6]).rotate_left(53);

        // Register-native exact 4-cycle cube face twist (zero byte copies, zero % division)
        let c = &FACE_CYCLES[(rk as usize) & 15];
        let tmp = w[c[0]];
        w[c[0]] = w[c[3]];
        w[c[3]] = w[c[2]];
        w[c[2]] = w[c[1]];
        w[c[1]] = tmp;
    }
}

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

fn eval_sac(rounds: usize, n_trials: usize) -> f64 {
    let mut flips = 0u64;
    for i in 0..n_trials {
        let mut w1 = [0u64; 8];
        for j in 0..8 {
            w1[j] = (i as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15).wrapping_add(j as u64 * 0x1111_2222_3333_4444);
        }
        let mut w2 = w1;
        w2[i % 8] ^= 1u64 << (i % 64);
        rubik_turbo_block(&mut w1, 0xDEAD_BEEF_CAFE_BABE, rounds);
        rubik_turbo_block(&mut w2, 0xDEAD_BEEF_CAFE_BABE, rounds);
        for j in 0..8 {
            flips += (w1[j] ^ w2[j]).count_ones() as u64;
        }
    }
    (flips as f64) / ((n_trials * 512) as f64) * 100.0
}

fn main() {
    println!("=== Rubik-Turbo (64B Register-Native) vs ChaCha8 & ChaCha20 (Pure Scalar Rust) ===");
    println!("{:<34} | {:>10} | {:>12} | {:>8}", "Cipher (64B block, scalar)", "MB/s", "Blocks/s", "PT SAC %");
    println!("{}", "-".repeat(74));

    let n = 2_000_000usize;
    let mut st = [0x6170_7865u32; 16];
    let mut out = [0u32; 16];
    for &(label, r) in &[("ChaCha20 (scalar, 20 rounds)", 20usize), ("ChaCha8  (scalar, 8 rounds)", 8)] {
        let t0 = Instant::now();
        for i in 0..n {
            st[12] = i as u32;
            chacha_block(&st, &mut out, r);
        }
        std::hint::black_box(&out);
        let dt = t0.elapsed().as_secs_f64();
        println!("{:<34} | {:>10.2} | {:>12.0} | {:>8}", label, (n * 64) as f64 / 1048576.0 / dt, n as f64 / dt, "—");
    }

    let mut w = [0x3C3C_3C3C_3C3C_3C3Cu64; 8];
    for &(label, r) in &[
        ("Rubik-Turbo (64B, R=4)", 4usize),
        ("Rubik-Turbo (64B, R=8)", 8),
        ("Rubik-Turbo (64B, R=12)", 12),
    ] {
        let sac = eval_sac(r, 2_000);
        let t0 = Instant::now();
        for i in 0..n {
            rubik_turbo_block(&mut w, 0x0123_4567_89AB_CDEF ^ (i as u64), r);
        }
        std::hint::black_box(&w);
        let dt = t0.elapsed().as_secs_f64();
        println!(
            "{:<34} | {:>10.2} | {:>12.0} | {:>7.2}%",
            label,
            (n * 64) as f64 / 1048576.0 / dt,
            n as f64 / dt,
            sac
        );
    }
    println!("{}", "-".repeat(74));
}
