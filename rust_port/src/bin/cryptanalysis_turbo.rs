//! Real Cryptanalysis Attack Suite + Speed Check on Rubik-Turbo (R = 8, 12, 16, 20).
//!
//! Runs:
//!   1. Differential Trail Search (100,000 pairs, 1-bit input diff)
//!   2. Single-Bit Linear Correlation (50,000 pairs)
//!   3. Related-Key Distinguisher (1-bit key diff, 50,000 pairs)
//!   4. Integral / Higher-Order Differential Cube Test (4-bit and 8-bit cubes)
//!   5. Live Throughput (MB/s) at each round count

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

#[inline(always)]
fn rubik_turbo_block(w: &mut [u64; 8], rk_init: u64, rounds: usize) {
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
fn rng_next(st: &mut u64) -> u64 {
    let mut x = *st;
    x ^= x >> 12;
    x ^= x << 25;
    x ^= x >> 27;
    *st = x;
    x.wrapping_mul(0x2545_F491_4F6C_DD1D)
}

fn fill_w(w: &mut [u64; 8], st: &mut u64) {
    for v in w.iter_mut() {
        *v = rng_next(st);
    }
}

fn main() {
    let key: u64 = 0xDEAD_BEEF_CAFE_BABE;
    println!("=== Real Cryptanalysis Attack Suite: Rubik-Turbo (R = 8, 12, 16, 20) ===\n");

    for &rounds in &[8usize, 12, 16, 20] {
        // Throughput
        let mut bw = [0x3C3C_3C3C_3C3C_3C3Cu64; 8];
        let n_sp = 1_000_000usize;
        let t0 = Instant::now();
        for i in 0..n_sp {
            rubik_turbo_block(&mut bw, key ^ (i as u64), rounds);
        }
        std::hint::black_box(&bw);
        let mb_s = (n_sp * 64) as f64 / 1048576.0 / t0.elapsed().as_secs_f64();
        println!("--- Rounds R = {rounds}  ({mb_s:.2} MB/s pure scalar Rust) ---");

        // 1. Differential (100K pairs, flip bit 0 of word 0)
        let n_diff = 100_000usize;
        let mut counts = [0u64; 512];
        let mut rng = 0x1234_5678_9ABC_DEF0u64 ^ (rounds as u64);
        for _ in 0..n_diff {
            let mut w1 = [0u64; 8];
            fill_w(&mut w1, &mut rng);
            let mut w2 = w1;
            w2[0] ^= 1;
            rubik_turbo_block(&mut w1, key, rounds);
            rubik_turbo_block(&mut w2, key, rounds);
            for j in 0..8 {
                let d = w1[j] ^ w2[j];
                for bit in 0..64 {
                    counts[j * 64 + bit] += (d >> bit) & 1;
                }
            }
        }
        let max_diff = counts
            .iter()
            .map(|&c| ((c as f64 / n_diff as f64) - 0.5).abs())
            .fold(0.0f64, f64::max);
        let mean_p = counts.iter().sum::<u64>() as f64 / (n_diff * 512) as f64;
        println!(
            "  [1] Differential (100K pairs): mean_P={mean_p:.4}, max|P-0.5|={max_diff:.4} -> {}",
            if max_diff < 0.02 { "RESISTANT" } else { "BROKEN/BIASED" }
        );

        // 2. Linear Bias (50K pairs)
        let n_lin = 50_000usize;
        let mut eq = [0u64; 512];
        let mut rng2 = 0x0F1E_2D3C_4B5A_6978u64 ^ (rounds as u64);
        for _ in 0..n_lin {
            let mut w = [0u64; 8];
            fill_w(&mut w, &mut rng2);
            let in_b = w[0] & 1;
            rubik_turbo_block(&mut w, key, rounds);
            for j in 0..8 {
                for bit in 0..64 {
                    eq[j * 64 + bit] += in_b ^ ((w[j] >> bit) & 1);
                }
            }
        }
        let max_lin = eq
            .iter()
            .map(|&c| (2.0 * (c as f64 / n_lin as f64) - 1.0).abs())
            .fold(0.0f64, f64::max);
        println!(
            "  [2] Linear Bias  (50K pairs):  max|corr|={max_lin:.4} -> {}",
            if max_lin < 0.03 { "RESISTANT" } else { "BROKEN/BIASED" }
        );

        // 3. Related-Key (50K pairs, key ^ 1)
        let n_rk = 50_000usize;
        let mut rkc = [0u64; 512];
        let mut rng3 = 0xAABB_CCDD_EEFF_0011u64 ^ (rounds as u64);
        for _ in 0..n_rk {
            let mut w1 = [0u64; 8];
            fill_w(&mut w1, &mut rng3);
            let mut w2 = w1;
            rubik_turbo_block(&mut w1, key, rounds);
            rubik_turbo_block(&mut w2, key ^ 1, rounds);
            for j in 0..8 {
                let d = w1[j] ^ w2[j];
                for bit in 0..64 {
                    rkc[j * 64 + bit] += (d >> bit) & 1;
                }
            }
        }
        let max_rk = rkc
            .iter()
            .map(|&c| ((c as f64 / n_rk as f64) - 0.5).abs())
            .fold(0.0f64, f64::max);
        println!(
            "  [3] Related-Key  (50K pairs):  max|P-0.5|={max_rk:.4} -> {}",
            if max_rk < 0.025 { "RESISTANT" } else { "BROKEN/BIASED" }
        );

        // 4. Integral Cube (4-bit and 8-bit cubes)
        for &cb in &[4usize, 8] {
            let sz = 1usize << cb;
            let mut xs = [0u64; 8];
            for v in 0..sz {
                let mut w = [0x5A5A_5A5A_5A5A_5A5Au64; 8];
                w[0] = v as u64;
                rubik_turbo_block(&mut w, key, rounds);
                for j in 0..8 {
                    xs[j] ^= w[j];
                }
            }
            let zbytes: usize = xs
                .iter()
                .map(|word| word.to_le_bytes().iter().filter(|&&b| b == 0).count())
                .sum();
            println!(
                "  [4] Integral Cube ({cb}-bit, {sz} pts): zero_bytes={zbytes}/64 -> {}",
                if zbytes <= 2 { "RESISTANT" } else { "INTEGRAL PROPERTY FOUND" }
            );
        }
        println!();
    }
}
