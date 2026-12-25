//! Real Cryptanalysis Attack Suite on Reduced-Round Rubik-AEAD-Fast (R = 1, 2, 4).
//!
//! Executes the exact attacks listed in SPECIFICATION.md Section 5:
//!   1. Differential Trail Search (100,000 pairs, 1-bit input diff)
//!   2. Single-Bit Linear Correlation (LAT sample, 50,000 pairs)
//!   3. Related-Key Distinguisher (1-bit key diff, 50,000 pairs)
//!   4. Integral / Higher-Order Differential Cube Test (4-bit and 8-bit cubes)

const BLOCK_SIZE: usize = 56;
const NUM_MOVES: usize = 18;

fn build_cube_moves() -> [[u8; BLOCK_SIZE]; NUM_MOVES] {
    const K: usize = 4;
    const M: usize = 3;
    let mut coords = [[0usize; 3]; BLOCK_SIZE];
    let mut c2i = [[[0usize; K]; K]; K];
    let mut n = 0usize;
    for x in 0..K {
        for y in 0..K {
            for z in 0..K {
                if x == 0 || x == M || y == 0 || y == M || z == 0 || z == M {
                    coords[n] = [x, y, z];
                    c2i[x][y][z] = n;
                    n += 1;
                }
            }
        }
    }
    let mut base = [[0u8; BLOCK_SIZE]; 6];
    let mut f = 0usize;
    for axis in 0..3 {
        for &val in &[0usize, M] {
            for i in 0..BLOCK_SIZE {
                base[f][i] = i as u8;
            }
            for i in 0..BLOCK_SIZE {
                let [a, b, c] = coords[i];
                if coords[i][axis] != val {
                    continue;
                }
                let (na, nb, nc) = match axis {
                    0 => (a, M - c, b),
                    1 => (c, b, M - a),
                    _ => (M - b, a, c),
                };
                base[f][c2i[na][nb][nc]] = i as u8;
            }
            f += 1;
        }
    }
    let mut moves = [[0u8; BLOCK_SIZE]; NUM_MOVES];
    for i in 0..6 {
        moves[i] = base[i];
        for j in 0..BLOCK_SIZE {
            moves[6 + i][base[i][j] as usize] = j as u8;
            moves[12 + i][j] = base[i][base[i][j] as usize];
        }
    }
    moves
}

#[inline(always)]
fn arx_mix_56(s: &mut [u8; BLOCK_SIZE], rk: u64) {
    let mut w = [0u64; 7];
    for i in 0..7 {
        w[i] = u64::from_le_bytes(s[i * 8..(i + 1) * 8].try_into().unwrap());
    }
    for i in 0..7 {
        let j = (i + 1) % 7;
        w[i] = w[i].wrapping_add(w[j]).wrapping_add(rk.rotate_left((i * 9) as u32));
        w[j] = (w[j] ^ w[i]).rotate_left(13 + (i as u32) * 3);
        w[i] = w[i].wrapping_add(w[(i + 3) % 7]);
    }
    for i in 0..7 {
        s[i * 8..(i + 1) * 8].copy_from_slice(&w[i].to_le_bytes());
    }
}

#[inline(always)]
fn permute_r(s: &mut [u8; BLOCK_SIZE], moves: &[[u8; BLOCK_SIZE]; NUM_MOVES], key: u64, rounds: usize) {
    let mut tmp = [0u8; BLOCK_SIZE];
    let mut st = key ^ 0x9E37_79B9_7F4A_7C15;
    for _ in 0..rounds {
        st ^= st >> 12;
        st ^= st << 25;
        st ^= st >> 27;
        let rk = st.wrapping_mul(0x2545_F491_4F6C_DD1D);
        arx_mix_56(s, rk);
        let m = (rk % (NUM_MOVES as u64)) as usize;
        for i in 0..BLOCK_SIZE {
            tmp[i] = s[moves[m][i] as usize];
        }
        *s = tmp;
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

fn fill_rand(s: &mut [u8; BLOCK_SIZE], st: &mut u64) {
    for chunk in s.chunks_exact_mut(8) {
        chunk.copy_from_slice(&rng_next(st).to_le_bytes());
    }
}

fn main() {
    let moves = build_cube_moves();
    let key: u64 = 0xDEAD_BEEF_CAFE_BABE;
    let out_bits = BLOCK_SIZE * 8; // 448 bits

    println!("=== Real Cryptanalysis Attack Suite: Rubik-AEAD-Fast (R = 1, 2, 4) ===\n");

    for &rounds in &[1usize, 2, 4] {
        println!("--- Rounds R = {rounds} ---");

        // 1. Differential Trail Search (100,000 pairs, flip bit 0 of byte 0)
        let n_diff = 100_000usize;
        let mut counts = vec![0u64; out_bits];
        let mut rng = 0x1234_5678_9ABC_DEF0u64 ^ (rounds as u64);
        for _ in 0..n_diff {
            let mut p1 = [0u8; BLOCK_SIZE];
            fill_rand(&mut p1, &mut rng);
            let mut p2 = p1;
            p2[0] ^= 0x01;
            permute_r(&mut p1, &moves, key, rounds);
            permute_r(&mut p2, &moves, key, rounds);
            for b in 0..BLOCK_SIZE {
                let d = p1[b] ^ p2[b];
                for bit in 0..8 {
                    counts[b * 8 + bit] += ((d >> bit) & 1) as u64;
                }
            }
        }
        let max_diff_bias = counts
            .iter()
            .map(|&c| ((c as f64 / n_diff as f64) - 0.5).abs())
            .fold(0.0f64, f64::max);
        let mean_diff_p = counts.iter().sum::<u64>() as f64 / (n_diff * out_bits) as f64;
        println!(
            "  [1] Differential (100K pairs): mean_P={mean_diff_p:.4}, max|P-0.5|={max_diff_bias:.4} -> {}",
            if max_diff_bias < 0.02 { "RESISTANT" } else { "BROKEN/BIASED" }
        );

        // 2. Single-Bit Linear Correlation (50,000 samples, input bit 0 vs all 448 output bits)
        let n_lin = 50_000usize;
        let mut eq_counts = vec![0u64; out_bits];
        let mut rng2 = 0x0F1E_2D3C_4B5A_6978u64 ^ (rounds as u64);
        for _ in 0..n_lin {
            let mut p = [0u8; BLOCK_SIZE];
            fill_rand(&mut p, &mut rng2);
            let in_bit = p[0] & 1;
            permute_r(&mut p, &moves, key, rounds);
            for b in 0..BLOCK_SIZE {
                for bit in 0..8 {
                    let out_bit = (p[b] >> bit) & 1;
                    eq_counts[b * 8 + bit] += (in_bit ^ out_bit) as u64;
                }
            }
        }
        let max_lin_corr = eq_counts
            .iter()
            .map(|&c| (2.0 * (c as f64 / n_lin as f64) - 1.0).abs())
            .fold(0.0f64, f64::max);
        println!(
            "  [2] Linear Bias  (50K pairs):  max|corr|={max_lin_corr:.4} -> {}",
            if max_lin_corr < 0.03 { "RESISTANT" } else { "BROKEN/BIASED" }
        );

        // 3. Related-Key Distinguisher (flip bit 0 of key, 50,000 pairs)
        let n_rk = 50_000usize;
        let mut rk_counts = vec![0u64; out_bits];
        let mut rng3 = 0xAABB_CCDD_EEFF_0011u64 ^ (rounds as u64);
        for _ in 0..n_rk {
            let mut p1 = [0u8; BLOCK_SIZE];
            fill_rand(&mut p1, &mut rng3);
            let mut p2 = p1;
            permute_r(&mut p1, &moves, key, rounds);
            permute_r(&mut p2, &moves, key ^ 1, rounds);
            for b in 0..BLOCK_SIZE {
                let d = p1[b] ^ p2[b];
                for bit in 0..8 {
                    rk_counts[b * 8 + bit] += ((d >> bit) & 1) as u64;
                }
            }
        }
        let max_rk_bias = rk_counts
            .iter()
            .map(|&c| ((c as f64 / n_rk as f64) - 0.5).abs())
            .fold(0.0f64, f64::max);
        println!(
            "  [3] Related-Key  (50K pairs):  max|P-0.5|={max_rk_bias:.4} -> {}",
            if max_rk_bias < 0.025 { "RESISTANT" } else { "BROKEN/BIASED" }
        );

        // 4. Integral / Cube Attack Test (4-bit cube = 16 pts, 8-bit cube = 256 pts)
        for &cube_bits in &[4usize, 8] {
            let size = 1usize << cube_bits;
            let mut xor_sum = [0u8; BLOCK_SIZE];
            for v in 0..size {
                let mut p = [0x5Au8; BLOCK_SIZE];
                p[0] = v as u8;
                permute_r(&mut p, &moves, key, rounds);
                for b in 0..BLOCK_SIZE {
                    xor_sum[b] ^= p[b];
                }
            }
            let zero_bytes = xor_sum.iter().filter(|&&b| b == 0).count();
            println!(
                "  [4] Integral Cube ({cube_bits}-bit, {size} pts): zero_bytes={zero_bytes}/{BLOCK_SIZE} -> {}",
                if zero_bytes <= 2 { "RESISTANT" } else { "INTEGRAL PROPERTY FOUND" }
            );
        }
        println!();
    }
}
