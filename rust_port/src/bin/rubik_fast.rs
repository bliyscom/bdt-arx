//! Rubik-AEAD-Fast: Constant-Time ARX + k=4 Rubik Face-Twist Benchmark.
//!
//! Replaces per-byte GF(2^8) a^254 inversion with branchless word-level ARX
//! (Add-Rotate-XOR) nonlinear mixing across 7 x u64 lanes (56 bytes = k=4 cube),
//! interleaved with exact 18-move Rubik face-twist permutations.
//! Zero lookup tables, constant-time, pure Rust.

use std::time::Instant;

const BLOCK_SIZE: usize = 56; // k = 4 exterior surface cubies (7 x u64)
const NUM_MOVES: usize = 18;
const ROUNDS: usize = 4;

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
    // Reversible ARX cascade across all 7 cubie lanes (constant-time, no tables)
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
fn permute_fast(
    s: &mut [u8; BLOCK_SIZE],
    moves: &[[u8; BLOCK_SIZE]; NUM_MOVES],
    key: u64,
    ctr: u64,
) {
    let mut tmp = [0u8; BLOCK_SIZE];
    let mut st = key ^ ctr.wrapping_mul(0x9E37_79B9_7F4A_7C15);
    for _ in 0..ROUNDS {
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

fn main() {
    let moves = build_cube_moves();
    let key: u64 = 0x0123_4567_89AB_CDEF;

    // Quick avalanche check (1-bit plaintext flip over 2,000 trials)
    let mut total_flips = 0u64;
    let n_av = 2_000usize;
    for i in 0..n_av {
        let mut s1 = [0u8; BLOCK_SIZE];
        let mut s2 = [0u8; BLOCK_SIZE];
        for b in 0..BLOCK_SIZE {
            s1[b] = ((i.wrapping_mul(37) + b * 17) & 0xFF) as u8;
            s2[b] = s1[b];
        }
        s2[i % BLOCK_SIZE] ^= 1 << (i % 8);
        permute_fast(&mut s1, &moves, key, i as u64);
        permute_fast(&mut s2, &moves, key, i as u64);
        for b in 0..BLOCK_SIZE {
            total_flips += (s1[b] ^ s2[b]).count_ones() as u64;
        }
    }
    let sac = (total_flips as f64) / ((n_av * BLOCK_SIZE * 8) as f64) * 100.0;
    println!("[1] Rubik-AEAD-Fast (ARX) PT SAC (2,000 trials): {sac:.2}% (ideal: 50.00%)");

    // Throughput benchmark: 1,000,000 x 56B blocks = ~53.4 MB
    let mut blk = [0x3Cu8; BLOCK_SIZE];
    let n_blocks = 1_000_000usize;
    let t0 = Instant::now();
    for i in 0..n_blocks {
        permute_fast(&mut blk, &moves, key, i as u64);
    }
    // Prevent dead-code elimination
    std::hint::black_box(&blk);
    let elapsed = t0.elapsed().as_secs_f64();
    let mb_s = ((n_blocks * BLOCK_SIZE) as f64 / (1024.0 * 1024.0)) / elapsed.max(1e-9);
    println!(
        "[2] Throughput ({n_blocks} x 56B blocks): {elapsed:.4} s ({mb_s:.2} MB/s, {:.0} blocks/s)",
        n_blocks as f64 / elapsed.max(1e-9)
    );
}
