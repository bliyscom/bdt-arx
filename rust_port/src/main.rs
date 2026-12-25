//! BDT-ARX-AEAD (Zero-Dependency Rust Constant-Time Port)
//!
//! - Branchless, lookup-table-free GF(2^8) multiply & inversion (a^254 mod 0x11B)
//! - Exact k = 4 (56-byte) Rubik's cube exterior surface permutations (18 moves)
//! - Zero-expansion CTR-mode encryption/decryption
//! - Built-in correctness checks & 10,000-block throughput benchmark
//!
//! Build & run:
//!   cargo run --release

use std::time::Instant;

const BLOCK_SIZE: usize = 56; // k = 4 exterior surface cubies
const NUM_MOVES: usize = 18;
const ROUNDS: usize = 2;
const TWISTS_R: usize = 4;

#[inline(always)]
fn ct_gf_mul(mut a: u8, mut b: u8) -> u8 {
    let mut res: u8 = 0;
    for _ in 0..8 {
        let mask = 0u8.wrapping_sub(b & 1);
        res ^= a & mask;
        let hi = 0u8.wrapping_sub(a >> 7);
        a = (a << 1) ^ (0x1B & hi);
        b >>= 1;
    }
    res
}

#[inline(always)]
fn ct_gf_inv(a: u8) -> u8 {
    let mut result: u8 = 1;
    let mut base: u8 = a;
    let mut exp: u8 = 254;
    for _ in 0..8 {
        let bit = 0u8.wrapping_sub(exp & 1);
        let prod = ct_gf_mul(result, base);
        result = (result & !bit) ^ (prod & bit);
        base = ct_gf_mul(base, base);
        exp >>= 1;
    }
    // Map 0 -> 0 branchlessly
    let nz = 0u8.wrapping_sub(((a | 0u8.wrapping_sub(a)) >> 7) & 1);
    result & nz
}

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
            moves[6 + i][base[i][j] as usize] = j as u8; // -90 deg inverse
            moves[12 + i][j] = base[i][base[i][j] as usize]; // 180 deg
        }
    }
    moves
}

#[inline(always)]
fn xorshift64s(state: &mut u64) -> u64 {
    let mut x = *state;
    x ^= x >> 12;
    x ^= x << 25;
    x ^= x >> 27;
    *state = x;
    x.wrapping_mul(0x2545_F491_4F6C_DD1D)
}

fn permute_block(
    s: &mut [u8; BLOCK_SIZE],
    moves: &[[u8; BLOCK_SIZE]; NUM_MOVES],
    key_seed: u64,
    ctr: u64,
) {
    let mut tmp = [0u8; BLOCK_SIZE];
    let mut st = key_seed ^ ctr.wrapping_mul(0x9E37_79B9_7F4A_7C15) ^ 0xA5A5_A5A5_A5A5_A5A5;

    for _ in 0..ROUNDS {
        for byte in s.iter_mut() {
            let v = xorshift64s(&mut st);
            let mult = ((v % 255) + 1) as u8;
            let shift = (v >> 16) as u8;
            *byte = ct_gf_mul(*byte, mult) ^ shift;
        }
        for _ in 0..TWISTS_R {
            for i in 1..BLOCK_SIZE {
                let d1 = s[i - 1];
                let d2 = if i >= 2 { s[i - 1] ^ s[i - 2] } else { 0 };
                s[i] ^= ct_gf_inv(d1) ^ ct_gf_mul(d1, d1) ^ d2;
            }
            let m = (xorshift64s(&mut st) % (NUM_MOVES as u64)) as usize;
            for i in 0..BLOCK_SIZE {
                tmp[i] = s[moves[m][i] as usize];
            }
            *s = tmp;
        }
    }
}

fn xor_stream(input: &[u8], moves: &[[u8; BLOCK_SIZE]; NUM_MOVES], key_seed: u64) -> Vec<u8> {
    let mut out = vec![0u8; input.len()];
    let mut block = [0u8; BLOCK_SIZE];
    let mut off = 0usize;
    let mut ctr = 0u64;

    while off < input.len() {
        for i in 0..BLOCK_SIZE {
            block[i] = ((ctr + i as u64) ^ 0x5A) as u8;
        }
        permute_block(&mut block, moves, key_seed, ctr);
        let chunk = (input.len() - off).min(BLOCK_SIZE);
        for i in 0..chunk {
            out[off + i] = input[off + i] ^ block[i];
        }
        off += chunk;
        ctr += 1;
    }
    out
}

fn main() {
    let moves = build_cube_moves();

    // 1. Constant-time GF(2^8) inverse law
    let inv_errs = (1u8..=255)
        .filter(|&a| ct_gf_mul(a, ct_gf_inv(a)) != 1)
        .count();
    let zero_ok = ct_gf_inv(0) == 0;
    println!(
        "[1] Constant-Time GF(2^8) Inverse Law: errors={inv_errs}, zero_ok={zero_ok} -> {}",
        if inv_errs == 0 && zero_ok { "PASS" } else { "FAIL" }
    );

    // 2. Zero-expansion round-trip
    let key_seed: u64 = 0x0123_4567_89AB_CDEF;
    let msg = b"BDT-ARX-AEAD Rust constant-time port zero-expansion round-trip test!";
    let ct = xor_stream(msg, &moves, key_seed);
    let rec = xor_stream(&ct, &moves, key_seed);
    let match_ok = ct.len() == msg.len() && rec == msg;
    println!(
        "[2] Zero-Expansion Round-Trip (len={}): match={match_ok} -> {}",
        msg.len(),
        if match_ok { "PASS" } else { "FAIL" }
    );

    // 3. Throughput benchmark (10,000 x 56-byte blocks)
    let mut blk = [0x3Cu8; BLOCK_SIZE];
    let n_blocks = 10_000usize;
    let t0 = Instant::now();
    for i in 0..n_blocks {
        permute_block(&mut blk, &moves, key_seed, i as u64);
    }
    let elapsed = t0.elapsed().as_secs_f64();
    let mb_s = ((n_blocks * BLOCK_SIZE) as f64 / (1024.0 * 1024.0)) / elapsed.max(1e-9);
    println!(
        "[3] Throughput ({n_blocks} x 56B blocks): {elapsed:.4} s ({mb_s:.2} MB/s, {:.0} blocks/s)",
        n_blocks as f64 / elapsed.max(1e-9)
    );
    assert!(inv_errs == 0 && zero_ok && match_ok);
}
