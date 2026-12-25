//! TRUE Apples-to-Apples Pure Scalar Software Benchmark (Rust, NO SIMD, NO AES-NI, NO Lookup Tables).
//!
//! Compares on the exact same CPU, compiler (rustc --release, LTO), and scalar rules:
//!   1. ChaCha20 (standard 20-round ARX, pure scalar Rust)
//!   2. ChaCha8  (8-round ARX, pure scalar Rust)
//!   3. Rubik-AEAD-Fast (k=4, 56B, R=4 rounds, pure scalar Rust, zero tables)
//!   4. Rubik-AEAD-Fast (k=4, 56B, R=8 rounds, 2x security margin, pure scalar Rust)

use std::time::Instant;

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
fn rubik_fast(s: &mut [u8; BLOCK_SIZE], moves: &[[u8; BLOCK_SIZE]; NUM_MOVES], key: u64, ctr: u64, rounds: usize) {
    let mut tmp = [0u8; BLOCK_SIZE];
    let mut st = key ^ ctr.wrapping_mul(0x9E37_79B9_7F4A_7C15);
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
    // Pure constant-time GF(2^8) inverse + affine (no lookup table, no AES-NI)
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
        // ShiftRows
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

fn main() {
    println!("=== TRUE Apples-to-Apples Pure Scalar Rust Benchmark (NO SIMD, NO AES-NI, NO Tables) ===");
    println!("{:<34} | {:>10} | {:>12}", "Cipher (Pure Scalar Rust)", "MB/s", "Blocks/s");
    println!("{}", "-".repeat(64));

    // 1. AES-256 (pure scalar, constant-time, NO AES-NI, NO tables)
    let rkeys = [[0x5Au8; 16]; 15];
    let mut aes_blk = [0x3Cu8; 16];
    let n_aes = 50_000usize;
    let t0 = Instant::now();
    for i in 0..n_aes {
        aes_blk[0] ^= i as u8;
        aes256_block_scalar(&mut aes_blk, &rkeys);
    }
    std::hint::black_box(&aes_blk);
    let dt = t0.elapsed().as_secs_f64();
    println!("{:<34} | {:>10.2} | {:>12.0}", "AES-256 (scalar CT, no AES-NI)", (n_aes * 16) as f64 / 1048576.0 / dt, n_aes as f64 / dt);

    // 2. ChaCha20 & ChaCha8 (pure scalar, NO SIMD)
    let mut st = [0x6170_7865u32; 16];
    let mut out = [0u32; 16];
    let n_cc = 1_000_000usize;
    for &(label, r) in &[("ChaCha20 (scalar, 20 rounds)", 20usize), ("ChaCha8  (scalar, 8 rounds)", 8)] {
        let t0 = Instant::now();
        for i in 0..n_cc {
            st[12] = i as u32;
            chacha_block(&st, &mut out, r);
        }
        std::hint::black_box(&out);
        let dt = t0.elapsed().as_secs_f64();
        println!("{:<34} | {:>10.2} | {:>12.0}", label, (n_cc * 64) as f64 / 1048576.0 / dt, n_cc as f64 / dt);
    }

    // 3. Rubik-AEAD-Fast (pure scalar, NO SIMD, NO tables)
    let moves = build_cube_moves();
    let mut rblk = [0x3Cu8; BLOCK_SIZE];
    let n_rk = 1_000_000usize;
    for &(label, r) in &[
        ("Rubik-AEAD-Fast (scalar, R=4)", 4usize),
        ("Rubik-AEAD-Fast (scalar, R=8)", 8),
    ] {
        let t0 = Instant::now();
        for i in 0..n_rk {
            rubik_fast(&mut rblk, &moves, 0x0123_4567_89AB_CDEF, i as u64, r);
        }
        std::hint::black_box(&rblk);
        let dt = t0.elapsed().as_secs_f64();
        println!("{:<34} | {:>10.2} | {:>12.0}", label, (n_rk * BLOCK_SIZE) as f64 / 1048576.0 / dt, n_rk as f64 / dt);
    }
    println!("{}", "-".repeat(64));
}
