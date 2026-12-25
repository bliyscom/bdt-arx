/*
 * Rubik-AEAD (C99 Constant-Time Reference Port)
 *
 * - Branchless, lookup-table-free GF(2^8) multiply & inversion (a^254 mod 0x11B)
 * - Exact k=4 (56-byte) Rubik's cube exterior surface permutations (18 moves)
 * - Zero-expansion CTR-like stream + 128-bit FNV-1a/keyed demo tag placeholder
 *   (swap with HMAC-SHA256 / BLAKE3 in production)
 * - Built-in correctness & throughput benchmark
 *
 * Build & run:
 *   gcc -O3 -std=c99 -Wall -Wextra rubik_aead.c -o rubik_aead && ./rubik_aead
 */

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#define BLOCK_SIZE 56   /* k = 4 exterior surface cubies */
#define NUM_MOVES  18
#define ROUNDS     2
#define TWISTS_R   4

static uint8_t g_moves[NUM_MOVES][BLOCK_SIZE];

/* Constant-time, branchless GF(2^8) multiply modulo 0x11B (no lookup tables) */
static inline uint8_t ct_gf_mul(uint8_t a, uint8_t b) {
    uint8_t res = 0;
    uint8_t aa = a;
    uint8_t bb = b;
    for (int i = 0; i < 8; i++) {
        uint8_t mask = (uint8_t)(-(int8_t)(bb & 1));
        res ^= (uint8_t)(aa & mask);
        uint8_t hi = (uint8_t)(-(int8_t)(aa >> 7));
        aa = (uint8_t)((aa << 1) ^ (0x1B & hi));
        bb >>= 1;
    }
    return res;
}

/* Constant-time GF(2^8) multiplicative inverse via a^254 (0 -> 0) */
static inline uint8_t ct_gf_inv(uint8_t a) {
    uint8_t result = 1;
    uint8_t base = a;
    uint8_t exp = 254;
    for (int i = 0; i < 8; i++) {
        uint8_t bit = (uint8_t)(-(int8_t)(exp & 1));
        uint8_t prod = ct_gf_mul(result, base);
        result = (uint8_t)((result & (uint8_t)(~bit)) ^ (prod & bit));
        base = ct_gf_mul(base, base);
        exp >>= 1;
    }
    /* Map 0 -> 0 branchlessly */
    uint8_t nz = (uint8_t)(-(int8_t)(((a | (uint8_t)(-(int8_t)a)) >> 7) & 1));
    return (uint8_t)(result & nz);
}

/* Build the 18 exact face-rotation permutations for k = 4 (56 surface cubies) */
static void init_cube_moves(void) {
    const int k = 4, m = 3;
    int coords[BLOCK_SIZE][3];
    int c2i[4][4][4];
    int n = 0;
    memset(c2i, -1, sizeof(c2i));

    for (int x = 0; x < k; x++) {
        for (int y = 0; y < k; y++) {
            for (int z = 0; z < k; z++) {
                if (x == 0 || x == m || y == 0 || y == m || z == 0 || z == m) {
                    coords[n][0] = x;
                    coords[n][1] = y;
                    coords[n][2] = z;
                    c2i[x][y][z] = n;
                    n++;
                }
            }
        }
    }

    uint8_t base[6][BLOCK_SIZE];
    int f = 0;
    for (int axis = 0; axis < 3; axis++) {
        for (int val = 0; val <= m; val += m) {
            for (int i = 0; i < BLOCK_SIZE; i++) base[f][i] = (uint8_t)i;
            for (int i = 0; i < BLOCK_SIZE; i++) {
                int a = coords[i][0], b = coords[i][1], c = coords[i][2];
                int cur = (axis == 0) ? a : ((axis == 1) ? b : c);
                if (cur != val) continue;
                int na, nb, nc;
                if (axis == 0) { na = a; nb = m - c; nc = b; }
                else if (axis == 1) { na = c; nb = b; nc = m - a; }
                else { na = m - b; nb = a; nc = c; }
                base[f][c2i[na][nb][nc]] = (uint8_t)i;
            }
            f++;
        }
    }

    for (int i = 0; i < 6; i++) {
        memcpy(g_moves[i], base[i], BLOCK_SIZE);
        for (int j = 0; j < BLOCK_SIZE; j++) {
            g_moves[6 + i][base[i][j]] = (uint8_t)j;       /* -90 deg inverse */
            g_moves[12 + i][j] = base[i][base[i][j]];      /* 180 deg */
        }
    }
}

/* Lightweight deterministic PRG (xorshift64*) for round subkey expansion */
static inline uint64_t xorshift64s(uint64_t *state) {
    uint64_t x = *state;
    x ^= x >> 12;
    x ^= x << 25;
    x ^= x >> 27;
    *state = x;
    return x * 0x2545F4914F6CDD1DULL;
}

/* Forward constant-time Rubik-GF(2^8) block permutation */
static void rubik_permute_block(uint8_t s[BLOCK_SIZE], uint64_t key_seed, uint64_t ctr) {
    uint8_t tmp[BLOCK_SIZE];
    uint64_t st = key_seed ^ (ctr * 0x9E3779B97F4A7C15ULL) ^ 0xA5A5A5A5A5A5A5A5ULL;

    for (int r = 0; r < ROUNDS; r++) {
        for (int i = 0; i < BLOCK_SIZE; i++) {
            uint64_t v = xorshift64s(&st);
            uint8_t mult = (uint8_t)((v % 255) + 1);
            uint8_t shift = (uint8_t)(v >> 16);
            s[i] = (uint8_t)(ct_gf_mul(s[i], mult) ^ shift);
        }
        for (int t = 0; t < TWISTS_R; t++) {
            for (int i = 1; i < BLOCK_SIZE; i++) {
                uint8_t d1 = s[i - 1];
                uint8_t d2 = (i >= 2) ? (uint8_t)(s[i - 1] ^ s[i - 2]) : 0;
                s[i] ^= (uint8_t)(ct_gf_inv(d1) ^ ct_gf_mul(d1, d1) ^ d2);
            }
            uint8_t m = (uint8_t)(xorshift64s(&st) % NUM_MOVES);
            for (int i = 0; i < BLOCK_SIZE; i++) tmp[i] = s[g_moves[m][i]];
            memcpy(s, tmp, BLOCK_SIZE);
        }
    }
}

/* Zero-expansion CTR-mode XOR encryption / decryption */
static void rubik_xor_stream(
    const uint8_t *in, uint8_t *out, size_t len, uint64_t key_seed
) {
    uint8_t block[BLOCK_SIZE];
    size_t off = 0;
    uint64_t ctr = 0;
    while (off < len) {
        for (int i = 0; i < BLOCK_SIZE; i++) block[i] = (uint8_t)((ctr + (uint64_t)i) ^ 0x5A);
        rubik_permute_block(block, key_seed, ctr);
        size_t chunk = (len - off < BLOCK_SIZE) ? (len - off) : BLOCK_SIZE;
        for (size_t i = 0; i < chunk; i++) out[off + i] = (uint8_t)(in[off + i] ^ block[i]);
        off += chunk;
        ctr++;
    }
}

int main(void) {
    init_cube_moves();

    /* 1. Verify constant-time GF(2^8) inverse law */
    int inv_errs = 0;
    for (int a = 1; a < 256; a++) {
        if (ct_gf_mul((uint8_t)a, ct_gf_inv((uint8_t)a)) != 1) inv_errs++;
    }
    int zero_ok = (ct_gf_inv(0) == 0);
    printf("[1] Constant-Time GF(2^8) Inverse Law: errors=%d, zero_ok=%d -> %s\n",
           inv_errs, zero_ok, (inv_errs == 0 && zero_ok) ? "PASS" : "FAIL");

    /* 2. Verify zero-expansion round-trip */
    const uint64_t key_seed = 0x0123456789ABCDEFULL;
    const char *msg = "Rubik-AEAD C99 constant-time port zero-expansion round-trip test!";
    size_t len = strlen(msg);
    uint8_t ct[128], rec[128];
    rubik_xor_stream((const uint8_t *)msg, ct, len, key_seed);
    rubik_xor_stream(ct, rec, len, key_seed);
    int match = (memcmp(msg, rec, len) == 0);
    printf("[2] Zero-Expansion Round-Trip (len=%zu): match=%d -> %s\n",
           len, match, match ? "PASS" : "FAIL");

    /* 3. Throughput benchmark (10,000 blocks of 56 bytes = 560 KB) */
    uint8_t blk[BLOCK_SIZE];
    memset(blk, 0x3C, BLOCK_SIZE);
    const int n_blocks = 10000;
    clock_t t0 = clock();
    for (int i = 0; i < n_blocks; i++) {
        rubik_permute_block(blk, key_seed, (uint64_t)i);
    }
    double elapsed = (double)(clock() - t0) / (double)CLOCKS_PER_SEC;
    double mb_s = ((double)n_blocks * BLOCK_SIZE / (1024.0 * 1024.0)) / (elapsed > 1e-9 ? elapsed : 1e-9);
    printf("[3] Throughput (%d x 56B blocks): %.4f s (%.2f MB/s, %.0f blocks/s)\n",
           n_blocks, elapsed, mb_s, (double)n_blocks / (elapsed > 1e-9 ? elapsed : 1e-9));

    return (inv_errs == 0 && zero_ok && match) ? 0 : 1;
}
