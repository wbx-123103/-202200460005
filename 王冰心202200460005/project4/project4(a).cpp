#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <x86intrin.h>

// SM3 常量定义
#define SM3_BLOCK_SIZE 64
#define SM3_DIGEST_SIZE 32
#define SM3_HMAC_SIZE 32

// 循环左移宏
#define ROTL(x, n) (((x) << (n)) | ((x) >> (32 - (n))))

// 布尔函数
#define FF0(x, y, z) ((x) ^ (y) ^ (z))
#define FF1(x, y, z) (((x) & (y)) | ((x) & (z)) | ((y) & (z)))
#define GG0(x, y, z) ((x) ^ (y) ^ (z))
#define GG1(x, y, z) (((x) & (y)) | ((~ (x)) & (z)))

// 置换函数
#define P0(x) ((x) ^ ROTL((x), 9) ^ ROTL((x), 17))
#define P1(x) ((x) ^ ROTL((x), 15) ^ ROTL((x), 23))

// SM3 初始值
static const uint32_t IV[8] = {
    0x7380166f, 0x4914b2b9, 0x172442d7, 0xda8a0600,
    0xa96f30bc, 0x163138aa, 0xe38dee4d, 0xb0fb0e4e
};

// SM3 常量表
static const uint32_t T[64] = {
    0x79cc4519, 0x79cc4519, 0x79cc4519, 0x79cc4519,
    0x79cc4519, 0x79cc4519, 0x79cc4519, 0x79cc4519,
    0x79cc4519, 0x79cc4519, 0x79cc4519, 0x79cc4519,
    0x79cc4519, 0x79cc4519, 0x79cc4519, 0x79cc4519,
    0x7a879d8a, 0x7a879d8a, 0x7a879d8a, 0x7a879d8a,
    0x7a879d8a, 0x7a879d8a, 0x7a879d8a, 0x7a879d8a,
    0x7a879d8a, 0x7a879d8a, 0x7a879d8a, 0x7a879d8a,
    0x7a879d8a, 0x7a879d8a, 0x7a879d8a, 0x7a879d8a,
    0x7a879d8a, 0x7a879d8a, 0x7a879d8a, 0x7a879d8a,
    0x7a879d8a, 0x7a879d8a, 0x7a879d8a, 0x7a879d8a,
    0x7a879d8a, 0x7a879d8a, 0x7a879d8a, 0x7a879d8a,
    0x7a879d8a, 0x7a879d8a, 0x7a879d8a, 0x7a879d8a,
    0x7a879d8a, 0x7a879d8a, 0x7a879d8a, 0x7a879d8a,
    0x7a879d8a, 0x7a879d8a, 0x7a879d8a, 0x7a879d8a,
    0x7a879d8a, 0x7a879d8a, 0x7a879d8a, 0x7a879d8a
};

// SM3 基础实现
void sm3_compress(uint32_t digest[8], const uint8_t block[SM3_BLOCK_SIZE]) {
    uint32_t W[68];
    uint32_t W1[64];
    uint32_t A, B, C, D, E, F, G, H;
    uint32_t SS1, SS2, TT1, TT2;
    int j;

    // 消息扩展
    for (j = 0; j < 16; j++) {
        W[j] = __builtin_bswap32(((const uint32_t*)block)[j]);
    }

    for (j = 16; j < 68; j++) {
        W[j] = P1(W[j - 16] ^ W[j - 9] ^ ROTL(W[j - 3], 15))
            ^ ROTL(W[j - 13], 7) ^ W[j - 6];
    }

    for (j = 0; j < 64; j++) {
        W1[j] = W[j] ^ W[j + 4];
    }

    // 压缩函数
    A = digest[0];
    B = digest[1];
    C = digest[2];
    D = digest[3];
    E = digest[4];
    F = digest[5];
    G = digest[6];
    H = digest[7];

    for (j = 0; j < 64; j++) {
        SS1 = ROTL((ROTL(A, 12) + E + ROTL(T[j], j)), 7);
        SS2 = SS1 ^ ROTL(A, 12);

        if (j < 16) {
            TT1 = FF0(A, B, C) + D + SS2 + W1[j];
            TT2 = GG0(E, F, G) + H + SS1 + W[j];
        }
        else {
            TT1 = FF1(A, B, C) + D + SS2 + W1[j];
            TT2 = GG1(E, F, G) + H + SS1 + W[j];
        }

        D = C;
        C = ROTL(B, 9);
        B = A;
        A = TT1;
        H = G;
        G = ROTL(F, 19);
        F = E;
        E = P0(TT2);
    }

    // 更新摘要
    digest[0] ^= A;
    digest[1] ^= B;
    digest[2] ^= C;
    digest[3] ^= D;
    digest[4] ^= E;
    digest[5] ^= F;
    digest[6] ^= G;
    digest[7] ^= H;
}

// SM3 基础哈希函数
void sm3_hash(const uint8_t* data, size_t len, uint8_t digest[SM3_DIGEST_SIZE]) {
    uint32_t state[8];
    uint8_t block[SM3_BLOCK_SIZE];
    size_t block_len = 0;
    uint64_t total_len = len * 8; // 位长度
    size_t i;

    // 初始化状态
    memcpy(state, IV, sizeof(IV));

    // 处理完整块
    for (i = 0; i < len; i++) {
        block[block_len++] = data[i];
        if (block_len == SM3_BLOCK_SIZE) {
            sm3_compress(state, block);
            block_len = 0;
        }
    }

    // 填充
    block[block_len++] = 0x80;
    if (block_len > (SM3_BLOCK_SIZE - 8)) {
        memset(block + block_len, 0, SM3_BLOCK_SIZE - block_len);
        sm3_compress(state, block);
        block_len = 0;
    }

    memset(block + block_len, 0, SM3_BLOCK_SIZE - 8 - block_len);
    // 添加长度（大端序）
    for (i = 0; i < 8; i++) {
        block[SM3_BLOCK_SIZE - 1 - i] = (total_len >> (i * 8)) & 0xFF;
    }
    sm3_compress(state, block);

    // 输出摘要（大端序）
    for (i = 0; i < 8; i++) {
        ((uint32_t*)digest)[i] = __builtin_bswap32(state[i]);
    }
}

// SM3 优化实现 (使用循环展开和SSE2)
#ifdef __SSE2__
#include <emmintrin.h>

void sm3_compress_optimized(uint32_t digest[8], const uint8_t block[SM3_BLOCK_SIZE]) {
    uint32_t W[68];
    uint32_t W1[64];
    uint32_t A, B, C, D, E, F, G, H;
    uint32_t SS1, SS2, TT1, TT2;
    int j;

    // 使用SSE2加速消息扩展
    for (j = 0; j < 16; j += 4) {
        __m128i data = _mm_loadu_si128((const __m128i*)(block + j * 4));
        __m128i swapped = _mm_shuffle_epi8(data,
            _mm_set_epi8(12, 13, 14, 15, 8, 9, 10, 11, 4, 5, 6, 7, 0, 1, 2, 3));
        _mm_storeu_si128((__m128i*)(W + j), swapped);
    }

    // 展开消息扩展循环
    for (j = 16; j < 68; j += 4) {
        W[j] = P1(W[j - 16] ^ W[j - 9] ^ ROTL(W[j - 3], 15))
            ^ ROTL(W[j - 13], 7) ^ W[j - 6];
        W[j + 1] = P1(W[j - 15] ^ W[j - 8] ^ ROTL(W[j - 2], 15))
            ^ ROTL(W[j - 12], 7) ^ W[j - 5];
        W[j + 2] = P1(W[j - 14] ^ W[j - 7] ^ ROTL(W[j - 1], 15))
            ^ ROTL(W[j - 11], 7) ^ W[j - 4];
        W[j + 3] = P1(W[j - 13] ^ W[j - 6] ^ ROTL(W[j], 15))
            ^ ROTL(W[j - 10], 7) ^ W[j - 3];
    }

    // 并行计算W1
    for (j = 0; j < 64; j += 4) {
        W1[j] = W[j] ^ W[j + 4];
        W1[j + 1] = W[j + 1] ^ W[j + 5];
        W1[j + 2] = W[j + 2] ^ W[j + 6];
        W1[j + 3] = W[j + 3] ^ W[j + 7];
    }

    // 压缩函数
    A = digest[0];
    B = digest[1];
    C = digest[2];
    D = digest[3];
    E = digest[4];
    F = digest[5];
    G = digest[6];
    H = digest[7];

    // 展开压缩循环 (16轮一组)
    for (j = 0; j < 16; j++) {
        SS1 = ROTL((ROTL(A, 12) + E + ROTL(T[j], j)), 7);
        SS2 = SS1 ^ ROTL(A, 12);
        TT1 = FF0(A, B, C) + D + SS2 + W1[j];
        TT2 = GG0(E, F, G) + H + SS1 + W[j];
        D = C;
        C = ROTL(B, 9);
        B = A;
        A = TT1;
        H = G;
        G = ROTL(F, 19);
        F = E;
        E = P0(TT2);
    }

    for (j = 16; j < 64; j++) {
        SS1 = ROTL((ROTL(A, 12) + E + ROTL(T[j], j)), 7);
        SS2 = SS1 ^ ROTL(A, 12);
        TT1 = FF1(A, B, C) + D + SS2 + W1[j];
        TT2 = GG1(E, F, G) + H + SS1 + W[j];
        D = C;
        C = ROTL(B, 9);
        B = A;
        A = TT1;
        H = G;
        G = ROTL(F, 19);
        F = E;
        E = P0(TT2);
    }

    // 更新摘要
    digest[0] ^= A;
    digest[1] ^= B;
    digest[2] ^= C;
    digest[3] ^= D;
    digest[4] ^= E;
    digest[5] ^= F;
    digest[6] ^= G;
    digest[7] ^= H;
}

// 优化后的哈希函数
void sm3_hash_optimized(const uint8_t* data, size_t len, uint8_t digest[SM3_DIGEST_SIZE]) {
    uint32_t state[8];
    uint8_t block[SM3_BLOCK_SIZE];
    size_t block_len = 0;
    uint64_t total_len = len * 8;
    size_t i;

    // 初始化状态
    memcpy(state, IV, sizeof(IV));

    // 处理完整块
    size_t blocks = len / SM3_BLOCK_SIZE;
    for (i = 0; i < blocks; i++) {
        sm3_compress_optimized(state, data + i * SM3_BLOCK_SIZE);
    }

    // 处理剩余数据
    size_t remaining = len % SM3_BLOCK_SIZE;
    if (remaining > 0) {
        memcpy(block, data + blocks * SM3_BLOCK_SIZE, remaining);
        block_len = remaining;
    }

    // 填充
    block[block_len++] = 0x80;
    if (block_len > (SM3_BLOCK_SIZE - 8)) {
        memset(block + block_len, 0, SM3_BLOCK_SIZE - block_len);
        sm3_compress_optimized(state, block);
        block_len = 0;
    }

    memset(block + block_len, 0, SM3_BLOCK_SIZE - 8 - block_len);
    // 添加长度（大端序）
    for (i = 0; i < 8; i++) {
        block[SM3_BLOCK_SIZE - 1 - i] = (total_len >> (i * 8)) & 0xFF;
    }
    sm3_compress_optimized(state, block);

    // 输出摘要
    for (i = 0; i < 8; i++) {
        ((uint32_t*)digest)[i] = __builtin_bswap32(state[i]);
    }
}
#endif