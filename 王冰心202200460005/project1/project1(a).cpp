#include <immintrin.h>
#include <wmmintrin.h>
#include <stdint.h>
#include <string.h>

// SM4常量定义
#define SM4_BLOCK_SIZE 16
#define SM4_NUM_ROUNDS 32

// 循环左移宏
#define ROTL32(x, n) (((x) << (n)) | ((x) >> (32 - (n))))

// SM4 S盒
static const uint8_t sm4_sbox[256] = {
    0xd6, 0x90, 0xe9, 0xfe, 0xcc, 0xe1, 0x3d, 0xb7, 0x16, 0xb6, 0x14, 0xc2, 0x28, 0xfb, 0x2c, 0x05,
    0x2b, 0x67, 0x9a, 0x76, 0x2a, 0xbe, 0x04, 0xc3, 0xaa, 0x44, 0x13, 0x26, 0x49, 0x86, 0x06, 0x99,
    0x9c, 0x42, 0x50, 0xf4, 0x91, 0xef, 0x98, 0x7a, 0x33, 0x54, 0x0b, 0x43, 0xed, 0xcf, 0xac, 0x62,
    0xe4, 0xb3, 0x1c, 0xa9, 0xc9, 0x08, 0xe8, 0x95, 0x80, 0xdf, 0x94, 0xfa, 0x75, 0x8f, 0x3f, 0xa6,
    0x47, 0x07, 0xa7, 0xfc, 0xf3, 0x73, 0x17, 0xba, 0x83, 0x59, 0x3c, 0x19, 0xe6, 0x85, 0x4f, 0xa8,
    0x68, 0x6b, 0x81, 0xb2, 0x71, 0x64, 0xda, 0x8b, 0xf8, 0xeb, 0x0f, 0x4b, 0x70, 0x56, 0x9d, 0x35,
    0x1e, 0x24, 0x0e, 0x5e, 0x63, 0x58, 0xd1, 0xa2, 0x25, 0x22, 0x7c, 0x3b, 0x01, 0x21, 0x78, 0x87,
    0xd4, 0x00, 0x46, 0x57, 0x9f, 0xd3, 0x27, 0x52, 0x4c, 0x36, 0x02, 0xe7, 0xa0, 0xc4, 0xc8, 0x9e,
    0xea, 0xbf, 0x8a, 0xd2, 0x40, 0xc7, 0x38, 0xb5, 0xa3, 0xf7, 0xf2, 0xce, 0xf9, 0x61, 0x15, 0xa1,
    0xe0, 0xae, 0x5d, 0xa4, 0x9b, 0x34, 0x1a, 0x55, 0xad, 0x93, 0x32, 0x30, 0xf5, 0x8c, 0xb1, 0xe3,
    0x1d, 0xf6, 0xe2, 0x2e, 0x82, 0x66, 0xca, 0x60, 0xc0, 0x29, 0x23, 0xab, 0x0d, 0x53, 0x4e, 0x6f,
    0xd5, 0xdb, 0x37, 0x45, 0xde, 0xfd, 0x8e, 0x2f, 0x03, 0xff, 0x6a, 0x72, 0x6d, 0x6c, 0x5b, 0x51,
    0x8d, 0x1b, 0xaf, 0x92, 0xbb, 0xdd, 0xbc, 0x7f, 0x11, 0xd9, 0x5c, 0x41, 0x1f, 0x10, 0x5a, 0xd8,
    0x0a, 0xc1, 0x31, 0x88, 0xa5, 0xcd, 0x7b, 0xbd, 0x2d, 0x74, 0xd0, 0x12, 0xb8, 0xe5, 0xb4, 0xb0,
    0x89, 0x69, 0x97, 0x4a, 0x0c, 0x96, 0x77, 0x7e, 0x65, 0xb9, 0xf1, 0x09, 0xc5, 0x6e, 0xc6, 0x84,
    0x18, 0xf0, 0x7d, 0xec, 0x3a, 0xdc, 0x4d, 0x20, 0x79, 0xee, 0x5f, 0x3e, 0xd7, 0xcb, 0x39, 0x48
};

// 基础SM4实现
void sm4_encrypt(const uint8_t* input, uint8_t* output, const uint32_t* rk) {
    uint32_t buf[36];

    // 加载输入数据（大端序处理）
    buf[0] = __builtin_bswap32(((const uint32_t*)input)[0]);
    buf[1] = __builtin_bswap32(((const uint32_t*)input)[1]);
    buf[2] = __builtin_bswap32(((const uint32_t*)input)[2]);
    buf[3] = __builtin_bswap32(((const uint32_t*)input)[3]);

    // 32轮加密迭代
    for (int i = 0; i < 32; i++) {
        uint32_t x = buf[i + 1] ^ buf[i + 2] ^ buf[i + 3] ^ rk[i];

        // S盒变换
        uint32_t sbox_out = (sm4_sbox[x & 0xFF] |
            (sm4_sbox[(x >> 8) & 0xFF] << 8) |
            (sm4_sbox[(x >> 16) & 0xFF] << 16) |
            (sm4_sbox[(x >> 24) & 0xFF] << 24));

        // 线性变换L
        buf[i + 4] = buf[i] ^ sbox_out ^
            ROTL32(sbox_out, 2) ^
            ROTL32(sbox_out, 10) ^
            ROTL32(sbox_out, 18) ^
            ROTL32(sbox_out, 24);
    }

    // 输出处理
    ((uint32_t*)output)[0] = __builtin_bswap32(buf[35]);
    ((uint32_t*)output)[1] = __builtin_bswap32(buf[34]);
    ((uint32_t*)output)[2] = __builtin_bswap32(buf[33]);
    ((uint32_t*)output)[3] = __builtin_bswap32(buf[32]);
}

// T-table预计算
static void generate_t_table(uint32_t T_table[4][256]) {
    for (int i = 0; i < 256; i++) {
        uint32_t s = sm4_sbox[i];
        uint32_t s32 = s | (s << 8) | (s << 16) | (s << 24);

        T_table[0][i] = s32 ^ ROTL32(s32, 2) ^ ROTL32(s32, 10) ^ ROTL32(s32, 18) ^ ROTL32(s32, 24);
        T_table[1][i] = ROTL32(T_table[0][i], 8);
        T_table[2][i] = ROTL32(T_table[0][i], 16);
        T_table[3][i] = ROTL32(T_table[0][i], 24);
    }
}

// T-table优化版本
void sm4_encrypt_ttable(const uint8_t* input, uint8_t* output, const uint32_t* rk) {
    static uint32_t T_table[4][256];
    static int initialized = 0;

    if (!initialized) {
        generate_t_table(T_table);
        initialized = 1;
    }

    uint32_t buf[36];

    // 加载输入数据
    buf[0] = __builtin_bswap32(((const uint32_t*)input)[0]);
    buf[1] = __builtin_bswap32(((const uint32_t*)input)[1]);
    buf[2] = __builtin_bswap32(((const uint32_t*)input)[2]);
    buf[3] = __builtin_bswap32(((const uint32_t*)input)[3]);

    for (int i = 0; i < 32; i++) {
        uint32_t x = buf[i + 1] ^ buf[i + 2] ^ buf[i + 3] ^ rk[i];

        // T-table查表优化
        uint32_t t_out = T_table[0][x & 0xFF] ^
            T_table[1][(x >> 8) & 0xFF] ^
            T_table[2][(x >> 16) & 0xFF] ^
            T_table[3][(x >> 24) & 0xFF];

        buf[i + 4] = buf[i] ^ t_out;
    }

    // 输出处理
    ((uint32_t*)output)[0] = __builtin_bswap32(buf[35]);
    ((uint32_t*)output)[1] = __builtin_bswap32(buf[34]);
    ((uint32_t*)output)[2] = __builtin_bswap32(buf[33]);
    ((uint32_t*)output)[3] = __builtin_bswap32(buf[32]);
}

// GFNI+AVX512优化版本 (一次处理4个块)
void sm4_encrypt_avx512(const uint8_t* input, uint8_t* output, const uint32_t* rk) {
    // 加载4个连续块 (512位)
    __m512i state = _mm512_loadu_si512((const __m512i*)input);

    // 初始置换: 大端转小端
    const __m512i swap_mask = _mm512_set_epi8(
        12, 13, 14, 15, 8, 9, 10, 11, 4, 5, 6, 7, 0, 1, 2, 3,
        28, 29, 30, 31, 24, 25, 26, 27, 20, 21, 22, 23, 16, 17, 18, 19,
        44, 45, 46, 47, 40, 41, 42, 43, 36, 37, 38, 39, 32, 33, 34, 35,
        60, 61, 62, 63, 56, 57, 58, 59, 52, 53, 54, 55, 48, 49, 50, 51
    );
    state = _mm512_shuffle_epi8(state, swap_mask);

    // 轮函数常量
    const __m512i affine_const = _mm512_set1_epi64(0xC603A56B5DCA458F);

    for (int i = 0; i < 32; i++) {
        // 1. 非线性变换: GFNI实现S盒
        __m512i sbox_out = _mm512_gf2p8affine_epi64_epi8(state, affine_const, 0);

        // 2. 线性变换L
        __m512i l_transform = _mm512_xor_si512(
            sbox_out,
            _mm512_rol_epi32(sbox_out, 2));
        l_transform = _mm512_xor_si512(
            l_transform,
            _mm512_rol_epi32(sbox_out, 10));
        l_transform = _mm512_xor_si512(
            l_transform,
            _mm512_rol_epi32(sbox_out, 18));
        l_transform = _mm512_xor_si512(
            l_transform,
            _mm512_rol_epi32(sbox_out, 24));

        // 3. 轮密钥加
        __m512i round_key = _mm512_set1_epi32(rk[i]);
        state = _mm512_xor_si512(
            _mm512_permutexvar_epi32(_mm512_set_epi32(3, 2, 1, 0, 7, 6, 5, 4, 11, 10, 9, 8, 15, 14, 13, 12), state),
            _mm512_xor_si512(l_transform, round_key));
    }

    // 最终置换: 小端转大端
    state = _mm512_shuffle_epi8(state, swap_mask);
    _mm512_storeu_si512((__m512i*)output, state);
}

// 密钥扩展函数
void sm4_key_schedule(const uint8_t* key, uint32_t* rk) {
    const uint32_t FK[4] = { 0xA3B1BAC6, 0x56AA3350, 0x677D9197, 0xB27022DC };
    const uint32_t CK[32] = {
        0x00070E15, 0x1C232A31, 0x383F464D, 0x545B6269,
        0x70777E85, 0x8C939AA1, 0xA8AFB6BD, 0xC4CBD2D9,
        0xE0E7EEF5, 0xFC030A11, 0x181F262D, 0x343B4249,
        0x50575E65, 0x6C737A81, 0x888F969D, 0xA4ABB2B9,
        0xC0C7CED5, 0xDCE3EAF1, 0xF8FF060D, 0x141B2229,
        0x30373E45, 0x4C535A61, 0x686F767D, 0x848B9299,
        0xA0A7AEB5, 0xBCC3CAD1, 0xD8DFE6ED, 0xF4FB0209,
        0x10171E25, 0x2C333A41, 0x484F565D, 0x646B7279
    };

    uint32_t K[36];
    K[0] = __builtin_bswap32(((const uint32_t*)key)[0]) ^ FK[0];
    K[1] = __builtin_bswap32(((const uint32_t*)key)[1]) ^ FK[1];
    K[2] = __builtin_bswap32(((const uint32_t*)key)[2]) ^ FK[2];
    K[3] = __builtin_bswap32(((const uint32_t*)key)[3]) ^ FK[3];

    for (int i = 0; i < 32; i++) {
        uint32_t x = K[i + 1] ^ K[i + 2] ^ K[i + 3] ^ CK[i];

        // S盒变换
        uint32_t sbox_out = (sm4_sbox[x & 0xFF] |
            (sm4_sbox[(x >> 8) & 0xFF] << 8) |
            (sm4_sbox[(x >> 16) & 0xFF] << 16) |
            (sm4_sbox[(x >> 24) & 0xFF] << 24));

        // 线性变换L'
        uint32_t l_prime = sbox_out ^
            ROTL32(sbox_out, 13) ^
            ROTL32(sbox_out, 23);

        K[i + 4] = K[i] ^ l_prime;
        rk[i] = K[i + 4];
    }
}
int main() {
    // 示例密钥和明文
    uint8_t key[16] = { 0x01,0x23,0x45,0x67,0x89,0xab,0xcd,0xef,0xfe,0xdc,0xba,0x98,0x76,0x54,0x32,0x10 };
    uint8_t plaintext[64] = { 0x01,0x23,0x45,0x67,0x89,0xab,0xcd,0xef,0xfe,0xdc,0xba,0x98,0x76,0x54,0x32,0x10 };
    uint8_t ciphertext[64];

    // 密钥扩展
    uint32_t rk[32];
    sm4_key_schedule(key, rk);

    // 基础实现
    sm4_encrypt(plaintext, ciphertext, rk);

    // T-table优化
    sm4_encrypt_ttable(plaintext, ciphertext + 16, rk);

    // AVX512优化 (处理4个块)
    sm4_encrypt_avx512(plaintext, ciphertext + 32, rk);

    return 0;
}