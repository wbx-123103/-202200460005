#include <immintrin.h>
#include <wmmintrin.h>
#include <stdint.h>
#include <string.h>

// 假设已有SM4加密函数声明
void sm4_encrypt_block(const uint8_t* input, uint8_t* output, const uint32_t* rk);
void sm4_encrypt_avx2(const uint8_t* input, uint8_t* output, const uint32_t* rk);

// GHASH核心函数（使用PCLMULQDQ优化）
__m128i ghash(__m128i h_key, const uint8_t* data, size_t len) {
    __m128i z = _mm_setzero_si128();
    const __m128i* p = (const __m128i*)data;
    size_t blocks = len / 16;

    for (size_t i = 0; i < blocks; i++) {
        __m128i d = _mm_loadu_si128(p++);
        z = _mm_xor_si128(z, d);

        // 伽罗瓦域乘法 (Karatsuba方法)
        __m128i tmp1 = _mm_clmulepi64_si128(z, h_key, 0x00); // Low part
        __m128i tmp2 = _mm_clmulepi64_si128(z, h_key, 0x11); // High part
        __m128i tmp3 = _mm_clmulepi64_si128(z, h_key, 0x01); // Middle parts
        __m128i tmp4 = _mm_clmulepi64_si128(z, h_key, 0x10);
        __m128i tmp5 = _mm_xor_si128(tmp3, tmp4);

        // 对齐中间结果
        __m128i tmp6 = _mm_slli_si128(tmp5, 8);
        __m128i tmp7 = _mm_srli_si128(tmp5, 8);
        z = _mm_xor_si128(tmp1, tmp6);
        __m128i tmp8 = _mm_xor_si128(tmp2, tmp7);

        // 模约简 (使用预计算的约简多项式)
        __m128i tmp9 = _mm_clmulepi64_si128(z, _mm_set_epi32(0, 0, 0, 0x87), 0x01);
        __m128i tmp10 = _mm_srli_si128(z, 8);
        __m128i tmp11 = _mm_xor_si128(tmp8, tmp10);
        __m128i tmp12 = _mm_clmulepi64_si128(tmp9, _mm_set_epi32(0, 0, 0, 0x87), 0x00);
        z = _mm_xor_si128(tmp11, tmp12);
    }

    // 处理剩余部分（不足16字节）
    if (len % 16 != 0) {
        uint8_t last_block[16] = { 0 };
        memcpy(last_block, p, len % 16);
        __m128i d = _mm_loadu_si128((__m128i*)last_block);
        z = _mm_xor_si128(z, d);

        // 执行乘法
        __m128i tmp1 = _mm_clmulepi64_si128(z, h_key, 0x00);
        __m128i tmp2 = _mm_clmulepi64_si128(z, h_key, 0x11);
        __m128i tmp3 = _mm_clmulepi64_si128(z, h_key, 0x01);
        __m128i tmp4 = _mm_clmulepi64_si128(z, h_key, 0x10);
        __m128i tmp5 = _mm_xor_si128(tmp3, tmp4);
        __m128i tmp6 = _mm_slli_si128(tmp5, 8);
        __m128i tmp7 = _mm_srli_si128(tmp5, 8);
        z = _mm_xor_si128(tmp1, tmp6);
        __m128i tmp8 = _mm_xor_si128(tmp2, tmp7);

        // 模约简
        __m128i tmp9 = _mm_clmulepi64_si128(z, _mm_set_epi32(0, 0, 0, 0x87), 0x01);
        __m128i tmp10 = _mm_srli_si128(z, 8);
        __m128i tmp11 = _mm_xor_si128(tmp8, tmp10);
        __m128i tmp12 = _mm_clmulepi64_si128(tmp9, _mm_set_epi32(0, 0, 0, 0x87), 0x00);
        z = _mm_xor_si128(tmp11, tmp12);
    }

    return z;
}

// 计算GHASH值（支持分块更新）
__m128i ghash_update(__m128i h_key, __m128i current, const uint8_t* data, size_t len) {
    const __m128i* p = (const __m128i*)data;
    size_t blocks = len / 16;

    for (size_t i = 0; i < blocks; i++) {
        __m128i d = _mm_loadu_si128(p++);
        current = _mm_xor_si128(current, d);

        // 伽罗瓦域乘法
        __m128i tmp1 = _mm_clmulepi64_si128(current, h_key, 0x00);
        __m128i tmp2 = _mm_clmulepi64_si128(current, h_key, 0x11);
        __m128i tmp3 = _mm_clmulepi64_si128(current, h_key, 0x01);
        __m128i tmp4 = _mm_clmulepi64_si128(current, h_key, 0x10);
        __m128i tmp5 = _mm_xor_si128(tmp3, tmp4);
        __m128i tmp6 = _mm_slli_si128(tmp5, 8);
        __m128i tmp7 = _mm_srli_si128(tmp5, 8);
        current = _mm_xor_si128(tmp1, tmp6);
        __m128i tmp8 = _mm_xor_si128(tmp2, tmp7);

        // 模约简
        __m128i tmp9 = _mm_clmulepi64_si128(current, _mm_set_epi32(0, 0, 0, 0x87), 0x01);
        __m128i tmp10 = _mm_srli_si128(current, 8);
        __m128i tmp11 = _mm_xor_si128(tmp8, tmp10);
        __m128i tmp12 = _mm_clmulepi64_si128(tmp9, _mm_set_epi32(0, 0, 0, 0x87), 0x00);
        current = _mm_xor_si128(tmp11, tmp12);
    }

    // 处理剩余部分
    if (len % 16 != 0) {
        uint8_t last_block[16] = { 0 };
        memcpy(last_block, p, len % 16);
        __m128i d = _mm_loadu_si128((__m128i*)last_block);
        current = _mm_xor_si128(current, d);

        // 执行乘法
        __m128i tmp1 = _mm_clmulepi64_si128(current, h_key, 0x00);
        __m128i tmp2 = _mm_clmulepi64_si128(current, h_key, 0x11);
        __m128i tmp3 = _mm_clmulepi64_si128(current, h_key, 0x01);
        __m128i tmp4 = _mm_clmulepi64_si128(current, h_key, 0x10);
        __m128i tmp5 = _mm_xor_si128(tmp3, tmp4);
        __m128i tmp6 = _mm_slli_si128(tmp5, 8);
        __m128i tmp7 = _mm_srli_si128(tmp5, 8);
        current = _mm_xor_si128(tmp1, tmp6);
        __m128i tmp8 = _mm_xor_si128(tmp2, tmp7);

        // 模约简
        __m128i tmp9 = _mm_clmulepi64_si128(current, _mm_set_epi32(0, 0, 0, 0x87), 0x01);
        __m128i tmp10 = _mm_srli_si128(current, 8);
        __m128i tmp11 = _mm_xor_si128(tmp8, tmp10);
        __m128i tmp12 = _mm_clmulepi64_si128(tmp9, _mm_set_epi32(0, 0, 0, 0x87), 0x00);
        current = _mm_xor_si128(tmp11, tmp12);
    }

    return current;
}

// 计算初始计数器J0
__m128i calculate_j0(const uint8_t* iv, size_t iv_len) {
    __m128i j0;

    // 标准推荐使用12字节IV
    if (iv_len == 12) {
        // J0 = IV || 0x00000001
        j0 = _mm_set_epi32(0x00000001,
            *(const uint32_t*)(iv + 8),
            *(const uint32_t*)(iv + 4),
            *(const uint32_t*)(iv));
    }
    else {
        // 对于非12字节IV，使用GHASH方法
        __m128i h = _mm_setzero_si128(); // 这里需要实际H值
        __m128i s = _mm_setzero_si128();

        // 处理IV
        s = ghash(h, iv, iv_len);

        // 添加长度块: 0^64 || len(IV)
        __m128i len_block = _mm_set_epi64x(0, iv_len * 8);
        s = _mm_xor_si128(s, len_block);

        // J0 = GHASH(H, IV, len(IV))
        j0 = s;
    }

    return j0;
}

// CTR模式加密（AVX2优化）
void ctr_mode_encrypt(__m128i ctr, const uint8_t* key,
    const uint8_t* in, uint8_t* out, size_t len)
{
    // 密钥扩展
    uint32_t rk[32];
    sm4_key_schedule(key, rk);

    // 计数器处理
    __m128i ctr_blocks[4];
    ctr_blocks[0] = ctr;
    ctr_blocks[1] = _mm_add_epi32(ctr, _mm_set_epi32(0, 0, 0, 1));
    ctr_blocks[2] = _mm_add_epi32(ctr, _mm_set_epi32(0, 0, 0, 2));
    ctr_blocks[3] = _mm_add_epi32(ctr, _mm_set_epi32(0, 0, 0, 3));

    size_t i = 0;
    for (; i + 64 <= len; i += 64) {
        // 准备计数器块
        uint8_t ctr_buf[64];
        _mm_storeu_si128((__m128i*)(ctr_buf + 0), ctr_blocks[0]);
        _mm_storeu_si128((__m128i*)(ctr_buf + 16), ctr_blocks[1]);
        _mm_storeu_si128((__m128i*)(ctr_buf + 32), ctr_blocks[2]);
        _mm_storeu_si128((__m128i*)(ctr_buf + 48), ctr_blocks[3]);

        // 加密计数器块
        uint8_t enc_buf[64];
        sm4_encrypt_avx2(ctr_buf, enc_buf, rk);

        // 与明文异或
        for (int j = 0; j < 64; j++) {
            out[i + j] = in[i + j] ^ enc_buf[j];
        }

        // 更新计数器
        ctr_blocks[0] = _mm_add_epi32(ctr_blocks[0], _mm_set_epi32(0, 0, 0, 4));
        ctr_blocks[1] = _mm_add_epi32(ctr_blocks[1], _mm_set_epi32(0, 0, 0, 4));
        ctr_blocks[2] = _mm_add_epi32(ctr_blocks[2], _mm_set_epi32(0, 0, 0, 4));
        ctr_blocks[3] = _mm_add_epi32(ctr_blocks[3], _mm_set_epi32(0, 0, 0, 4));
    }

    // 处理剩余数据
    for (; i < len; i += 16) {
        uint8_t ctr_buf[16], enc_buf[16];
        _mm_storeu_si128((__m128i*)ctr_buf, ctr_blocks[0]);
        sm4_encrypt_block(ctr_buf, enc_buf, rk);

        size_t block_size = (len - i < 16) ? len - i : 16;
        for (size_t j = 0; j < block_size; j++) {
            out[i + j] = in[i + j] ^ enc_buf[j];
        }

        ctr_blocks[0] = _mm_add_epi32(ctr_blocks[0], _mm_set_epi32(0, 0, 0, 1));
    }
}

// SM4-GCM完整实现
void sm4_gcm_encrypt(
    const uint8_t* key,
    const uint8_t* iv, size_t iv_len,
    const uint8_t* aad, size_t aad_len,
    const uint8_t* plaintext,
    uint8_t* ciphertext,
    size_t len,
    uint8_t* tag, size_t tag_len)
{
    // 1. 生成H = SM4(0)
    uint8_t zero_block[16] = { 0 };
    uint8_t h_block[16];
    sm4_encrypt_block(zero_block, h_block, key);
    __m128i h = _mm_loadu_si128((__m128i*)h_block);

    // 2. 计算初始计数器J0
    __m128i j0 = calculate_j0(iv, iv_len);

    // 3. 加密数据（CTR模式）
    ctr_mode_encrypt(j0, key, plaintext, ciphertext, len);

    // 4. 计算GHASH
    __m128i auth = ghash(h, aad, aad_len); // AAD部分
    auth = ghash_update(h, auth, ciphertext, len); // 密文部分

    // 添加长度块: len(AAD) || len(Ciphertext)
    uint8_t len_block[16] = { 0 };
    uint64_t aad_bits = (uint64_t)aad_len * 8;
    uint64_t cipher_bits = (uint64_t)len * 8;
    memcpy(len_block, &aad_bits, sizeof(aad_bits));
    memcpy(len_block + 8, &cipher_bits, sizeof(cipher_bits));

    __m128i len_vec = _mm_loadu_si128((__m128i*)len_block);
    auth = _mm_xor_si128(auth, len_vec);

    // 再次GHASH乘法
    __m128i tmp1 = _mm_clmulepi64_si128(auth, h, 0x00);
    __m128i tmp2 = _mm_clmulepi64_si128(auth, h, 0x11);
    __m128i tmp3 = _mm_clmulepi64_si128(auth, h, 0x01);
    __m128i tmp4 = _mm_clmulepi64_si128(auth, h, 0x10);
    __m128i tmp5 = _mm_xor_si128(tmp3, tmp4);
    __m128i tmp6 = _mm_slli_si128(tmp5, 8);
    __m128i tmp7 = _mm_srli_si128(tmp5, 8);
    auth = _mm_xor_si128(tmp1, tmp6);
    __m128i tmp8 = _mm_xor_si128(tmp2, tmp7);

    // 模约简
    __m128i tmp9 = _mm_clmulepi64_si128(auth, _mm_set_epi32(0, 0, 0, 0x87), 0x01);
    __m128i tmp10 = _mm_srli_si128(auth, 8);
    __m128i tmp11 = _mm_xor_si128(tmp8, tmp10);
    __m128i tmp12 = _mm_clmulepi64_si128(tmp9, _mm_set_epi32(0, 0, 0, 0x87), 0x00);
    auth = _mm_xor_si128(tmp11, tmp12);

    // 5. 计算最终标签
    uint8_t j0_block[16];
    _mm_storeu_si128((__m128i*)j0_block, j0);

    uint8_t s_block[16];
    sm4_encrypt_block(j0_block, s_block, key);

    __m128i s = _mm_loadu_si128((__m128i*)s_block);
    __m128i t = _mm_xor_si128(s, auth);

    // 存储标签（支持不同长度的标签）
    uint8_t tag_buf[16];
    _mm_storeu_si128((__m128i*)tag_buf, t);
    memcpy(tag, tag_buf, tag_len);
}

// 辅助函数：密钥扩展（基于之前的实现）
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

        // S?б任
        uint32_t sbox_out = (sm4_sbox[x & 0xFF] |
            (sm4_sbox[(x >> 8) & 0xFF] << 8) |
            (sm4_sbox[(x >> 16) & 0xFF] << 16) |
            (sm4_sbox[(x >> 24) & 0xFF] << 24));

        // ????任L'
        uint32_t l_prime = sbox_out ^
            ROTL32(sbox_out, 13) ^
            ROTL32(sbox_out, 23);

        K[i + 4] = K[i] ^ l_prime;
        rk[i] = K[i + 4];
    }
}

// GFNI+AVX512????汾 (??δ???4????)
void sm4_encrypt_avx512(const uint8_t* input, uint8_t* output, const uint32_t* rk) {
    // ????4???????? (512λ)
    __m512i state = _mm512_loadu_si512((const __m512i*)input);

    // ??????: ????С??
    const __m512i swap_mask = _mm512_set_epi8(
        12, 13, 14, 15, 8, 9, 10, 11, 4, 5, 6, 7, 0, 1, 2, 3,
        28, 29, 30, 31, 24, 25, 26, 27, 20, 21, 22, 23, 16, 17, 18, 19,
        44, 45, 46, 47, 40, 41, 42, 43, 36, 37, 38, 39, 32, 33, 34, 35,
        60, 61, 62, 63, 56, 57, 58, 59, 52, 53, 54, 55, 48, 49, 50, 51
    );
    state = _mm512_shuffle_epi8(state, swap_mask);

    // ?????????
    const __m512i affine_const = _mm512_set1_epi64(0xC603A56B5DCA458F);

    for (int i = 0; i < 32; i++) {
        // 1. ??????任: GFNI???S??
        __m512i sbox_out = _mm512_gf2p8affine_epi64_epi8(state, affine_const, 0);

        // 2. ????任L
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

        // 3. ???????
        __m512i round_key = _mm512_set1_epi32(rk[i]);
        state = _mm512_xor_si512(
            _mm512_permutexvar_epi32(_mm512_set_epi32(3, 2, 1, 0, 7, 6, 5, 4, 11, 10, 9, 8, 15, 14, 13, 12), state),
            _mm512_xor_si512(l_transform, round_key));
    }

    // ???????: С??????
    state = _mm512_shuffle_epi8(state, swap_mask);
    _mm512_storeu_si512((__m512i*)output, state);
}

int main() {

    uint8_t key[16] = { 0x01,0x23,0x45,0x67,0x89,0xab,0xcd,0xef,0xfe,0xdc,0xba,0x98,0x76,0x54,0x32,0x10 };
    uint8_t iv[12] = { 0x00,0x01,0x02,0x03,0x04,0x05,0x06,0x07,0x08,0x09,0x0a,0x0b };
    uint8_t aad[] = { 0xfe,0xed,0xfa,0xce,0xde,0xad,0xbe,0xef,0xfe,0xed,0xfa,0xce,0xde,0xad,0xbe,0xef };
    uint8_t plaintext[64] = "This is a test message for SM4-GCM encryption implementation.";
    size_t len = strlen((char*)plaintext);

    uint8_t ciphertext[64];
    uint8_t tag[16];

    // 执行SM4-GCM加密
    sm4_gcm_encrypt(key, iv, sizeof(iv),
        aad, sizeof(aad),
        plaintext, ciphertext, len,
        tag, sizeof(tag));

    // 输出结果
    printf("Ciphertext: ");
    for (size_t i = 0; i < len; i++) {
        printf("%02x", ciphertext[i]);
    }
    printf("\nTag: ");
    for (size_t i = 0; i < 16; i++) {
        printf("%02x", tag[i]);
    }
    printf("\n");

    return 0;
}