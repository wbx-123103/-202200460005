#include <stdio.h>
#include <string.h>
#include <openssl/sm3.h>

// 模拟HMAC-SM3
void hmac_sm3(const uint8_t* key, size_t key_len,
    const uint8_t* data, size_t data_len,
    uint8_t digest[SM3_DIGEST_SIZE]) {
    uint8_t k_ipad[SM3_BLOCK_SIZE];
    uint8_t k_opad[SM3_BLOCK_SIZE];
    uint8_t inner_digest[SM3_DIGEST_SIZE];

    // 如果密钥长度超过块大小，则哈希密钥
    if (key_len > SM3_BLOCK_SIZE) {
        SM3(key, key_len, k_ipad);
        key_len = SM3_DIGEST_SIZE;
    }
    else {
        memcpy(k_ipad, key, key_len);
    }

    // 填充密钥
    memset(k_ipad + key_len, 0, SM3_BLOCK_SIZE - key_len);
    memcpy(k_opad, k_ipad, SM3_BLOCK_SIZE);

    // 计算内层哈希: H(K ⊕ ipad || data)
    for (int i = 0; i < SM3_BLOCK_SIZE; i++) {
        k_ipad[i] ^= 0x36;
    }

    SM3_CTX ctx;
    sm3_init(&ctx);
    sm3_update(&ctx, k_ipad, SM3_BLOCK_SIZE);
    sm3_update(&ctx, data, data_len);
    sm3_final(&ctx, inner_digest);

    // 计算外层哈希: H(K ⊕ opad || inner_digest)
    for (int i = 0; i < SM3_BLOCK_SIZE; i++) {
        k_opad[i] ^= 0x5c;
    }

    sm3_init(&ctx);
    sm3_update(&ctx, k_opad, SM3_BLOCK_SIZE);
    sm3_update(&ctx, inner_digest, SM3_DIGEST_SIZE);
    sm3_final(&ctx, digest);
}

// 长度扩展攻击演示
void length_extension_attack() {
    // 原始消息和密钥
    const char* key = "secret_key";
    const char* message = "original_message";
    uint8_t original_hmac[SM3_DIGEST_SIZE];

    // 计算原始HMAC
    hmac_sm3((uint8_t*)key, strlen(key),
        (uint8_t*)message, strlen(message),
        original_hmac);

    printf("Original HMAC: ");
    for (int i = 0; i < SM3_DIGEST_SIZE; i++) {
        printf("%02x", original_hmac[i]);
    }
    printf("\n");

    // 攻击者知道的信息
    size_t known_key_len = 10; // 攻击者不知道实际密钥，但知道长度
    size_t original_msg_len = strlen(message);
    const char* extension = "|appended_data";

    // 1. 构造新消息: original_message || padding || extension
    size_t padding_len = SM3_BLOCK_SIZE - (original_msg_len + known_key_len + 1) % SM3_BLOCK_SIZE;
    if (padding_len < 9) padding_len += SM3_BLOCK_SIZE;

    size_t new_msg_len = original_msg_len + padding_len + strlen(extension);
    uint8_t* new_msg = malloc(new_msg_len);

    // 复制原始消息
    memcpy(new_msg, message, original_msg_len);
    // 添加填充
    new_msg[original_msg_len] = 0x80;
    memset(new_msg + original_msg_len + 1, 0, padding_len - 1);

    // 添加长度 (攻击者不知道密钥，但知道密钥长度)
    uint64_t total_bits = (known_key_len + original_msg_len) * 8;
    for (int i = 0; i < 8; i++) {
        new_msg[original_msg_len + padding_len - 1 - i] = (total_bits >> (i * 8)) & 0xFF;
    }

    // 添加扩展数据
    memcpy(new_msg + original_msg_len + padding_len, extension, strlen(extension));

    // 2. 伪造HMAC: 使用原始HMAC作为初始状态
    uint32_t forged_state[8];
    for (int i = 0; i < 8; i++) {
        forged_state[i] = __builtin_bswap32(((uint32_t*)original_hmac)[i]);
    }

    // 处理扩展数据
    SM3_CTX ctx;
    ctx.digest[0] = forged_state[0];
    ctx.digest[1] = forged_state[1];
    ctx.digest[2] = forged_state[2];
    ctx.digest[3] = forged_state[3];
    ctx.digest[4] = forged_state[4];
    ctx.digest[5] = forged_state[5];
    ctx.digest[6] = forged_state[6];
    ctx.digest[7] = forged_state[7];

    // 设置正确的长度计数器
    ctx.num = (known_key_len + original_msg_len + padding_len) * 8;

    // 处理扩展数据
    sm3_update(&ctx, (uint8_t*)extension, strlen(extension));
    sm3_final(&ctx, original_hmac); // 重用缓冲区

    printf("Forged HMAC:   ");
    for (int i = 0; i < SM3_DIGEST_SIZE; i++) {
        printf("%02x", original_hmac[i]);
    }
    printf("\n");

    // 3. 验证攻击是否成功 (实际应用中攻击者不知道密钥)
    uint8_t valid_hmac[SM3_DIGEST_SIZE];
    hmac_sm3((uint8_t*)key, strlen(key),
        new_msg, new_msg_len,
        valid_hmac);

    printf("Valid HMAC:    ");
    for (int i = 0; i < SM3_DIGEST_SIZE; i++) {
        printf("%02x", valid_hmac[i]);
    }
    printf("\n");

    if (memcmp(original_hmac, valid_hmac, SM3_DIGEST_SIZE) == 0) {
        printf("Length extension attack successful!\n");
    }
    else {
        printf("Attack failed.\n");
    }

    free(new_msg);
}

int main() {
    length_extension_attack();
    return 0;
}