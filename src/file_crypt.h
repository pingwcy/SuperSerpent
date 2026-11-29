#ifndef SUPERSERPENT_FILE_CRYPT_H
#define SUPERSERPENT_FILE_CRYPT_H

#include <stddef.h>
#include <stdint.h>

/* 加密模式：CBC+HMAC-Whirlpool（认证加密）或 GCM */
typedef enum {
    CRYPT_MODE_CBC_HMAC = 0,
    CRYPT_MODE_GCM = 1
} crypt_mode_t;

/*
 * 加密文本，结果编码为 hex 写入 *hex_out（动态分配，调用者 free）。
 * CBC 格式：salt || iv || ciphertext || hmac
 * GCM 格式：salt || nonce || tag || ciphertext
 */
int encrypt_text(crypt_mode_t mode, const char* password, const char* plaintext, char** hex_out);

/*
 * 解密 hex。*plain_out 为动态分配的明文，*plain_len 为其长度。
 * 密码错误或数据被篡改时返回非 0。
 */
int decrypt_text(crypt_mode_t mode, const char* password, const char* hex_in,
                 unsigned char** plain_out, size_t* plain_len);

int encrypt_file(crypt_mode_t mode, const char* password, const char* in_path, const char* out_path);
int decrypt_file(crypt_mode_t mode, const char* password, const char* in_path, const char* out_path);

/* Whirlpool 哈希；digest 须至少 64 字节。 */
int hash_text(const char* text, uint8_t* digest);
int hash_file(const char* path, uint8_t* digest);

#endif /* SUPERSERPENT_FILE_CRYPT_H */
