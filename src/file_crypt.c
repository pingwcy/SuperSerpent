#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include "file_crypt.h"
#include "params.h"
#include "pbkdf2.h"
#include "Whirlpool.h"
#include "SerpentFast.h"
#include "rand.h"
#include "utils.h"
#include "modes.h"

/* ============================================================
 * 内部辅助
 * ============================================================ */

/* 从密码 + 盐派生 64 字节主密钥（前 32B 加密密钥，后 32B HMAC 密钥） */
static void derive_master_key(const char* password, const uint8_t* salt, uint8_t master[64]) {
    PBKDF2_HMAC_Whirlpool((const uint8_t*)password, (int)strlen(password),
                          salt, SALT_SIZE_SLOTH, ITERATIONS_SLOTH, 64, master);
}

/* 派生 32 字节加密密钥（GCM 用） */
static void derive_key(const char* password, const uint8_t* salt, uint8_t key[KEY_SIZE_SLOTH]) {
    PBKDF2_HMAC_Whirlpool((const uint8_t*)password, (int)strlen(password),
                          salt, SALT_SIZE_SLOTH, ITERATIONS_SLOTH, KEY_SIZE_SLOTH, key);
}

/* ============================================================
 * 文本加密
 * ============================================================ */

int encrypt_text(crypt_mode_t mode, const char* password, const char* plaintext, char** hex_out) {
    int rc = -1;
    uint8_t salt[SALT_SIZE_SLOTH];
    uint8_t master[64];
    unsigned char* work = NULL;   /* 中间缓冲：padded / ct 等 */
    unsigned char* out = NULL;
    size_t out_len = 0;
    char* hex = NULL;
    *hex_out = NULL;

    if (password == NULL || plaintext == NULL || hex_out == NULL) return -1;
    size_t plain_len = strlen(plaintext);

    if (secure_random(salt, sizeof(salt)) != 0) {
        fprintf(stderr, "Error: failed to generate salt\n");
        goto cleanup;
    }
    print_hex_sloth("Salt", salt, sizeof(salt));

    if (mode == CRYPT_MODE_CBC_HMAC) {
        uint8_t iv[IV_SIZE_SLOTH];
        uint8_t hmac_key[HMAC_WHIRLPOOL_KEY_SIZE_SLOTH];
        uint8_t hmac[OUTPUT_SIZE_SLOTH];
        uint8_t ks[SERPENT_KSSIZE_SLOTH];
        size_t padded_len = plain_len + BLOCK_SIZE_SLOTH - (plain_len % BLOCK_SIZE_SLOTH);

        if (secure_random(iv, sizeof(iv)) != 0) {
            fprintf(stderr, "Error: failed to generate IV\n");
            goto cleanup;
        }
        print_hex_sloth("IV", iv, sizeof(iv));

        derive_master_key(password, salt, master);
        memcpy(hmac_key, master + KEY_SIZE_SLOTH, sizeof(hmac_key));
        print_hex_sloth("Key", master, KEY_SIZE_SLOTH);
        print_hex_sloth("HMAC key", hmac_key, sizeof(hmac_key));
        serpent_set_key(master, ks);

        work = (unsigned char*)malloc(padded_len * 2);
        out = (unsigned char*)malloc(sizeof(salt) + sizeof(iv) + padded_len + sizeof(hmac));
        if (work == NULL || out == NULL) {
            fprintf(stderr, "Error: out of memory\n");
            goto cleanup;
        }
        unsigned char* padded = work;
        unsigned char* ct = work + padded_len;

        pkcs7_pad_sloth((unsigned char*)plaintext, plain_len, padded);

        /* CBC 加密 */
        uint8_t prev[BLOCK_SIZE_SLOTH];
        memcpy(prev, iv, BLOCK_SIZE_SLOTH);
        for (size_t i = 0; i < padded_len; i += BLOCK_SIZE_SLOTH) {
            for (size_t j = 0; j < BLOCK_SIZE_SLOTH; j++) {
                padded[i + j] ^= prev[j];
            }
            serpent_encrypt(padded + i, ct + i, ks);
            memcpy(prev, ct + i, BLOCK_SIZE_SLOTH);
        }

        /* HMAC 覆盖 salt || iv || ciphertext */
        HMAC_Whirlpool_CTX hctx;
        HMAC_Whirlpool_Init(&hctx, hmac_key, sizeof(hmac_key));
        HMAC_Whirlpool_Update(&hctx, salt, sizeof(salt));
        HMAC_Whirlpool_Update(&hctx, iv, sizeof(iv));
        HMAC_Whirlpool_Update(&hctx, ct, padded_len);
        HMAC_Whirlpool_Final(&hctx, hmac);
        print_hex_sloth("HMAC", hmac, sizeof(hmac));

        /* 输出：salt || iv || ct || hmac */
        out_len = sizeof(salt) + sizeof(iv) + padded_len + sizeof(hmac);
        unsigned char* p = out;
        memcpy(p, salt, sizeof(salt)); p += sizeof(salt);
        memcpy(p, iv, sizeof(iv));     p += sizeof(iv);
        memcpy(p, ct, padded_len);     p += padded_len;
        memcpy(p, hmac, sizeof(hmac));

        secure_memzero_sloth(hmac_key, sizeof(hmac_key));
        secure_memzero_sloth(hmac, sizeof(hmac));
        secure_memzero_sloth(iv, sizeof(iv));
        secure_memzero_sloth(ks, sizeof(ks));
    }
    else { /* GCM */
        uint8_t nonce[NONCE_SIZE_SLOTH];
        uint8_t tag[TAG_SIZE_SLOTH];
        uint8_t key[KEY_SIZE_SLOTH];

        if (secure_random(nonce, sizeof(nonce)) != 0) {
            fprintf(stderr, "Error: failed to generate nonce\n");
            goto cleanup;
        }
        print_hex_sloth("Nonce", nonce, sizeof(nonce));

        derive_key(password, salt, key);
        print_hex_sloth("Key", key, sizeof(key));

        work = (unsigned char*)malloc(plain_len > 0 ? plain_len : 1);
        out = (unsigned char*)malloc(sizeof(salt) + sizeof(nonce) + sizeof(tag) + plain_len);
        if (work == NULL || out == NULL) {
            fprintf(stderr, "Error: out of memory\n");
            goto cleanup;
        }

        gcm_encrypt_sloth((const uint8_t*)plaintext, plain_len, key, nonce, tag, work);
        print_hex_sloth("Tag", tag, sizeof(tag));

        /* 输出：salt || nonce || tag || ct */
        out_len = sizeof(salt) + sizeof(nonce) + sizeof(tag) + plain_len;
        unsigned char* p = out;
        memcpy(p, salt, sizeof(salt));   p += sizeof(salt);
        memcpy(p, nonce, sizeof(nonce)); p += sizeof(nonce);
        memcpy(p, tag, sizeof(tag));     p += sizeof(tag);
        if (plain_len > 0) {
            memcpy(p, work, plain_len);
        }

        secure_memzero_sloth(nonce, sizeof(nonce));
        secure_memzero_sloth(tag, sizeof(tag));
        secure_memzero_sloth(key, sizeof(key));
    }

    hex = uint8_to_hex_string_sloth(out, out_len);
    if (hex == NULL) {
        fprintf(stderr, "Error: out of memory\n");
        goto cleanup;
    }
    *hex_out = hex;
    hex = NULL;
    rc = 0;

cleanup:
    secure_memzero_sloth(master, sizeof(master));
    secure_memzero_sloth(salt, sizeof(salt));
    if (work != NULL) {
        free(work);
    }
    if (out != NULL) {
        secure_memzero_sloth(out, out_len);
        free(out);
    }
    free(hex);
    return rc;
}

/* ============================================================
 * 文本解密
 * ============================================================ */

int decrypt_text(crypt_mode_t mode, const char* password, const char* hex_in,
                 unsigned char** plain_out, size_t* plain_len) {
    int rc = -1;
    uint8_t* in = NULL;
    size_t total = 0;
    uint8_t master[64];
    unsigned char* plain = NULL;
    *plain_out = NULL;
    *plain_len = 0;

    if (password == NULL || hex_in == NULL || plain_out == NULL || plain_len == NULL) {
        return -1;
    }

    if (hex_string_to_bytes_sloth(hex_in, &in, &total) != 0) {
        fprintf(stderr, "Error: invalid hex input (must be even length, [0-9a-fA-F] only)\n");
        goto cleanup;
    }

    if (mode == CRYPT_MODE_CBC_HMAC) {
        /* 格式：salt(16) || iv(16) || ct || hmac(64) */
        const size_t header = SALT_SIZE_SLOTH + IV_SIZE_SLOTH;
        const size_t footer = OUTPUT_SIZE_SLOTH;
        size_t ct_len;

        if (total < header + footer + BLOCK_SIZE_SLOTH) {
            fprintf(stderr, "Error: input too short\n");
            goto cleanup;
        }
        ct_len = total - header - footer;
        if (ct_len % BLOCK_SIZE_SLOTH != 0) {
            fprintf(stderr, "Error: ciphertext length not block-aligned (corrupted input?)\n");
            goto cleanup;
        }

        uint8_t* salt = in;
        uint8_t* iv = in + SALT_SIZE_SLOTH;
        uint8_t* ct = in + header;
        uint8_t* hmac_expected = in + header + ct_len;
        uint8_t hmac_actual[OUTPUT_SIZE_SLOTH];
        uint8_t hmac_key[HMAC_WHIRLPOOL_KEY_SIZE_SLOTH];
        uint8_t ks[SERPENT_KSSIZE_SLOTH];

        print_hex_sloth("Salt", salt, SALT_SIZE_SLOTH);
        print_hex_sloth("IV", iv, IV_SIZE_SLOTH);

        derive_master_key(password, salt, master);
        memcpy(hmac_key, master + KEY_SIZE_SLOTH, sizeof(hmac_key));
        print_hex_sloth("Key", master, KEY_SIZE_SLOTH);
        print_hex_sloth("HMAC key", hmac_key, sizeof(hmac_key));

        /* 先验签，再解密 */
        HMAC_Whirlpool_CTX hctx;
        HMAC_Whirlpool_Init(&hctx, hmac_key, sizeof(hmac_key));
        HMAC_Whirlpool_Update(&hctx, salt, SALT_SIZE_SLOTH);
        HMAC_Whirlpool_Update(&hctx, iv, IV_SIZE_SLOTH);
        HMAC_Whirlpool_Update(&hctx, ct, ct_len);
        HMAC_Whirlpool_Final(&hctx, hmac_actual);
        print_hex_sloth("HMAC", hmac_actual, sizeof(hmac_actual));

        if (!constant_time_compare_sloth(hmac_expected, hmac_actual, OUTPUT_SIZE_SLOTH)) {
            fprintf(stderr, "Error: HMAC verification failed - wrong password or corrupted data\n");
            goto cleanup;
        }

        plain = (unsigned char*)malloc(ct_len);
        if (plain == NULL) {
            fprintf(stderr, "Error: out of memory\n");
            goto cleanup;
        }

        serpent_set_key(master, ks);
        uint8_t prev[BLOCK_SIZE_SLOTH];
        uint8_t block[BLOCK_SIZE_SLOTH];
        memcpy(prev, iv, BLOCK_SIZE_SLOTH);
        for (size_t i = 0; i < ct_len; i += BLOCK_SIZE_SLOTH) {
            serpent_decrypt(ct + i, block, ks);
            for (size_t j = 0; j < BLOCK_SIZE_SLOTH; j++) {
                plain[i + j] = block[j] ^ prev[j];
            }
            memcpy(prev, ct + i, BLOCK_SIZE_SLOTH);
        }

        size_t unpadded = 0;
        if (pkcs7_unpad_sloth(plain, ct_len, &unpadded) != 0) {
            fprintf(stderr, "Error: bad padding (corrupted data?)\n");
            goto cleanup;
        }
        *plain_len = unpadded;

        secure_memzero_sloth(hmac_key, sizeof(hmac_key));
        secure_memzero_sloth(hmac_actual, sizeof(hmac_actual));
        secure_memzero_sloth(ks, sizeof(ks));
    }
    else { /* GCM */
        /* 格式：salt(16) || nonce(12) || tag(16) || ct */
        const size_t header = SALT_SIZE_SLOTH + NONCE_SIZE_SLOTH + TAG_SIZE_SLOTH;
        size_t ct_len;

        if (total < header) {
            fprintf(stderr, "Error: input too short\n");
            goto cleanup;
        }
        ct_len = total - header;

        uint8_t* salt = in;
        uint8_t* nonce = in + SALT_SIZE_SLOTH;
        uint8_t* tag = in + SALT_SIZE_SLOTH + NONCE_SIZE_SLOTH;
        uint8_t* ct = in + header;
        uint8_t key[KEY_SIZE_SLOTH];

        print_hex_sloth("Salt", salt, SALT_SIZE_SLOTH);
        print_hex_sloth("Nonce", nonce, NONCE_SIZE_SLOTH);
        print_hex_sloth("Tag", tag, TAG_SIZE_SLOTH);

        derive_key(password, salt, key);
        print_hex_sloth("Key", key, sizeof(key));

        plain = (unsigned char*)malloc(ct_len > 0 ? ct_len : 1);
        if (plain == NULL) {
            fprintf(stderr, "Error: out of memory\n");
            goto cleanup;
        }
        if (ct_len > 0) {
            memcpy(plain, ct, ct_len);
        }
        if (gcm_decrypt_sloth(plain, ct_len, key, nonce, tag) != 0) {
            fprintf(stderr, "Error: authentication failed - wrong password or corrupted data\n");
            goto cleanup;
        }
        *plain_len = ct_len;

        secure_memzero_sloth(key, sizeof(key));
    }

    *plain_out = plain;
    plain = NULL;
    rc = 0;

cleanup:
    secure_memzero_sloth(master, sizeof(master));
    if (in != NULL) {
        secure_memzero_sloth(in, total);
        free(in);
    }
    if (plain != NULL) {
        secure_memzero_sloth(plain, *plain_len);
        free(plain);
    }
    return rc;
}

/* ============================================================
 * 文件加密
 * ============================================================ */

int encrypt_file(crypt_mode_t mode, const char* password, const char* in_path, const char* out_path) {
    int rc = -1;
    FILE* in = NULL;
    FILE* out = NULL;
    uint8_t salt[SALT_SIZE_SLOTH];
    uint8_t master[64];
    uint8_t* buf = NULL;

    if (password == NULL || in_path == NULL || out_path == NULL) return -1;

    in = fopen(in_path, "rb");
    if (in == NULL) {
        fprintf(stderr, "Error: cannot open input file '%s'\n", in_path);
        return -1;
    }
    out = fopen(out_path, "wb");
    if (out == NULL) {
        fprintf(stderr, "Error: cannot open output file '%s'\n", out_path);
        fclose(in);
        return -1;
    }

    if (secure_random(salt, sizeof(salt)) != 0) {
        fprintf(stderr, "Error: failed to generate salt\n");
        goto cleanup;
    }
    print_hex_sloth("Salt", salt, sizeof(salt));

    if (mode == CRYPT_MODE_CBC_HMAC) {
        uint8_t iv[IV_SIZE_SLOTH];
        uint8_t hmac_key[HMAC_WHIRLPOOL_KEY_SIZE_SLOTH];
        uint8_t hmac[OUTPUT_SIZE_SLOTH];
        uint8_t ks[SERPENT_KSSIZE_SLOTH];
        HMAC_Whirlpool_CTX hctx;
        uint8_t block[BLOCK_SIZE_SLOTH];
        uint8_t prev[BLOCK_SIZE_SLOTH];
        size_t blocks_written = 0;
        int need_pad_block = 0;

        if (secure_random(iv, sizeof(iv)) != 0) {
            fprintf(stderr, "Error: failed to generate IV\n");
            goto cleanup;
        }
        print_hex_sloth("IV", iv, sizeof(iv));

        derive_master_key(password, salt, master);
        memcpy(hmac_key, master + KEY_SIZE_SLOTH, sizeof(hmac_key));
        serpent_set_key(master, ks);

        if (fwrite(salt, 1, sizeof(salt), out) != sizeof(salt) ||
            fwrite(iv, 1, sizeof(iv), out) != sizeof(iv)) {
            fprintf(stderr, "Error: failed writing output file\n");
            goto cleanup;
        }

        HMAC_Whirlpool_Init(&hctx, hmac_key, sizeof(hmac_key));
        HMAC_Whirlpool_Update(&hctx, salt, sizeof(salt));
        HMAC_Whirlpool_Update(&hctx, iv, sizeof(iv));

        memcpy(prev, iv, BLOCK_SIZE_SLOTH);
        size_t read_len;
        while ((read_len = fread(block, 1, BLOCK_SIZE_SLOTH, in)) > 0) {
            if (read_len < BLOCK_SIZE_SLOTH) {
                /* 最后一块：就地 PKCS#7 填充 */
                pkcs7_pad_sloth(block, read_len, block);
                need_pad_block = 0;
            }
            else {
                need_pad_block = 1;
            }

            for (size_t j = 0; j < BLOCK_SIZE_SLOTH; j++) {
                block[j] ^= prev[j];
            }
            serpent_encrypt(block, block, ks);
            memcpy(prev, block, BLOCK_SIZE_SLOTH);

            if (fwrite(block, 1, BLOCK_SIZE_SLOTH, out) != BLOCK_SIZE_SLOTH) {
                fprintf(stderr, "Error: failed writing output file\n");
                goto cleanup;
            }
            HMAC_Whirlpool_Update(&hctx, block, BLOCK_SIZE_SLOTH);
            blocks_written++;
        }
        if (ferror(in)) {
            fprintf(stderr, "Error: failed reading input file\n");
            goto cleanup;
        }

        /* 明文恰为整块倍数（或空文件）时补一个整块填充 */
        if (need_pad_block || blocks_written == 0) {
            memset(block, BLOCK_SIZE_SLOTH, BLOCK_SIZE_SLOTH);
            for (size_t j = 0; j < BLOCK_SIZE_SLOTH; j++) {
                block[j] ^= prev[j];
            }
            serpent_encrypt(block, block, ks);
            if (fwrite(block, 1, BLOCK_SIZE_SLOTH, out) != BLOCK_SIZE_SLOTH) {
                fprintf(stderr, "Error: failed writing output file\n");
                goto cleanup;
            }
            HMAC_Whirlpool_Update(&hctx, block, BLOCK_SIZE_SLOTH);
        }

        HMAC_Whirlpool_Final(&hctx, hmac);
        print_hex_sloth("HMAC", hmac, sizeof(hmac));
        if (fwrite(hmac, 1, sizeof(hmac), out) != sizeof(hmac)) {
            fprintf(stderr, "Error: failed writing output file\n");
            goto cleanup;
        }

        secure_memzero_sloth(hmac_key, sizeof(hmac_key));
        secure_memzero_sloth(hmac, sizeof(hmac));
        secure_memzero_sloth(iv, sizeof(iv));
        secure_memzero_sloth(ks, sizeof(ks));
    }
    else { /* GCM：salt || (nonce || tag || ct) * N，分块 10 MiB */
        uint8_t key[KEY_SIZE_SLOTH];
        uint8_t nonce[NONCE_SIZE_SLOTH];
        uint8_t tag[TAG_SIZE_SLOTH];

        derive_key(password, salt, key);

        if (fwrite(salt, 1, sizeof(salt), out) != sizeof(salt)) {
            fprintf(stderr, "Error: failed writing output file\n");
            goto cleanup;
        }

        buf = (uint8_t*)malloc(GCM_BLOCK_SIZE_SLOTH);
        if (buf == NULL) {
            fprintf(stderr, "Error: out of memory\n");
            goto cleanup;
        }

        size_t bytes_read;
        while ((bytes_read = fread(buf, 1, GCM_BLOCK_SIZE_SLOTH, in)) > 0) {
            if (secure_random(nonce, sizeof(nonce)) != 0) {
                fprintf(stderr, "Error: failed to generate nonce\n");
                goto cleanup;
            }
            gcm_encrypt_sloth(buf, bytes_read, key, nonce, tag, buf);

            if (fwrite(nonce, 1, sizeof(nonce), out) != sizeof(nonce) ||
                fwrite(tag, 1, sizeof(tag), out) != sizeof(tag) ||
                fwrite(buf, 1, bytes_read, out) != bytes_read) {
                fprintf(stderr, "Error: failed writing output file\n");
                goto cleanup;
            }
        }
        if (ferror(in)) {
            fprintf(stderr, "Error: failed reading input file\n");
            goto cleanup;
        }

        secure_memzero_sloth(nonce, sizeof(nonce));
        secure_memzero_sloth(tag, sizeof(tag));
        secure_memzero_sloth(key, sizeof(key));
    }

    rc = 0;

cleanup:
    if (buf != NULL) {
        secure_memzero_sloth(buf, GCM_BLOCK_SIZE_SLOTH);
        free(buf);
    }
    secure_memzero_sloth(master, sizeof(master));
    secure_memzero_sloth(salt, sizeof(salt));
    fclose(in);
    fclose(out);
    if (rc != 0) {
        remove(out_path);  /* 失败时不留半成品 */
    }
    return rc;
}

/* ============================================================
 * 文件解密
 * ============================================================ */

int decrypt_file(crypt_mode_t mode, const char* password, const char* in_path, const char* out_path) {
    int rc = -1;
    FILE* in = NULL;
    FILE* out = NULL;
    uint8_t salt[SALT_SIZE_SLOTH];
    uint8_t master[64];
    uint8_t* buf = NULL;

    if (password == NULL || in_path == NULL || out_path == NULL) return -1;

    in = fopen(in_path, "rb");
    if (in == NULL) {
        fprintf(stderr, "Error: cannot open input file '%s'\n", in_path);
        return -1;
    }
    out = fopen(out_path, "wb");
    if (out == NULL) {
        fprintf(stderr, "Error: cannot open output file '%s'\n", out_path);
        fclose(in);
        return -1;
    }

    if (fread(salt, 1, sizeof(salt), in) != sizeof(salt)) {
        fprintf(stderr, "Error: file too small to be an encrypted file\n");
        goto cleanup;
    }

    if (mode == CRYPT_MODE_CBC_HMAC) {
        /* 格式：salt || iv || ct || hmac(64) */
        uint8_t iv[IV_SIZE_SLOTH];
        uint8_t hmac_key[HMAC_WHIRLPOOL_KEY_SIZE_SLOTH];
        uint8_t hmac_expected[OUTPUT_SIZE_SLOTH];
        uint8_t hmac_actual[OUTPUT_SIZE_SLOTH];
        uint8_t ks[SERPENT_KSSIZE_SLOTH];
        HMAC_Whirlpool_CTX hctx;
        uint8_t block[BLOCK_SIZE_SLOTH];
        uint8_t prev[BLOCK_SIZE_SLOTH];

        long file_size;
        if (fseek(in, 0, SEEK_END) != 0 ||
            (file_size = ftell(in)) < 0 ||
            fseek(in, SALT_SIZE_SLOTH, SEEK_SET) != 0) {
            fprintf(stderr, "Error: failed to determine input size\n");
            goto cleanup;
        }

        if (file_size < (long)(SALT_SIZE_SLOTH + IV_SIZE_SLOTH + OUTPUT_SIZE_SLOTH + BLOCK_SIZE_SLOTH)) {
            fprintf(stderr, "Error: file too small to be an encrypted file\n");
            goto cleanup;
        }
        size_t ct_len = (size_t)file_size - SALT_SIZE_SLOTH - IV_SIZE_SLOTH - OUTPUT_SIZE_SLOTH;
        if (ct_len % BLOCK_SIZE_SLOTH != 0) {
            fprintf(stderr, "Error: ciphertext length not block-aligned (corrupted file?)\n");
            goto cleanup;
        }

        if (fread(iv, 1, sizeof(iv), in) != sizeof(iv)) {
            fprintf(stderr, "Error: failed to read IV\n");
            goto cleanup;
        }
        print_hex_sloth("Salt", salt, sizeof(salt));
        print_hex_sloth("IV", iv, sizeof(iv));

        derive_master_key(password, salt, master);
        memcpy(hmac_key, master + KEY_SIZE_SLOTH, sizeof(hmac_key));

        /* 第一遍：只验签，不写任何明文 */
        HMAC_Whirlpool_Init(&hctx, hmac_key, sizeof(hmac_key));
        HMAC_Whirlpool_Update(&hctx, salt, sizeof(salt));
        HMAC_Whirlpool_Update(&hctx, iv, sizeof(iv));
        for (size_t i = 0; i < ct_len; i += BLOCK_SIZE_SLOTH) {
            if (fread(block, 1, BLOCK_SIZE_SLOTH, in) != BLOCK_SIZE_SLOTH) {
                fprintf(stderr, "Error: failed reading ciphertext\n");
                goto cleanup;
            }
            HMAC_Whirlpool_Update(&hctx, block, BLOCK_SIZE_SLOTH);
        }
        if (fread(hmac_expected, 1, OUTPUT_SIZE_SLOTH, in) != OUTPUT_SIZE_SLOTH) {
            fprintf(stderr, "Error: failed reading HMAC\n");
            goto cleanup;
        }
        HMAC_Whirlpool_Final(&hctx, hmac_actual);
        print_hex_sloth("HMAC", hmac_actual, sizeof(hmac_actual));

        if (!constant_time_compare_sloth(hmac_expected, hmac_actual, OUTPUT_SIZE_SLOTH)) {
            fprintf(stderr, "Error: HMAC verification failed - wrong password or corrupted file\n");
            goto cleanup;
        }

        /* 第二遍：解密并写出 */
        serpent_set_key(master, ks);
        memcpy(prev, iv, BLOCK_SIZE_SLOTH);
        if (fseek(in, SALT_SIZE_SLOTH + IV_SIZE_SLOTH, SEEK_SET) != 0) {
            fprintf(stderr, "Error: seek failed\n");
            goto cleanup;
        }

        uint8_t cipher_block[BLOCK_SIZE_SLOTH];
        uint8_t plain_block[BLOCK_SIZE_SLOTH];
        size_t remaining = ct_len;
        while (remaining > 0) {
            if (fread(cipher_block, 1, BLOCK_SIZE_SLOTH, in) != BLOCK_SIZE_SLOTH) {
                fprintf(stderr, "Error: failed reading ciphertext\n");
                goto cleanup;
            }
            serpent_decrypt(cipher_block, plain_block, ks);
            for (size_t j = 0; j < BLOCK_SIZE_SLOTH; j++) {
                plain_block[j] ^= prev[j];
            }
            memcpy(prev, cipher_block, BLOCK_SIZE_SLOTH); /* prev 取密文块 */

            remaining -= BLOCK_SIZE_SLOTH;
            if (remaining == 0) {
                size_t unpadded = 0;
                if (pkcs7_unpad_sloth(plain_block, BLOCK_SIZE_SLOTH, &unpadded) != 0) {
                    fprintf(stderr, "Error: bad padding (corrupted file?)\n");
                    goto cleanup;
                }
                if (unpadded > 0 && fwrite(plain_block, 1, unpadded, out) != unpadded) {
                    fprintf(stderr, "Error: failed writing output file\n");
                    goto cleanup;
                }
            }
            else if (fwrite(plain_block, 1, BLOCK_SIZE_SLOTH, out) != BLOCK_SIZE_SLOTH) {
                fprintf(stderr, "Error: failed writing output file\n");
                goto cleanup;
            }
        }

        secure_memzero_sloth(hmac_key, sizeof(hmac_key));
        secure_memzero_sloth(hmac_expected, sizeof(hmac_expected));
        secure_memzero_sloth(hmac_actual, sizeof(hmac_actual));
        secure_memzero_sloth(ks, sizeof(ks));
        secure_memzero_sloth(iv, sizeof(iv));
    }
    else { /* GCM：salt || (nonce || tag || ct) * N */
        uint8_t key[KEY_SIZE_SLOTH];
        uint8_t nonce[NONCE_SIZE_SLOTH];
        uint8_t tag[TAG_SIZE_SLOTH];

        derive_key(password, salt, key);
        print_hex_sloth("Salt", salt, sizeof(salt));

        buf = (uint8_t*)malloc(GCM_BLOCK_SIZE_SLOTH);
        if (buf == NULL) {
            fprintf(stderr, "Error: out of memory\n");
            goto cleanup;
        }

        /* 第一遍：逐块验签，不写明文 */
        for (;;) {
            size_t n = fread(nonce, 1, sizeof(nonce), in);
            if (n == 0) break;  /* 干净的文件结尾 */
            if (n != sizeof(nonce)) {
                fprintf(stderr, "Error: truncated nonce (corrupted file?)\n");
                goto cleanup;
            }
            if (fread(tag, 1, sizeof(tag), in) != sizeof(tag)) {
                fprintf(stderr, "Error: truncated tag (corrupted file?)\n");
                goto cleanup;
            }
            size_t ct_len = fread(buf, 1, GCM_BLOCK_SIZE_SLOTH, in);
            if (ct_len == 0) {
                fprintf(stderr, "Error: empty ciphertext chunk (corrupted file?)\n");
                goto cleanup;
            }
            if (gcm_decrypt_sloth(buf, ct_len, key, nonce, tag) != 0) {
                fprintf(stderr, "Error: authentication failed - wrong password or corrupted file\n");
                goto cleanup;
            }
        }

        /* 第二遍：解密并写出 */
        if (fseek(in, SALT_SIZE_SLOTH, SEEK_SET) != 0) {
            fprintf(stderr, "Error: seek failed\n");
            goto cleanup;
        }
        for (;;) {
            size_t n = fread(nonce, 1, sizeof(nonce), in);
            if (n == 0) break;
            if (n != sizeof(nonce) ||
                fread(tag, 1, sizeof(tag), in) != sizeof(tag)) {
                fprintf(stderr, "Error: corrupted file structure\n");
                goto cleanup;
            }
            size_t ct_len = fread(buf, 1, GCM_BLOCK_SIZE_SLOTH, in);
            if (ct_len == 0) {
                fprintf(stderr, "Error: corrupted file structure\n");
                goto cleanup;
            }
            if (gcm_decrypt_sloth(buf, ct_len, key, nonce, tag) != 0) {
                fprintf(stderr, "Error: authentication failed\n");
                goto cleanup;
            }
            if (fwrite(buf, 1, ct_len, out) != ct_len) {
                fprintf(stderr, "Error: failed writing output file\n");
                goto cleanup;
            }
        }

        secure_memzero_sloth(nonce, sizeof(nonce));
        secure_memzero_sloth(tag, sizeof(tag));
        secure_memzero_sloth(key, sizeof(key));
    }

    rc = 0;

cleanup:
    if (buf != NULL) {
        secure_memzero_sloth(buf, GCM_BLOCK_SIZE_SLOTH);
        free(buf);
    }
    secure_memzero_sloth(master, sizeof(master));
    secure_memzero_sloth(salt, sizeof(salt));
    fclose(in);
    fclose(out);
    if (rc != 0) {
        remove(out_path);  /* 验证失败时不留下半截明文 */
    }
    return rc;
}

/* ============================================================
 * Whirlpool 哈希
 * ============================================================ */

int hash_text(const char* text, uint8_t* digest) {
    if (text == NULL || digest == NULL) return -1;

    WHIRLPOOL_CTX ctx;
    WHIRLPOOL_init(&ctx);
    WHIRLPOOL_add((const uint8_t*)text, (unsigned int)strlen(text), &ctx);
    WHIRLPOOL_finalize(&ctx, digest);
    return 0;
}

int hash_file(const char* path, uint8_t* digest) {
    if (path == NULL || digest == NULL) return -1;

    FILE* in = fopen(path, "rb");
    if (in == NULL) {
        fprintf(stderr, "Error: cannot open input file '%s'\n", path);
        return -1;
    }

    WHIRLPOOL_CTX ctx;
    WHIRLPOOL_init(&ctx);
    unsigned char buffer[HASH_WHIRLPOOL_BUFFER_SIZE];
    size_t read_len;
    while ((read_len = fread(buffer, 1, sizeof(buffer), in)) > 0) {
        WHIRLPOOL_add(buffer, (unsigned int)read_len, &ctx);
    }
    if (ferror(in)) {
        fprintf(stderr, "Error: failed reading input file\n");
        fclose(in);
        return -1;
    }
    fclose(in);
    WHIRLPOOL_finalize(&ctx, digest);
    return 0;
}
