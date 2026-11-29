#include "utils.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include "params.h"
#if defined(_WIN32)
#include <windows.h>
#endif

/* 全局 verbose 开关，由命令行 -v/--verbose 设置。 */
int VERBOSE_SLOTH = 0;

/* 常量时间 XOR */
void ct_xor_sloth(uint8_t* out, const uint8_t* in, uint8_t val, size_t len) {
    for (size_t i = 0; i < len; ++i) {
        out[i] = in[i] ^ val;
    }
}

/* 常量时间拷贝 */
void ct_memcpy_sloth(uint8_t* dst, const uint8_t* src, size_t len) {
    volatile uint8_t dummy = 0;
    for (size_t i = 0; i < len; ++i) {
        dst[i] = src[i];
        dummy |= dst[i];
    }
    (void)dummy;
}

void secure_memzero_sloth(void* ptr, size_t len) {
    if (ptr == NULL || len == 0) return;

#if defined(_WIN32)
    SecureZeroMemory(ptr, len);
#else
#if defined(__STDC_LIB_EXT1__) && (__STDC_WANT_LIB_EXT1__ == 1)
    if (memset_s(ptr, len, 0, len) == 0) {
        return;
    }
#endif
    /* 回退方案 + 内存屏障，防止编译器优化掉清零 */
    volatile unsigned char* p = (volatile unsigned char*)ptr;
    while (len--) {
        *p++ = 0;
    }
    __asm__ __volatile__("" : : "r"(ptr) : "memory");
#endif
}

int constant_time_compare_sloth(const uint8_t* a, const uint8_t* b, size_t len) {
    uint8_t result = 0;
    for (size_t i = 0; i < len; i++) {
        result |= a[i] ^ b[i];
    }
    return result == 0;
}

void handle_error_sloth(const char* msg) {
    fprintf(stderr, "%s\n", msg);
}

void print_hex_sloth(const char* label, const uint8_t* data, size_t length) {
    if (!label || !data || VERBOSE_SLOTH == 0) return;
    printf("%s: ", label);
    for (size_t i = 0; i < length; i++) {
        printf("%02X", data[i]);
    }
    printf("\n");
}

size_t pkcs7_pad_sloth(const unsigned char* input, size_t len, unsigned char* output) {
    size_t pad_len = BLOCK_SIZE_SLOTH - (len % BLOCK_SIZE_SLOTH);
    size_t new_len = len + pad_len;

    memcpy(output, input, len);
    memset(output + len, pad_len, pad_len);

    return new_len;
}

int pkcs7_unpad_sloth(const unsigned char* data, size_t len, size_t* out_len) {
    if (out_len == NULL) return -1;

    if (len == 0) {
        return -1;
    }

    uint8_t pad_len = data[len - 1];

    if (pad_len == 0 || pad_len > BLOCK_SIZE_SLOTH || pad_len > len) {
        return -1;
    }

    uint8_t bad = 0;
    for (size_t i = 0; i < pad_len; i++) {
        bad |= data[len - 1 - i] ^ pad_len;
    }

    if (bad != 0) {
        return -1;
    }

    *out_len = len - pad_len;
    return 0;
}

static int hex_nibble(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

int hex_to_uint8_sloth(const char* hex, uint8_t* output, size_t len) {
    if (hex == NULL || output == NULL) return -1;
    if (strlen(hex) < len * 2) return -1;

    for (size_t i = 0; i < len; i++) {
        int hi = hex_nibble(hex[2 * i]);
        int lo = hex_nibble(hex[2 * i + 1]);
        if (hi < 0 || lo < 0) return -1;
        output[i] = (uint8_t)((hi << 4) | lo);
    }
    return 0;
}

int hex_string_to_bytes_sloth(const char* hex, uint8_t** out, size_t* out_len) {
    if (out == NULL || out_len == NULL) return -1;
    *out = NULL;
    *out_len = 0;

    size_t n = strlen(hex);
    if (n == 0 || (n & 1)) return -1;

    uint8_t* buf = (uint8_t*)malloc(n / 2);
    if (buf == NULL) return -1;

    if (hex_to_uint8_sloth(hex, buf, n / 2) != 0) {
        free(buf);
        return -1;
    }

    *out = buf;
    *out_len = n / 2;
    return 0;
}

char* uint8_to_hex_string_sloth(const uint8_t* data, size_t len) {
    char* hex_string = (char*)malloc(len * 2 + 1);
    if (!hex_string) return NULL;

    for (size_t i = 0; i < len; i++) {
        snprintf(hex_string + i * 2, 3, "%02x", data[i]);
    }
    return hex_string;
}

#ifdef _WIN32
double get_time_ms(void) {
    LARGE_INTEGER freq, counter;
    QueryPerformanceFrequency(&freq);
    QueryPerformanceCounter(&counter);
    return (double)counter.QuadPart * 1000.0 / freq.QuadPart;
}
#else
#include <time.h>
double get_time_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return ts.tv_sec * 1000.0 + ts.tv_nsec / 1000000.0;
}
#endif

/* CRC-32 单字节更新 */
static uint32_t crc32_update_byte(uint32_t crc, uint8_t byte) {
    crc ^= (uint32_t)byte;
    for (int i = 0; i < 8; i++) {
        if (crc & 1) {
            crc = (crc >> 1) ^ CRC32_POLYNOMIAL;
        }
        else {
            crc >>= 1;
        }
    }
    return crc;
}

uint32_t crc32_calculate_sloth(const uint8_t* data, size_t length) {
    uint32_t crc = 0xFFFFFFFFu;

    for (size_t i = 0; i < length; i++) {
        crc = crc32_update_byte(crc, data[i]);
    }

    return ~crc;
}
