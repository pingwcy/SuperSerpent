#ifndef SUPERSERPENT_UTILS_H
#define SUPERSERPENT_UTILS_H

#include <stdint.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

extern int VERBOSE_SLOTH;

void ct_xor_sloth(uint8_t* out, const uint8_t* in, uint8_t val, size_t len);
void ct_memcpy_sloth(uint8_t* dst, const uint8_t* src, size_t len);
void secure_memzero_sloth(void* ptr, size_t len);
int constant_time_compare_sloth(const uint8_t* a, const uint8_t* b, size_t len);

/* 向 stderr 打印一条错误信息（不退出） */
void handle_error_sloth(const char* msg);

void print_hex_sloth(const char* label, const uint8_t* data, size_t length);

/* PKCS#7 填充；返回填充后的长度。 */
size_t pkcs7_pad_sloth(const unsigned char* input, size_t len, unsigned char* output);
/* PKCS#7 去填充；成功返回 0 并把去填充后长度写入 *out_len。 */
int pkcs7_unpad_sloth(const unsigned char* data, size_t len, size_t* out_len);

/* 从 hex 字符串解码 len 个字节；输入无效（长度不足或含非法字符）返回 -1。 */
int hex_to_uint8_sloth(const char* hex, uint8_t* output, size_t len);
/* 把整个 hex 字符串（须为偶数长度、全部合法字符）解码为动态分配的缓冲区。 */
int hex_string_to_bytes_sloth(const char* hex, uint8_t** out, size_t* out_len);
/* 编码为小写 hex 字符串（动态分配，调用者释放）。 */
char* uint8_to_hex_string_sloth(const uint8_t* data, size_t len);

double get_time_ms(void);
uint32_t crc32_calculate_sloth(const uint8_t* data, size_t length);

#ifdef __cplusplus
}
#endif

#endif /* SUPERSERPENT_UTILS_H */
