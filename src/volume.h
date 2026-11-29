#ifndef SUPERSERPENT_VOLUME_H
#define SUPERSERPENT_VOLUME_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/*
 * 创建 VeraCrypt 兼容加密卷。
 *   path        卷文件路径（必须不存在）
 *   size_mb     卷大小（MiB，最小 1）
 *   password    密码
 *   cluster_size 簇大小（字节）：512/1024/2048/4096/8192/16384/32768/65536，
 *                0 表示自动选择（仅 format_fat=1 时生效）
 *   format_fat  1 = 格式化为 FAT；0 = 数据区填充随机字节
 * 返回 0 成功，非 0 失败。
 */
int create_volume(const char* path, uint64_t size_mb, const char* password,
                  uint32_t cluster_size, int format_fat);

/* 读取卷首 128 KiB 头（buffer 须至少 VC_VOLUME_HEADER_SIZE 字节）。 */
int read_volume_header(const char* path, uint8_t* buffer);

/* 由密码 + 头盐（头的前 64 字节）派生 64 字节卷头密钥。 */
int derive_volume_header_key(const char* password, const uint8_t salt[64], uint8_t header_key[64]);

/*
 * 解析已解密卷头（调用者传入的缓冲区从 "VERA" 签名开始，
 * 即盐之后的密文区解密结果）。
 * 校验 VERA 签名、固定字段与两处 CRC；通过则把 64 字节主密钥写入
 * master_key 并返回数据区大小（字节），失败返回 0。
 */
uint64_t parse_volume_header(const uint8_t* header, uint8_t* master_key);

/* 卷格式自检（FAT 引导扇区字节序、卷头构造/解析回路）。 */
int volume_format_selftest(void);

#ifdef __cplusplus
}
#endif

#endif /* SUPERSERPENT_VOLUME_H */
