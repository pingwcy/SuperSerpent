#ifndef SUPERSERPENT_PARAMS_H
#define SUPERSERPENT_PARAMS_H

/* ============================================================
 * 可调参数
 * 注意：迭代次数参与密钥派生，改动后旧数据将无法解密。
 * ============================================================ */
#define ITERATIONS_SLOTH 10000            /* 文件/文本加密 PBKDF2 迭代次数 */
#define BENCH_ITERATIONS_SLOTH 10         /* 基准测试轮数 */
#define TEST_BUFFER_SIZE (10 * 1024 * 1024) /* Serpent 基准测试缓冲区 */

/* ============================================================
 * 文件格式常量 —— 除非重新设计格式，否则永远不要改
 * ============================================================ */
#define BLOCK_SIZE_SLOTH 16               /* Serpent 分组长度 128-bit */
#define SALT_SIZE_SLOTH 16                /* 盐 128-bit */
#define IV_SIZE_SLOTH 16                  /* IV 128-bit */
#define NONCE_SIZE_SLOTH 12               /* 仅支持 96-bit nonce */
#define TAG_SIZE_SLOTH 16                 /* 仅支持 128-bit 认证标签 */
#define KEY_SIZE_SLOTH 32                 /* 仅支持 256-bit 密钥 */
#define HMAC_WHIRLPOOL_KEY_SIZE_SLOTH 32  /* HMAC 密钥 */
#define OUTPUT_SIZE_SLOTH 64              /* Whirlpool 摘要 512-bit */
#define BLOCK_SIZE_WHIRLPOOL_SLOTH 64     /* Whirlpool 分组 512-bit */
#define SERPENT_KSSIZE_SLOTH 560          /* 140 * 4，轮密钥表 */
#define ENTROPY_POOL_SIZE_SLOTH 2048
#define GCM_BLOCK_SIZE_SLOTH (10 * 1024 * 1024) /* GCM 文件加密分块大小 */

/* ============================================================
 * 通用限制
 * ============================================================ */
#define PWD_MAX_LENGTH_SLOTH 256          /* 密码最大长度（含结尾 NUL） */
#define MAX_PATH_LEN 4096                 /* 路径缓冲区，跨平台统一 */
#define HASH_WHIRLPOOL_BUFFER_SIZE 512    /* 文件哈希读取缓冲 */

/* ============================================================
 * FUSE 加密文件系统（Linux）
 * ============================================================ */
#define HEADER_SIZE 28                    /* 每文件头：16B 盐 + 12B nonce */
#define BUFFER_SIZE (4096 * 4096)         /* FUSE 读写缓冲 */

/* ============================================================
 * VeraCrypt 兼容卷
 * ============================================================ */
#define VC_HEADER_ITERATIONS 500000       /* 卷头 PBKDF2 迭代（VeraCrypt 固定值） */
#define VC_VOLUME_HEADER_SIZE (2 * 64 * 1024) /* 单卷头 128 KiB，卷首尾各一份 */
#define HEADER_SIZE_VCFUSE (65536 * 2)
#define CRC32_POLYNOMIAL 0xEDB88320u      /* CRC-32/ISO-HDLC */

#endif /* SUPERSERPENT_PARAMS_H */
