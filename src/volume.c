#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <inttypes.h>
#include "volume.h"
#include "params.h"
#include "pbkdf2.h"
#include "rand.h"
#include "utils.h"
#include "modes.h"
#include "SerpentFast.h"

/* ============================================================
 * 常量与类型
 * ============================================================ */

#define VOL_KB (1024ULL)
#define VOL_MB (1024ULL * 1024ULL)
#define VOL_GB (1024ULL * 1024ULL * 1024ULL)
#define VOL_TB (1024ULL * 1024ULL * 1024ULL * 1024ULL)

#define TC_MAX_FAT_CLUSTER_SIZE (256 * 1024)
#define TC_SECTOR_SIZE_LEGACY 512
#define TC_MAX_VOLUME_SECTOR_SIZE 4096

typedef struct {
    char volume_name[11];
    uint32_t num_sectors;     /* 总扇区数 */
    uint32_t cluster_count;   /* 簇数 */
    uint32_t size_root_dir;   /* 根目录字节数 */
    uint32_t size_fat;        /* FAT 位宽：12/16/32 */
    uint32_t fats;
    uint32_t media;
    uint32_t cluster_size;    /* 每簇扇区数 */
    uint32_t fat_length;      /* 每份 FAT 的扇区数 */
    uint16_t dir_entries;
    uint16_t sector_size;
    uint32_t hidden;
    uint16_t reserved;
    uint16_t sectors;
    uint32_t total_sect;
    uint16_t heads;
    uint16_t secs_track;
} fatparams_t;

/* ============================================================
 * 小工具：字节序安全的整数写入
 * ============================================================ */

static void put_le16(uint8_t* p, uint16_t v) {
    p[0] = (uint8_t)(v & 0xFF);
    p[1] = (uint8_t)((v >> 8) & 0xFF);
}

static void put_le32(uint8_t* p, uint32_t v) {
    p[0] = (uint8_t)(v & 0xFF);
    p[1] = (uint8_t)((v >> 8) & 0xFF);
    p[2] = (uint8_t)((v >> 16) & 0xFF);
    p[3] = (uint8_t)((v >> 24) & 0xFF);
}

static void put_be32(uint8_t* p, uint32_t v) {
    p[0] = (uint8_t)((v >> 24) & 0xFF);
    p[1] = (uint8_t)((v >> 16) & 0xFF);
    p[2] = (uint8_t)((v >> 8) & 0xFF);
    p[3] = (uint8_t)(v & 0xFF);
}

static void put_be64(uint8_t* p, uint64_t v) {
    for (int i = 0; i < 8; i++) {
        p[i] = (uint8_t)(v >> (56 - 8 * i));
    }
}

/* ============================================================
 * FAT 参数计算
 * ============================================================ */

/* 根据卷大小与簇大小计算 FAT 布局；失败返回 -1（卷太小）。 */
static int compute_fat_params(fatparams_t* ft, uint32_t cluster_size_bytes) {
    uint64_t volume_size = (uint64_t)ft->num_sectors * ft->sector_size;

    /* 根目录 32 扇区 + 保留扇区之外至少要有一点数据区 */
    if (ft->num_sectors < 64) {
        return -1;
    }

    if (cluster_size_bytes == 0) {
        uint32_t cluster_size;

        if (volume_size >= 2 * VOL_TB)
            cluster_size = 256 * 1024;
        else if (volume_size >= 512 * VOL_GB)
            cluster_size = 128 * 1024;
        else if (volume_size >= 128 * VOL_GB)
            cluster_size = 64 * 1024;
        else if (volume_size >= 64 * VOL_GB)
            cluster_size = 32 * 1024;
        else if (volume_size >= 32 * VOL_GB)
            cluster_size = 16 * 1024;
        else if (volume_size >= 16 * VOL_GB)
            cluster_size = 8 * 1024;
        else if (volume_size >= 512 * VOL_MB)
            cluster_size = 4 * 1024;
        else if (volume_size >= 256 * VOL_MB)
            cluster_size = 2 * 1024;
        else if (volume_size >= 1 * VOL_MB)
            cluster_size = 1 * 1024;
        else
            cluster_size = 512;

        ft->cluster_size = cluster_size / ft->sector_size;
        if (ft->cluster_size == 0)
            ft->cluster_size = 1;
        if ((uint64_t)ft->cluster_size * ft->sector_size > TC_MAX_FAT_CLUSTER_SIZE)
            ft->cluster_size = TC_MAX_FAT_CLUSTER_SIZE / ft->sector_size;
        if (ft->cluster_size > 128)
            ft->cluster_size = 128;
    }
    else {
        ft->cluster_size = cluster_size_bytes / ft->sector_size;
        if (ft->cluster_size == 0)
            ft->cluster_size = 1;
    }

    if (volume_size <= TC_MAX_FAT_CLUSTER_SIZE * 4)
        ft->cluster_size = 1;

    /* 几何参数 */
    if (ft->num_sectors >= 65536) {
        ft->secs_track = 63;
        ft->heads = 255;
    }
    else {
        ft->secs_track = 32;
        ft->heads = 64;
    }

    ft->dir_entries = 512;
    ft->fats = 2;
    ft->media = 0xf8;
    ft->hidden = 0;
    ft->size_root_dir = (uint32_t)ft->dir_entries * 32;

    /* FAT12 初算 */
    ft->size_fat = 12;
    ft->reserved = 2;
    uint64_t fatsecs = (uint64_t)ft->num_sectors
                     - (ft->size_root_dir + ft->sector_size - 1) / ft->sector_size
                     - ft->reserved;
    uint64_t cluster_count = (fatsecs * ft->sector_size) / ((uint64_t)ft->cluster_size * ft->sector_size);
    uint64_t fat_length = (((cluster_count * 3 + 1) >> 1) + ft->sector_size - 1) / ft->sector_size;

    if (cluster_count >= 4085) { /* FAT16 */
        ft->size_fat = 16;
        ft->reserved = 2;
        fatsecs = (uint64_t)ft->num_sectors
                - (ft->size_root_dir + ft->sector_size - 1) / ft->sector_size
                - ft->reserved;
        cluster_count = (fatsecs * ft->sector_size) / ((uint64_t)ft->cluster_size * ft->sector_size);
        fat_length = (cluster_count * 2 + ft->sector_size - 1) / ft->sector_size;
    }

    if (cluster_count >= 65525) { /* FAT32 */
        ft->size_fat = 32;
        ft->reserved = 32 - 1;
        do {
            ft->reserved++;
            fatsecs = (uint64_t)ft->num_sectors - ft->reserved;
            ft->size_root_dir = ft->cluster_size * ft->sector_size;
            cluster_count = (fatsecs * ft->sector_size) / ((uint64_t)ft->cluster_size * ft->sector_size);
            fat_length = (cluster_count * 4 + ft->sector_size - 1) / ft->sector_size;
        } while (ft->sector_size == TC_SECTOR_SIZE_LEGACY
                 && (ft->reserved * ft->sector_size + fat_length * ft->fats * ft->sector_size)
                        % TC_MAX_VOLUME_SECTOR_SIZE != 0);
    }

    cluster_count -= fat_length * ft->fats / ft->cluster_size;
    if (cluster_count > UINT32_MAX) {
        return -1;
    }
    ft->cluster_count = (uint32_t)cluster_count;
    ft->fat_length = (uint32_t)fat_length;

    if (ft->num_sectors >= 65536 || ft->size_fat == 32) {
        ft->sectors = 0;
        ft->total_sect = ft->num_sectors;
    }
    else {
        ft->sectors = (uint16_t)ft->num_sectors;
        ft->total_sect = 0;
    }

    return 0;
}

/* ============================================================
 * FAT 引导扇区与 FSInfo
 * ============================================================ */

static void put_boot_sector(fatparams_t* ft, uint8_t* boot, uint32_t volume_id) {
    int cnt = 0;

    boot[cnt++] = 0xeb;
    boot[cnt++] = (ft->size_fat == 32) ? 0x58 : 0x3c;
    boot[cnt++] = 0x90;
    memcpy(boot + cnt, "MSDOS5.0", 8);
    cnt += 8;

    put_le16(boot + cnt, ft->sector_size);       /* 每扇区字节数 */
    cnt += 2;
    boot[cnt++] = (uint8_t)ft->cluster_size;     /* 每簇扇区数 */
    put_le16(boot + cnt, ft->reserved);          /* 保留扇区数 */
    cnt += 2;
    boot[cnt++] = (uint8_t)ft->fats;             /* FAT 份数 */

    if (ft->size_fat == 32) {
        boot[cnt++] = 0x00;
        boot[cnt++] = 0x00;
    }
    else {
        put_le16(boot + cnt, ft->dir_entries);   /* 根目录项数 */
        cnt += 2;
    }

    put_le16(boot + cnt, ft->sectors);           /* 小卷扇区数 */
    cnt += 2;
    boot[cnt++] = (uint8_t)ft->media;            /* 介质类型 */

    if (ft->size_fat == 32) {
        boot[cnt++] = 0x00;
        boot[cnt++] = 0x00;
    }
    else {
        put_le16(boot + cnt, (uint16_t)ft->fat_length); /* FAT 扇区数 */
        cnt += 2;
    }

    put_le16(boot + cnt, ft->secs_track);        /* 每磁道扇区数 */
    cnt += 2;
    put_le16(boot + cnt, ft->heads);             /* 磁头数 */
    cnt += 2;
    put_le32(boot + cnt, ft->hidden);            /* 隐藏扇区数 */
    cnt += 4;
    put_le32(boot + cnt, ft->total_sect);        /* 大卷扇区数 */
    cnt += 4;

    if (ft->size_fat == 32) {
        put_le32(boot + cnt, ft->fat_length);    /* FAT32 扇区数 */
        cnt += 4;
        boot[cnt++] = 0x00;                      /* ExtFlags */
        boot[cnt++] = 0x00;
        boot[cnt++] = 0x00;                      /* FSVer */
        boot[cnt++] = 0x00;
        put_le32(boot + cnt, 2);                 /* RootClus */
        cnt += 4;
        put_le16(boot + cnt, 1);                 /* FSInfo 扇区 */
        cnt += 2;
        put_le16(boot + cnt, 6);                 /* 备份引导扇区 */
        cnt += 2;
        memset(boot + cnt, 0, 12);
        cnt += 12;
    }

    boot[cnt++] = 0x00;                          /* 驱动器号 */
    boot[cnt++] = 0x00;                          /* 保留 */
    boot[cnt++] = 0x29;                          /* 扩展引导签名 */
    put_le32(boot + cnt, volume_id);
    cnt += 4;
    memcpy(boot + cnt, ft->volume_name, 11);
    cnt += 11;

    switch (ft->size_fat) {
    case 12: memcpy(boot + cnt, "FAT12   ", 8); break;
    case 16: memcpy(boot + cnt, "FAT16   ", 8); break;
    case 32: memcpy(boot + cnt, "FAT32   ", 8); break;
    }
    cnt += 8;

    memset(boot + cnt, 0, ft->size_fat == 32 ? 420 : 448);
    cnt += ft->size_fat == 32 ? 420 : 448;
    boot[cnt++] = 0x55;
    boot[cnt++] = 0xaa;
}

static void put_fsinfo_sector(uint8_t* sector, fatparams_t* ft) {
    memset(sector, 0, ft->sector_size);
    sector[0] = 0x52; sector[1] = 0x52; sector[2] = 0x61; sector[3] = 0x41; /* "RRaA" */
    sector[484] = 0x72; sector[485] = 0x72; sector[486] = 0x41; sector[487] = 0x61; /* "rrAa" */

    /* 空闲簇数 */
    uint32_t free_count = ft->cluster_count
                        - ft->size_root_dir / ft->sector_size / ft->cluster_size;
    put_le32(sector + 488, free_count);
    put_le32(sector + 492, 2);                   /* 下一空闲簇 */

    sector[508] = 0x00; sector[509] = 0x00; sector[510] = 0x55; sector[511] = 0xAA;
}

/* ============================================================
 * 卷头（VeraCrypt 格式）
 * ============================================================ */

static void xts_ctx_from_keys(XTS_CTX* ctx, const uint8_t key1[KEY_SIZE_SLOTH],
                              const uint8_t key2[KEY_SIZE_SLOTH]) {
    xts_init_serpent(ctx, key1, key2);
}

/*
 * 构造 128 KiB 明文卷头。
 * key_in 非 NULL 时复用它（备份头），否则生成新密钥并（可选）经 key_out 传出。
 */
static int build_volume_header(uint8_t* out, uint64_t size_mb, uint32_t sector_size,
                               const uint8_t* key_in, uint8_t* key_out) {
    uint8_t* p;
    uint64_t data_size;

    memset(out, 0, VC_VOLUME_HEADER_SIZE);

    /* 1. 盐 64 字节 */
    if (secure_random(out, 64) != 0) return -1;
    p = out + 64;

    /* 2. "VERA" 签名 */
    memcpy(p, "VERA", 4);
    p += 4;

    /* 3. 版本 00 05 01 0b */
    p[0] = 0x00; p[1] = 0x05; p[2] = 0x01; p[3] = 0x0b;
    p += 4;

    /* 4. 主密钥区 CRC32 占位 */
    uint8_t* crc1_pos = p;
    p += 4;

    /* 5-6. 16 + 8 字节零 */
    memset(p, 0, 16); p += 16;
    memset(p, 0, 8);  p += 8;

    /* 7. 数据区大小（大端） */
    data_size = size_mb * VOL_MB - 2 * VC_VOLUME_HEADER_SIZE;
    put_be64(p, data_size);
    p += 8;

    /* 8. 固定字段 */
    p[0] = 0x00; p[1] = 0x00; p[2] = 0x00; p[3] = 0x00;
    p[4] = 0x00; p[5] = 0x02; p[6] = 0x00; p[7] = 0x00;
    p += 8;

    /* 9. 数据区大小（重复） */
    put_be64(p, data_size);
    p += 8;

    /* 10. 4 字节零 */
    memset(p, 0, 4);
    p += 4;

    /* 11. 扇区大小（大端） */
    put_be32(p, sector_size);
    p += 4;

    /* 12. 120 字节零 */
    memset(p, 0, 120);
    p += 120;

    /* 13. 头部 CRC32 占位 */
    uint8_t* crc2_pos = p;
    p += 4;

    /* 14. 主密钥 64 字节 */
    uint8_t* key_pos = p;
    if (key_in != NULL) {
        memcpy(p, key_in, 64);
    }
    else {
        if (secure_random(p, 64) != 0) return -1;
        if (key_out != NULL) {
            memcpy(key_out, p, 64);
        }
    }
    p += 64;

    /* 15. 192 字节零 */
    memset(p, 0, 192);
    p += 192;

    /* 16-17. 随机填充 */
    if (secure_random(p, 65024) != 0) return -1;
    p += 65024;
    if (secure_random(p, 65536) != 0) return -1;
    p += 65536;

    /* 回填两处 CRC32（大端） */
    put_be32(crc1_pos, crc32_calculate_sloth(key_pos, 256));
    put_be32(crc2_pos, crc32_calculate_sloth(out + 64, 188));

    return 0;
}

/* 加密（XTS）并把卷头追加写入卷文件 */
static int write_encrypted_header(const char* path, const char* password,
                                  const uint8_t* plain_header, uint32_t sector_size) {
    int rc = -1;
    uint8_t* cipher = NULL;
    uint8_t master[64];
    uint8_t key1[KEY_SIZE_SLOTH];
    uint8_t key2[KEY_SIZE_SLOTH];
    FILE* fp = NULL;

    cipher = (uint8_t*)malloc(VC_VOLUME_HEADER_SIZE);
    if (cipher == NULL) {
        fprintf(stderr, "Error: out of memory\n");
        goto cleanup;
    }

    PBKDF2_HMAC_Whirlpool((const uint8_t*)password, (int)strlen(password),
                          plain_header, 64, VC_HEADER_ITERATIONS, sizeof(master), master);
    memcpy(key1, master, KEY_SIZE_SLOTH);
    memcpy(key2, master + KEY_SIZE_SLOTH, KEY_SIZE_SLOTH);

    memcpy(cipher, plain_header, 64);  /* 盐不加密 */
    xts_enc_sloth(key1, key2, plain_header + 64, VC_VOLUME_HEADER_SIZE - 64,
                  cipher + 64, sector_size, 0);

    fp = fopen(path, "ab");
    if (fp == NULL) {
        fprintf(stderr, "Error: cannot open volume file '%s' for writing\n", path);
        goto cleanup;
    }
    if (fwrite(cipher, 1, VC_VOLUME_HEADER_SIZE, fp) != VC_VOLUME_HEADER_SIZE) {
        fprintf(stderr, "Error: failed writing volume header\n");
        goto cleanup;
    }
    rc = 0;

cleanup:
    secure_memzero_sloth(master, sizeof(master));
    secure_memzero_sloth(key1, sizeof(key1));
    secure_memzero_sloth(key2, sizeof(key2));
    if (cipher != NULL) {
        secure_memzero_sloth(cipher, VC_VOLUME_HEADER_SIZE);
        free(cipher);
    }
    if (fp != NULL) {
        fclose(fp);
    }
    return rc;
}

int derive_volume_header_key(const char* password, const uint8_t salt[64], uint8_t header_key[64]) {
    if (password == NULL || salt == NULL || header_key == NULL) return -1;
    PBKDF2_HMAC_Whirlpool((const uint8_t*)password, (int)strlen(password),
                          salt, 64, VC_HEADER_ITERATIONS, 64, header_key);
    return 0;
}

int read_volume_header(const char* path, uint8_t* buffer) {
    FILE* file = fopen(path, "rb");
    if (file == NULL) {
        fprintf(stderr, "Error: cannot open volume file '%s'\n", path);
        return -1;
    }
    size_t got = fread(buffer, 1, VC_VOLUME_HEADER_SIZE, file);
    fclose(file);
    if (got < VC_VOLUME_HEADER_SIZE) {
        fprintf(stderr, "Error: volume too small (got %zu bytes, need %d)\n",
                got, VC_VOLUME_HEADER_SIZE);
        return -1;
    }
    return 0;
}

uint64_t parse_volume_header(const uint8_t* header, uint8_t* master_key) {
    static const uint8_t FIXED1[4] = { 0x00, 0x05, 0x01, 0x0b };
    static const uint8_t FIXED2[8] = { 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00 };
    const uint8_t* p = header;

    /* 2. "VERA" 签名 */
    if (memcmp(p, "VERA", 4) != 0) {
        return 0;
    }
    p += 4;

    /* 3. 版本 */
    if (memcmp(p, FIXED1, 4) != 0) {
        return 0;
    }
    p += 4;

    /* 4. 主密钥区 CRC */
    uint8_t crc1[4];
    memcpy(crc1, p, 4);
    p += 4;

    /* 5-6. 零区 */
    uint8_t zero[16];
    memcpy(zero, p, 16);
    for (int i = 0; i < 16; i++) {
        if (zero[i] != 0) return 0;
    }
    p += 16;
    memcpy(zero, p, 8);
    for (int i = 0; i < 8; i++) {
        if (zero[i] != 0) return 0;
    }
    p += 8;

    /* 7. 数据区大小（大端） */
    uint64_t data_size = 0;
    for (int i = 0; i < 8; i++) {
        data_size = (data_size << 8) | p[i];
    }
    p += 8;

    /* 8. 固定字段 */
    if (memcmp(p, FIXED2, 8) != 0) {
        return 0;
    }
    p += 8;

    /* 9. 数据区大小（重复） */
    uint64_t data_size2 = 0;
    for (int i = 0; i < 8; i++) {
        data_size2 = (data_size2 << 8) | p[i];
    }
    p += 8;
    if (data_size != data_size2) {
        return 0;
    }

    /* 10. 零区 */
    memcpy(zero, p, 4);
    for (int i = 0; i < 4; i++) {
        if (zero[i] != 0) return 0;
    }
    p += 4;

    /* 11. 扇区大小 */
    uint32_t sector_size = 0;
    for (int i = 0; i < 4; i++) {
        sector_size = (sector_size << 8) | p[i];
    }
    p += 4;
    if (sector_size != 512 && sector_size != 1024 && sector_size != 2048 && sector_size != 4096) {
        return 0;
    }

    /* 12. 120 字节零 */
    for (int i = 0; i < 120; i++) {
        if (p[i] != 0) return 0;
    }
    p += 120;

    /* 13. 头部 CRC */
    uint8_t crc2[4];
    memcpy(crc2, p, 4);
    p += 4;

    /* 14. 主密钥（保留指向密文中密钥区的指针，供 CRC 校验用） */
    const uint8_t* key_region = p;
    uint8_t key64[64];
    memcpy(key64, p, 64);
    p += 64;

    /* 15. 192 字节零 */
    for (int i = 0; i < 192; i++) {
        if (p[i] != 0) return 0;
    }

    /* CRC 校验：crc1 覆盖密钥区 + 192 零（256 字节）；crc2 覆盖 "VERA" 起 188 字节 */
    uint8_t crc1_expected[4], crc2_expected[4];
    uint32_t c1 = crc32_calculate_sloth(key_region, 256);
    uint32_t c2 = crc32_calculate_sloth(header, 188);
    put_be32(crc1_expected, c1);
    put_be32(crc2_expected, c2);
    if (memcmp(crc1, crc1_expected, 4) != 0 || memcmp(crc2, crc2_expected, 4) != 0) {
        secure_memzero_sloth(key64, sizeof(key64));
        return 0;
    }

    if (master_key != NULL) {
        memcpy(master_key, key64, 64);
    }
    secure_memzero_sloth(key64, sizeof(key64));
    return data_size;
}

/* ============================================================
 * 数据区格式化
 * ============================================================ */

static int write_encrypted_sector(const uint8_t* sector, XTS_CTX* ctx,
                                  uint64_t sector_number, FILE* file,
                                  uint32_t sector_size) {
    uint8_t cipher_sector[4096];
    if (sector_size > sizeof(cipher_sector)) {
        return 0;
    }
    xts_encrypt(ctx, sector, cipher_sector, sector_size,
                sector_number + VC_VOLUME_HEADER_SIZE / sector_size, sector_size);
    return fwrite(cipher_sector, sector_size, 1, file) == 1;
}

static int format_fat_volume(const char* path, uint64_t data_bytes, uint32_t cluster_size_bytes,
                      uint32_t sector_size, const uint8_t key1[KEY_SIZE_SLOTH],
                      const uint8_t key2[KEY_SIZE_SLOTH]) {
    int rc = -1;
    FILE* file = NULL;
    uint8_t* sector = NULL;
    uint8_t* fill = NULL;
    XTS_CTX ctx;
    fatparams_t ft;

    memset(&ft, 0, sizeof(ft));
    ft.sector_size = (uint16_t)sector_size;
    if (data_bytes / sector_size > 0xFFFFFFFFULL) {
        fprintf(stderr, "Error: volume too large for FAT formatting\n");
        return -1;
    }
    ft.num_sectors = (uint32_t)(data_bytes / sector_size);

    if (compute_fat_params(&ft, cluster_size_bytes) != 0) {
        fprintf(stderr, "Error: volume too small for FAT formatting\n");
        return -1;
    }

    sector = (uint8_t*)malloc(sector_size);
    fill = (uint8_t*)malloc(sector_size);
    if (sector == NULL || fill == NULL) {
        fprintf(stderr, "Error: out of memory\n");
        goto cleanup;
    }

    file = fopen(path, "ab");
    if (file == NULL) {
        fprintf(stderr, "Error: cannot open volume file '%s'\n", path);
        goto cleanup;
    }

    xts_ctx_from_keys(&ctx, key1, key2);

    uint64_t sector_number = 0;
    uint32_t volume_id;
    if (secure_random(&volume_id, sizeof(volume_id)) != 0) {
        fprintf(stderr, "Error: failed to generate volume ID\n");
        goto cleanup;
    }

#define WRITE_SECTOR_OR_FAIL() \
    do { \
        if (!write_encrypted_sector(sector, &ctx, sector_number, file, sector_size)) { \
            fprintf(stderr, "Error: failed writing sector %" PRIu64 "\n", sector_number); \
            goto cleanup; \
        } \
        sector_number++; \
    } while (0)

    /* 引导扇区 */
    memset(sector, 0, sector_size);
    put_boot_sector(&ft, sector, volume_id);
    WRITE_SECTOR_OR_FAIL();

    if (ft.size_fat == 32) {
        /* FSInfo */
        put_fsinfo_sector(sector, &ft);
        WRITE_SECTOR_OR_FAIL();

        /* 保留扇区 3-5 */
        while (sector_number < 6) {
            memset(sector, 0, sector_size);
            sector[508] = 0x00; sector[509] = 0x00;
            sector[510] = 0x55; sector[511] = 0xAA;
            WRITE_SECTOR_OR_FAIL();
        }

        /* 备份引导扇区 + 备份 FSInfo */
        memset(sector, 0, sector_size);
        put_boot_sector(&ft, sector, volume_id);
        WRITE_SECTOR_OR_FAIL();

        put_fsinfo_sector(sector, &ft);
        WRITE_SECTOR_OR_FAIL();
    }

    /* 其余保留扇区 */
    while (sector_number < ft.reserved) {
        memset(sector, 0, sector_size);
        WRITE_SECTOR_OR_FAIL();
    }

    /* FAT 表（两份） */
    for (uint32_t x = 1; x <= ft.fats; x++) {
        for (uint32_t n = 0; n < ft.fat_length; n++) {
            memset(sector, 0, sector_size);
            if (n == 0) {
                if (ft.size_fat == 32) {
                    sector[0] = (uint8_t)ft.media;
                    sector[1] = sector[2] = 0xff;
                    sector[3] = 0x0f;
                    sector[4] = sector[5] = sector[6] = 0xff;
                    sector[7] = 0x0f;
                    sector[8] = sector[9] = sector[10] = 0xff;
                    sector[11] = 0x0f;
                }
                else if (ft.size_fat == 16) {
                    sector[0] = (uint8_t)ft.media;
                    sector[1] = 0xff;
                    sector[2] = 0xff;
                    sector[3] = 0xff;
                }
                else {
                    sector[0] = (uint8_t)ft.media;
                    sector[1] = 0xff;
                    sector[2] = 0xff;
                    sector[3] = 0x00;
                }
            }
            WRITE_SECTOR_OR_FAIL();
        }
    }

    /* 根目录 */
    for (uint32_t x = 0; x < ft.size_root_dir / ft.sector_size; x++) {
        memset(sector, 0, sector_size);
        WRITE_SECTOR_OR_FAIL();
    }

    /* 剩余数据区填随机字节，避免残留 */
    uint64_t written = sector_number * sector_size;
    while (written < data_bytes) {
        if (secure_random(fill, sector_size) != 0) {
            fprintf(stderr, "Error: failed to generate random fill\n");
            goto cleanup;
        }
        if (!write_encrypted_sector(fill, &ctx, sector_number, file, sector_size)) {
            fprintf(stderr, "Error: failed writing tail padding\n");
            goto cleanup;
        }
        sector_number++;
        written += sector_size;
    }

    rc = 0;

cleanup:
    if (sector != NULL) {
        secure_memzero_sloth(sector, sector_size);
        free(sector);
    }
    if (fill != NULL) {
        secure_memzero_sloth(fill, sector_size);
        free(fill);
    }
    if (file != NULL) {
        fclose(file);
    }
    return rc;
}

static int fill_random_data(const char* path, uint64_t data_bytes) {
    FILE* fp = fopen(path, "ab");
    if (fp == NULL) {
        fprintf(stderr, "Error: cannot open volume file '%s'\n", path);
        return -1;
    }

    uint8_t buffer[4096];
    uint64_t remaining = data_bytes;
    while (remaining > 0) {
        size_t chunk = remaining > sizeof(buffer) ? sizeof(buffer) : (size_t)remaining;
        if (secure_random(buffer, chunk) != 0) {
            fprintf(stderr, "Error: failed to generate random data\n");
            fclose(fp);
            return -1;
        }
        if (fwrite(buffer, 1, chunk, fp) != chunk) {
            fprintf(stderr, "Error: failed writing volume data\n");
            fclose(fp);
            return -1;
        }
        remaining -= chunk;
    }

    fclose(fp);
    return 0;
}

/* ============================================================
 * 卷创建入口
 * ============================================================ */

int create_volume(const char* path, uint64_t size_mb, const char* password,
                  uint32_t cluster_size, int format_fat) {
    int rc = -1;
    uint8_t header1[VC_VOLUME_HEADER_SIZE];
    uint8_t header2[VC_VOLUME_HEADER_SIZE];
    uint8_t master_key[64];
    FILE* probe = NULL;

    if (path == NULL || path[0] == '\0' || password == NULL || password[0] == '\0') {
        fprintf(stderr, "Error: path and password are required\n");
        return -1;
    }
    if (size_mb < 1) {
        fprintf(stderr, "Error: volume size must be at least 1 MiB\n");
        return -1;
    }
    if (cluster_size != 0 &&
        (cluster_size < 512 || cluster_size > 65536 || (cluster_size & (cluster_size - 1)) != 0)) {
        fprintf(stderr, "Error: cluster size must be a power of two between 512 and 65536 bytes (or 0 for auto)\n");
        return -1;
    }

    /* 拒绝覆盖已有文件：旧实现用追加模式，重复执行会把卷写坏 */
    probe = fopen(path, "rb");
    if (probe != NULL) {
        fclose(probe);
        fprintf(stderr, "Error: '%s' already exists, refusing to overwrite\n", path);
        return -1;
    }

    uint64_t data_bytes = size_mb * VOL_MB - 2 * VC_VOLUME_HEADER_SIZE;
    if (format_fat && data_bytes / TC_SECTOR_SIZE_LEGACY < 64) {
        fprintf(stderr, "Error: volume too small for FAT formatting (minimum 1 MiB)\n");
        return -1;
    }

    /* 卷头 1（生成主密钥），卷头 2（备份，复用同一密钥） */
    if (build_volume_header(header1, size_mb, TC_SECTOR_SIZE_LEGACY, NULL, master_key) != 0) {
        fprintf(stderr, "Error: failed to build volume header\n");
        goto cleanup;
    }
    if (build_volume_header(header2, size_mb, TC_SECTOR_SIZE_LEGACY, master_key, NULL) != 0) {
        fprintf(stderr, "Error: failed to build backup header\n");
        goto cleanup;
    }

    if (write_encrypted_header(path, password, header1, TC_SECTOR_SIZE_LEGACY) != 0) {
        goto cleanup;
    }

    if (format_fat) {
        uint8_t key1[KEY_SIZE_SLOTH], key2[KEY_SIZE_SLOTH];
        memcpy(key1, master_key, KEY_SIZE_SLOTH);
        memcpy(key2, master_key + KEY_SIZE_SLOTH, KEY_SIZE_SLOTH);
        if (format_fat_volume(path, data_bytes, cluster_size, TC_SECTOR_SIZE_LEGACY, key1, key2) != 0) {
            secure_memzero_sloth(key1, sizeof(key1));
            secure_memzero_sloth(key2, sizeof(key2));
            goto cleanup;
        }
        secure_memzero_sloth(key1, sizeof(key1));
        secure_memzero_sloth(key2, sizeof(key2));
        printf("Formatted data area as FAT.\n");
    }
    else {
        if (fill_random_data(path, data_bytes) != 0) {
            goto cleanup;
        }
        printf("Filled data area with random bytes.\n");
    }

    if (write_encrypted_header(path, password, header2, TC_SECTOR_SIZE_LEGACY) != 0) {
        goto cleanup;
    }

    printf("Volume '%s' created (%" PRIu64 " MiB).\n", path, size_mb);
    rc = 0;

cleanup:
    secure_memzero_sloth(header1, sizeof(header1));
    secure_memzero_sloth(header2, sizeof(header2));
    secure_memzero_sloth(master_key, sizeof(master_key));
    return rc;
}

/* ============================================================
 * 自检
 * ============================================================ */

int volume_format_selftest(void) {
    fatparams_t ft;
    uint8_t boot[512];
    int failures = 0;

    /* --- FAT12 引导扇区（1 MiB 数据区） --- */
    memset(&ft, 0, sizeof(ft));
    ft.sector_size = 512;
    ft.num_sectors = (uint32_t)(1 * VOL_MB / 512);
    if (compute_fat_params(&ft, 0) != 0) {
        printf("[FAIL] volume_selftest: compute_fat_params(FAT12) failed\n");
        failures++;
    }
    else {
        memset(boot, 0, sizeof(boot));
        put_boot_sector(&ft, boot, 0x12345678);
        if (boot[0] != 0xeb || boot[510] != 0x55 || boot[511] != 0xaa) {
            printf("[FAIL] volume_selftest: FAT12 boot signature\n");
            failures++;
        }
        if (boot[11] != 0x00 || boot[12] != 0x02) {  /* 每扇区 512 = LE16 */
            printf("[FAIL] volume_selftest: FAT12 bytes-per-sector\n");
            failures++;
        }
        if (boot[38] != 0x29) {  /* 扩展引导签名 */
            printf("[FAIL] volume_selftest: FAT12 boot sig\n");
            failures++;
        }
        if (boot[39] != 0x78 || boot[40] != 0x56 || boot[41] != 0x34 || boot[42] != 0x12) {
            printf("[FAIL] volume_selftest: FAT12 volume id (LE32)\n");
            failures++;
        }
    }

    /* --- FAT32 引导扇区（8 GiB 数据区） --- */
    memset(&ft, 0, sizeof(ft));
    ft.sector_size = 512;
    ft.num_sectors = (uint32_t)(8 * VOL_GB / 512);
    if (compute_fat_params(&ft, 0) != 0) {
        printf("[FAIL] volume_selftest: compute_fat_params(FAT32) failed\n");
        failures++;
    }
    else if (ft.size_fat != 32) {
        printf("[FAIL] volume_selftest: 8 GiB volume should be FAT32 (got %u)\n", ft.size_fat);
        failures++;
    }
    else {
        memset(boot, 0, sizeof(boot));
        put_boot_sector(&ft, boot, 0x12345678);
        if (boot[48] != 0x01 || boot[49] != 0x00) {  /* FSInfo 扇区 = 1 (LE16) */
            printf("[FAIL] volume_selftest: FAT32 FSInfo sector\n");
            failures++;
        }
        if (boot[50] != 0x06 || boot[51] != 0x00) {  /* 备份引导扇区 = 6 (LE16) */
            printf("[FAIL] volume_selftest: FAT32 backup boot sector\n");
            failures++;
        }
        uint32_t fat_len = boot[36] | (boot[37] << 8) | (boot[38] << 16) | ((uint32_t)boot[39] << 24);
        if (fat_len != ft.fat_length) {
            printf("[FAIL] volume_selftest: FAT32 fat_length (LE32)\n");
            failures++;
        }
    }

    /* --- 卷头构造/解析回路 ---
     * 注意：parse_volume_header 的输入从 "VERA"（盐之后的解密区）开始 */
    uint8_t header[VC_VOLUME_HEADER_SIZE];
    uint8_t key1[64], key2[64];
    if (build_volume_header(header, 10, 512, NULL, key1) != 0) {
        printf("[FAIL] volume_selftest: build_volume_header failed\n");
        failures++;
    }
    else {
        uint64_t parsed = parse_volume_header(header + 64, key2);
        uint64_t expect = 10 * VOL_MB - 2 * VC_VOLUME_HEADER_SIZE;
        if (parsed != expect) {
            printf("[FAIL] volume_selftest: header size mismatch (%" PRIu64 " != %" PRIu64 ")\n",
                   parsed, expect);
            failures++;
        }
        if (memcmp(key1, key2, 64) != 0) {
            printf("[FAIL] volume_selftest: master key roundtrip mismatch\n");
            failures++;
        }
        /* 篡改一个字节应导致解析失败 */
        header[100] ^= 0xFF;
        if (parse_volume_header(header + 64, key2) != 0) {
            printf("[FAIL] volume_selftest: tampered header accepted\n");
            failures++;
        }
    }

    if (failures == 0) {
        return 0;
    }
    return -1;
}
