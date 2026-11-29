/*
 * 实验性：VeraCrypt 兼容卷的 FUSE 桥。
 *
 * 把卷的数据区通过 FUSE 暴露为 /tmp/slothvc/vcfile 单个文件，
 * 再用 losetup 绑定为块设备后由内核/用户自行挂载文件系统。
 * 已知局限：单文件视图、无完整性校验，扇区读写已做
 * 读-改-写（RMW）对齐处理，但仍建议只做实验用途。
 *
 * 仅在 UNIX 且未开启 ENC_ONLY_MODE 时参与编译（见 CMakeLists.txt）。
 */
#include "params.h"
#include "fuse_vcvol.h"
#include "mount.h"
#include <limits.h>
#include "fuse.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <fcntl.h>
#include <pthread.h>
#include <unistd.h>
#include <errno.h>
#include <sys/stat.h>
#include <sys/mount.h>
#include "volume.h"
#include "modes.h"
#include "utils.h"
#include "SerpentFast.h"
#include "pbkdf2.h"
#include "rand.h"

#define FILE_NAME_TMP "/vcfile"
#define FUSE_MOUNT_POINT "/tmp/slothvc"
#define SECTOR_SIZE 512
#define DATA_OFFSET_SECTORS (VC_VOLUME_HEADER_SIZE / SECTOR_SIZE)  /* 卷头占 256 扇区 */

static const char* backing_file = NULL;
static char user_password[PWD_MAX_LENGTH_SLOTH];
static XTS_CTX global_xts;

/* ============================================================
 * 加密初始化：读取并解密卷头，得到数据区主密钥
 * ============================================================ */

static int init_encryption(void) {
    int rc = -1;
    uint8_t header[VC_VOLUME_HEADER_SIZE];
    uint8_t decrypted[VC_VOLUME_HEADER_SIZE - 64];
    uint8_t header_key[64];
    uint8_t master_key[64];
    uint8_t key1[KEY_SIZE_SLOTH], key2[KEY_SIZE_SLOTH];
    XTS_CTX ctx;

    if (read_volume_header(backing_file, header) != 0) {
        return -1;
    }

    if (derive_volume_header_key(user_password, header, header_key) != 0) {
        fprintf(stderr, "Error: failed to derive header key\n");
        goto cleanup;
    }

    memcpy(key1, header_key, KEY_SIZE_SLOTH);
    memcpy(key2, header_key + KEY_SIZE_SLOTH, KEY_SIZE_SLOTH);
    xts_init_serpent(&ctx, key1, key2);

    xts_decrypt(&ctx, header + 64, decrypted, VC_VOLUME_HEADER_SIZE - 64, 0, SECTOR_SIZE);

    uint64_t data_size = parse_volume_header(decrypted, master_key);
    if (data_size == 0) {
        fprintf(stderr, "Error: wrong password or not a valid SuperSerpent/VeraCrypt volume\n");
        goto cleanup;
    }

    memcpy(key1, master_key, KEY_SIZE_SLOTH);
    memcpy(key2, master_key + KEY_SIZE_SLOTH, KEY_SIZE_SLOTH);
    xts_init_serpent(&global_xts, key1, key2);
    rc = 0;

cleanup:
    secure_memzero_sloth(header, sizeof(header));
    secure_memzero_sloth(decrypted, sizeof(decrypted));
    secure_memzero_sloth(header_key, sizeof(header_key));
    secure_memzero_sloth(master_key, sizeof(master_key));
    secure_memzero_sloth(key1, sizeof(key1));
    secure_memzero_sloth(key2, sizeof(key2));
    secure_memzero_sloth(&ctx, sizeof(ctx));
    return rc;
}

/* ============================================================
 * FUSE 操作
 * ============================================================ */

#ifdef USING_LIBFUSE_V3
static int vcfs_getattr(const char* path, struct stat* stbuf, struct fuse_file_info* fi) {
    (void)fi;
#else
static int vcfs_getattr(const char* path, struct stat* stbuf) {
#endif
    memset(stbuf, 0, sizeof(struct stat));

    if (strcmp(path, "/") == 0) {
        stbuf->st_mode = S_IFDIR | 0755;
        stbuf->st_nlink = 2;
    }
    else if (strcmp(path, FILE_NAME_TMP) == 0) {
        struct stat st;
        if (stat(backing_file, &st) == -1)
            return -errno;
        stbuf->st_mode = S_IFREG | 0644;
        stbuf->st_nlink = 1;
        stbuf->st_size = (st.st_size >= 2 * HEADER_SIZE_VCFUSE) ? st.st_size - 2 * HEADER_SIZE_VCFUSE : 0;
    }
    else {
        return -ENOENT;
    }
    return 0;
}

static int vcfs_open(const char* path, struct fuse_file_info* fi) {
    if (strcmp(path, FILE_NAME_TMP) != 0)
        return -ENOENT;

    int fd = open(backing_file, O_RDWR);
    if (fd < 0) return -errno;
    fi->fh = fd;
    return 0;
}

/*
 * 读：按 512 字节扇区对齐解密后切片返回。
 * 数据区扇区号从 DATA_OFFSET_SECTORS（256）开始。
 */
static int vcfs_read(const char* path, char* buf, size_t size, off_t offset, struct fuse_file_info* fi) {
    if (strcmp(path, FILE_NAME_TMP) != 0)
        return -ENOENT;
    if (offset < 0) return -EINVAL;

    int fd = (int)fi->fh;
    uint8_t sector[SECTOR_SIZE];
    size_t total = 0;

    while (total < size) {
        uint64_t logical = (uint64_t)offset + total;
        uint64_t sector_number = logical / SECTOR_SIZE + DATA_OFFSET_SECTORS;
        size_t in_sector = (size_t)(logical % SECTOR_SIZE);
        size_t chunk = size - total;
        if (chunk > SECTOR_SIZE - in_sector) {
            chunk = SECTOR_SIZE - in_sector;
        }

        off_t enc_pos = (off_t)((sector_number - DATA_OFFSET_SECTORS) * SECTOR_SIZE + VC_VOLUME_HEADER_SIZE);
        ssize_t r = pread(fd, sector, SECTOR_SIZE, enc_pos);
        if (r <= 0) break;
        if (r < SECTOR_SIZE) {
            memset(sector + r, 0, SECTOR_SIZE - (size_t)r);
        }

        xts_decrypt(&global_xts, sector, sector, SECTOR_SIZE, sector_number, SECTOR_SIZE);
        memcpy(buf + total, sector + in_sector, chunk);
        total += chunk;

        if (r < SECTOR_SIZE) break;
    }
    return (int)total;
}

/* 写：扇区对齐的读-改-写，避免 XTS 部分扇区写坏数据 */
static int vcfs_write(const char* path, const char* buf, size_t size, off_t offset, struct fuse_file_info* fi) {
    if (strcmp(path, FILE_NAME_TMP) != 0)
        return -ENOENT;
    if (offset < 0) return -EINVAL;

    int fd = (int)fi->fh;
    uint8_t sector[SECTOR_SIZE];
    size_t total = 0;

    while (total < size) {
        uint64_t logical = (uint64_t)offset + total;
        uint64_t sector_number = logical / SECTOR_SIZE + DATA_OFFSET_SECTORS;
        size_t in_sector = (size_t)(logical % SECTOR_SIZE);
        size_t chunk = size - total;
        if (chunk > SECTOR_SIZE - in_sector) {
            chunk = SECTOR_SIZE - in_sector;
        }

        off_t enc_pos = (off_t)((sector_number - DATA_OFFSET_SECTORS) * SECTOR_SIZE + VC_VOLUME_HEADER_SIZE);

        /* 读-改-写 */
        ssize_t r = pread(fd, sector, SECTOR_SIZE, enc_pos);
        if (r < 0) return -EIO;
        if (r < SECTOR_SIZE) {
            memset(sector + (r > 0 ? r : 0), 0,
                   SECTOR_SIZE - (size_t)(r > 0 ? r : 0));
        }
        xts_decrypt(&global_xts, sector, sector, SECTOR_SIZE, sector_number, SECTOR_SIZE);
        memcpy(sector + in_sector, buf + total, chunk);
        xts_encrypt(&global_xts, sector, sector, SECTOR_SIZE, sector_number, SECTOR_SIZE);

        if (pwrite(fd, sector, SECTOR_SIZE, enc_pos) != SECTOR_SIZE) {
            return -EIO;
        }
        total += chunk;
    }
    return (int)total;
}

#ifdef USING_LIBFUSE_V3
static int vcfs_truncate(const char* path, off_t size, struct fuse_file_info* fi) {
    (void)fi;
#else
static int vcfs_truncate(const char* path, off_t size) {
#endif
    if (strcmp(path, FILE_NAME_TMP) != 0)
        return -ENOENT;
    return (truncate(backing_file, size + HEADER_SIZE_VCFUSE) == -1) ? -errno : 0;
}

static int vcfs_release(const char* path, struct fuse_file_info* fi) {
    (void)path;
    if (fi->fh >= 0) close((int)fi->fh);
    return 0;
}

#ifdef USING_LIBFUSE_V3
static int vcfs_readdir(const char* path, void* buf, fuse_fill_dir_t filler, off_t offset,
                        struct fuse_file_info* fi, enum fuse_readdir_flags flags) {
    (void)flags;
#else
static int vcfs_readdir(const char* path, void* buf, fuse_fill_dir_t filler, off_t offset,
                        struct fuse_file_info* fi) {
#endif
    (void)offset;
    (void)fi;

    if (strcmp(path, "/") != 0)
        return -ENOENT;

#ifdef USING_LIBFUSE_V3
    filler(buf, ".", NULL, 0, 0);
    filler(buf, "..", NULL, 0, 0);
    filler(buf, FILE_NAME_TMP + 1, NULL, 0, 0);  /* 去掉开头的 '/' */
#else
    filler(buf, ".", NULL, 0);
    filler(buf, "..", NULL, 0);
    filler(buf, FILE_NAME_TMP + 1, NULL, 0);
#endif
    return 0;
}

static struct fuse_operations vcfs_oper = {
    .getattr = vcfs_getattr,
    .open = vcfs_open,
    .read = vcfs_read,
    .write = vcfs_write,
    .truncate = vcfs_truncate,
    .release = vcfs_release,
    .readdir = vcfs_readdir,
};

/* 卸载与线程化入口
 * ============================================================ */

struct fuse_thread_args {
    int argc;
    char** argv;
};

int unmount_vcfuse(const char* loopdev) {
    int rc = 0;

    if (loopdev != NULL && access(loopdev, F_OK) == 0) {
        printf("Detaching loop device %s...\n", loopdev);
        char* losetup_argv[] = { "losetup", "-d", (char*)loopdev, NULL };
        rc |= run_cmd("losetup", losetup_argv) != 0;
    }
    else if (loopdev != NULL) {
        printf("Loop device %s does not exist, skipping.\n", loopdev);
    }

    if (umount(FUSE_MOUNT_POINT) != 0) {
        fprintf(stderr, "Warning: umount %s failed: %s\n", FUSE_MOUNT_POINT, strerror(errno));
        rc = -1;
    }
    else {
        printf("Unmounted %s.\n", FUSE_MOUNT_POINT);
    }
    return rc;
}

static void* run_fuse(void* arg) {
    struct fuse_thread_args* args = (struct fuse_thread_args*)arg;
    int ret = fuse_main(args->argc, args->argv, &vcfs_oper, NULL);
    (void)ret;
    for (int i = 0; i < args->argc; i++) {
        free(args->argv[i]);
    }
    free(args->argv);
    free(args);
    return NULL;
}

int vcfuse_main(const char* volume_path, const char* password) {
    if (volume_path == NULL || password == NULL || password[0] == '\0') {
        fprintf(stderr, "Usage: superserpent mount-fuse <container> [-p PASSWORD]\n");
        return -1;
    }

    backing_file = strdup(volume_path);
    if (backing_file == NULL) {
        fprintf(stderr, "Error: out of memory\n");
        return -1;
    }
    strncpy(user_password, password, sizeof(user_password) - 1);
    user_password[sizeof(user_password) - 1] = '\0';

    if (init_encryption() != 0) {
        fprintf(stderr, "Error: encryption initialization failed\n");
        return -1;
    }

    /* FUSE 参数：程序名 + 挂载点 + 选项 */
    static const char* fuse_options[] = {
        "-f",
        "-o", "allow_other",
#ifndef USING_LIBFUSE_V3
        "-o", "nonempty",
#endif
        NULL
    };
    int fuse_argc = 0;
    while (fuse_options[fuse_argc] != NULL) fuse_argc++;

    struct fuse_thread_args* args = (struct fuse_thread_args*)malloc(sizeof(*args));
    if (args == NULL) {
        fprintf(stderr, "Error: out of memory\n");
        return -1;
    }
    args->argc = fuse_argc + 2;
    args->argv = (char**)malloc((size_t)(args->argc + 1) * sizeof(char*));
    if (args->argv == NULL) {
        fprintf(stderr, "Error: out of memory\n");
        free(args);
        return -1;
    }

    args->argv[0] = strdup("superserpent");
    args->argv[1] = strdup(FUSE_MOUNT_POINT);
    for (int i = 0; i < fuse_argc; i++) {
        args->argv[i + 2] = strdup(fuse_options[i]);
    }
    args->argv[args->argc] = NULL;

    mkdir(FUSE_MOUNT_POINT, 0755);

    pthread_t fuse_thread;
    if (pthread_create(&fuse_thread, NULL, run_fuse, args) != 0) {
        fprintf(stderr, "Error: failed to create FUSE thread\n");
        for (int i = 0; i < args->argc; i++) free(args->argv[i]);
        free(args->argv);
        free(args);
        return -1;
    }
    pthread_detach(fuse_thread);

    const char* loopdev = find_unused_loopdev();
    if (loopdev == NULL) {
        fprintf(stderr, "Error: no free loop device found\n");
        return -1;
    }
    printf("Using loop device: %s\n", loopdev);

    if (run_losetup(loopdev, FUSE_MOUNT_POINT FILE_NAME_TMP) != 0) {
        return -1;
    }

    printf("Volume '%s' exposed at %s%s, bound to %s.\n",
           volume_path, FUSE_MOUNT_POINT, FILE_NAME_TMP, loopdev);
    printf("Now mount the filesystem, e.g.: mount %s <mountpoint>\n", loopdev);
    return 0;
}
