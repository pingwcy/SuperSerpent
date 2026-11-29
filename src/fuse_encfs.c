/*
 * 透明加密文件系统前端（FUSE）。
 *
 * 后端目录中的每个文件带 28 字节头（16B 盐 + 12B nonce），
 * 内容以 CTR 模式加密。注意：CTR 流不提供完整性保护，
 * 修改已有数据时若复用相同偏移会复用密钥流（见 README）。
 *
 * 仅在 UNIX 且未开启 ENC_ONLY_MODE 时参与编译（见 CMakeLists.txt）。
 */
#include "params.h"
#include "fuse_encfs.h"
#include <limits.h>
#include "fuse.h"
#include <stdio.h>
#include <string.h>
#include <errno.h>
#include <stdlib.h>
#include <stddef.h>
#include <fcntl.h>
#include <unistd.h>
#include <dirent.h>
#include <pthread.h>
#include <sys/stat.h>
#include <utime.h>
#include <sys/time.h>
#include <sys/statvfs.h>
#include "rand.h"
#include "SerpentFast.h"
#include "pbkdf2.h"
#include "utils.h"
#include "modes.h"
#include "uthash.h"

static char user_password[PWD_MAX_LENGTH_SLOTH];
static char* mount_point = NULL;  /* realpath 结果，进程生命周期内有效 */

typedef struct {
    char path[PATH_MAX];
    unsigned char salt[SALT_SIZE_SLOTH];
    unsigned char key[KEY_SIZE_SLOTH];
    uint8_t ks[SERPENT_KSSIZE_SLOTH];
    UT_hash_handle hh;
} KeyCacheEntry;

static KeyCacheEntry* key_cache = NULL;
static pthread_mutex_t key_cache_mutex = PTHREAD_MUTEX_INITIALIZER;

typedef struct {
    pthread_rwlock_t lock;
} FileLock;

typedef struct {
    char path[PATH_MAX];
    FileLock fl;
    UT_hash_handle hh;
} LockEntry;

static LockEntry* lock_table = NULL;
static pthread_mutex_t lock_table_mutex = PTHREAD_MUTEX_INITIALIZER;

typedef struct {
    unsigned char key[KEY_SIZE_SLOTH];
    uint8_t ks[SERPENT_KSSIZE_SLOTH];
    uint8_t nonce[NONCE_SIZE_SLOTH];
} Keyinfo;

/* ============================================================
 * 密钥缓存与文件锁
 * ============================================================ */

static Keyinfo get_file_key(const char* path, const unsigned char* header) {
    pthread_mutex_lock(&key_cache_mutex);

    KeyCacheEntry* entry = NULL;
    Keyinfo result = { 0 };

    HASH_FIND_STR(key_cache, path, entry);
    if (entry != NULL && memcmp(entry->salt, header, SALT_SIZE_SLOTH) == 0) {
        memcpy(result.key, entry->key, KEY_SIZE_SLOTH);
        memcpy(result.ks, entry->ks, SERPENT_KSSIZE_SLOTH);
        memcpy(result.nonce, header + SALT_SIZE_SLOTH, NONCE_SIZE_SLOTH);
        pthread_mutex_unlock(&key_cache_mutex);
        return result;
    }

    KeyCacheEntry* new_entry = (KeyCacheEntry*)malloc(sizeof(KeyCacheEntry));
    if (new_entry == NULL) {
        fprintf(stderr, "[ERROR] key cache: out of memory\n");
        pthread_mutex_unlock(&key_cache_mutex);
        return result;
    }
    if (entry != NULL) {
        HASH_DEL(key_cache, entry);
        free(entry);
    }

    strncpy(new_entry->path, path, PATH_MAX - 1);
    new_entry->path[PATH_MAX - 1] = '\0';
    memcpy(new_entry->salt, header, SALT_SIZE_SLOTH);
    sloth_kdf(user_password, header, new_entry->key);
    serpent_set_key(new_entry->key, new_entry->ks);

    HASH_ADD_STR(key_cache, path, new_entry);
    memcpy(result.key, new_entry->key, KEY_SIZE_SLOTH);
    memcpy(result.ks, new_entry->ks, SERPENT_KSSIZE_SLOTH);
    memcpy(result.nonce, header + SALT_SIZE_SLOTH, NONCE_SIZE_SLOTH);

    pthread_mutex_unlock(&key_cache_mutex);
    return result;
}

static FileLock* get_or_create_lock(const char* path) {
    pthread_mutex_lock(&lock_table_mutex);
    LockEntry* entry = NULL;
    HASH_FIND_STR(lock_table, path, entry);
    if (entry == NULL) {
        LockEntry* new_entry = (LockEntry*)malloc(sizeof(LockEntry));
        if (new_entry != NULL) {
            strncpy(new_entry->path, path, PATH_MAX - 1);
            new_entry->path[PATH_MAX - 1] = '\0';
            pthread_rwlock_init(&new_entry->fl.lock, NULL);

            /* 双重检查，避免并发插入重复项 */
            HASH_FIND_STR(lock_table, path, entry);
            if (entry == NULL) {
                HASH_ADD_STR(lock_table, path, new_entry);
                entry = new_entry;
            }
            else {
                pthread_rwlock_destroy(&new_entry->fl.lock);
                free(new_entry);
            }
        }
    }
    pthread_mutex_unlock(&lock_table_mutex);
    return entry != NULL ? &entry->fl : NULL;
}

static void get_full_path(char* fullpath, size_t size, const char* path) {
    snprintf(fullpath, size, "%s%s", mount_point, path);
}

/* ============================================================
 * FUSE 操作
 * ============================================================ */

#ifdef USING_LIBFUSE_V3
static int myfs_getattr(const char* path, struct stat* stbuf, struct fuse_file_info* fi) {
    (void)fi;
#else
static int myfs_getattr(const char* path, struct stat* stbuf) {
#endif
    if (path == NULL || stbuf == NULL) return -EFAULT;
    memset(stbuf, 0, sizeof(struct stat));

    if (strcmp(path, "/") == 0) {
        stbuf->st_mode = S_IFDIR | 0755;
        stbuf->st_nlink = 2;
        time_t now = time(NULL);
        stbuf->st_atime = now;
        stbuf->st_mtime = now;
        stbuf->st_ctime = now;
        return 0;
    }

    char full_path[PATH_MAX];
    get_full_path(full_path, sizeof(full_path), path);

    struct stat st;
    if (stat(full_path, &st) == -1)
        return -errno;
    *stbuf = st;

    /* 密文比明文多一个文件头 */
    if (S_ISREG(st.st_mode)) {
        stbuf->st_size = (st.st_size >= HEADER_SIZE) ? (st.st_size - HEADER_SIZE) : 0;
    }
    return 0;
}

static int myfs_open(const char* path, struct fuse_file_info* fi) {
    char full_path[PATH_MAX];
    get_full_path(full_path, sizeof(full_path), path);

    int fd = open(full_path, O_RDWR);
    if (fd == -1)
        return -errno;

    fi->fh = fd;
    return 0;
}

static int myfs_read(const char* path, char* buf, size_t size, off_t offset, struct fuse_file_info* fi) {
    if (offset < 0) return -EINVAL;

    FileLock* file_lock = get_or_create_lock(path);
    if (file_lock == NULL) return -EIO;
    pthread_rwlock_wrlock(&file_lock->lock);

    int fd = (int)fi->fh;
    if (fd < 0) {
        pthread_rwlock_unlock(&file_lock->lock);
        return -EIO;
    }

    unsigned char header[HEADER_SIZE];
    if (pread(fd, header, HEADER_SIZE, 0) != HEADER_SIZE) {
        pthread_rwlock_unlock(&file_lock->lock);
        return -EIO;
    }

    Keyinfo kinfo = get_file_key(path, header);

    char* buffer = (char*)malloc(BUFFER_SIZE);
    if (buffer == NULL) {
        pthread_rwlock_unlock(&file_lock->lock);
        return -ENOMEM;
    }

    size_t total_read = 0;
    while (total_read < size) {
        size_t current_offset = (size_t)offset + total_read;
        size_t chunk = (size - total_read > BUFFER_SIZE) ? BUFFER_SIZE : (size - total_read);

        ssize_t bytes = pread(fd, buffer, chunk, HEADER_SIZE + (off_t)current_offset);
        if (bytes <= 0) break;

        ctr_decrypt_sloth((uint8_t*)buffer, (size_t)bytes, kinfo.key, current_offset,
                          (uint8_t*)buffer, kinfo.ks, kinfo.nonce);
        memcpy(buf + total_read, buffer, (size_t)bytes);
        total_read += (size_t)bytes;
    }

    free(buffer);
    pthread_rwlock_unlock(&file_lock->lock);
    return (int)total_read;
}

static int myfs_write(const char* path, const char* buf, size_t size, off_t offset, struct fuse_file_info* fi) {
    if (offset < 0) return -EINVAL;

    FileLock* file_lock = get_or_create_lock(path);
    if (file_lock == NULL) return -EIO;
    pthread_rwlock_wrlock(&file_lock->lock);

    int fd = (int)fi->fh;
    if (fd < 0) {
        pthread_rwlock_unlock(&file_lock->lock);
        return -EIO;
    }

    unsigned char header[HEADER_SIZE];
    if (pread(fd, header, HEADER_SIZE, 0) != HEADER_SIZE) {
        pthread_rwlock_unlock(&file_lock->lock);
        return -EIO;
    }

    Keyinfo kinfo = get_file_key(path, header);

    char* buffer = (char*)malloc(BUFFER_SIZE);
    if (buffer == NULL) {
        pthread_rwlock_unlock(&file_lock->lock);
        return -ENOMEM;
    }

    size_t total_written = 0;
    while (total_written < size) {
        size_t current_offset = (size_t)offset + total_written;
        size_t chunk = (size - total_written > BUFFER_SIZE) ? BUFFER_SIZE : (size - total_written);

        memcpy(buffer, buf + total_written, chunk);
        ctr_encrypt_sloth((uint8_t*)buffer, chunk, kinfo.key, current_offset,
                          (uint8_t*)buffer, kinfo.ks, kinfo.nonce);

        ssize_t w = pwrite(fd, buffer, chunk, HEADER_SIZE + (off_t)current_offset);
        if (w != (ssize_t)chunk) {
            free(buffer);
            pthread_rwlock_unlock(&file_lock->lock);
            return -EIO;
        }
        total_written += chunk;
    }

    free(buffer);
    pthread_rwlock_unlock(&file_lock->lock);
    return (int)total_written;
}

static int myfs_create(const char* path, mode_t mode, struct fuse_file_info* fi) {
    char full_path[PATH_MAX];
    get_full_path(full_path, sizeof(full_path), path);

    int fd = open(full_path, O_CREAT | O_RDWR, mode);
    if (fd < 0)
        return -errno;

    /* 新文件：随机 28 字节头（16B 盐 + 12B nonce） */
    unsigned char header[HEADER_SIZE];
    if (secure_random(header, HEADER_SIZE) != 0) {
        memset(header, 0, HEADER_SIZE);
    }
    if (write(fd, header, HEADER_SIZE) != HEADER_SIZE) {
        close(fd);
        return -EIO;
    }

    fi->fh = fd;
    get_or_create_lock(path);
    return 0;
}

#ifdef USING_LIBFUSE_V3
static int myfs_truncate(const char* path, off_t size, struct fuse_file_info* fi) {
    (void)fi;
#else
static int myfs_truncate(const char* path, off_t size) {
#endif
    if (size < 0) return -EINVAL;

    char full_path[PATH_MAX];
    get_full_path(full_path, sizeof(full_path), path);

    FileLock* file_lock = get_or_create_lock(path);
    if (file_lock == NULL) return -EIO;
    pthread_rwlock_wrlock(&file_lock->lock);

    int res = truncate(full_path, size + HEADER_SIZE);

    pthread_rwlock_unlock(&file_lock->lock);
    return (res == -1) ? -errno : 0;
}

#ifdef USING_LIBFUSE_V3
static int myfs_readdir(const char* path, void* buf, fuse_fill_dir_t filler, off_t offset,
                        struct fuse_file_info* fi, enum fuse_readdir_flags flags) {
    (void)flags;
#else
static int myfs_readdir(const char* path, void* buf, fuse_fill_dir_t filler, off_t offset,
                        struct fuse_file_info* fi) {
#endif
    (void)offset;
    (void)fi;

    char full_path[PATH_MAX];
    get_full_path(full_path, sizeof(full_path), path);
    DIR* dp = opendir(full_path);
    if (dp == NULL) return -errno;

#ifdef USING_LIBFUSE_V3
    filler(buf, ".", NULL, 0, 0);
    filler(buf, "..", NULL, 0, 0);
#else
    filler(buf, ".", NULL, 0);
    filler(buf, "..", NULL, 0);
#endif

    struct dirent* de;
    while ((de = readdir(dp)) != NULL) {
        if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0)
            continue;
#ifdef USING_LIBFUSE_V3
        filler(buf, de->d_name, NULL, 0, 0);
#else
        filler(buf, de->d_name, NULL, 0);
#endif
    }
    closedir(dp);
    return 0;
}

static int myfs_unlink(const char* path) {
    char full_path[PATH_MAX];
    get_full_path(full_path, sizeof(full_path), path);
    return (unlink(full_path) == -1) ? -errno : 0;
}

#ifdef USING_LIBFUSE_V3
static int myfs_rename(const char* from, const char* to, unsigned int flags) {
    (void)flags;
#else
static int myfs_rename(const char* from, const char* to) {
#endif
    char full_from[PATH_MAX], full_to[PATH_MAX];
    get_full_path(full_from, sizeof(full_from), from);
    get_full_path(full_to, sizeof(full_to), to);
    return (rename(full_from, full_to) != 0) ? -errno : 0;
}

static int myfs_release(const char* path, struct fuse_file_info* fi) {
    (void)path;
    int fd = (int)fi->fh;
    if (fd >= 0) fsync(fd);
    if (fd >= 0) close(fd);
    return 0;
}

static int myfs_flush(const char* path, struct fuse_file_info* fi) {
    (void)path;
    (void)fi;
    return 0;
}

static int myfs_fsync(const char* path, int isdatasync, struct fuse_file_info* fi) {
    (void)path;
    (void)isdatasync;
    int fd = (int)fi->fh;
    if (fd < 0) return -EIO;
    return (fsync(fd) == 0) ? 0 : -errno;
}

#ifdef USING_LIBFUSE_V3
static int myfs_chmod(const char* path, mode_t mode, struct fuse_file_info* fi) {
    (void)fi;
#else
static int myfs_chmod(const char* path, mode_t mode) {
#endif
    char fullpath[PATH_MAX];
    get_full_path(fullpath, sizeof(fullpath), path);
    return (chmod(fullpath, mode) == 0) ? 0 : -errno;
}

#ifdef USING_LIBFUSE_V3
static int myfs_chown(const char* path, uid_t uid, gid_t gid, struct fuse_file_info* fi) {
    (void)fi;
#else
static int myfs_chown(const char* path, uid_t uid, gid_t gid) {
#endif
    char fullpath[PATH_MAX];
    get_full_path(fullpath, sizeof(fullpath), path);
    return (chown(fullpath, uid, gid) == 0) ? 0 : -errno;
}

static int myfs_mkdir(const char* path, mode_t mode) {
    char fullpath[PATH_MAX];
    get_full_path(fullpath, sizeof(fullpath), path);
    return (mkdir(fullpath, mode) == 0) ? 0 : -errno;
}

static int myfs_rmdir(const char* path) {
    char fullpath[PATH_MAX];
    get_full_path(fullpath, sizeof(fullpath), path);
    return (rmdir(fullpath) == 0) ? 0 : -errno;
}

#ifdef USING_LIBFUSE_V3
static int myfs_utimens(const char* path, const struct timespec tv[2], struct fuse_file_info* fi) {
    (void)fi;
#else
static int myfs_utimens(const char* path, const struct timespec tv[2]) {
#endif
    char fullpath[PATH_MAX];
    get_full_path(fullpath, sizeof(fullpath), path);
    int res = utimensat(0, fullpath, tv, AT_SYMLINK_NOFOLLOW);
    return (res == -1) ? -errno : 0;
}

static int myfs_access(const char* path, int mask) {
    char fullpath[PATH_MAX];
    get_full_path(fullpath, sizeof(fullpath), path);
    int res = access(fullpath, mask);
    return (res == -1) ? -errno : 0;
}

static int myfs_statfs(const char* path, struct statvfs* stbuf) {
    char fullpath[PATH_MAX];
    get_full_path(fullpath, sizeof(fullpath), path);
    int res = statvfs(fullpath, stbuf);
    return (res == -1) ? -errno : 0;
}

static int myfs_readlink(const char* path, char* buf, size_t size) {
    char fullpath[PATH_MAX];
    get_full_path(fullpath, sizeof(fullpath), path);
    int res = readlink(fullpath, buf, size - 1);
    if (res == -1)
        return -errno;
    buf[res] = '\0';
    return 0;
}

static int myfs_mknod(const char* path, mode_t mode, dev_t rdev) {
    char fullpath[PATH_MAX];
    get_full_path(fullpath, sizeof(fullpath), path);
    int res = mknod(fullpath, mode, rdev);
    return (res == -1) ? -errno : 0;
}

static int myfs_symlink(const char* from, const char* to) {
    char fullpath1[PATH_MAX], fullpath2[PATH_MAX];
    get_full_path(fullpath1, sizeof(fullpath1), from);
    get_full_path(fullpath2, sizeof(fullpath2), to);
    int res = symlink(fullpath1, fullpath2);
    return (res == -1) ? -errno : 0;
}

static int myfs_link(const char* from, const char* to) {
    char fullpath1[PATH_MAX], fullpath2[PATH_MAX];
    get_full_path(fullpath1, sizeof(fullpath1), from);
    get_full_path(fullpath2, sizeof(fullpath2), to);
    int res = link(fullpath1, fullpath2);
    return (res == -1) ? -errno : 0;
}

static struct fuse_operations myfs_oper = {
    .getattr = myfs_getattr,
    .open = myfs_open,
    .read = myfs_read,
    .write = myfs_write,
    .readdir = myfs_readdir,
    .create = myfs_create,
    .truncate = myfs_truncate,
    .rename = myfs_rename,
    .unlink = myfs_unlink,
    .release = myfs_release,
    .flush = myfs_flush,
    .fsync = myfs_fsync,
    .chmod = myfs_chmod,
    .chown = myfs_chown,
    .mkdir = myfs_mkdir,
    .rmdir = myfs_rmdir,
    .readlink = myfs_readlink,
    .mknod = myfs_mknod,
    .symlink = myfs_symlink,
    .link = myfs_link,
    .utimens = myfs_utimens,
    .access = myfs_access,
    .statfs = myfs_statfs,
};

/* ============================================================
 * 入口
 * ============================================================ */

int fuse_encfs_main(const char* mountpoint_arg, const char* backend_arg, const char* password) {
    if (mountpoint_arg == NULL || backend_arg == NULL || password == NULL || password[0] == '\0') {
        fprintf(stderr, "Usage: superserpent fs-mount <mountpoint> <backend-dir> [-p PASSWORD]\n");
        return -1;
    }

    strncpy(user_password, password, sizeof(user_password) - 1);
    user_password[sizeof(user_password) - 1] = '\0';

    mount_point = realpath(backend_arg, NULL);
    if (mount_point == NULL) {
        fprintf(stderr, "Error: cannot resolve backend directory '%s': %s\n",
                backend_arg, strerror(errno));
        return -1;
    }

#ifdef USING_LIBFUSE_V3
    printf("Using libfuse 3.17\n");
    char* new_argv[] = { "superserpent", (char*)mountpoint_arg, "-f", "-o", "allow_other,exec" };
#else
    printf("Using libfuse 2.9.9\n");
    char* new_argv[] = { "superserpent", (char*)mountpoint_arg, "-f", "-o", "nonempty,allow_other,exec" };
#endif
    int new_argc = 5;

    return fuse_main(new_argc, new_argv, &myfs_oper, NULL);
}
