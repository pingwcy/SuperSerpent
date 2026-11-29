/*
 * Linux 专属：VeraCrypt 兼容卷的 dm-crypt + loop 挂载。
 * 仅在 UNIX 且未开启 ENC_ONLY_MODE 时参与编译（见 CMakeLists.txt）。
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <inttypes.h>
#include <unistd.h>
#include <sys/wait.h>
#include <fcntl.h>
#include <errno.h>
#include "mount.h"
#include "volume.h"
#include "params.h"
#include "utils.h"
#include "modes.h"
#include "SerpentFast.h"

#define DEFAULT_MAPPER_NAME "slothcrypt"

/* ============================================================
 * 外部命令执行
 * ============================================================ */

int run_cmd(const char* cmd, char* const argv[]) {
    pid_t pid = fork();
    if (pid < 0) {
        perror("fork");
        return -1;
    }
    if (pid == 0) {
        execvp(cmd, argv);
        fprintf(stderr, "execvp(%s) failed: %s\n", cmd, strerror(errno));
        _exit(127);
    }
    int status = 0;
    if (waitpid(pid, &status, 0) < 0) {
        perror("waitpid");
        return -1;
    }
    if (!WIFEXITED(status)) {
        fprintf(stderr, "Error: '%s' terminated abnormally\n", cmd);
        return -1;
    }
    if (WEXITSTATUS(status) != 0) {
        fprintf(stderr, "Error: '%s' exited with status %d\n", cmd, WEXITSTATUS(status));
        return -1;
    }
    return 0;
}

int run_losetup(const char* loopdev, const char* imagefile) {
    char* argv[] = { "losetup", (char*)loopdev, (char*)imagefile, NULL };
    return run_cmd("losetup", argv);
}

static int run_dmsetup_create(const char* mapname, const char* table_line) {
    int pipefd[2];
    if (pipe(pipefd) == -1) {
        perror("pipe");
        return -1;
    }

    pid_t pid = fork();
    if (pid < 0) {
        perror("fork");
        close(pipefd[0]);
        close(pipefd[1]);
        return -1;
    }

    if (pid == 0) {
        close(pipefd[1]);
        if (dup2(pipefd[0], STDIN_FILENO) < 0) {
            _exit(127);
        }
        close(pipefd[0]);
        execlp("dmsetup", "dmsetup", "create", mapname, NULL);
        fprintf(stderr, "execvp(dmsetup) failed: %s\n", strerror(errno));
        _exit(127);
    }

    close(pipefd[0]);
    /* 表写入失败不影响子进程退出码，但应报告 */
    if (write(pipefd[1], table_line, strlen(table_line)) < 0 ||
        write(pipefd[1], "\n", 1) < 0) {
        perror("write");
    }
    close(pipefd[1]);

    int status = 0;
    if (waitpid(pid, &status, 0) < 0) {
        perror("waitpid");
        return -1;
    }
    if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
        fprintf(stderr, "Error: dmsetup create failed (status %d)\n",
                WIFEXITED(status) ? WEXITSTATUS(status) : -1);
        return -1;
    }
    return 0;
}

char* find_unused_loopdev(void) {
    FILE* fp = popen("losetup --find", "r");
    if (fp == NULL) {
        perror("popen");
        return NULL;
    }

    static char loopdev[64];
    if (fgets(loopdev, sizeof(loopdev), fp) == NULL) {
        fprintf(stderr, "Error: no free loop device found\n");
        pclose(fp);
        return NULL;
    }
    pclose(fp);

    size_t len = strlen(loopdev);
    while (len > 0 && (loopdev[len - 1] == '\n' || loopdev[len - 1] == '\r')) {
        loopdev[--len] = '\0';
    }
    return loopdev;
}

/* ============================================================
 * 挂载 / 卸载
 * ============================================================ */

int mount_volume(const char* container_path, const char* password) {
    int rc = -1;
    uint8_t header[VC_VOLUME_HEADER_SIZE];
    uint8_t decrypted[VC_VOLUME_HEADER_SIZE - 64];
    uint8_t header_key[64];
    uint8_t master_key[64];
    uint8_t key1[KEY_SIZE_SLOTH], key2[KEY_SIZE_SLOTH];
    char xts_key_hex[129];
    char table_line[1024];
    XTS_CTX ctx;

    if (container_path == NULL || password == NULL || password[0] == '\0') {
        fprintf(stderr, "Error: container path and password are required\n");
        return -1;
    }

    if (read_volume_header(container_path, header) != 0) {
        return -1;
    }

    /* 卷头密钥：密码 + 头盐（头的前 64 字节） */
    if (derive_volume_header_key(password, header, header_key) != 0) {
        fprintf(stderr, "Error: failed to derive header key\n");
        goto cleanup;
    }

    memcpy(key1, header_key, KEY_SIZE_SLOTH);
    memcpy(key2, header_key + KEY_SIZE_SLOTH, KEY_SIZE_SLOTH);
    xts_init_serpent(&ctx, key1, key2);

    xts_decrypt(&ctx, header + 64, decrypted, VC_VOLUME_HEADER_SIZE - 64, 0, 512);

    uint64_t data_size = parse_volume_header(decrypted, master_key);
    if (data_size == 0) {
        fprintf(stderr, "Error: wrong password or not a valid SuperSerpent/VeraCrypt volume\n");
        goto cleanup;
    }
    print_hex_sloth("Master key", master_key, sizeof(master_key));

    const char* loopdev = find_unused_loopdev();
    if (loopdev == NULL) {
        goto cleanup;
    }
    printf("Using loop device: %s\n", loopdev);

    for (int i = 0; i < 64; i++) {
        sprintf(xts_key_hex + i * 2, "%02X", master_key[i]);
    }
    xts_key_hex[128] = '\0';

    if (run_losetup(loopdev, container_path) != 0) {
        goto cleanup;
    }

    char sectors_str[32], offset_str[32];
    snprintf(sectors_str, sizeof(sectors_str), "%" PRIu64, data_size / 512);
    snprintf(offset_str, sizeof(offset_str), "%" PRIu64,
             (uint64_t)VC_VOLUME_HEADER_SIZE / 512);

    snprintf(table_line, sizeof(table_line),
             "0 %s crypt serpent-xts-plain64 %s %s %s %s",
             sectors_str, xts_key_hex, offset_str, loopdev, offset_str);

    if (run_dmsetup_create(DEFAULT_MAPPER_NAME, table_line) != 0) {
        goto cleanup;
    }

    printf("Volume mounted as /dev/mapper/%s.\n", DEFAULT_MAPPER_NAME);
    printf("Mount the filesystem with: mount /dev/mapper/%s <mountpoint>\n",
           DEFAULT_MAPPER_NAME);
    rc = 0;

cleanup:
    secure_memzero_sloth(table_line, sizeof(table_line));
    secure_memzero_sloth(xts_key_hex, sizeof(xts_key_hex));
    secure_memzero_sloth(master_key, sizeof(master_key));
    secure_memzero_sloth(header_key, sizeof(header_key));
    secure_memzero_sloth(key1, sizeof(key1));
    secure_memzero_sloth(key2, sizeof(key2));
    secure_memzero_sloth(header, sizeof(header));
    secure_memzero_sloth(decrypted, sizeof(decrypted));
    secure_memzero_sloth(&ctx, sizeof(ctx));
    return rc;
}

int unmount_volume(const char* mapper_name, const char* loopdev) {
    int rc = 0;
    char mapper_path[256];

    if (mapper_name == NULL) {
        mapper_name = DEFAULT_MAPPER_NAME;
    }
    snprintf(mapper_path, sizeof(mapper_path), "/dev/mapper/%s", mapper_name);

    if (access(mapper_path, F_OK) == 0) {
        printf("Removing dm-crypt mapper %s...\n", mapper_path);
        char* dmsetup_argv[] = { "dmsetup", "remove", (char*)mapper_name, NULL };
        rc |= run_cmd("dmsetup", dmsetup_argv) != 0;
    }
    else {
        printf("Mapper %s does not exist, skipping.\n", mapper_path);
    }

    if (loopdev != NULL && access(loopdev, F_OK) == 0) {
        printf("Detaching loop device %s...\n", loopdev);
        char* losetup_argv[] = { "losetup", "-d", (char*)loopdev, NULL };
        rc |= run_cmd("losetup", losetup_argv) != 0;
    }
    else if (loopdev != NULL) {
        printf("Loop device %s does not exist, skipping.\n", loopdev);
    }

    if (rc == 0) {
        printf("Unmount complete.\n");
    }
    return rc;
}
