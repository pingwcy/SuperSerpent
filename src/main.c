/*
 * SuperSerpent 入口：子命令分发。
 *
 * 用法：superserpent <command> [options] [arguments]
 * 子命令实现见各 cmd_* 函数；公共选项解析见 cli.c。
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include "cli.h"
#include "params.h"
#include "file_crypt.h"
#include "volume.h"
#include "selftest.h"
#include "bench.h"
#include "utils.h"

#if !defined(_WIN32) && !defined(ENC_ONLY_MODE)
#include "mount.h"
#include "fuse_encfs.h"
#include "fuse_vcvol.h"
#endif

#define TEXT_PROMPT_BUF 8192

static int cmd_encrypt_text(int argc, char** argv);
static int cmd_decrypt_text(int argc, char** argv);
static int cmd_encrypt_file(int argc, char** argv);
static int cmd_decrypt_file(int argc, char** argv);
static int cmd_hash_text(int argc, char** argv);
static int cmd_hash_file(int argc, char** argv);
static int cmd_create_volume(int argc, char** argv);
static int cmd_mount(int argc, char** argv);
static int cmd_unmount(int argc, char** argv);
static int cmd_mount_fuse(int argc, char** argv);
static int cmd_unmount_fuse(int argc, char** argv);
static int cmd_fs_mount(int argc, char** argv);
static int cmd_selftest(int argc, char** argv);
static int cmd_benchmark(int argc, char** argv);
static int cmd_version(int argc, char** argv);
static int cmd_help(int argc, char** argv);

/* ============================================================
 * 命令表
 * ============================================================ */

static command_t commands[] = {
    { "encrypt-text",  "Encrypt a text string, print result as hex",
      "[TEXT] [--mode cbc|gcm]", cmd_encrypt_text },
    { "decrypt-text",  "Decrypt hex produced by encrypt-text",
      "[HEX] [--mode cbc|gcm]", cmd_decrypt_text },
    { "encrypt-file",  "Encrypt a file",
      "-i INPUT -o OUTPUT [--mode cbc|gcm]", cmd_encrypt_file },
    { "decrypt-file",  "Decrypt a file",
      "-i INPUT -o OUTPUT [--mode cbc|gcm]", cmd_decrypt_file },
    { "hash-text",     "Whirlpool hash of a text string",
      "[TEXT]", cmd_hash_text },
    { "hash-file",     "Whirlpool hash of a file",
      "-i FILE", cmd_hash_file },
    { "create-volume", "Create a VeraCrypt-compatible encrypted container",
      "PATH SIZE_MB [--cluster-size KB] [--no-format]", cmd_create_volume },
    { "mount",         "Mount a container via dm-crypt (Linux, root)",
      "PATH", cmd_mount },
    { "unmount",       "Remove the dm-crypt mapper / loop device (Linux, root)",
      "[--loop DEVICE]", cmd_unmount },
    { "mount-fuse",    "Mount a container via FUSE (Linux, experimental)",
      "PATH", cmd_mount_fuse },
    { "unmount-fuse",  "Unmount the FUSE container mount (Linux, experimental)",
      "[--loop DEVICE]", cmd_unmount_fuse },
    { "fs-mount",      "Mount an encrypted FUSE filesystem (Linux)",
      "MOUNTPOINT BACKEND_DIR", cmd_fs_mount },
    { "selftest",      "Run built-in cryptographic self-tests",
      "", cmd_selftest },
    { "benchmark",     "Run PBKDF2 and Serpent benchmarks",
      "", cmd_benchmark },
    { "version",       "Print version",
      "", cmd_version },
    { "help",          "Show help",
      "", cmd_help },
};

const command_t* get_commands(void) {
    return commands;
}

int get_command_count(void) {
    return (int)(sizeof(commands) / sizeof(commands[0]));
}

static const command_t* find_command(const char* name) {
    for (int i = 0; i < get_command_count(); i++) {
        if (strcmp(commands[i].name, name) == 0) {
            return &commands[i];
        }
    }
    return NULL;
}

/* ============================================================
 * 文本加解密
 * ============================================================ */

static int cmd_encrypt_text(int argc, char** argv) {
    cli_opts_t o = { 0 };
    const char* pos[1];
    int npos = 0;
    if (parse_cli_opts(argc, argv, 2, &o, pos, 1, &npos) != 0) return 2;
    if (o.help) { print_command_usage(&commands[0], stdout); return 0; }
    VERBOSE_SLOTH = o.verbose;

    int mode = parse_mode(o.mode != NULL ? o.mode : "cbc");
    if (mode < 0) {
        fprintf(stderr, "Error: --mode must be 'cbc' or 'gcm'\n");
        return 2;
    }

    char password[PWD_MAX_LENGTH_SLOTH];
    if (resolve_password(&o, password, sizeof(password)) != 0) return 1;

    char text_buf[TEXT_PROMPT_BUF];
    const char* text;
    if (npos > 0) {
        text = pos[0];
    }
    else if (prompt_line("Text: ", text_buf, sizeof(text_buf)) == 0 && text_buf[0] != '\0') {
        text = text_buf;
    }
    else {
        fprintf(stderr, "Error: no text provided\n");
        secure_memzero_sloth(password, sizeof(password));
        return 1;
    }

    char* hex = NULL;
    int rc = encrypt_text((crypt_mode_t)mode, password, text, &hex);
    secure_memzero_sloth(password, sizeof(password));
    if (rc != 0) return 1;

    printf("%s\n", hex);
    free(hex);
    return 0;
}

static int cmd_decrypt_text(int argc, char** argv) {
    cli_opts_t o = { 0 };
    const char* pos[1];
    int npos = 0;
    if (parse_cli_opts(argc, argv, 2, &o, pos, 1, &npos) != 0) return 2;
    if (o.help) { print_command_usage(&commands[1], stdout); return 0; }
    VERBOSE_SLOTH = o.verbose;

    int mode = parse_mode(o.mode != NULL ? o.mode : "cbc");
    if (mode < 0) {
        fprintf(stderr, "Error: --mode must be 'cbc' or 'gcm'\n");
        return 2;
    }

    char password[PWD_MAX_LENGTH_SLOTH];
    if (resolve_password(&o, password, sizeof(password)) != 0) return 1;

    char hex_buf[65536];
    const char* hex_in;
    if (npos > 0) {
        hex_in = pos[0];
    }
    else if (prompt_line("Hex: ", hex_buf, sizeof(hex_buf)) == 0 && hex_buf[0] != '\0') {
        hex_in = hex_buf;
    }
    else {
        fprintf(stderr, "Error: no hex input provided\n");
        secure_memzero_sloth(password, sizeof(password));
        return 1;
    }

    unsigned char* plain = NULL;
    size_t plain_len = 0;
    int rc = decrypt_text((crypt_mode_t)mode, password, hex_in, &plain, &plain_len);
    secure_memzero_sloth(password, sizeof(password));
    if (rc != 0) return 1;

    if (plain_len > 0) {
        fwrite(plain, 1, plain_len, stdout);
    }
    secure_memzero_sloth(plain, plain_len);
    free(plain);
    return 0;
}

/* ============================================================
 * 文件加解密
 * ============================================================ */

static int cmd_encrypt_file(int argc, char** argv) {
    cli_opts_t o = { 0 };
    const char* pos[2];
    int npos = 0;
    if (parse_cli_opts(argc, argv, 2, &o, pos, 2, &npos) != 0) return 2;
    if (o.help) { print_command_usage(&commands[2], stdout); return 0; }
    VERBOSE_SLOTH = o.verbose;

    if (o.input == NULL || o.output == NULL) {
        fprintf(stderr, "Error: -i INPUT and -o OUTPUT are required\n");
        return 2;
    }

    int mode = parse_mode(o.mode != NULL ? o.mode : "cbc");
    if (mode < 0) {
        fprintf(stderr, "Error: --mode must be 'cbc' or 'gcm'\n");
        return 2;
    }

    char password[PWD_MAX_LENGTH_SLOTH];
    if (resolve_password(&o, password, sizeof(password)) != 0) return 1;

    int rc = encrypt_file((crypt_mode_t)mode, password, o.input, o.output);
    secure_memzero_sloth(password, sizeof(password));
    if (rc != 0) return 1;
    printf("Encrypted '%s' -> '%s'\n", o.input, o.output);
    return 0;
}

static int cmd_decrypt_file(int argc, char** argv) {
    cli_opts_t o = { 0 };
    const char* pos[2];
    int npos = 0;
    if (parse_cli_opts(argc, argv, 2, &o, pos, 2, &npos) != 0) return 2;
    if (o.help) { print_command_usage(&commands[3], stdout); return 0; }
    VERBOSE_SLOTH = o.verbose;

    if (o.input == NULL || o.output == NULL) {
        fprintf(stderr, "Error: -i INPUT and -o OUTPUT are required\n");
        return 2;
    }

    int mode = parse_mode(o.mode != NULL ? o.mode : "cbc");
    if (mode < 0) {
        fprintf(stderr, "Error: --mode must be 'cbc' or 'gcm'\n");
        return 2;
    }

    char password[PWD_MAX_LENGTH_SLOTH];
    if (resolve_password(&o, password, sizeof(password)) != 0) return 1;

    int rc = decrypt_file((crypt_mode_t)mode, password, o.input, o.output);
    secure_memzero_sloth(password, sizeof(password));
    if (rc != 0) return 1;
    printf("Decrypted '%s' -> '%s'\n", o.input, o.output);
    return 0;
}

/* ============================================================
 * 哈希
 * ============================================================ */

static int cmd_hash_text(int argc, char** argv) {
    cli_opts_t o = { 0 };
    const char* pos[1];
    int npos = 0;
    if (parse_cli_opts(argc, argv, 2, &o, pos, 1, &npos) != 0) return 2;
    if (o.help) { print_command_usage(&commands[4], stdout); return 0; }

    char text_buf[TEXT_PROMPT_BUF];
    const char* text;
    if (npos > 0) {
        text = pos[0];
    }
    else if (prompt_line("Text: ", text_buf, sizeof(text_buf)) == 0 && text_buf[0] != '\0') {
        text = text_buf;
    }
    else {
        fprintf(stderr, "Error: no text provided\n");
        return 1;
    }

    uint8_t digest[OUTPUT_SIZE_SLOTH];
    if (hash_text(text, digest) != 0) return 1;

    char* hex = uint8_to_hex_string_sloth(digest, sizeof(digest));
    if (hex == NULL) {
        fprintf(stderr, "Error: out of memory\n");
        return 1;
    }
    printf("%s\n", hex);
    free(hex);
    return 0;
}

static int cmd_hash_file(int argc, char** argv) {
    cli_opts_t o = { 0 };
    const char* pos[1];
    int npos = 0;
    if (parse_cli_opts(argc, argv, 2, &o, pos, 1, &npos) != 0) return 2;
    if (o.help) { print_command_usage(&commands[5], stdout); return 0; }

    const char* path = o.input;
    if (path == NULL && npos > 0) {
        path = pos[0];
    }
    if (path == NULL) {
        fprintf(stderr, "Error: -i FILE is required\n");
        return 2;
    }

    uint8_t digest[OUTPUT_SIZE_SLOTH];
    if (hash_file(path, digest) != 0) return 1;

    char* hex = uint8_to_hex_string_sloth(digest, sizeof(digest));
    if (hex == NULL) {
        fprintf(stderr, "Error: out of memory\n");
        return 1;
    }
    printf("%s\n", hex);
    free(hex);
    return 0;
}

/* ============================================================
 * 卷
 * ============================================================ */

static int cmd_create_volume(int argc, char** argv) {
    cli_opts_t o = { 0 };
    const char* pos[2];
    int npos = 0;
    if (parse_cli_opts(argc, argv, 2, &o, pos, 2, &npos) != 0) return 2;
    if (o.help) { print_command_usage(&commands[6], stdout); return 0; }
    VERBOSE_SLOTH = o.verbose;

    if (npos < 2) {
        fprintf(stderr, "Error: PATH and SIZE_MB are required\n");
        return 2;
    }

    uint64_t size_mb = 0;
    if (parse_u64(pos[1], &size_mb) != 0 || size_mb < 1) {
        fprintf(stderr, "Error: invalid size '%s' (must be a positive integer of MiB)\n", pos[1]);
        return 2;
    }

    uint32_t cluster_size = 0;
    if (o.cluster_kb != NULL) {
        uint64_t kb = 0;
        if (parse_u64(o.cluster_kb, &kb) != 0 || kb < 1 || kb > 64 || (kb & (kb - 1)) != 0) {
            fprintf(stderr, "Error: --cluster-size must be a power of two between 1 and 64 (KiB)\n");
            return 2;
        }
        cluster_size = (uint32_t)(kb * 1024);
    }

    char password[PWD_MAX_LENGTH_SLOTH];
    if (resolve_password(&o, password, sizeof(password)) != 0) return 1;

    int rc = create_volume(pos[0], size_mb, password, cluster_size, !o.no_format);
    secure_memzero_sloth(password, sizeof(password));
    return rc != 0;
}

#if !defined(_WIN32) && !defined(ENC_ONLY_MODE)

static int cmd_mount(int argc, char** argv) {
    cli_opts_t o = { 0 };
    const char* pos[1];
    int npos = 0;
    if (parse_cli_opts(argc, argv, 2, &o, pos, 1, &npos) != 0) return 2;
    if (o.help) { print_command_usage(&commands[7], stdout); return 0; }
    VERBOSE_SLOTH = o.verbose;

    if (npos < 1) {
        fprintf(stderr, "Error: container PATH is required\n");
        return 2;
    }

    char password[PWD_MAX_LENGTH_SLOTH];
    if (resolve_password(&o, password, sizeof(password)) != 0) return 1;

    int rc = mount_volume(pos[0], password);
    secure_memzero_sloth(password, sizeof(password));
    return rc != 0;
}

static int cmd_unmount(int argc, char** argv) {
    cli_opts_t o = { 0 };
    const char* pos[1];
    int npos = 0;
    if (parse_cli_opts(argc, argv, 2, &o, pos, 1, &npos) != 0) return 2;
    if (o.help) { print_command_usage(&commands[8], stdout); return 0; }

    const char* loopdev = o.loopdev;
    if (loopdev == NULL && npos > 0) {
        loopdev = pos[0];
    }
    return unmount_volume(NULL, loopdev) != 0;
}

static int cmd_mount_fuse(int argc, char** argv) {
    cli_opts_t o = { 0 };
    const char* pos[1];
    int npos = 0;
    if (parse_cli_opts(argc, argv, 2, &o, pos, 1, &npos) != 0) return 2;
    if (o.help) { print_command_usage(&commands[9], stdout); return 0; }

    if (npos < 1) {
        fprintf(stderr, "Error: container PATH is required\n");
        return 2;
    }

    char password[PWD_MAX_LENGTH_SLOTH];
    if (resolve_password(&o, password, sizeof(password)) != 0) return 1;

    int rc = vcfuse_main(pos[0], password);
    secure_memzero_sloth(password, sizeof(password));
    return rc != 0;
}

static int cmd_unmount_fuse(int argc, char** argv) {
    cli_opts_t o = { 0 };
    const char* pos[1];
    int npos = 0;
    if (parse_cli_opts(argc, argv, 2, &o, pos, 1, &npos) != 0) return 2;
    if (o.help) { print_command_usage(&commands[10], stdout); return 0; }

    const char* loopdev = o.loopdev;
    if (loopdev == NULL && npos > 0) {
        loopdev = pos[0];
    }
    return unmount_vcfuse(loopdev) != 0;
}

static int cmd_fs_mount(int argc, char** argv) {
    cli_opts_t o = { 0 };
    const char* pos[2];
    int npos = 0;
    if (parse_cli_opts(argc, argv, 2, &o, pos, 2, &npos) != 0) return 2;
    if (o.help) { print_command_usage(&commands[11], stdout); return 0; }

    if (npos < 2) {
        fprintf(stderr, "Error: MOUNTPOINT and BACKEND_DIR are required\n");
        return 2;
    }

    char password[PWD_MAX_LENGTH_SLOTH];
    if (resolve_password(&o, password, sizeof(password)) != 0) return 1;

    int rc = fuse_encfs_main(pos[0], pos[1], password);
    secure_memzero_sloth(password, sizeof(password));
    return rc != 0;
}

#else /* Windows 或 ENC_ONLY_MODE 构建 */

static int linux_only_unavailable(const char* name, int argc, char** argv) {
    (void)name;
    (void)argc;
    (void)argv;
    fprintf(stderr, "Error: this command is only available in Linux builds with FUSE support\n");
    return 1;
}

#define LINUX_ONLY_STUB(fn) \
    static int fn(int argc, char** argv) { return linux_only_unavailable(#fn, argc, argv); }

LINUX_ONLY_STUB(cmd_mount)
LINUX_ONLY_STUB(cmd_unmount)
LINUX_ONLY_STUB(cmd_mount_fuse)
LINUX_ONLY_STUB(cmd_unmount_fuse)
LINUX_ONLY_STUB(cmd_fs_mount)

#endif

/* ============================================================
 * 工具命令
 * ============================================================ */

static int cmd_selftest(int argc, char** argv) {
    cli_opts_t o = { 0 };
    const char* pos[1];
    int npos = 0;
    if (parse_cli_opts(argc, argv, 2, &o, pos, 1, &npos) != 0) return 2;
    if (o.help) { print_command_usage(&commands[12], stdout); return 0; }
    return selftest_run() != 0;
}

static int cmd_benchmark(int argc, char** argv) {
    cli_opts_t o = { 0 };
    const char* pos[1];
    int npos = 0;
    if (parse_cli_opts(argc, argv, 2, &o, pos, 1, &npos) != 0) return 2;
    if (o.help) { print_command_usage(&commands[13], stdout); return 0; }
    VERBOSE_SLOTH = o.verbose;

    bench_pbkdf2_sloth();
    return benchmark_serpent_sloth() != 0;
}

static int cmd_version(int argc, char** argv) {
    (void)argc;
    (void)argv;
#ifndef SUPERSERPENT_VERSION
#define SUPERSERPENT_VERSION "unknown"
#endif
    printf("SuperSerpent %s\n", SUPERSERPENT_VERSION);
    return 0;
}

static int cmd_help(int argc, char** argv) {
    if (argc > 2) {
        const command_t* cmd = find_command(argv[2]);
        if (cmd != NULL) {
            print_command_usage(cmd, stdout);
            return 0;
        }
        fprintf(stderr, "Error: unknown command '%s'\n", argv[2]);
        return 1;
    }
    print_usage(stdout);
    return 0;
}

/* ============================================================
 * 入口
 * ============================================================ */

int main(int argc, char** argv) {
    if (argc < 2) {
        print_usage(stderr);
        return 1;
    }

    const command_t* cmd = find_command(argv[1]);
    if (cmd == NULL) {
        fprintf(stderr, "Error: unknown command '%s'\n\n", argv[1]);
        print_usage(stderr);
        return 1;
    }

    return cmd->run(argc, argv);
}
