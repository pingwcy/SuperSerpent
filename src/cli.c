#include "cli.h"
#include "params.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

#ifdef _WIN32
#include <conio.h>
#else
#include <termios.h>
#include <unistd.h>
#endif

/* ============================================================
 * 密码输入（隐藏回显）
 * ============================================================ */

int prompt_password(const char* prompt, char* buf, size_t bufsize) {
    if (buf == NULL || bufsize == 0) return -1;
    if (prompt != NULL) {
        printf("%s", prompt);
        fflush(stdout);
    }

#ifdef _WIN32
    size_t i = 0;
    int ch;
    while (i + 1 < bufsize) {
        ch = _getch();
        if (ch == '\r' || ch == '\n') break;
        if (ch == 3) {  /* Ctrl+C */
            printf("\n");
            return -1;
        }
        if (ch == '\b' || ch == 8) {  /* Backspace */
            if (i > 0) {
                i--;
                printf("\b \b");
            }
            continue;
        }
        buf[i++] = (char)ch;
        printf("*");
    }
    buf[i] = '\0';
    printf("\n");
#else
    struct termios oldt, newt;
    if (tcgetattr(STDIN_FILENO, &oldt) != 0) {
        /* 非终端环境（如管道），退化为普通读取 */
        return prompt_line(NULL, buf, bufsize);
    }
    newt = oldt;
    newt.c_lflag &= ~(ECHO);
    if (tcsetattr(STDIN_FILENO, TCSANOW, &newt) != 0) {
        return -1;
    }
    int ok = prompt_line(NULL, buf, bufsize);
    tcsetattr(STDIN_FILENO, TCSANOW, &oldt);
    if (ok != 0) return -1;
    printf("\n");
#endif
    return 0;
}

int prompt_line(const char* prompt, char* buf, size_t bufsize) {
    if (buf == NULL || bufsize == 0) return -1;
    if (prompt != NULL) {
        printf("%s", prompt);
        fflush(stdout);
    }
    if (fgets(buf, (int)bufsize, stdin) == NULL) {
        buf[0] = '\0';
        return -1;
    }
    buf[strcspn(buf, "\r\n")] = '\0';
    return 0;
}

/* ============================================================
 * 选项解析
 * ============================================================ */

static const struct {
    const char* long_name;
    char short_name;
    int takes_value;
} OPTION_TABLE[] = {
    { "password",        'p', 1 },
    { "password-stdin",   0,  0 },
    { "verbose",         'v', 0 },
    { "help",            'h', 0 },
    { "input",           'i', 1 },
    { "output",          'o', 1 },
    { "mode",             0,  1 },
    { "size",             0,  1 },
    { "cluster-size",     0,  1 },
    { "no-format",        0,  0 },
    { "mapper",           0,  1 },
    { "loop",             0,  1 },
    { "mountpoint",       0,  1 },
    { "backend",          0,  1 },
};

static int set_option(cli_opts_t* o, const char* long_name, const char* value) {
    if (strcmp(long_name, "password") == 0)        o->password = value;
    else if (strcmp(long_name, "password-stdin") == 0) o->password_stdin = 1;
    else if (strcmp(long_name, "verbose") == 0)    o->verbose = 1;
    else if (strcmp(long_name, "help") == 0)       o->help = 1;
    else if (strcmp(long_name, "input") == 0)      o->input = value;
    else if (strcmp(long_name, "output") == 0)     o->output = value;
    else if (strcmp(long_name, "mode") == 0)       o->mode = value;
    else if (strcmp(long_name, "size") == 0)       o->size_mb = value;
    else if (strcmp(long_name, "cluster-size") == 0) o->cluster_kb = value;
    else if (strcmp(long_name, "no-format") == 0)  o->no_format = 1;
    else if (strcmp(long_name, "mapper") == 0)     o->mapper = value;
    else if (strcmp(long_name, "loop") == 0)       o->loopdev = value;
    else if (strcmp(long_name, "mountpoint") == 0) o->mountpoint = value;
    else if (strcmp(long_name, "backend") == 0)    o->backend = value;
    else return -1;
    return 0;
}

/* 在选项表中查找；返回下标，-1 未找到。 */
static int find_option(const char* long_name) {
    for (size_t i = 0; i < sizeof(OPTION_TABLE) / sizeof(OPTION_TABLE[0]); i++) {
        if (strcmp(OPTION_TABLE[i].long_name, long_name) == 0) {
            return (int)i;
        }
    }
    return -1;
}

int parse_cli_opts(int argc, char** argv, int first, cli_opts_t* o,
                   const char** positional, int max_positional, int* n_positional) {
    const char* arg = NULL;
    *n_positional = 0;

    for (int i = first; i < argc; i++) {
        arg = argv[i];

        /* "--" 之后全部视为位置参数 */
        if (strcmp(arg, "--") == 0) {
            for (i++; i < argc; i++) {
                if (*n_positional >= max_positional) {
                    fprintf(stderr, "Error: too many arguments ('%s')\n", argv[i]);
                    return -1;
                }
                positional[(*n_positional)++] = argv[i];
            }
            return 0;
        }

        if (arg[0] == '-' && arg[1] == '-' && arg[2] != '\0') {
            /* 长选项 --name 或 --name=value */
            const char* name = arg + 2;
            const char* value = NULL;
            const char* eq = strchr(name, '=');
            char name_buf[64];
            if (eq != NULL) {
                size_t len = (size_t)(eq - name);
                if (len >= sizeof(name_buf)) goto unknown;
                memcpy(name_buf, name, len);
                name_buf[len] = '\0';
                name = name_buf;
                value = eq + 1;
            }

            int idx = find_option(name);
            if (idx < 0) goto unknown;
            if (OPTION_TABLE[idx].takes_value) {
                if (value == NULL) {
                    if (i + 1 >= argc) {
                        fprintf(stderr, "Error: --%s requires a value\n", name);
                        return -1;
                    }
                    value = argv[++i];
                }
            }
            else if (value != NULL) {
                fprintf(stderr, "Error: --%s does not take a value\n", name);
                return -1;
            }
            if (set_option(o, OPTION_TABLE[idx].long_name, value) != 0) goto unknown;
            continue;
        }

        if (arg[0] == '-' && arg[1] != '\0' && arg[1] != '-') {
            /* 短选项 -x 或 -xVALUE；多个短选项不支持捆绑 */
            char short_name = arg[1];
            if (short_name == 'v' || short_name == 'h') {
                /* 无值短选项 */
                for (const char* p = arg + 1; *p; p++) {
                    int idx = -1;
                    for (size_t k = 0; k < sizeof(OPTION_TABLE) / sizeof(OPTION_TABLE[0]); k++) {
                        if (OPTION_TABLE[k].short_name == *p && !OPTION_TABLE[k].takes_value) {
                            idx = (int)k;
                            break;
                        }
                    }
                    if (idx < 0) goto unknown;
                    if (set_option(o, OPTION_TABLE[idx].long_name, NULL) != 0) goto unknown;
                }
                continue;
            }

            int idx = -1;
            for (size_t k = 0; k < sizeof(OPTION_TABLE) / sizeof(OPTION_TABLE[0]); k++) {
                if (OPTION_TABLE[k].short_name == short_name && OPTION_TABLE[k].takes_value) {
                    idx = (int)k;
                    break;
                }
            }
            if (idx < 0) goto unknown;

            const char* value;
            if (arg[2] != '\0') {
                value = arg + 2;              /* -pVALUE */
            }
            else {
                if (i + 1 >= argc) {
                    fprintf(stderr, "Error: -%c requires a value\n", short_name);
                    return -1;
                }
                value = argv[++i];            /* -p VALUE */
            }
            if (set_option(o, OPTION_TABLE[idx].long_name, value) != 0) goto unknown;
            continue;
        }

        /* 位置参数 */
        if (*n_positional >= max_positional) {
            fprintf(stderr, "Error: too many arguments ('%s')\n", arg);
            return -1;
        }
        positional[(*n_positional)++] = arg;
    }
    return 0;

unknown:
    fprintf(stderr, "Error: unknown option '%s'\n", arg);
    return -1;
}

int resolve_password(cli_opts_t* o, char* buf, size_t bufsize) {
    if (o == NULL || buf == NULL || bufsize == 0) return -1;

    if (o->password != NULL) {
        if (strlen(o->password) + 1 > bufsize) {
            fprintf(stderr, "Error: password too long (max %zu)\n", bufsize - 1);
            return -1;
        }
        strcpy(buf, o->password);
        return 0;
    }

    if (o->password_stdin) {
        if (prompt_line(NULL, buf, bufsize) != 0) {
            fprintf(stderr, "Error: failed to read password from stdin\n");
            return -1;
        }
    }
    else if (prompt_password("Password: ", buf, bufsize) != 0) {
        fprintf(stderr, "Error: failed to read password\n");
        return -1;
    }

    if (buf[0] == '\0') {
        fprintf(stderr, "Error: empty password\n");
        return -1;
    }
    return 0;
}

int parse_mode(const char* s) {
    if (s == NULL) return 0;
    if (strcmp(s, "cbc") == 0) return 0;
    if (strcmp(s, "gcm") == 0) return 1;
    return -1;
}

int parse_u64(const char* s, uint64_t* out) {
    if (s == NULL || out == NULL || s[0] == '\0' || s[0] == '-') return -1;
    char* end = NULL;
    unsigned long long v = strtoull(s, &end, 10);
    if (end == s || *end != '\0') return -1;
    *out = (uint64_t)v;
    return 0;
}

/* ============================================================
 * 帮助文本
 * ============================================================ */

static void print_common_options(FILE* f) {
    fprintf(f,
        "Common options:\n"
        "  -p, --password PASSWORD   Use PASSWORD instead of prompting (prompt hides echo)\n"
        "      --password-stdin      Read the password from stdin\n"
        "  -v, --verbose             Print salts/keys/IVs for debugging\n"
        "  -h, --help                Show help\n");
}

void print_usage(FILE* f) {
    fprintf(f,
        "SuperSerpent - cross-platform encryption tool (Serpent-256 + PBKDF2-HMAC-Whirlpool)\n"
        "\n"
        "Usage: superserpent <command> [options] [arguments]\n"
        "\n"
        "Encryption commands:\n"
        "  encrypt-text   Encrypt a text string, print result as hex\n"
        "  decrypt-text   Decrypt hex produced by encrypt-text\n"
        "  encrypt-file   Encrypt a file\n"
        "  decrypt-file   Decrypt a file\n"
        "\n"
        "Hash commands:\n"
        "  hash-text      Whirlpool hash of a text string\n"
        "  hash-file      Whirlpool hash of a file\n"
        "\n"
        "Volume commands:\n"
        "  create-volume  Create a VeraCrypt-compatible encrypted container\n"
        "  mount          Mount a container via dm-crypt          (Linux, root)\n"
        "  unmount        Remove the dm-crypt mapper / loop device (Linux, root)\n"
        "  mount-fuse     Mount a container via FUSE              (Linux, experimental)\n"
        "  unmount-fuse   Unmount the FUSE container mount        (Linux, experimental)\n"
        "  fs-mount       Mount an encrypted FUSE filesystem      (Linux)\n"
        "\n"
        "Utility commands:\n"
        "  selftest       Run built-in cryptographic self-tests\n"
        "  benchmark      Run PBKDF2 and Serpent benchmarks\n"
        "  version        Print version\n"
        "  help           Show this help\n"
        "\n");
    print_common_options(f);
    fprintf(f, "\nRun 'superserpent <command> --help' for command-specific help.\n");
}

void print_command_usage(const command_t* cmd, FILE* f) {
    fprintf(f, "%s - %s\n\nUsage: superserpent %s %s\n\n",
            cmd->name, cmd->summary, cmd->name, cmd->usage);
    print_common_options(f);
}
