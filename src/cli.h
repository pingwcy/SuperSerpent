#ifndef SUPERSERPENT_CLI_H
#define SUPERSERPENT_CLI_H

#include <stdio.h>
#include <stddef.h>
#include <stdint.h>

/* 一个子命令的描述 */
typedef struct command_t {
    const char* name;              /* 子命令名 */
    const char* summary;           /* 一行说明，用于总帮助 */
    const char* usage;             /* 本命令的用法行（多行可用 \n） */
    int (*run)(int argc, char** argv);
} command_t;

/* 解析出的选项集合；所有字段默认 0/NULL。 */
typedef struct cli_opts_t {
    const char* password;      /* -p / --password */
    int password_stdin;        /* --password-stdin */
    int verbose;               /* -v / --verbose */
    int help;                  /* -h / --help */
    const char* input;         /* -i / --input */
    const char* output;        /* -o / --output */
    const char* mode;          /* --mode cbc|gcm */
    const char* size_mb;       /* --size */
    const char* cluster_kb;    /* --cluster-size */
    int no_format;             /* --no-format */
    const char* mapper;        /* --mapper */
    const char* loopdev;       /* --loop */
    const char* mountpoint;    /* --mountpoint */
    const char* backend;       /* --backend */
} cli_opts_t;

/*
 * 从 argv[first] 开始解析选项，位置参数按顺序存入 positional[]。
 * 返回 0 成功；未知选项返回 -1（并向 stderr 报错）。
 */
int parse_cli_opts(int argc, char** argv, int first, cli_opts_t* o,
                   const char** positional, int max_positional, int* n_positional);

/* 按优先级取密码：--password > --password-stdin > 交互提示（隐藏回显）。 */
int resolve_password(cli_opts_t* o, char* buf, size_t bufsize);

/* 隐藏回显的密码输入 */
int prompt_password(const char* prompt, char* buf, size_t bufsize);
/* 普通一行输入（非秘密，如要加密的文本） */
int prompt_line(const char* prompt, char* buf, size_t bufsize);

/* 解析 --mode 取值：0 = cbc+hmac, 1 = gcm，非法返回 -1 */
int parse_mode(const char* s);
/* 严格解析非负整数 */
int parse_u64(const char* s, uint64_t* out);

void print_usage(FILE* f);
void print_command_usage(const command_t* cmd, FILE* f);

/* 返回命令表（main 使用） */
const command_t* get_commands(void);
int get_command_count(void);

#endif /* SUPERSERPENT_CLI_H */
