#ifndef SUPERSERPENT_SELFTEST_H
#define SUPERSERPENT_SELFTEST_H

#ifdef __cplusplus
extern "C" {
#endif

/* 运行全部内置自检；返回 0 表示通过。 */
int selftest_run(void);

#ifdef __cplusplus
}
#endif

#endif /* SUPERSERPENT_SELFTEST_H */
