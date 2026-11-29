#ifndef SUPERSERPENT_FUSE_ENCFS_H
#define SUPERSERPENT_FUSE_ENCFS_H

#ifdef __cplusplus
extern "C" {
#endif

/*
 * 以 FUSE 方式挂载透明加密文件系统（Linux）。
 * mountpoint：虚拟挂载点；backend_dir：密文后端目录；password：密码。
 * 该函数阻塞直到文件系统被卸载。
 */
int fuse_encfs_main(const char* mountpoint, const char* backend_dir, const char* password);

#ifdef __cplusplus
}
#endif

#endif /* SUPERSERPENT_FUSE_ENCFS_H */
