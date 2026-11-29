#ifndef SUPERSERPENT_FUSE_VCVOL_H
#define SUPERSERPENT_FUSE_VCVOL_H

#ifdef __cplusplus
extern "C" {
#endif

/*
 * 实验性：通过 FUSE 把 VeraCrypt 兼容卷暴露为块设备文件，
 * 再用 loop 设备挂载（Linux）。
 * volume_path：卷文件路径；password：密码。
 */
int vcfuse_main(const char* volume_path, const char* password);

/* 卸载：拆除 loop 设备并 umount FUSE 挂载点。 */
int unmount_vcfuse(const char* loopdev);

#ifdef __cplusplus
}
#endif

#endif /* SUPERSERPENT_FUSE_VCVOL_H */
