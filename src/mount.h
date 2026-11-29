#ifndef SUPERSERPENT_MOUNT_H
#define SUPERSERPENT_MOUNT_H

#ifdef __cplusplus
extern "C" {
#endif

/*
 * 通过 dm-crypt + loop 设备挂载 VeraCrypt 兼容卷（Linux，需 root）。
 * 挂载为 /dev/mapper/slothcrypt；成功后可用
 *   mount /dev/mapper/slothcrypt <挂载点>
 * 挂载文件系统。
 */
int mount_volume(const char* container_path, const char* password);

/* 拆除 mapper 与 loop 设备。loopdev 为 NULL 时跳过 loop 拆除。 */
int unmount_volume(const char* mapper_name, const char* loopdev);

/* 查找一个空闲 loop 设备路径（调用者不需要释放，静态缓冲）。 */
char* find_unused_loopdev(void);

/* 把镜像文件绑定到 loop 设备 */
int run_losetup(const char* loopdev, const char* imagefile);

/* 执行外部命令，返回其退出码（-1 = 无法启动）。 */
int run_cmd(const char* cmd, char* const argv[]);

#ifdef __cplusplus
}
#endif

#endif /* SUPERSERPENT_MOUNT_H */
