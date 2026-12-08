#ifndef LIMITLESS_ELF_LOOKUP_H
#define LIMITLESS_ELF_LOOKUP_H

struct dl_phdr_info;

/*
 * 在当前进程已加载的所有动态库内存映像中查找导出符号（解析 PT_DYNAMIC + GNU/SysV 哈希表）。
 * 可穿透 Android Linker Namespace 限制（无需文件读权限，也兼容直接从 APK mmap 的库）。
 */
void *elf_find_loaded_symbol(const char *symbol, const char **object);

/* 仅在指定的单个已加载对象中查找符号（不获取全局 loader 锁，可安全在 dl_init 回调内使用）。 */
void *elf_object_symbol(const struct dl_phdr_info *info, const char *symbol);

/* 检查是否存在文件名（路径末段）满足回调条件的已加载库。 */
int elf_loaded_object_matching(int (*match)(const char *file_name));

#endif
