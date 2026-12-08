# jni Native C NCI 引擎

## 目录职责
运行于系统 `com.android.nfc` 进程内部的原生层挂钩与 NCI TLV 处理引擎（`liblimitless_nci.so`），负责通过内存 ELF 解析查找并挂钩 Vendor NCI 堆栈函数，完成以下核心能力：
1. 动态重写下发到 NFCC 的 `CORE_SET_CONFIG` TLV 参数（支持变长 UID、ATQA、SAK、ATS、NFC-B、NFC-F 1..16 槽位及 PMm、NFC-DEP 及任意 `0xA0 xx` 厂商 2B Tag）。
2. 在每次开启 RF Discovery (`nci_snd_discover_cmd`) 时主动下发全部自定义 TLV 分片（`<=248` 字节/包），突破系统层未主动发送某些参数（如自定义 ATQA/SAK/ATS/NFC-B）的限制，并应用 RF 发现技术过滤/精确替换策略。
3. 拦截 Listen Mode 路由 (`nci_snd_set_routing_cmd`)，按配置将 Tech A/B/F 与 ISO-DEP/MIFARE 强制路由至 `DH (0x00)`，绕过 eSE/SIM 安全芯片拦截。

## 文件清单
- `CMakeLists.txt`: 编译 `limitless_nci` 共享库（链接 `shadowhook::shadowhook` 与 `log`）。
- `elf_lookup.h` / `elf_lookup.c`: 跨 Linker Namespace 内存 ELF 符号查找器（解析 `PT_DYNAMIC` + GNU/SysV 哈希表，参考并改进自 KonamikU）。
- `tlv_engine.h` / `tlv_engine.c`: 纯 C11 无 Android 依赖的 `"LNFC"` v1 二进制配置解析、TLV 边界验证与变长重写（含 `0xA0 xx` 2B 扩展 Tag 消歧）、NCI 2.0 18B `0x40..0x4F` 内嵌 PMm 替换、分片主动配置包构建 (`lnfc_build_inject_chunks` / `lnfc_split_tlv_stream`)、Discovery 策略过滤与 Listen Mode 路由重写。
- ~~`bridge.c`: ShadowHook 安装管理、`dl_init` 延迟链接监控、5 个目标符号钩子代理与 JNI 显式注册接口。~~
- `bridge.c`: ShadowHook 安装管理、`dl_init` 延迟链接监控、4 个稳定目标符号钩子代理（移除存在厂商 ABI 差异的 `nci_snd_core_set_config`）、堆分配 + `pthread_rwlock_t` 保护避免 `NFC_TASK` 栈溢出、4KB 环形日志缓存及 `nativeSetFeatureFlags` / `nativeGetNativeLogs` JNI 注册接口。
