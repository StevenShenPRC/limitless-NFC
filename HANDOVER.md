# HANDOVER.md — 项目交接文档

## 1. 项目现状与已完成工作
已在 `d:\Develop\limitless-NFC` 从零构建了 **Limitless NFC** 全协议 NFC 卡片参数自定义模拟模块，参考 [Ra1nify/KonamikU](https://github.com/Ra1nify/KonamikU) 架构并覆盖全部主流 NFC 规范：

1. **`:nfc-protocol` 纯 Kotlin 协议内核模块**
   - 实现 `HexUtils`（BCC/CRC_A/CRC_B）、`ManufacturerRegistry`（40+ ISO/IEC 7816-6 IC 厂商码与 FeliCa 前缀/DFC）、`NciSpec`（NCI 1.0/2.0/2.2/2.3 全参数常量）。
   - 实现 `NfcATypeSpec`（4/7/10B UID、级联 BCC、ATQA 线序/反序与位域、SAK 位域解析、ATS 拆解/重构与 FWT/SFGT/FSC 计算）。
   - 实现 `NfcBTypeSpec`、`NfcFTypeSpec`（1..16 T3T 槽位、NCI 1.0 `0x51` 与 NCI 2.0 18B `0x40..0x4F` 双模式 PMm、FeliCa 块构造）、`NfcOtherSpecs`（NFC-DEP、ISO 15693 NFC-V、RF 发现过滤策略、Listen 路由表策略、1B/2B NXP `0xA0 xx` 原始 TLV）。
   - 实现 `NfcCardProfile`（含全参数冲突/合法性校验）、`CardPresets`（13 个规范预设）与 `NciTlvCompiler`（`"LNFC"` v1 紧凑二进制配置编译器、248 字节安全分片、精确边界 TLV 流重写器）。
   - 配套 4 个 JUnit 测试类（`NfcATypeSpecTest`、`NfcBFOtherSpecTest`、`NciTlvCompilerTest`、`CardPresetsAndSerializationTest`）。

2. **Native C11 NCI 引擎 (`app/src/main/jni/`)**
   - `elf_lookup.h` / `elf_lookup.c`：跨 Linker Namespace 内存 ELF 符号查找。
   - `tlv_engine.h` / `tlv_engine.c`：`"LNFC"` v1 解析、精确边界校验与变长 TLV 重写、NCI 2.0 18B 内嵌 PMm 补丁、`<=248B` 主动注入分片构建、RF 发现策略改写与 Listen 路由 `DH(0x00)` 强制重写。
   - `bridge.c`：ShadowHook 2.0.1 同时挂载 `nfa_dm_check_set_config`、`NFC_SetConfig`、`nci_snd_core_set_config`、`nci_snd_discover_cmd`、`nci_snd_set_routing_cmd` 5 个 NCI 符号，支持 `dl_init` 延迟链接回调、重入保护与实时诊断快照导出。
   - 配套主机 C 单元测试 `app/src/test/native/tlv_engine_test.c`、`elf_lookup_test.c`。

3. **Xposed + Android 服务 + Material 3 简体中文 UI (`app/src/main/`)**
   - `LimitlessNfcModule.kt` (`libxposed` API 102 + `DexKit`)：解除 `isValidSystemCode` / `isValidNfcid2` 校验、UID 前台放行、捕获 `NfcService.applyRouting(boolean)` 实现免重启热重载、拦截 OEM 刷卡弹窗。
   - `LimitlessConfigProvider.kt`、`NfcRestart.kt`、`LimitlessApduService.kt`、`LimitlessNfcFService.kt`、`UniversalTagReader.kt`、`NfcControllerManager.kt`。
   - Compose UI：`CardsScreen`、`CardEditorScreen`、`DiagnosticsScreen`、`ToolsScreen`。
   - CI 配置：`.github/workflows/build-and-test.yml`。

## 2. 本次已通过的验证与当前环境限制
- **已验证通过**：
  - 在本地 JDK 17 + Gradle 9.8.2 (`-Plimitless.jvmOnly=true --offline`) 下执行 `:nfc-protocol:test`，**4 个测试套件共 15 个单元测试全部 PASSED（0 跳过、0 失败）**，包括 `CardPresetsAndSerializationTest` (1)、`NciTlvCompilerTest` (6，含 248B 安全分片、变长重写、NCI 2.0 18B 嵌入式 PMm、`0xA002` 2B 扩展 Tag 消歧及畸形流安全透传)、`NfcATypeSpecTest` (5) 与 `NfcBFOtherSpecTest` (3)。
- **当前环境限制与待在有 SDK 设备上执行的步骤**：
  - 当前开发机没有配置本地 Android SDK 36 / Android NDK 及 GCC C11 编译器；因此：
    1. `:app:assembleDebug` 需要在已安装 Android SDK 36 + NDK 的开发机上配置 `local.properties`（或直接推送到 GitHub 触发 `.github/workflows/build-and-test.yml`）完成 APK 编译。
    2. Native C 测试套件 (`tlv_engine_test.c`、`elf_lookup_test.c`) 需在 Linux/macOS/Android NDK 环境下执行 `cc -std=c11 -Wall -Wextra -Werror` 验证。
    3. 实机验证需安装调试版 APK 至已启用 LSPosed 的手机，勾选作用域 `com.android.nfc` 后重启 NFC 服务并测试 NFC 读卡器识别与「NCI 诊断」页面快照输出。

## 3. 架构约定提醒
- 任何对 `NciTlvCompiler.compileBinaryConfig()` 的二进制字段修改，**必须同步修改** `app/src/main/jni/tlv_engine.c` 的 `lnfc_config_parse()` 与 `tlv_engine_test.c`；对 `LimitlessNfcModule.kt` JNI 方法签名的任何修改，**必须同步修改** `bridge.c` 中的 `g_native_methods[]` 表。
- 所有目录结构文档与注释约定保持简体中文，修改已有目录架构时请按规则采用删除线/注释标记历史内容。
