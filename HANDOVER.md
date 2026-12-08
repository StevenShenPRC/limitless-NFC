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
   - ~~`bridge.c`：ShadowHook 2.0.1 同时挂载 `nfa_dm_check_set_config`、`NFC_SetConfig`、`nci_snd_core_set_config`、`nci_snd_discover_cmd`、`nci_snd_set_routing_cmd` 5 个 NCI 符号，支持 `dl_init` 延迟链接回调、重入保护与实时诊断快照导出。~~
   - `bridge.c`：ShadowHook 2.0.1 挂载 4 个稳定 NCI 符号（移除存在厂商 ABI 差异的 `nci_snd_core_set_config`），配置改为堆分配 + `pthread_rwlock_t` 保护避免 `NFC_TASK` 栈溢出崩溃；新增 `nativeSetFeatureFlags`、4KB 循环日志缓存及 `nativeGetNativeLogs()`。
   - 配套主机 C 单元测试 `app/src/test/native/tlv_engine_test.c`、`elf_lookup_test.c`。

3. **Xposed + Android 服务 + Material 3 简体中文 UI (`app/src/main/`)**
   - `LimitlessNfcModule.kt` (`libxposed` API 102 + `DexKit`)：解除 `isValidSystemCode` / `isValidNfcid2` 校验、UID 前台放行、通过 DexKit + 主动反射捕获 `NfcService.applyRouting` 实现独立线程池热重载、确保未命中 `onCreate` 时仍能注册跨进程广播接收器、拦截 OEM 刷卡弹窗。
   - `LimitlessConfigProvider.kt`、`AndroidManifest.xml`（补充 `<queries>` 解决包可见性导致的 `callerIsNfcOrSelf()` 拒访并显式放行 `NFC_UID=1027`）、`NfcRestart.kt`（精准 `killall`/`pkill -x`）、`LimitlessApduService.kt`、`LimitlessNfcFService.kt`、`UniversalTagReader.kt`（支持 MIFARE Classic 密钥字典/自定义 Key A/B 与忽略加密扇区、Ultralight/NTAG 页、FeliCa SPAD/系统块、ISO 15693 块与 NDEF 全量读取）、`NfcControllerManager.kt`。
   - `util/LimitlessLog.kt` + `util/DebugLogExporter.kt`：仅在 `BuildConfig.DEBUG` 构建下提供一键导出完整 ZIP 诊断包（环境、LNFC Hex、应用/Native/Xposed 环形日志、App/Root Logcat 含 crash、Root `dumpsys nfc` 与 `/proc/<pid>/maps`）。
   - Compose UI：`CardsScreen`、`CardEditorScreen`、`PhysicalCardReadDialog`、`DiagnosticsScreen`、`ToolsScreen`。
   - CI 配置：`.github/workflows/build-and-test.yml`。

## 2. 本次已通过的验证与 GitHub Actions CI 状态
- **GitHub 远程仓库**：`https://github.com/StevenShenPRC/limitless-NFC`（分支 `main`）
- **历史基线构建（Run #5，全部绿灯 `success`）**：`48078202532`（`limitless-nfc-debug-apk`，大小 `20,482,014` 字节）。
- **最新迭代（待最新 CI 完成确认）**：
  - 修复热重载（`<queries>` 包可见性 + `NFC_UID=1027` 放行、`syncConfigAndPushBroadcast` 自动补挂 Receiver、主动反射 `NfcService`、`XposedState.updateFromNfcPing` 基于 NONCE 恢复状态）及 Root 重启 NFC 后崩溃问题（移除堆外 19KB GKI 栈帧与可变参 `nci_snd_core_set_config` 钩子）。
  - 新增 `CardMemoryDump`、`MifareKeyParser`、`PhysicalCardReadDialog` 与全协议卡读取升级，支持忽略加密扇区与自定义密钥读取已有卡片。
  - 新增 `BuildConfig.DEBUG` 全量诊断日志 ZIP 导出（SAF 保存 + UI 直视 Native/Xposed 实时日志）。

## 3. 架构约定提醒
- 任何对 `NciTlvCompiler.compileBinaryConfig()` 的二进制字段修改，**必须同步修改** `app/src/main/jni/tlv_engine.c` 的 `lnfc_config_parse()` 与 `tlv_engine_test.c`；对 `LimitlessNfcModule.kt` JNI 方法签名的任何修改，**必须同步修改** `bridge.c` 中的 `g_native_methods[]` 表。
- 所有目录结构文档与注释约定保持简体中文，修改已有目录架构时请按规则采用删除线/注释标记历史内容。
