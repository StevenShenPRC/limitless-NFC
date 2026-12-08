# app Android 与 Xposed 模块

## 目录职责
本模块包含 Limitless NFC 的 Android 前端应用、LSPosed 模块入口、`DexKit` 动态符号解析、跨进程 `ContentProvider`、HCE-A (`HostApduService`) / HCE-F (`HostNfcFService`) 双栈应用层模拟服务、全协议物理卡读取器以及 Material 3 简体中文交互界面。

## 文件结构
- `build.gradle.kts` / `proguard-rules.pro` / `src/main/AndroidManifest.xml`
- `src/main/resources/META-INF/xposed/`: LSPosed `libxposed` API 102 模块元数据（`module.prop`、`java_init.list`、`scope.list`）
- `src/main/jni/`: Native C NCI 拦截与主动注入引擎（参见 `jni.md`）
- `src/main/java/com/limitless/nfc/xposed/`: Xposed 钩子与状态追踪（参见 `xposed.md`）
- `src/main/java/com/limitless/nfc/system/`: 跨进程安全配置同步 `LimitlessConfigProvider` 与 Root NFC 重启工具 `NfcRestart`
- `src/main/java/com/limitless/nfc/nfc/`: 双栈 HCE 服务（`LimitlessApduService`、`LimitlessNfcFService`）、全协议物理卡读取器 `UniversalTagReader`（含 MIFARE 密钥认证、Ultralight/NTAG、FeliCa SPAD/系统块、ISO 15693 及 NDEF）、控制器调度器 `NfcControllerManager` 与实时诊断存储 `NfcDiagStore`
- `src/main/java/com/limitless/nfc/util/`: 进程内 2000 条环形日志 `LimitlessLog` 与仅在 `BuildConfig.DEBUG` 构建下使用的全量诊断日志 ZIP 导出器 `DebugLogExporter`
- `src/main/java/com/limitless/nfc/data/`: 基于 DataStore + JSON 的卡片配置仓库 `ProfileRepository`
- `src/main/java/com/limitless/nfc/ui/`: Material 3 Compose 管理页面（卡片库、全参数编辑器、物理卡读取弹窗 `PhysicalCardReadDialog`、NCI 实时诊断、工具箱与厂商码速查）
