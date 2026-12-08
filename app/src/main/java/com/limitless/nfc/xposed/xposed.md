# xposed 模块与跨进程钩子管理

## 目录职责
运行于 LSPosed 宿主（`com.android.nfc`）与应用进程两侧，负责接管系统 NFC 校验、发现路由与注入 Native C `liblimitless_nci.so`。

## 文件清单
- `LimitlessNfcModule.kt`: `libxposed` API 102 入口，Hook `NfcFCardEmulation.isValidSystemCode` / `isValidNfcid2`、`DexKit` 动态查找 + 主动反射 `NfcService.applyRouting`、`syncConfigAndPushBroadcast` 自动补挂广播接收器、独立线程池触发热重载并同步 Native 4KB 日志与 Xposed 跟踪日志。
- ~~`XposedState.kt`: 持有框架确认标志、5 项 Native Hook 状态与实时诊断快照的 `StateFlow`。~~
- `XposedState.kt`: 持有框架确认标志、4 项 Native Hook 状态、实时诊断快照、Native 日志与 Xposed 跟踪的 `StateFlow`（NONCE 验签通过后即在重启后恢复 ACTIVE 状态）。
- `NfcHookReceiver.kt`: 接收 `com.android.nfc` 发来的状态/快照/日志广播，结合 `NONCE` 校验防伪造。
- `NfcHookProber.kt`: 通过非标准 System Code (`FFFF`) 探测 `isValidSystemCode` 钩子是否已在 `com.android.nfc` 生效，并自动恢复原有注册。
