# xposed 模块与跨进程钩子管理

## 目录职责
运行于 LSPosed 宿主（`com.android.nfc`）与应用进程两侧，负责接管系统 NFC 校验、发现路由与注入 Native C `liblimitless_nci.so`。

## 文件清单
- `LimitlessNfcModule.kt`: `libxposed` API 102 入口，Hook `NfcFCardEmulation.isValidSystemCode` / `isValidNfcid2`、`DexKit` 动态查找 `isInForeground` / `NfcService.applyRouting` / `Application.onCreate`，加载 `liblimitless_nci.so` 并响应免重启热刷新广播。
- `XposedState.kt`: 持有框架确认标志、5 项 Native Hook 状态与实时诊断快照的 `StateFlow`。
- `NfcHookReceiver.kt`: 接收 `com.android.nfc` 发来的状态/快照广播，结合 `XposedServiceHelper` 授权与 `NONCE` 校验防伪造。
- `NfcHookProber.kt`: 通过非标准 System Code (`FFFF`) 探测 `isValidSystemCode` 钩子是否已在 `com.android.nfc` 生效，并自动恢复原有注册。
