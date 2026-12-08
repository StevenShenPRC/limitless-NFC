# Limitless NFC — 全协议 NFC 卡片参数自定义模拟模块

Limitless NFC 参考 [Ra1nify/KonamikU](https://github.com/Ra1nify/KonamikU) 的 **LSPosed (`libxposed` API 102) + `DexKit` + `ShadowHook` + 内存 ELF 符号查找** 架构，并结合全套 NFC 国际/行业规范（ISO/IEC 14443-3A/4A、ISO/IEC 14443-3B/4B、JIS X 6319-4 NFC-F/FeliCa、ISO/IEC 18092 NFC-DEP、ISO/IEC 15693 NFC-V、ISO/IEC 7816-6 IC 厂商码、NFC Forum NCI 1.0/2.0/2.2/2.3 与 AOSP `libnfc-nci`），实现**任意 NFC 卡片全射频层与全应用层参数自定义模拟与物理卡读取**。

---

## 核心能力对比（相较于 KonamikU 的全协议扩展）

| 能力维度 | KonamikU（专注 FeliCa） | Limitless NFC（全 NFC 规范） |
| --- | --- | --- |
| **Xposed 架构** | `libxposed` API 102 + `DexKit` + `ShadowHook` | 同构升级，同时挂钩 **5 个 NCI 底层符号** + `NfcService.applyRouting(true)` **免重启热生效** |
| **NFC-A (14443-3A)** | 不涉及（侧重 F） | 完整自定义 **UID (4/7/10 字节 `LA_NFCID1`)**、**ATQA (`0x30/0x31`)**、**SAK (`0x32`)**、**ISO/IEC 7816-6 厂商码**（NXP `04` / ST `02` / 复旦 `1D` / Sony `1A` 等 40+ 厂商）及级联 BCC 计算 |
| **ISO-DEP (14443-4A)** | 无 | 完整自定义 **ATS (`FSCI`, `TA1/LI_A_BIT_RATE`, `TB1/FWI/SFGI`, `TC1/CID/NAD`, `Historical Bytes 0x59`)** + HCE-A 规则化 APDU 应答引擎 |
| **NFC-B (14443-3B/4B)** | 无 | 完整自定义 **PUPI (`0x39`)**、**AppData (`0x3A`)**、**SENSB_INFO (`0x38`)**、**SFGI (`0x3B`)**、**FWI/ADC/FO (`0x3C`)**、**BitRate (`0x3E`)**、**ATTRIB H_INFO_RSP (`0x5A`)** |
| **NFC-F (FeliCa)** | 仅 `0x51` PMm 替换为 `00F1000000014300` | 支持 **1..16 个 T3T 槽位 (`0x40..0x4F`)**、任意 System Code / IDm、任意自定义 8B PMm（同时覆盖 **NCI 1.0 `0x51`** 与 **NCI 2.0 18 字节嵌入式 `0x40..0x4F`**）及 SPAD0/DFC/自定义块 |
| **NFC-DEP / NFC-V** | 无 | 支持 `LN_WT`/`ATR_RES`、ISO 15693 8B UID (`E0`+厂商码)+DSFID 读取与编辑 |
| **主动配置下发 & 路由劫持** | 仅被动改写系统发出的 PMm TLV | 在 `RF_DISCOVER` 触发前的 `RFST_IDLE` 态**自动分片 (`<=248B`) 主动调用 `NFC_SetConfig` / `nci_snd_core_set_config`** 下发全套参数；同时支持拦截 `nci_snd_set_routing_cmd` 绕过 eSE/SIM |
| **厂商原始 TLV** | 无 | 支持任意 1B 标准 Tag (`0x00..0x9F`) 与 **2B NXP 扩展 Tag (`0xA0 xx`)** |

---

## 工程模块结构

- [nfc-protocol](file:///d:/Develop/limitless-NFC/nfc-protocol/nfc-protocol.md): 纯 Kotlin/JVM NFC 规范协议内核（编解码、校验、CRC_A/CRC_B/BCC、厂商码表、`"LNFC"` v1 二进制配置编译器与 JUnit 测试）。
- [app](file:///d:/Develop/limitless-NFC/app/app.md): Android + LSPosed (`libxposed` API 102) + Material 3 简体中文应用。
- [app/src/main/jni](file:///d:/Develop/limitless-NFC/app/src/main/jni/jni.md): Native C11 `liblimitless_nci.so`（ShadowHook 5 路 NCI 拦截与主动注入引擎 + ELF 内存符号查找器 + C 主机测试）。
- [app/src/main/java/com/limitless/nfc/xposed](file:///d:/Develop/limitless-NFC/app/src/main/java/com/limitless/nfc/xposed/xposed.md): Xposed 钩子与状态管理。

---

## 构建与测试

1. **纯 JVM 运行全套 NFC 协议单元测试（无需 Android SDK）**：
   ```bash
   ./gradlew :nfc-protocol:test -Plimitless.jvmOnly=true
   ```
2. **Native C 协议与 ELF 查找主机单元测试（Linux/macOS）**：
   ```bash
   cc -std=c11 -Wall -Wextra -Werror -I app/src/main/jni app/src/test/native/tlv_engine_test.c app/src/main/jni/tlv_engine.c -o /tmp/tlv_engine_test && /tmp/tlv_engine_test
   ```
3. **完整 Android APK + Native NDK 编译**（需本机配置 Android SDK 36 & NDK，详见 `local.properties.example`）：
   ```bash
   cp local.properties.example local.properties
   ./gradlew :app:assembleDebug
   ```

---

## 硬件与系统前提说明

1. 需要 **Android 12+ (`arm64-v8a`) + Root + LSPosed (libxposed API 102)** 并在 LSPosed 中勾选作用域 `com.android.nfc`。
2. MIFARE Classic 密钥校验与扇区 Crypto-1 加解密由芯片射频/安全固件控制，本模块可完整模拟其 **UID / 厂商码 / ATQA (`04 00` / `44 00`) / SAK (`08` / `18`)** 用于门禁卡号识别；如需完整扇区模拟需硬件控制器固件本身支持。
3. 本机驱动级被动 NFC-V (ISO 15693) 模拟取决于设备 NFCC 固件是否支持 `LISTEN_V (0x86)`。
