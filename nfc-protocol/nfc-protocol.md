# nfc-protocol 协议内核模块

## 目录职责
纯 Kotlin/JVM 协议层（无 Android SDK 依赖），负责完整实现各类 NFC 射频/协议规范的数据模型、位域编解码、CRC/BCC 校验、ISO/IEC 7816-6 IC 厂商码注册表、NFC Forum NCI 1.0/2.0/2.2/2.3 TLV 编译器以及 `"LNFC"` v1 二进制配置包编码。

## 文件清单
- `HexUtils.kt`: 十六进制规范化解析、字节格式化、ISO 14443-3A BCC 异或、CRC_A / CRC_B 计算。
- `ManufacturerRegistry.kt`: ISO/IEC 7816-6 IC 厂商码完整映射表（含 NXP `04`、ST `02`、Infineon `05`、Sony `08`、Fudan `1D`、EM `16` 等 40+ 厂商）、FeliCa IDm 厂商前缀及 Issuer DFC 代码表。
- `NciSpec.kt`: NCI 1.0/2.0/2.2/2.3 全量参数 ID (`0x00`–`0x85`)、RF 发现模式常量、路由表类型及厂商扩展 TLV 元信息。
- `NfcATypeSpec.kt`: NFC-A (`ISO/IEC 14443-3A/4A`) `UidSpec`、`AtqaSpec`、`SakSpec`、`AtsSpec` 编解码与参数合法性检验。
- `NfcBTypeSpec.kt`: NFC-B (`ISO/IEC 14443-3B/4B`) `NfcBSpec`（PUPI/AppData/SENSB_INFO/SFGI/FWI_ADC_FO/BitRate/ATTRIB H_INFO_RSP 与 12B ATQB 预览）。
- `NfcFTypeSpec.kt`: NFC-F (`JIS X 6319-4 / FeliCa`) `NfcFSpec`（1..16 T3T 槽位、任意 System Code、IDm、PMm、NCI 1.0/2.0 双模式及 FeliCa 块映射）。
- `NfcOtherSpecs.kt`: NFC-DEP (`ISO/IEC 18092`)、NFC-V (`ISO/IEC 15693`)、RF 发现策略、路由策略与原始 TLV 覆写模型。
- `NfcCardProfile.kt`: 统一可序列化卡片模型、APDU 应答规则与全量参数校验引擎（新增可选 `memoryDump: CardMemoryDump?` 持久化物理卡读取结果）。
- `CardMemoryDump.kt`: 物理 NFC 卡片扇区/页/SPAD/15693 内存转储模型及 `MifareKeyParser`（支持 `A:`/`B:` 前缀及常用默认字典解析）。
- `NciTlvCompiler.kt`: 编译 `"LNFC"` v1 二进制配置包、分片 `CORE_SET_CONFIG_CMD` TLV、并提供与 C 端完全一致的 Kotlin TLV 重写参考实现。
- `CardPresets.kt`: 12+ 符合规范的常见卡种预设库。
