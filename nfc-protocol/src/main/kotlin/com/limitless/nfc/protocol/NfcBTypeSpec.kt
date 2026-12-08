package com.limitless.nfc.protocol

import kotlinx.serialization.Serializable

/**
 * NFC-B (`ISO/IEC 14443-3B / 4B`) 完整参数模型。
 * 映射 NCI 参数：
 * - `LB_SENSB_INFO (0x38)`
 * - `LB_NFCID0 (0x39)` — PUPI 4 字节
 * - `LB_APPLICATION_DATA (0x3A)` — Application Data 4 字节 (AFI + CRC_B + NumApps)
 * - `LB_SFGI (0x3B)` — Start-Up Frame Guard Time Integer (1 字节)
 * - `LB_ADC_FO (0x3C)` — FWI + ADC + FO (1 字节)
 * - `LB_BIT_RATE (0x3E)` — Listen-B Bit Rate (NCI 2.0+, 1 字节)
 * - `LI_B_H_INFO_RESP (0x5A)` — ATTRIB 应答高层数据 (0..15 字节)
 */
@Serializable
data class NfcBSpec(
    val enabled: Boolean = false,
    val pupiHex: String = "01020304",             // 4 bytes (NCI 0x39)
    val applicationDataHex: String = "00000000",  // 4 bytes (NCI 0x3A)
    val sensbInfo: Int = 0x01,                    // 1 byte  (NCI 0x38: bit0=ISO-DEP supported)
    val sfgi: Int = 0x00,                         // 1 byte  (NCI 0x3B: 0..14)
    val fwiAdcFo: Int = 0x71,                     // 1 byte  (NCI 0x3C: bits[7..4]=FWI, [3..2]=ADC, [1..0]=FO)
    val bitRate: Int = 0x00,                      // 1 byte  (NCI 0x3E: Listen-B Bit Rate)
    val higherLayerResponseHex: String = ""       // 0..15 bytes (NCI 0x5A)
) {
    /** FWI (bits 7..4 of `fwiAdcFo`). */
    val fwi: Int get() = (fwiAdcFo ushr 4) and 0x0F

    /** ADC (bits 3..2 of `fwiAdcFo`): 01b 表示支持 AFI 编码。 */
    val adc: Int get() = (fwiAdcFo ushr 2) and 0x03

    /** FO (bits 1..0 of `fwiAdcFo`): bit0=NAD, bit1=CID。 */
    val fo: Int get() = fwiAdcFo and 0x03

    /**
     * 按 ISO/IEC 14443-3B 构造 12 字节 `ATQB / SENSB_RES`（不含 0x50 前导码与 CRC_B）：
     * `[0..3] PUPI | [4..7] AppData | [8] BitRateCap | [9] MaxFrame/ProtocolType | [10] FWI/ADC/FO | [11] SFGI/RFU`
     */
    fun buildAtqbPayload(): ByteArray {
        val pupi = HexUtils.hexToBytesOrNull(pupiHex)?.takeIf { it.size == 4 } ?: ByteArray(4)
        val appData = HexUtils.hexToBytesOrNull(applicationDataHex)?.takeIf { it.size == 4 } ?: ByteArray(4)
        val protocolInfo = byteArrayOf(
            (bitRate and 0xFF).toByte(),
            (sensbInfo and 0xFF).toByte(),
            (fwiAdcFo and 0xFF).toByte(),
            ((sfgi and 0x0F) shl 4).toByte()
        )
        return pupi + appData + protocolInfo
    }

    fun validate(): List<ValidationIssue> {
        if (!enabled) return emptyList()
        val issues = mutableListOf<ValidationIssue>()
        if (!HexUtils.isValidHex(pupiHex) || HexUtils.sanitizeHex(pupiHex).length != 8) {
            issues += ValidationIssue(Severity.ERROR, "NFC-B", "PUPI (NFCID0) 必须为 4 字节（8 位 Hex）")
        }
        if (!HexUtils.isValidHex(applicationDataHex) || HexUtils.sanitizeHex(applicationDataHex).length != 8) {
            issues += ValidationIssue(Severity.ERROR, "NFC-B", "Application Data 必须为 4 字节（8 位 Hex）")
        }
        if (sensbInfo !in 0..0xFF) {
            issues += ValidationIssue(Severity.ERROR, "NFC-B", "LB_SENSB_INFO 必须在 0x00..0xFF 之间")
        }
        if (sfgi !in 0..14) {
            issues += ValidationIssue(Severity.WARNING, "NFC-B", "LB_SFGI 规范范围为 0..14（15 为 RFU）")
        }
        if (fwiAdcFo !in 0..0xFF) {
            issues += ValidationIssue(Severity.ERROR, "NFC-B", "LB_FWI_ADC_FO 必须在 0x00..0xFF 之间")
        }
        if (!HexUtils.isValidHex(higherLayerResponseHex, allowEmpty = true)) {
            issues += ValidationIssue(Severity.ERROR, "NFC-B", "Higher Layer Response 必须是合法十六进制")
        } else if (HexUtils.sanitizeHex(higherLayerResponseHex).length / 2 > 15) {
            issues += ValidationIssue(Severity.WARNING, "NFC-B", "LI_B_H_INFO_RESP 超过 15 字节，部分芯片可能拒收")
        }
        return issues
    }
}
