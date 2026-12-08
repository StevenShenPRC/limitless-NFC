package com.limitless.nfc.protocol

import kotlinx.serialization.Serializable
import kotlin.math.pow
import kotlin.random.Random

/**
 * ISO/IEC 14443-3A UID (NFCID1) 规格模型（支持 4、7、10 字节，对应 NCI `LA_NFCID1 0x33`）。
 */
@Serializable
data class UidSpec(
    val hex: String = "04A1B2C3D4E5F6"
) {
    val sanitizedHex: String get() = HexUtils.sanitizeHex(hex)

    fun toBytes(): ByteArray = HexUtils.hexToBytes(sanitizedHex)

    val byteLength: Int get() = sanitizedHex.length / 2

    /** 当 UID 为 7 或 10 字节时提取 ISO/IEC 7816-6 厂商码；4 字节返回其首字节作为参考。 */
    val manufacturerCode: Int?
        get() {
            val bytes = HexUtils.hexToBytesOrNull(sanitizedHex) ?: return null
            return if (bytes.isNotEmpty()) bytes[0].toInt() and 0xFF else null
        }

    /** 依据 ISO/IEC 14443-3A 构造带级联标签 `0x88` 与 BCC 的完整 CL1/CL2/CL3 防冲突块。 */
    fun buildCascadeLevels(): List<ByteArray> {
        val b = HexUtils.hexToBytesOrNull(sanitizedHex) ?: return emptyList()
        return when (b.size) {
            4 -> {
                val cl1 = byteArrayOf(b[0], b[1], b[2], b[3], HexUtils.computeBcc(b).toByte())
                listOf(cl1)
            }
            7 -> {
                val cl1Uid = byteArrayOf(0x88.toByte(), b[0], b[1], b[2])
                val cl1 = byteArrayOf(cl1Uid[0], cl1Uid[1], cl1Uid[2], cl1Uid[3], HexUtils.computeBcc(cl1Uid).toByte())
                val cl2Uid = byteArrayOf(b[3], b[4], b[5], b[6])
                val cl2 = byteArrayOf(cl2Uid[0], cl2Uid[1], cl2Uid[2], cl2Uid[3], HexUtils.computeBcc(cl2Uid).toByte())
                listOf(cl1, cl2)
            }
            10 -> {
                val cl1Uid = byteArrayOf(0x88.toByte(), b[0], b[1], b[2])
                val cl1 = byteArrayOf(cl1Uid[0], cl1Uid[1], cl1Uid[2], cl1Uid[3], HexUtils.computeBcc(cl1Uid).toByte())
                val cl2Uid = byteArrayOf(0x88.toByte(), b[3], b[4], b[5])
                val cl2 = byteArrayOf(cl2Uid[0], cl2Uid[1], cl2Uid[2], cl2Uid[3], HexUtils.computeBcc(cl2Uid).toByte())
                val cl3Uid = byteArrayOf(b[6], b[7], b[8], b[9])
                val cl3 = byteArrayOf(cl3Uid[0], cl3Uid[1], cl3Uid[2], cl3Uid[3], HexUtils.computeBcc(cl3Uid).toByte())
                listOf(cl1, cl2, cl3)
            }
            else -> emptyList()
        }
    }

    /** 替换首字节厂商码（适用于 4/7/10 字节，7/10 字节下为标准 ISO 7816-6 厂商码）。 */
    fun withManufacturerCode(code: Int): UidSpec {
        val bytes = HexUtils.hexToBytesOrNull(sanitizedHex)?.copyOf() ?: return this
        if (bytes.isEmpty()) return this
        bytes[0] = (code and 0xFF).toByte()
        return copy(hex = HexUtils.bytesToHex(bytes))
    }

    fun validate(): List<ValidationIssue> {
        val issues = mutableListOf<ValidationIssue>()
        if (!HexUtils.isValidHex(hex)) {
            issues += ValidationIssue(Severity.ERROR, "UID", "UID 必须是偶数长度的合法十六进制字符串")
            return issues
        }
        val b = toBytes()
        if (b.size !in setOf(4, 7, 10)) {
            issues += ValidationIssue(Severity.ERROR, "UID", "ISO/IEC 14443-3A UID 长度必须为 4、7 或 10 字节（当前 ${b.size} 字节）")
            return issues
        }
        if (b.size == 4 && (b[0].toInt() and 0xFF) == 0x88) {
            issues += ValidationIssue(Severity.ERROR, "UID", "4 字节 UID 首字节禁止为级联标签 0x88 (ISO 14443-3A §6.4.4)")
        }
        if ((b.size == 7 || b.size == 10) && (b[0].toInt() and 0xFF) == 0x88) {
            issues += ValidationIssue(Severity.ERROR, "UID", "多倍长度 UID 的厂商码 Byte 0 禁止为 0x88")
        }
        if (b.size == 7 && (b[3].toInt() and 0xFF) == 0x88) {
            issues += ValidationIssue(Severity.WARNING, "UID", "7 字节 UID 的 Byte 3 为 0x88，部分老旧读卡器可能误判级联状态")
        }
        if (b.size == 10 && (b[3].toInt() and 0xFF) == 0x88) {
            issues += ValidationIssue(Severity.ERROR, "UID", "10 字节 UID 的 Byte 3 禁止为 0x88")
        }
        if (b.size == 4 && (b[0].toInt() and 0xFF) == 0x08) {
            issues += ValidationIssue(Severity.INFO, "UID", "首字节 0x08 在 ISO 14443-3A 中表示动态随机 UID (Random UID)")
        }
        return issues
    }

    companion object {
        fun random(length: Int = 7, manufacturerCode: Int? = null, rng: Random = Random.Default): UidSpec {
            require(length in setOf(4, 7, 10)) { "UID 长度必须为 4、7 或 10 字节" }
            val bytes = ByteArray(length)
            rng.nextBytes(bytes)
            if (manufacturerCode != null) {
                val m = manufacturerCode and 0xFF
                require(m != 0x88) { "厂商码禁止为级联标签 0x88" }
                bytes[0] = m.toByte()
            } else {
                while ((bytes[0].toInt() and 0xFF) == 0x88) {
                    bytes[0] = rng.nextInt(256).toByte()
                }
            }
            if (length >= 7 && (bytes[3].toInt() and 0xFF) == 0x88) {
                bytes[3] = 0x11
            }
            return UidSpec(HexUtils.bytesToHex(bytes))
        }
    }
}

/**
 * ISO/IEC 14443-3A ATQA (`SENS_RES`) 模型，对应 NCI `LA_BIT_FRAME_SDD (0x30)` 与 `LA_PLATFORM_CONFIG (0x31)`。
 * 注意：ATQA 空口先传 LSB (Byte 0 = LA_BIT_FRAME_SDD)，再传 MSB (Byte 1 = LA_PLATFORM_CONFIG)；
 * 而 NXP/Proxmark3/MIFARE 文档常以大端 16 位值显示（如 Classic 1K 线序 `04 00`，显示常写作 `0004`）。
 */
@Serializable
data class AtqaSpec(
    val byte0BitFrameSdd: Int = 0x44,     // NCI 0x30 (空口第一字节)
    val byte1PlatformConfig: Int = 0x00   // NCI 0x31 (空口第二字节)
) {
    /** 位 [4..0]：5 位 Bit Frame Anticollision（通常为 `0x01`/`0x02`/`0x04`/`0x08`/`0x10`，单热编码）。 */
    val bitFrameAnticollision: Int get() = byte0BitFrameSdd and 0x1F

    /** 位 5：RFU 保留位。 */
    val rfuBit5: Int get() = (byte0BitFrameSdd ushr 5) and 0x01

    /** 位 [7..6]：UID 长度编码（00=4B, 01=7B, 10=10B, 11=RFU）。 */
    val uidSizeCode: Int get() = (byte0BitFrameSdd ushr 6) and 0x03

    /** 位 [3..0] of Byte 1：Proprietary Coding。 */
    val proprietaryCoding: Int get() = byte1PlatformConfig and 0x0F

    /** 预期 UID 长度（若 `uidSizeCode == 3` 返回 null）。 */
    val expectedUidLength: Int?
        get() = when (uidSizeCode) {
            0 -> 4
            1 -> 7
            2 -> 10
            else -> null
        }

    /** 线序 Hex（Byte 0 在前，与 NCI `0x30`/`0x31` 一致，例如 `04 00` / `44 00`）。 */
    val wireHex: String get() = "${HexUtils.byteToHex(byte0BitFrameSdd)}${HexUtils.byteToHex(byte1PlatformConfig)}"

    /** MIFARE/Proxmark 文档常见反序 16-bit Hex（MSB 在前，例如 `0004` / `0044`）。 */
    val bigEndianDisplayHex: String get() = "${HexUtils.byteToHex(byte1PlatformConfig)}${HexUtils.byteToHex(byte0BitFrameSdd)}"

    fun validate(uidByteLength: Int? = null): List<ValidationIssue> {
        val issues = mutableListOf<ValidationIssue>()
        if (byte0BitFrameSdd !in 0..0xFF || byte1PlatformConfig !in 0..0xFF) {
            issues += ValidationIssue(Severity.ERROR, "ATQA", "ATQA 字节值必须在 0x00..0xFF 范围内")
            return issues
        }
        val expected = expectedUidLength
        if (expected == null) {
            issues += ValidationIssue(Severity.WARNING, "ATQA", "ATQA Byte 0 位[7..6]=11b 为 ISO 14443-3A RFU 保留值")
        } else if (uidByteLength != null && uidByteLength != expected) {
            issues += ValidationIssue(
                Severity.WARNING,
                "ATQA",
                "ATQA UID 长度位指示 ${expected} 字节，但当前 UID 为 ${uidByteLength} 字节，可能导致读卡器防冲突失败"
            )
        }
        val bf = bitFrameAnticollision
        if (bf == 0 || (bf and (bf - 1)) != 0) {
            issues += ValidationIssue(
                Severity.INFO,
                "ATQA",
                "ATQA Bit Frame SDD 低 5 位 (0x${HexUtils.byteToHex(bf)}) 不是标准单热位 (01/02/04/08/10)"
            )
        }
        if ((byte1PlatformConfig and 0xF0) != 0) {
            issues += ValidationIssue(Severity.INFO, "ATQA", "ATQA Byte 1 高 4 位为 RFU (通常为 0)")
        }
        return issues
    }

    companion object {
        fun fromFields(uidLength: Int, bitFrameSddBits: Int = 0x04, proprietaryCoding: Int = 0x00, rfuBit5: Boolean = false): AtqaSpec {
            val sizeBits = when (uidLength) {
                4 -> 0
                7 -> 1
                10 -> 2
                else -> 0
            }
            val b0 = ((sizeBits and 0x03) shl 6) or (if (rfuBit5) 0x20 else 0) or (bitFrameSddBits and 0x1F)
            val b1 = proprietaryCoding and 0x0F
            return AtqaSpec(byte0BitFrameSdd = b0, byte1PlatformConfig = b1)
        }

        fun fromWireHex(hex: String): AtqaSpec {
            val bytes = HexUtils.hexToBytes(hex)
            require(bytes.size == 2) { "ATQA 必须为 2 字节" }
            return AtqaSpec(bytes[0].toInt() and 0xFF, bytes[1].toInt() and 0xFF)
        }
    }
}

/**
 * ISO/IEC 14443-3A SAK (`SEL_RES`) 模型，对应 NCI `LA_SEL_INFO (0x32)`。
 */
@Serializable
data class SakSpec(
    val value: Int = 0x20
) {
    val hex: String get() = HexUtils.byteToHex(value)

    /** Bit 2 (0x04): UID 未完（Cascade bit，最终 SAK 应为 0）。 */
    val isUidNotComplete: Boolean get() = (value and 0x04) != 0

    /** Bit 3 (0x08): 常见 MIFARE Classic 指示位（与 Bit 4 共同区分 1K/4K）。 */
    val isMifareClassicBit: Boolean get() = (value and 0x08) != 0

    /** Bit 4 (0x10): MIFARE Classic 4K 等扩展指示位。 */
    val isMifareExtendedBit: Boolean get() = (value and 0x10) != 0

    /** Bit 5 (0x20): 支持 ISO/IEC 14443-4 (ISO-DEP / T=CL / HCE-A)。 */
    val supportsIsoDep: Boolean get() = (value and 0x20) != 0

    /** Bit 6 (0x40): 支持 ISO/IEC 18092 (NFC-DEP / P2P)。 */
    val supportsNfcDep: Boolean get() = (value and 0x40) != 0

    /** 根据 NXP AN10833 与 ISO 14443-3A 判断 SAK 对应的卡种语义。 */
    fun describeCardType(): String = when {
        isUidNotComplete -> "Cascade 中间级 SAK（UID 未完整）"
        value and 0x7F == 0x00 -> "MIFARE Ultralight / NTAG / Type 2 Tag"
        value and 0x7F == 0x08 -> "MIFARE Classic 1K / Plus (SL1 2K)"
        value and 0x7F == 0x09 -> "MIFARE Mini (0.3K)"
        value and 0x7F == 0x10 -> "MIFARE Plus (SL2 2K)"
        value and 0x7F == 0x11 -> "MIFARE Plus (SL2 4K)"
        value and 0x7F == 0x18 -> "MIFARE Classic 4K / Plus (SL1 4K)"
        value and 0x7F == 0x20 -> "ISO/IEC 14443-4 (MIFARE DESFire / Plus SL3 / SmartMX / HCE-A)"
        value and 0x7F == 0x28 -> "SmartMX / JCOP (MIFARE Classic 1K + ISO-DEP 复合卡)"
        value and 0x7F == 0x38 -> "SmartMX / JCOP (MIFARE Classic 4K + ISO-DEP 复合卡)"
        value and 0x7F == 0x40 -> "ISO/IEC 18092 NFC-DEP (P2P Target)"
        value and 0x7F == 0x60 -> "Dual ISO-DEP + NFC-DEP (SmartMX P2P + Type 4A)"
        else -> buildList {
            if (supportsIsoDep) add("ISO-DEP(14443-4)")
            if (supportsNfcDep) add("NFC-DEP(18092)")
            if (isMifareClassicBit) add("MIFARE-Bit")
            if (isEmpty()) add("自定义 SAK")
        }.joinToString(" + ")
    }

    fun validate(): List<ValidationIssue> {
        val issues = mutableListOf<ValidationIssue>()
        if (value !in 0..0xFF) {
            issues += ValidationIssue(Severity.ERROR, "SAK", "SAK 必须在 0x00..0xFF 范围内")
            return issues
        }
        if (isUidNotComplete) {
            issues += ValidationIssue(Severity.WARNING, "SAK", "SAK Bit 2 (0x04) 已置位，最终选中 SAK 置位会导致标准读卡器判定 UID 未完成")
        }
        if (!supportsIsoDep && !supportsNfcDep) {
            issues += ValidationIssue(
                Severity.INFO,
                "SAK",
                "SAK 未开启 ISO-DEP (0x20)：射频层可模拟纯 Type 2 / MIFARE Classic，但系统不会派发 ISO 7816 APDU 给 Android HostApduService"
            )
        }
        return issues
    }
}

/**
 * ISO/IEC 14443-4 ATS (Answer To Select) 全参数模型。
 * 结构: `TL | T0 | [TA(1)] | [TB(1)] | [TC(1)] | [T1..Tk (Historical Bytes)]`（不含 CRC_A）。
 * 对应 NCI 参数：`LI_A_BIT_RATE (0x5B)`、`LI_A_RATS_TB1 (0x58)`、`LI_A_RATS_TC1 (0x5C)`、`LA_HIST_BY (0x59)`。
 */
@Serializable
data class AtsSpec(
    val enabled: Boolean = true,
    val fsci: Int = 8,                      // T0 低 4 位 (0..8 -> 16..256 字节帧大小)
    val ta1Present: Boolean = true,
    val ta1Value: Int = 0x80,               // 0x80 = 同频支持 106..848 kbps，具体由 NCI LI_A_BIT_RATE 控制
    val liABitRate: Int = 0x00,             // NCI 0x5B (0x00=仅106kbps, 0x01=212, 0x02=424, 0x03=848)
    val tb1Present: Boolean = true,
    val fwi: Int = 7,                       // TB(1) 高 4 位 (0..14), FWT = (256 * 16 / fc) * 2^FWI
    val sfgi: Int = 0,                      // TB(1) 低 4 位 (0..14), SFGT = (256 * 16 / fc) * 2^SFGI
    val tc1Present: Boolean = true,
    val supportsCid: Boolean = true,        // TC(1) bit1
    val supportsNad: Boolean = false,       // TC(1) bit0
    val historicalBytesHex: String = ""     // 0..15 字节 T1..Tk
) {
    /** T0 字节：bit6=TC1, bit5=TB1, bit4=TA1, bits[3..0]=FSCI。 */
    val t0Byte: Int
        get() = ((if (tc1Present) 0x40 else 0) or
            (if (tb1Present) 0x20 else 0) or
            (if (ta1Present) 0x10 else 0) or
            (fsci and 0x0F))

    /** TB(1) 字节（对应 NCI `LI_A_RATS_TB1 0x58`）。 */
    val tb1Byte: Int get() = ((fwi and 0x0F) shl 4) or (sfgi and 0x0F)

    /** TC(1) 字节（对应 NCI `LI_A_RATS_TC1 0x5C`）。 */
    val tc1Byte: Int get() = (if (supportsCid) 0x02 else 0) or (if (supportsNad) 0x01 else 0)

    /** 最大接收帧长度 FSC（字节），依据 ISO/IEC 14443-4 表 1。 */
    val fscBytes: Int
        get() = when (fsci.coerceIn(0, 12)) {
            0 -> 16
            1 -> 24
            2 -> 32
            3 -> 40
            4 -> 48
            5 -> 64
            6 -> 96
            7 -> 128
            else -> 256
        }

    /** 帧等待时间 FWT（毫秒）。 */
    val fwtMillis: Double get() = (256.0 * 16.0 / 13_560_000.0) * 2.0.pow(fwi.coerceIn(0, 14)) * 1000.0

    /** 启动帧保护时间 SFGT（毫秒）。 */
    val sfgtMillis: Double get() = if (sfgi == 0) 0.0 else (256.0 * 16.0 / 13_560_000.0) * 2.0.pow(sfgi.coerceIn(0, 14)) * 1000.0

    /** 按规范组装完整 ATS 帧字节（TL + T0 + [TA1] + [TB1] + [TC1] + HistoricalBytes）。 */
    fun toAtsBytes(): ByteArray {
        val hist = HexUtils.hexToBytesOrNull(historicalBytesHex) ?: ByteArray(0)
        val body = mutableListOf<Byte>()
        body += t0Byte.toByte()
        if (ta1Present) body += (ta1Value and 0xFF).toByte()
        if (tb1Present) body += tb1Byte.toByte()
        if (tc1Present) body += tc1Byte.toByte()
        for (b in hist) body += b
        val tl = (body.size + 1) and 0xFF
        return byteArrayOf(tl.toByte()) + body.toByteArray()
    }

    fun toAtsHex(): String = HexUtils.bytesToHex(toAtsBytes())

    fun validate(): List<ValidationIssue> {
        val issues = mutableListOf<ValidationIssue>()
        if (!enabled) return issues
        if (fsci !in 0..12) {
            issues += ValidationIssue(Severity.ERROR, "ATS", "FSCI 必须在 0..12 之间（ISO 14443-4 常见 0..8）")
        }
        if (fwi !in 0..14) {
            issues += ValidationIssue(Severity.ERROR, "ATS", "FWI 必须在 0..14 之间（15 为 RFU）")
        }
        if (sfgi !in 0..14) {
            issues += ValidationIssue(Severity.ERROR, "ATS", "SFGI 必须在 0..14 之间（15 为 RFU）")
        }
        if (!HexUtils.isValidHex(historicalBytesHex, allowEmpty = true)) {
            issues += ValidationIssue(Severity.ERROR, "ATS", "Historical Bytes 必须是合法十六进制")
        } else {
            val histLen = HexUtils.sanitizeHex(historicalBytesHex).length / 2
            if (histLen > 15) {
                issues += ValidationIssue(Severity.WARNING, "ATS", "Historical Bytes 超过 15 字节（当前 ${histLen}B），部分 NCI 固件可能截断")
            }
        }
        return issues
    }

    companion object {
        /**
         * 解析物理卡返回的原始 ATS 字节流（以 TL 开头，或 Android `IsoDep.historicalBytes`）。
         */
        fun parseRawAts(atsBytes: ByteArray): AtsSpec {
            if (atsBytes.isEmpty()) return AtsSpec()
            val tl = atsBytes[0].toInt() and 0xFF
            if (atsBytes.size == 1) return AtsSpec(fsci = 8)
            var idx = 1
            val t0 = atsBytes[idx++].toInt() and 0xFF
            val hasTa = (t0 and 0x10) != 0
            val hasTb = (t0 and 0x20) != 0
            val hasTc = (t0 and 0x40) != 0
            val fsci = t0 and 0x0F

            val ta1 = if (hasTa && idx < atsBytes.size) atsBytes[idx++].toInt() and 0xFF else 0x80
            val tb1 = if (hasTb && idx < atsBytes.size) atsBytes[idx++].toInt() and 0xFF else 0x70
            val tc1 = if (hasTc && idx < atsBytes.size) atsBytes[idx++].toInt() and 0xFF else 0x02

            val end = minOf(atsBytes.size, tl.coerceAtLeast(idx))
            val hist = if (idx < end) atsBytes.copyOfRange(idx, end) else ByteArray(0)

            return AtsSpec(
                enabled = true,
                fsci = fsci,
                ta1Present = hasTa,
                ta1Value = ta1,
                liABitRate = ta1ToNciBitRate(ta1),
                tb1Present = hasTb,
                fwi = (tb1 ushr 4) and 0x0F,
                sfgi = tb1 and 0x0F,
                tc1Present = hasTc,
                supportsCid = (tc1 and 0x02) != 0,
                supportsNad = (tc1 and 0x01) != 0,
                historicalBytesHex = HexUtils.bytesToHex(hist)
            )
        }

        private fun ta1ToNciBitRate(ta1: Int): Int {
            val dsDr = ta1 and 0x77
            return when {
                (dsDr and 0x44) != 0 -> 0x03 // 848 kbps
                (dsDr and 0x22) != 0 -> 0x02 // 424 kbps
                (dsDr and 0x11) != 0 -> 0x01 // 212 kbps
                else -> 0x00                 // 106 kbps
            }
        }
    }
}

/**
 * NFC-A (`ISO/IEC 14443-3A / 4A`) 完整配置模型。
 */
@Serializable
data class NfcASpec(
    val enabled: Boolean = true,
    val uid: UidSpec = UidSpec("04A1B2C3D4E5F6"),
    val atqa: AtqaSpec = AtqaSpec(0x44, 0x00),
    val sak: SakSpec = SakSpec(0x20),
    val ats: AtsSpec = AtsSpec()
) {
    fun validate(): List<ValidationIssue> {
        if (!enabled) return emptyList()
        val uidBytes = HexUtils.hexToBytesOrNull(uid.sanitizedHex)
        return uid.validate() + atqa.validate(uidBytes?.size) + sak.validate() + ats.validate()
    }
}
