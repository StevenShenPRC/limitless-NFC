package com.limitless.nfc.protocol

import kotlinx.serialization.Serializable

/**
 * 单个 FeliCa (Type 3 Tag) 监听标识槽位，对应 NCI `LF_T3T_IDENTIFIERS_1..16 (0x40..0x4F)`。
 * - NCI 1.0 格式（10 字节）：`[0..1] System Code (Big-Endian) | [2..9] NFCID2 (IDm 8B)`
 * - NCI 2.0 格式（18 字节）：`[0..1] System Code | [2..9] NFCID2 | [10..17] PMm (8B)`
 */
@Serializable
data class T3tIdentifierSlot(
    val slotIndex: Int = 1,                  // 1..16 -> 0x40..0x4F
    val systemCodeHex: String = "88B4",      // 2 bytes, e.g., 88B4 / FE00 / 8008 / 4000
    val idmHex: String = "012E000102030405", // 8 bytes NFCID2
    val enabled: Boolean = true
) {
    val paramId: Int get() = NciSpec.PARAM_LF_T3T_ID1 + (slotIndex.coerceIn(1, 16) - 1)

    /** 构造 NCI 1.0 10 字节负载，或 NCI 2.0 18 字节负载（附加 PMm）。 */
    fun toNciValueBytes(embeddedPmm8Bytes: ByteArray? = null): ByteArray {
        val sc = HexUtils.hexToBytesOrNull(systemCodeHex)?.takeIf { it.size == 2 } ?: byteArrayOf(0x40, 0x00)
        val idm = HexUtils.hexToBytesOrNull(idmHex)?.takeIf { it.size == 8 } ?: ByteArray(8)
        return if (embeddedPmm8Bytes != null && embeddedPmm8Bytes.size == 8) {
            sc + idm + embeddedPmm8Bytes
        } else {
            sc + idm
        }
    }

    fun validate(): List<ValidationIssue> {
        if (!enabled) return emptyList()
        val issues = mutableListOf<ValidationIssue>()
        if (slotIndex !in 1..16) {
            issues += ValidationIssue(Severity.ERROR, "NFC-F", "T3T 槽位索引必须在 1..16 之间")
        }
        if (!HexUtils.isValidHex(systemCodeHex) || HexUtils.sanitizeHex(systemCodeHex).length != 4) {
            issues += ValidationIssue(Severity.ERROR, "NFC-F", "槽位 #$slotIndex System Code 必须为 2 字节（4 位 Hex）")
        }
        if (!HexUtils.isValidHex(idmHex) || HexUtils.sanitizeHex(idmHex).length != 16) {
            issues += ValidationIssue(Severity.ERROR, "NFC-F", "槽位 #$slotIndex IDm (NFCID2) 必须为 8 字节（16 位 Hex）")
        } else {
            val cleanSc = HexUtils.sanitizeHex(systemCodeHex)
            val cleanIdm = HexUtils.sanitizeHex(idmHex)
            if (cleanSc != "4000" && !cleanSc.startsWith("4")) {
                issues += ValidationIssue(
                    Severity.INFO,
                    "NFC-F",
                    "System Code $cleanSc 属于非 AOSP 默认白名单代码，需激活 Xposed/Native Hook 绕过系统校验"
                )
            }
            if (!cleanIdm.startsWith("02FE")) {
                issues += ValidationIssue(
                    Severity.INFO,
                    "NFC-F",
                    "IDm 前缀 ${cleanIdm.take(4)} 非 02FE，需激活 Xposed Hook 绕过 isValidNfcid2()"
                )
            }
        }
        return issues
    }
}

/**
 * JIS X 6319-4 FeliCa PMm（Manufacture Parameter，8 字节）解析结果。
 */
data class ParsedPmm(
    val icCode: String,
    val romType: Int,
    val icType: Int,
    val maxResponseTimeDesc: String
)

/**
 * NFC-F (`JIS X 6319-4 / FeliCa`) 完整协议与块应答模型。
 */
@Serializable
data class NfcFSpec(
    val enabled: Boolean = false,
    val slots: List<T3tIdentifierSlot> = listOf(T3tIdentifierSlot()),
    val pmmHex: String = "00F1000000014300", // 8 bytes (NCI 0x51 + NCI 2.0 嵌入式 0x40..0x4F)
    val lfProtocolType: Int = 0x02,           // NCI 0x50 (bit1=T3T, bit0=NFC-DEP)
    val t3tFlags: Int = 0x0001,               // NCI 0x53 (2B LE bitmask)
    val conBitRateF: Int = 0x06,              // NCI 0x54 (0x06 = 212 + 424 kbps)
    val rdAllowed: Int = 0x01,                // NCI 0x55 (bit0 = RD_ALLOWED)
    val patchNci20EmbeddedPmm: Boolean = true,
    // ── 第二阶段应用层 HCE-F 块响应配置（参照 KonamikU FelicaCard）──
    val handleHostPackets: Boolean = true,
    val issuerDfcHex: String = "0068",        // Block 0x82 Bytes 8..9 (0068=KONAMI, 0078=SEGA, 002A=BANDAI, 0079=TAITO)
    val spad0Hex: String = "00000000000000000000000000000000", // Block 0x00 (16 bytes / 32 hex)
    val customBlocks: Map<Int, String> = emptyMap()             // 其他任意 Block 编号 -> 16B Hex
) {
    val primarySlot: T3tIdentifierSlot get() = slots.firstOrNull { it.enabled } ?: slots.firstOrNull() ?: T3tIdentifierSlot()

    /** 按启用槽位计算 2 字节 LE `LF_T3T_FLAGS` 位图（若用户未手动定制或用于同步）。 */
    fun computeSlotFlagsMask(): Int {
        var mask = 0
        for (slot in slots) {
            if (slot.enabled && slot.slotIndex in 1..16) {
                mask = mask or (1 shl (slot.slotIndex - 1))
            }
        }
        return mask
    }

    fun parsePmm(): ParsedPmm? {
        val bytes = HexUtils.hexToBytesOrNull(pmmHex) ?: return null
        if (bytes.size != 8) return null
        val romType = bytes[0].toInt() and 0xFF
        val icType = bytes[1].toInt() and 0xFF
        val icDesc = when {
            romType == 0x00 && icType == 0xF1 -> "FeliCa Lite-S (RC-S966) / Amusement IC 兼容"
            romType == 0x00 && icType == 0xF0 -> "FeliCa Lite (RC-S965)"
            romType == 0x01 && icType == 0x01 -> "FeliCa Standard (RC-S960)"
            romType == 0x01 && icType == 0x20 -> "FeliCa Standard (RC-S962)"
            romType == 0xFF && icType == 0xFF -> "占位默认值 (FF*8，部分机台拒识)"
            else -> "自定义 IC (ROM=0x${HexUtils.byteToHex(romType)}, IC=0x${HexUtils.byteToHex(icType)})"
        }
        val mrtHex = HexUtils.bytesToHex(bytes.copyOfRange(2, 8))
        return ParsedPmm(
            icCode = HexUtils.bytesToHex(bytes.copyOfRange(0, 2)),
            romType = romType,
            icType = icType,
            maxResponseTimeDesc = "$icDesc · MRT=$mrtHex"
        )
    }

    /** 构造指定 FeliCa Lite-S 块编号的 16 字节响应数据。 */
    fun buildBlockData(blockNumber: Int): ByteArray {
        val custom = customBlocks[blockNumber]?.let { HexUtils.hexToBytesOrNull(it) }
        if (custom != null && custom.size == 16) return custom

        val idm = HexUtils.hexToBytesOrNull(primarySlot.idmHex)?.takeIf { it.size == 8 } ?: ByteArray(8)
        val pmm = HexUtils.hexToBytesOrNull(pmmHex)?.takeIf { it.size == 8 } ?: ByteArray(8)

        return when (blockNumber and 0xFF) {
            0x00 -> HexUtils.hexToBytesOrNull(spad0Hex)?.takeIf { it.size == 16 } ?: ByteArray(16)
            0x82 -> {
                // FeliCa Lite-S Block 0x82 (ID): [0..7]=真实IDm, [8..9]=Issuer DFC, [10..15]=0x00
                val dfc = HexUtils.hexToBytesOrNull(issuerDfcHex)?.takeIf { it.size == 2 } ?: byteArrayOf(0x00, 0x00)
                ByteArray(16).apply {
                    idm.copyInto(this, 0)
                    dfc.copyInto(this, 8)
                }
            }
            0x83 -> {
                // FeliCa Lite-S Block 0x83 (D_ID): [0..7]=真实IDm, [8..15]=PMm
                ByteArray(16).apply {
                    idm.copyInto(this, 0)
                    pmm.copyInto(this, 8)
                }
            }
            0x84 -> ByteArray(16) // SER_EXEC
            0x85 -> ByteArray(16) // WCNT
            0x86 -> ByteArray(16) // MAC_A
            0x87 -> ByteArray(16) // STATE
            0x88 -> ByteArray(16).apply { this[0] = 0x01 } // SYS_OP (NDEF/Lite-S 默认)
            else -> ByteArray(16)
        }
    }

    fun validate(): List<ValidationIssue> {
        if (!enabled) return emptyList()
        val issues = mutableListOf<ValidationIssue>()
        if (slots.isEmpty()) {
            issues += ValidationIssue(Severity.ERROR, "NFC-F", "至少需要 1 个 T3T Identifier 槽位")
        } else {
            val dupSlots = slots.groupBy { it.slotIndex }.filterValues { it.size > 1 }.keys
            if (dupSlots.isNotEmpty()) {
                issues += ValidationIssue(Severity.ERROR, "NFC-F", "存在重复的 T3T 槽位索引: $dupSlots")
            }
            slots.forEach { issues += it.validate() }
        }
        if (!HexUtils.isValidHex(pmmHex) || HexUtils.sanitizeHex(pmmHex).length != 16) {
            issues += ValidationIssue(Severity.ERROR, "NFC-F", "PMm 必须为 8 字节（16 位 Hex）")
        }
        if (!HexUtils.isValidHex(issuerDfcHex) || HexUtils.sanitizeHex(issuerDfcHex).length != 4) {
            issues += ValidationIssue(Severity.ERROR, "NFC-F", "Issuer DFC 必须为 2 字节（4 位 Hex）")
        }
        if (!HexUtils.isValidHex(spad0Hex) || HexUtils.sanitizeHex(spad0Hex).length != 32) {
            issues += ValidationIssue(Severity.ERROR, "NFC-F", "SPAD0 (Block 0x00) 必须为 16 字节（32 位 Hex）")
        }
        customBlocks.forEach { (blk, hex) ->
            if (!HexUtils.isValidHex(hex) || HexUtils.sanitizeHex(hex).length != 32) {
                issues += ValidationIssue(Severity.ERROR, "NFC-F", "自定义块 0x${HexUtils.byteToHex(blk)} 必须为 16 字节（32 位 Hex）")
            }
        }
        return issues
    }
}
