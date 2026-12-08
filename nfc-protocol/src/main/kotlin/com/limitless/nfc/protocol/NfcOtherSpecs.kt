package com.limitless.nfc.protocol

import kotlinx.serialization.Serializable

/**
 * ISO/IEC 18092 (NFC-DEP / P2P) 监听参数模型。
 * 映射 NCI：`LN_WT (0x60)`、`LN_ATR_RES_GEN_BYTES (0x61)`、`LN_ATR_RES_CONFIG (0x62)`。
 */
@Serializable
data class NfcDepSpec(
    val enabled: Boolean = false,
    val waitingTime: Int = 8,                 // NCI 0x60: WT (0..14)
    val atrResConfig: Int = 0x30,             // NCI 0x62: PPt
    val generalBytesHex: String = ""          // NCI 0x61: Gi (0..48 bytes, 如 LLCP 魔数 46666D)
) {
    fun validate(): List<ValidationIssue> {
        if (!enabled) return emptyList()
        val issues = mutableListOf<ValidationIssue>()
        if (waitingTime !in 0..14) {
            issues += ValidationIssue(Severity.ERROR, "NFC-DEP", "LN_WT 必须在 0..14 之间")
        }
        if (!HexUtils.isValidHex(generalBytesHex, allowEmpty = true)) {
            issues += ValidationIssue(Severity.ERROR, "NFC-DEP", "ATR_RES General Bytes 必须是合法十六进制")
        } else if (HexUtils.sanitizeHex(generalBytesHex).length / 2 > 48) {
            issues += ValidationIssue(Severity.ERROR, "NFC-DEP", "ATR_RES General Bytes 最大长度为 48 字节")
        }
        return issues
    }
}

/**
 * ISO/IEC 15693 (NFC-V / Vicinity) 参数模型（含 8 字节 UID: `E0 + 厂商码 + 6B 序列号`）。
 * 注：大多数手机 NFC 控制器仅支持 NFC-V Polling 而硬件固件不支持 NFC-V Passive Card Emulation，
 * 本模型同时提供规范级编辑、读取解析与部分支持 Listen-V 芯片（如定制固件/PN 扩展）的发现开关。
 */
@Serializable
data class NfcVSpec(
    val enabled: Boolean = false,
    val uidHex: String = "E004010011223344",  // 8 bytes, Byte 0 规范为 E0, Byte 1 为 ISO 7816-6 厂商码
    val dsfid: Int = 0x00,
    val afi: Int = 0x00,
    val blockCount: Int = 64,
    val blockSize: Int = 4
) {
    val manufacturerCode: Int?
        get() {
            val bytes = HexUtils.hexToBytesOrNull(uidHex) ?: return null
            return if (bytes.size == 8) bytes[1].toInt() and 0xFF else null
        }

    fun validate(): List<ValidationIssue> {
        if (!enabled) return emptyList()
        val issues = mutableListOf<ValidationIssue>()
        if (!HexUtils.isValidHex(uidHex) || HexUtils.sanitizeHex(uidHex).length != 16) {
            issues += ValidationIssue(Severity.ERROR, "NFC-V", "ISO 15693 UID 必须为 8 字节（16 位 Hex）")
        } else {
            val b = HexUtils.hexToBytes(uidHex)
            if ((b[0].toInt() and 0xFF) != 0xE0) {
                issues += ValidationIssue(Severity.WARNING, "NFC-V", "ISO 15693 UID 首字节按规范应为 0xE0 (当前 0x${HexUtils.byteToHex(b[0].toInt())})")
            }
        }
        issues += ValidationIssue(
            Severity.INFO,
            "NFC-V",
            "多数商用手机 NFC 控制器不支持被动 NFC-V (15693) 卡模拟，读取/解析完全支持，模拟取决于固件是否支持 LISTEN_V (0x86)"
        )
        return issues
    }
}

/**
 * RF_DISCOVER_CMD 发现阶段过滤策略。
 */
@Serializable
enum class DiscoveryFilterMode {
    /** 透传系统原有 RF_DISCOVER_CMD（不修改发现列表，仅改写参数）。 */
    PASSTHROUGH,
    /** 按技术掩码过滤系统下发的 RF_DISCOVER_CMD（例如仅保留 LISTEN_A 或 LISTEN_F，避免多协议抢占）。 */
    FILTER_BY_MASK,
    /** 精确替换为自定义的 {type, frequency} 发现参数列表。 */
    REPLACE_EXACT
}

@Serializable
data class DiscoveryEntry(
    val type: Int = NciSpec.DISCOVER_LISTEN_A,
    val frequency: Int = 1
)

@Serializable
data class DiscoveryPolicy(
    val mode: DiscoveryFilterMode = DiscoveryFilterMode.FILTER_BY_MASK,
    val keepPollA: Boolean = true,
    val keepPollB: Boolean = true,
    val keepPollF: Boolean = true,
    val keepPollV: Boolean = true,
    val keepListenA: Boolean = true,
    val keepListenB: Boolean = false,
    val keepListenF: Boolean = false,
    val keepListenV: Boolean = false,
    val keepActiveModes: Boolean = false,
    val exactEntries: List<DiscoveryEntry> = emptyList()
) {
    /** 构造 16 位保留掩码，对应 `NciSpec.discoveryTypeToMaskBit()`。 */
    fun toKeepMask(): Int {
        var mask = 0
        if (keepPollA) mask = mask or (1 shl 0)
        if (keepPollB) mask = mask or (1 shl 1)
        if (keepPollF) mask = mask or (1 shl 2)
        if (keepActiveModes && keepPollA) mask = mask or (1 shl 3)
        if (keepActiveModes && keepPollF) mask = mask or (1 shl 4)
        if (keepPollV) mask = mask or (1 shl 5)
        if (keepListenA) mask = mask or (1 shl 8)
        if (keepListenB) mask = mask or (1 shl 9)
        if (keepListenF) mask = mask or (1 shl 10)
        if (keepActiveModes && keepListenA) mask = mask or (1 shl 11)
        if (keepActiveModes && keepListenF) mask = mask or (1 shl 12)
        if (keepListenV) mask = mask or (1 shl 13)
        return mask and 0xFFFF
    }
}

/**
 * Listen Mode 路由表重写策略（拦截 `nci_snd_set_routing_cmd` 绕过 SE/eSE 默认路由）。
 */
@Serializable
data class RoutingPolicy(
    val forceTechAToDh: Boolean = false,
    val forceTechBToDh: Boolean = false,
    val forceTechFToDh: Boolean = false,
    val forceIsoDepToDh: Boolean = false,
    val forceMifareToDh: Boolean = false
)

/**
 * 任意标准（1 字节 Tag）或厂商专有（如 NXP `0xA0 xx` 2 字节 Tag）NCI `CORE_SET_CONFIG` 原始 TLV 覆写项。
 */
@Serializable
data class RawTlvOverride(
    val tagHex: String,         // 1 字节如 "33" 或 2 字节如 "A0EC"
    val valueHex: String,       // 原始十六进制值
    val description: String = "",
    val enabled: Boolean = true,
    val applyOnIntercept: Boolean = true,
    val pushBeforeDiscover: Boolean = true
) {
    fun validate(): List<ValidationIssue> {
        if (!enabled) return emptyList()
        val issues = mutableListOf<ValidationIssue>()
        val cleanTag = HexUtils.sanitizeHex(tagHex)
        if (!HexUtils.isValidHex(tagHex) || cleanTag.length !in setOf(2, 4)) {
            issues += ValidationIssue(Severity.ERROR, "RAW TLV", "TLV Tag '$tagHex' 必须为 1 字节（2 Hex）或 2 字节扩展 Tag（4 Hex，如 A0EC）")
        }
        if (!HexUtils.isValidHex(valueHex, allowEmpty = true)) {
            issues += ValidationIssue(Severity.ERROR, "RAW TLV", "TLV Value '$valueHex' 必须是合法十六进制")
        } else if (HexUtils.sanitizeHex(valueHex).length / 2 > 240) {
            issues += ValidationIssue(Severity.ERROR, "RAW TLV", "单条 TLV Value 不得超过 240 字节")
        }
        return issues
    }
}
