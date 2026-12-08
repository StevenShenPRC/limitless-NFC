package com.limitless.nfc.protocol

import kotlinx.serialization.Serializable

/**
 * MIFARE Classic 单个扇区的读取结果与认证信息。
 */
@Serializable
data class MifareSectorDump(
    val sectorIndex: Int,
    val unlocked: Boolean,
    val keyTypeUsed: String? = null,
    val keyHexUsed: String? = null,
    val blocksHex: List<String> = emptyList(),
    val note: String = ""
)

/**
 * 物理 NFC 卡片全量内存/系统数据转储，支持持久化到配置档并在编辑页展示。
 */
@Serializable
data class CardMemoryDump(
    val techSummary: String = "",
    val mifareSectors: List<MifareSectorDump> = emptyList(),
    val pagesHex: List<String> = emptyList(),
    val felicaSpadHex: List<String> = emptyList(),
    val felicaSysBlocksHex: Map<String, String> = emptyMap(),
    val iso15693BlocksHex: List<String> = emptyList(),
    val ndefSummary: String = "",
    val warnings: List<String> = emptyList()
) {
    val unlockedSectorCount: Int
        get() = mifareSectors.count { it.unlocked }

    val lockedSectorCount: Int
        get() = mifareSectors.count { !it.unlocked }

    fun hasContent(): Boolean =
        mifareSectors.isNotEmpty() ||
            pagesHex.isNotEmpty() ||
            felicaSpadHex.isNotEmpty() ||
            felicaSysBlocksHex.isNotEmpty() ||
            iso15693BlocksHex.isNotEmpty() ||
            ndefSummary.isNotBlank() ||
            warnings.isNotEmpty()
}

data class MifareKeyCandidate(
    val keyHex: String,
    val tryKeyA: Boolean,
    val tryKeyB: Boolean
) {
    fun keyBytes(): ByteArray = HexUtils.hexToBytes(keyHex)
}

data class KeyParseReport(
    val candidates: List<MifareKeyCandidate>,
    val invalidLines: List<String>
)

/**
 * MIFARE Classic 自定义密钥文本解析器。
 * 支持格式：
 * - 纯 6 字节 Hex（如 `FFFFFFFFFFFF` / `FF FF FF FF FF FF` / `A0:A1:A2:A3:A4:A5`）——同时尝试 Key A 与 Key B
 * - 带前缀 `A:FFFFFFFFFFFF` / `KEYA:...` ——仅尝试 Key A
 * - 带前缀 `B:FFFFFFFFFFFF` / `KEYB:...` ——仅尝试 Key B
 * - 使用 `#` 或 `//` 注释行，逗号/分号/换行分隔。
 */
object MifareKeyParser {

    val DEFAULT_WELL_KNOWN_KEYS: List<String> = listOf(
        "FFFFFFFFFFFF", // 厂商默认空卡密钥
        "A0A1A2A3A4A5", // MAD 扇区 A 密钥
        "D3F7D3F7D3F7", // NFC Forum NDEF 密钥
        "000000000000", // 全零密钥
        "B0B1B2B3B4B5",
        "4D3A99C351DD",
        "1A982C7E459A",
        "AABBCCDDEEFF",
        "714C5C886E97",
        "587EE5F9350F",
        "A0478CC39091",
        "533CB6C723F6",
        "8FD0A4F256E9"
    )

    fun parseCustomKeys(rawInput: String): List<MifareKeyCandidate> =
        parseCustomKeysWithReport(rawInput).candidates

    fun parseCustomKeysWithReport(rawInput: String): KeyParseReport {
        val candidates = mutableListOf<MifareKeyCandidate>()
        val invalid = mutableListOf<String>()

        val tokens = rawInput.split('\n', '\r', ',', ';')
        for (rawLine in tokens) {
            val cleanedComment = rawLine.substringBefore('#').substringBefore("//").trim()
            if (cleanedComment.isEmpty()) continue

            var tryA = true
            var tryB = true
            var body = cleanedComment

            val colonIdx = cleanedComment.indexOf(':')
            if (colonIdx in 1..4) {
                val prefix = cleanedComment.substring(0, colonIdx).trim().uppercase()
                when (prefix) {
                    "A", "KEYA" -> {
                        tryA = true
                        tryB = false
                        body = cleanedComment.substring(colonIdx + 1)
                    }
                    "B", "KEYB" -> {
                        tryA = false
                        tryB = true
                        body = cleanedComment.substring(colonIdx + 1)
                    }
                    "AB", "BOTH" -> {
                        tryA = true
                        tryB = true
                        body = cleanedComment.substring(colonIdx + 1)
                    }
                }
            }

            val hex = HexUtils.sanitizeHex(body)
            if (hex.length == 12 && HexUtils.isValidHex(hex)) {
                val cand = MifareKeyCandidate(keyHex = hex, tryKeyA = tryA, tryKeyB = tryB)
                if (cand !in candidates) {
                    candidates += cand
                }
            } else {
                invalid += cleanedComment
            }
        }
        return KeyParseReport(candidates = candidates, invalidLines = invalid)
    }

    fun buildCandidateList(customInput: String, includeWellKnown: Boolean): List<MifareKeyCandidate> {
        val out = mutableListOf<MifareKeyCandidate>()
        for (c in parseCustomKeys(customInput)) {
            if (c !in out) out += c
        }
        if (includeWellKnown) {
            for (k in DEFAULT_WELL_KNOWN_KEYS) {
                val cand = MifareKeyCandidate(keyHex = k, tryKeyA = true, tryKeyB = true)
                if (out.none { it.keyHex == k && it.tryKeyA && it.tryKeyB }) {
                    out += cand
                }
            }
        }
        return out
    }
}
