package com.limitless.nfc.protocol

import java.util.Locale

/**
 * 十六进制与 NFC 基础校验算法工具集（ISO/IEC 14443-3A/3B BCC、CRC_A、CRC_B）。
 */
object HexUtils {

    private val NON_HEX_REGEX = Regex("[\\s:\\-_]+")

    /** 清理空白/冒号/连字符并转为大写 Hex。 */
    fun sanitizeHex(raw: String): String =
        raw.replace(NON_HEX_REGEX, "").uppercase(Locale.ROOT)

    /** 校验是否为合法的偶数长度十六进制字符串。 */
    fun isValidHex(raw: String, allowEmpty: Boolean = false): Boolean {
        val clean = sanitizeHex(raw)
        if (clean.isEmpty()) return allowEmpty
        if (clean.length % 2 != 0) return false
        return clean.all { it in '0'..'9' || it in 'A'..'F' }
    }

    /** 解析十六进制字符串为字节数组；不合法时抛出 [IllegalArgumentException]。 */
    fun hexToBytes(raw: String): ByteArray {
        val clean = sanitizeHex(raw)
        require(clean.length % 2 == 0) { "Hex 字符串长度必须为偶数: '$raw'" }
        if (clean.isEmpty()) return ByteArray(0)
        return ByteArray(clean.length / 2) { i ->
            val hi = clean[i * 2].digitToIntOrNull(16)
                ?: throw IllegalArgumentException("非法 Hex 字符: '${clean[i * 2]}'")
            val lo = clean[i * 2 + 1].digitToIntOrNull(16)
                ?: throw IllegalArgumentException("非法 Hex 字符: '${clean[i * 2 + 1]}'")
            ((hi shl 4) or lo).toByte()
        }
    }

    /** 尝试解析十六进制字符串，失败返回 null。 */
    fun hexToBytesOrNull(raw: String): ByteArray? = runCatching { hexToBytes(raw) }.getOrNull()

    /** 字节数组格式化为大写 Hex，支持可选分隔符（如空格或冒号）。 */
    fun bytesToHex(bytes: ByteArray, separator: String = ""): String {
        if (bytes.isEmpty()) return ""
        return bytes.joinToString(separator) { "%02X".format(Locale.ROOT, it.toInt() and 0xFF) }
    }

    fun byteToHex(value: Int): String = "%02X".format(Locale.ROOT, value and 0xFF)

    fun uint16ToHex(value: Int): String = "%04X".format(Locale.ROOT, value and 0xFFFF)

    /**
     * 计算 ISO/IEC 14443-3A BCC（Block Check Character）：
     * 对一组字节（通常为 4 字节防冲突块，含 Cascade Tag `0x88`）执行逐字节异或。
     */
    fun computeBcc(bytes: ByteArray): Int {
        var bcc = 0
        for (b in bytes) {
            bcc = bcc xor (b.toInt() and 0xFF)
        }
        return bcc and 0xFF
    }

    /**
     * 计算 ISO/IEC 14443-3A `CRC_A`（2 字节，低字节在前），初始值 `0x6363`。
     */
    fun computeCrcA(data: ByteArray): ByteArray = computeIso14443Crc(data, initial = 0x6363, invert = false)

    /**
     * 计算 ISO/IEC 14443-3B `CRC_B`（2 字节，低字节在前），初始值 `0xFFFF` 且最终按位取反。
     */
    fun computeCrcB(data: ByteArray): ByteArray = computeIso14443Crc(data, initial = 0xFFFF, invert = true)

    private fun computeIso14443Crc(data: ByteArray, initial: Int, invert: Boolean): ByteArray {
        var wCrc = initial
        for (b in data) {
            var ch = (b.toInt() and 0xFF) xor (wCrc and 0xFF)
            ch = (ch xor (ch shl 4)) and 0xFF
            wCrc = (wCrc ushr 8) xor (ch shl 8) xor (ch shl 3) xor (ch ushr 4)
            wCrc = wCrc and 0xFFFF
        }
        if (invert) {
            wCrc = wCrc.inv() and 0xFFFF
        }
        return byteArrayOf((wCrc and 0xFF).toByte(), ((wCrc ushr 8) and 0xFF).toByte())
    }
}
