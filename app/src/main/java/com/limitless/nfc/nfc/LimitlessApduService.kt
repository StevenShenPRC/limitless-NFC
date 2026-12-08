package com.limitless.nfc.nfc

import android.nfc.cardemulation.HostApduService
import android.os.Bundle
import com.limitless.nfc.protocol.HexUtils
import java.nio.charset.StandardCharsets

/**
 * HCE-A (ISO/IEC 14443-4 / ISO 7816-4 APDU) 应答服务。
 * 配合 Native NCI 层自定义 UID/ATQA/SAK/ATS 参数，实现从物理激活到应用层 APDU 的全链路自定义模拟。
 */
class LimitlessApduService : HostApduService() {

    override fun processCommandApdu(commandApdu: ByteArray, extras: Bundle?): ByteArray? {
        val cmdHex = HexUtils.bytesToHex(commandApdu)
        val profile = NfcDiagStore.activeProfileSnapshot

        if (profile == null) {
            NfcDiagStore.recordFrame("HCE-A", "RX", cmdHex, "无激活卡片 -> 6A82")
            return HexUtils.hexToBytes("6A82")
        }

        val cfg = profile.hostApduConfig
        if (!cfg.handleHostApdus) {
            NfcDiagStore.recordFrame("HCE-A", "RX", cmdHex, "已关闭应用层应答 -> 透传/不回包")
            return null
        }

        // 1. 优先匹配用户配置的自定义 APDU 规则（精确 / 前缀）
        for (rule in cfg.rules) {
            if (rule.matches(cmdHex)) {
                val resp = HexUtils.hexToBytesOrNull(rule.responseHex) ?: HexUtils.hexToBytes("9000")
                NfcDiagStore.recordFrame("HCE-A", "RX/TX", "$cmdHex -> ${rule.responseHex}", "命中规则: ${rule.name}")
                return resp
            }
        }

        // 2. 可选简易 Type 4A NDEF 文本响应（若用户配置了 NDEF Text）
        if (cfg.ndefText.isNotBlank()) {
            val ndefResp = tryHandleNdefApdu(cmdHex, cfg.ndefText)
            if (ndefResp != null) {
                val respHex = HexUtils.bytesToHex(ndefResp)
                NfcDiagStore.recordFrame("HCE-A", "RX/TX", "$cmdHex -> $respHex", "内置 NDEF Type 4A 应答")
                return ndefResp
            }
        }

        if (cfg.passthroughUnknownToNull) {
            NfcDiagStore.recordFrame("HCE-A", "RX", cmdHex, "未知 APDU 静默丢弃")
            return null
        }

        val fallback = HexUtils.hexToBytesOrNull(cfg.defaultUnknownResponseHex) ?: HexUtils.hexToBytes("6A82")
        NfcDiagStore.recordFrame("HCE-A", "RX/TX", "$cmdHex -> ${HexUtils.bytesToHex(fallback)}", "默认应答")
        return fallback
    }

    private fun tryHandleNdefApdu(cmdHex: String, text: String): ByteArray? {
        return when {
            cmdHex.startsWith("00A4040007D2760000850101") -> HexUtils.hexToBytes("9000")
            cmdHex == "00A4000C02E103" -> HexUtils.hexToBytes("9000")
            cmdHex == "00B000000F" -> HexUtils.hexToBytes("000F2000FF00FF0406E10400FF00009000")
            cmdHex == "00A4000C02E104" -> HexUtils.hexToBytes("9000")
            cmdHex.startsWith("00B0") -> {
                val lang = "zh".toByteArray(StandardCharsets.US_ASCII)
                val body = text.toByteArray(StandardCharsets.UTF_8)
                val payload = byteArrayOf(lang.size.toByte()) + lang + body
                val ndefRecord = byteArrayOf(
                    0xD1.toByte(),
                    0x01,
                    payload.size.toByte(),
                    0x54 // 'T' Text record
                ) + payload
                val nlen = ndefRecord.size
                byteArrayOf(((nlen ushr 8) and 0xFF).toByte(), (nlen and 0xFF).toByte()) +
                    ndefRecord + byteArrayOf(0x90.toByte(), 0x00)
            }
            else -> null
        }
    }

    override fun onDeactivated(reason: Int) {
        NfcDiagStore.recordFrame("HCE-A", "INFO", "reason=$reason", "链路已断开")
    }
}
