package com.limitless.nfc.nfc

import android.nfc.cardemulation.HostNfcFService
import android.os.Bundle
import com.limitless.nfc.protocol.HexUtils
import com.limitless.nfc.protocol.NfcFSpec

/**
 * HCE-F (JIS X 6319-4 / FeliCa) 指令应答服务。
 * 支持：
 * - `0x04 Request Service`
 * - `0x06 Read Without Encryption`（Block 0x00 SPAD0, 0x82 ID+DFC, 0x83 D_ID+PMm 及任意自定义块）
 * - `0x08 Write Without Encryption`
 * - `0x0C Request System Code`
 */
class LimitlessNfcFService : HostNfcFService() {

    override fun processNfcFPacket(commandPacket: ByteArray, extras: Bundle?): ByteArray? {
        val rawHex = HexUtils.bytesToHex(commandPacket)
        val profile = NfcDiagStore.activeProfileSnapshot
        val spec = profile?.nfcF

        if (spec == null || !spec.enabled) {
            NfcDiagStore.recordFrame("HCE-F", "RX", rawHex, "NFC-F 未启用")
            return null
        }
        if (!spec.handleHostPackets) {
            NfcDiagStore.recordFrame("HCE-F", "RX", rawHex, "Native 透传模式（应用层不回包）")
            return null
        }
        if (commandPacket.size < 10) {
            NfcDiagStore.recordFrame("HCE-F", "RX", rawHex, "FeliCa 帧过短")
            return null
        }

        val cmdCode = commandPacket[1].toInt() and 0xFF
        val idmBytes = HexUtils.hexToBytesOrNull(spec.primarySlot.idmHex)?.takeIf { it.size == 8 } ?: ByteArray(8)

        return when (cmdCode) {
            0x04 -> handleRequestService(commandPacket, idmBytes)
            0x06 -> handleRead(commandPacket, spec, idmBytes)
            0x08 -> handleWrite(idmBytes, rawHex)
            0x0C -> handleRequestSystemCode(spec, idmBytes)
            else -> {
                NfcDiagStore.recordFrame("HCE-F", "RX", rawHex, "未处理指令 0x${HexUtils.byteToHex(cmdCode)}")
                null
            }
        }
    }

    private fun handleRequestService(cmd: ByteArray, idm: ByteArray): ByteArray? {
        if (cmd.size < 11) return null
        val nodeCount = cmd[10].toInt() and 0xFF
        val respLen = 1 + 1 + 8 + 1 + nodeCount * 2
        if (respLen > 255) return null
        val resp = ByteArray(respLen)
        resp[0] = respLen.toByte()
        resp[1] = 0x05
        idm.copyInto(resp, 2)
        resp[10] = nodeCount.toByte()
        for (i in 0 until nodeCount) {
            resp[11 + i * 2] = 0xFF.toByte()
            resp[11 + i * 2 + 1] = 0xFF.toByte()
        }
        NfcDiagStore.recordFrame("HCE-F", "RX/TX", "0x04 RequestService($nodeCount)", "已返回节点版本")
        return resp
    }

    private fun handleRead(cmd: ByteArray, spec: NfcFSpec, idm: ByteArray): ByteArray? {
        if (cmd.size < 12) return null
        val svcCount = cmd[10].toInt() and 0xFF
        var pos = 11 + svcCount * 2
        if (pos >= cmd.size) return null

        val blockCount = cmd[pos++].toInt() and 0xFF
        val blocks = mutableListOf<Int>()
        for (i in 0 until blockCount) {
            if (pos + 1 >= cmd.size) return null
            val b0 = cmd[pos].toInt() and 0xFF
            val is2Byte = (b0 and 0x80) != 0
            if (is2Byte) {
                if (pos + 1 >= cmd.size) return null
                blocks += (cmd[pos + 1].toInt() and 0xFF)
                pos += 2
            } else {
                if (pos + 2 >= cmd.size) return null
                blocks += ((cmd[pos + 1].toInt() and 0xFF) or ((cmd[pos + 2].toInt() and 0xFF) shl 8))
                pos += 3
            }
        }

        val respLen = 1 + 1 + 8 + 2 + 1 + blocks.size * 16
        if (respLen > 255) return null

        val resp = ByteArray(respLen)
        var idx = 0
        resp[idx++] = respLen.toByte()
        resp[idx++] = 0x07
        idm.copyInto(resp, idx); idx += 8
        resp[idx++] = 0x00 // Status Flag 1
        resp[idx++] = 0x00 // Status Flag 2
        resp[idx++] = blocks.size.toByte()
        for (blk in blocks) {
            spec.buildBlockData(blk).copyInto(resp, idx)
            idx += 16
        }

        val blkDesc = blocks.joinToString(",") { "0x${HexUtils.byteToHex(it)}" }
        NfcDiagStore.recordFrame("HCE-F", "RX/TX", "0x06 Read [$blkDesc]", "返回 ${blocks.size} 块")
        return resp
    }

    private fun handleWrite(idm: ByteArray, rawHex: String): ByteArray {
        val resp = ByteArray(12)
        resp[0] = 12
        resp[1] = 0x09
        idm.copyInto(resp, 2)
        resp[10] = 0x00
        resp[11] = 0x00
        NfcDiagStore.recordFrame("HCE-F", "RX/TX", rawHex, "0x08 Write -> 00 00")
        return resp
    }

    private fun handleRequestSystemCode(spec: NfcFSpec, idm: ByteArray): ByteArray? {
        val enabledSlots = spec.slots.filter { it.enabled }
        val respLen = 1 + 1 + 8 + 1 + enabledSlots.size * 2
        if (respLen > 255) return null
        val resp = ByteArray(respLen)
        resp[0] = respLen.toByte()
        resp[1] = 0x0D
        idm.copyInto(resp, 2)
        resp[10] = enabledSlots.size.toByte()
        enabledSlots.forEachIndexed { idx, slot ->
            val sc = HexUtils.hexToBytesOrNull(slot.systemCodeHex)?.takeIf { it.size == 2 } ?: byteArrayOf(0x88.toByte(), 0xB4.toByte())
            resp[11 + idx * 2] = sc[0]
            resp[11 + idx * 2 + 1] = sc[1]
        }
        NfcDiagStore.recordFrame("HCE-F", "RX/TX", "0x0C RequestSystemCode", "返回 ${enabledSlots.size} 个 System Code")
        return resp
    }

    override fun onDeactivated(reason: Int) {
        NfcDiagStore.recordFrame("HCE-F", "INFO", "reason=$reason", "FeliCa 会话结束")
    }
}
