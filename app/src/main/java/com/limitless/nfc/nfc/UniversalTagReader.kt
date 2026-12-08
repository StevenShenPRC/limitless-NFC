package com.limitless.nfc.nfc

import android.nfc.Tag
import android.nfc.tech.IsoDep
import android.nfc.tech.MifareClassic
import android.nfc.tech.MifareUltralight
import android.nfc.tech.NfcA
import android.nfc.tech.NfcB
import android.nfc.tech.NfcF
import android.nfc.tech.NfcV
import com.limitless.nfc.protocol.AtsSpec
import com.limitless.nfc.protocol.AtqaSpec
import com.limitless.nfc.protocol.DiscoveryPolicy
import com.limitless.nfc.protocol.HexUtils
import com.limitless.nfc.protocol.ManufacturerRegistry
import com.limitless.nfc.protocol.NfcASpec
import com.limitless.nfc.protocol.NfcBSpec
import com.limitless.nfc.protocol.NfcCardProfile
import com.limitless.nfc.protocol.NfcFSpec
import com.limitless.nfc.protocol.NfcVSpec
import com.limitless.nfc.protocol.RoutingPolicy
import com.limitless.nfc.protocol.SakSpec
import com.limitless.nfc.protocol.T3tIdentifierSlot
import com.limitless.nfc.protocol.UidSpec
import java.util.UUID

/**
 * 全协议物理 NFC 卡片读取器：
 * 自动读取 NFC-A (UID/ATQA/SAK/厂商码)、IsoDep (ATS/Historical Bytes)、
 * NFC-B (PUPI/AppData/ProtocolInfo/HigherLayerResponse)、NFC-F (IDm/PMm/SystemCode/SPAD0/DFC)、
 * NFC-V (ISO 15693 8B UID/DSFID)，并直接合成可编辑与可模拟的 [NfcCardProfile]。
 */
object UniversalTagReader {

    fun readTagAsProfile(tag: Tag): NfcCardProfile {
        val techSet = tag.techList.toSet()
        val idBytes = tag.id ?: ByteArray(0)
        val idHex = HexUtils.bytesToHex(idBytes)

        var nfcASpec = NfcASpec(enabled = false)
        var nfcBSpec = NfcBSpec(enabled = false)
        var nfcFSpec = NfcFSpec(enabled = false)
        var nfcVSpec = NfcVSpec(enabled = false)
        val notes = mutableListOf<String>()
        var suggestedCategory = "物理读卡导入"
        var suggestedName = "已读取卡片 ${idHex.take(8)}"

        // 1. 解析 NFC-A (ISO 14443-3A) + IsoDep (ISO 14443-4A)
        NfcA.get(tag)?.let { nfcA ->
            val atqaBytes = nfcA.atqa ?: byteArrayOf(0x04, 0x00)
            val atqa = if (atqaBytes.size >= 2) {
                AtqaSpec(atqaBytes[0].toInt() and 0xFF, atqaBytes[1].toInt() and 0xFF)
            } else {
                AtqaSpec()
            }
            val sak = SakSpec(nfcA.sak.toInt() and 0xFF)
            val uid = UidSpec(idHex)

            var atsSpec = AtsSpec(enabled = false)
            IsoDep.get(tag)?.let { iso ->
                val hist = iso.historicalBytes ?: ByteArray(0)
                atsSpec = AtsSpec(
                    enabled = true,
                    fsci = 8,
                    fwi = 7,
                    sfgi = 0,
                    supportsCid = true,
                    supportsNad = false,
                    historicalBytesHex = HexUtils.bytesToHex(hist)
                )
            }

            nfcASpec = NfcASpec(enabled = true, uid = uid, atqa = atqa, sak = sak, ats = atsSpec)
            val mfgDesc = ManufacturerRegistry.extractNfcAUidManufacturerInfo(idBytes)
            notes += "厂商: $mfgDesc | 卡种判断: ${sak.describeCardType()}"
            suggestedCategory = "NFC-A · ${sak.describeCardType().substringBefore(' ')}"
            suggestedName = when {
                MifareClassic.get(tag) != null -> "MIFARE Classic (${idHex.take(8)})"
                MifareUltralight.get(tag) != null -> "Ultralight/NTAG (${idHex.take(8)})"
                IsoDep.get(tag) != null -> "ISO-DEP (${idHex.take(8)})"
                else -> "NFC-A (${idHex.take(8)})"
            }
        }

        // 2. 解析 NFC-B (ISO 14443-3B / 4B)
        NfcB.get(tag)?.let { nfcB ->
            val appData = nfcB.applicationData ?: ByteArray(4)
            val protoInfo = nfcB.protocolInfo ?: ByteArray(3)
            val bitRate = if (protoInfo.isNotEmpty()) protoInfo[0].toInt() and 0xFF else 0x00
            val sensbInfo = if (protoInfo.size > 1) protoInfo[1].toInt() and 0xFF else 0x01
            val fwiAdcFo = if (protoInfo.size > 2) protoInfo[2].toInt() and 0xFF else 0x71

            var hiLayer = ""
            IsoDep.get(tag)?.let { iso ->
                hiLayer = HexUtils.bytesToHex(iso.hiLayerResponse ?: ByteArray(0))
            }

            nfcBSpec = NfcBSpec(
                enabled = true,
                pupiHex = idHex.padEnd(8, '0').take(8),
                applicationDataHex = HexUtils.bytesToHex(appData).padEnd(8, '0').take(8),
                sensbInfo = sensbInfo,
                fwiAdcFo = fwiAdcFo,
                bitRate = bitRate,
                higherLayerResponseHex = hiLayer
            )
            suggestedCategory = "NFC-B · ISO 14443-B"
            suggestedName = "NFC-B (${idHex.take(8)})"
            notes += "PUPI=$idHex AppData=${nfcBSpec.applicationDataHex}"
        }

        // 3. 解析 NFC-F (JIS X 6319-4 / FeliCa)
        NfcF.get(tag)?.let { nfcF ->
            val sysCodeHex = HexUtils.bytesToHex(nfcF.systemCode ?: byteArrayOf(0x40, 0x00)).padEnd(4, '0').take(4)
            val pmmHex = HexUtils.bytesToHex(nfcF.manufacturer ?: byteArrayOf(0, 0xF1.toByte(), 0, 0, 0, 1, 0x43, 0))
                .padEnd(16, '0').take(16)
            val idmHex = idHex.padEnd(16, '0').take(16)

            var spad0Hex = "00000000000000000000000000000000"
            var dfcHex = "0000"

            if (idBytes.size >= 8) {
                runCatching {
                    nfcF.connect()
                    nfcF.timeout = 800
                    val readCmd = byteArrayOf(
                        0x12, 0x06,
                        idBytes[0], idBytes[1], idBytes[2], idBytes[3],
                        idBytes[4], idBytes[5], idBytes[6], idBytes[7],
                        0x01, 0x0B, 0x00, 0x02,
                        0x80.toByte(), 0x00,
                        0x80.toByte(), 0x82.toByte()
                    )
                    val resp = nfcF.transceive(readCmd)
                    if (resp.size >= 45 && (resp[1].toInt() and 0xFF) == 0x07 &&
                        resp[10].toInt() == 0 && resp[11].toInt() == 0 && (resp[12].toInt() and 0xFF) >= 2
                    ) {
                        spad0Hex = HexUtils.bytesToHex(resp.copyOfRange(13, 29))
                        dfcHex = HexUtils.bytesToHex(resp.copyOfRange(37, 39))
                    }
                }.also { runCatching { nfcF.close() } }
            }

            nfcFSpec = NfcFSpec(
                enabled = true,
                slots = listOf(T3tIdentifierSlot(slotIndex = 1, systemCodeHex = sysCodeHex, idmHex = idmHex)),
                pmmHex = pmmHex,
                issuerDfcHex = dfcHex,
                spad0Hex = spad0Hex
            )
            suggestedCategory = "NFC-F · FeliCa"
            suggestedName = "FeliCa ($sysCodeHex · ${idmHex.take(8)})"
            notes += "IDm=$idmHex PMm=$pmmHex SC=$sysCodeHex DFC=$dfcHex"
        }

        // 4. 解析 NFC-V (ISO 15693)
        NfcV.get(tag)?.let { nfcV ->
            val uidRev = idBytes.reversedArray()
            val uidHex = HexUtils.bytesToHex(uidRev).padEnd(16, '0').take(16)
            val mfg = if (uidRev.size >= 2) ManufacturerRegistry.findIcManufacturer(uidRev[1].toInt() and 0xFF).name else "未知"
            nfcVSpec = NfcVSpec(
                enabled = true,
                uidHex = uidHex,
                dsfid = nfcV.dsfId.toInt() and 0xFF
            )
            suggestedCategory = "NFC-V · ISO 15693"
            suggestedName = "ISO 15693 (${uidHex.take(8)})"
            notes += "15693 UID=$uidHex 厂商=$mfg DSFID=0x${HexUtils.byteToHex(nfcV.dsfId.toInt())}"
        }

        val discovery = DiscoveryPolicy(
            keepListenA = nfcASpec.enabled,
            keepListenB = nfcBSpec.enabled,
            keepListenF = nfcFSpec.enabled,
            keepListenV = nfcVSpec.enabled
        )
        val routing = RoutingPolicy(
            forceTechAToDh = nfcASpec.enabled,
            forceTechBToDh = nfcBSpec.enabled,
            forceTechFToDh = nfcFSpec.enabled,
            forceIsoDepToDh = techSet.contains(IsoDep::class.java.name),
            forceMifareToDh = techSet.contains(MifareClassic::class.java.name) || (nfcASpec.enabled && nfcASpec.sak.isMifareClassicBit)
        )

        return NfcCardProfile(
            id = "read-${UUID.randomUUID().toString().take(8)}",
            name = suggestedName,
            category = suggestedCategory,
            notes = notes.joinToString("\n"),
            nfcA = nfcASpec,
            nfcB = nfcBSpec,
            nfcF = nfcFSpec,
            nfcV = nfcVSpec,
            discoveryPolicy = discovery,
            routingPolicy = routing
        )
    }
}
