package com.limitless.nfc.nfc

import android.nfc.NdefRecord
import android.nfc.Tag
import android.nfc.tech.IsoDep
import android.nfc.tech.MifareClassic
import android.nfc.tech.MifareUltralight
import android.nfc.tech.Ndef
import android.nfc.tech.NfcA
import android.nfc.tech.NfcB
import android.nfc.tech.NfcF
import android.nfc.tech.NfcV
import com.limitless.nfc.protocol.AtsSpec
import com.limitless.nfc.protocol.AtqaSpec
import com.limitless.nfc.protocol.CardMemoryDump
import com.limitless.nfc.protocol.DiscoveryPolicy
import com.limitless.nfc.protocol.HexUtils
import com.limitless.nfc.protocol.ManufacturerRegistry
import com.limitless.nfc.protocol.MifareKeyCandidate
import com.limitless.nfc.protocol.MifareKeyParser
import com.limitless.nfc.protocol.MifareSectorDump
import com.limitless.nfc.protocol.NfcASpec
import com.limitless.nfc.protocol.NfcBSpec
import com.limitless.nfc.protocol.NfcCardProfile
import com.limitless.nfc.protocol.NfcFSpec
import com.limitless.nfc.protocol.NfcVSpec
import com.limitless.nfc.protocol.RoutingPolicy
import com.limitless.nfc.protocol.SakSpec
import com.limitless.nfc.protocol.T3tIdentifierSlot
import com.limitless.nfc.protocol.UidSpec
import com.limitless.nfc.util.LimitlessLog
import java.nio.charset.StandardCharsets
import java.util.UUID

data class CardReadOptions(
    val ignoreEncryptedSectors: Boolean = true,
    val customKeysText: String = "",
    val useWellKnownKeys: Boolean = true
)

data class DetailedCardReadResult(
    val profile: NfcCardProfile,
    val dump: CardMemoryDump,
    val summaryMessage: String
)

/**
 * 全协议物理 NFC 卡片读取器：
 * 自动读取 NFC-A (UID/ATQA/SAK/厂商码)、IsoDep (ATS/Historical Bytes)、
 * MIFARE Classic 全扇区（支持自定义 Key A/B 字典与忽略加密扇区）、
 * MIFARE Ultralight / NTAG 页内存、
 * NFC-B (PUPI/AppData/ProtocolInfo/HigherLayerResponse)、
 * NFC-F (IDm/PMm/SystemCode/SPAD0..13/REG/ID/D_ID/SYS_OP)、
 * NFC-V (ISO 15693 UID/DSFID/SysInfo/Blocks) 以及 NDEF 记录。
 */
object UniversalTagReader {

    private const val TAG = "LimitlessNFC-Reader"

    fun readTagAsProfile(tag: Tag, options: CardReadOptions = CardReadOptions()): NfcCardProfile =
        readTagDetailed(tag, options).profile

    fun readTagDetailed(tag: Tag, options: CardReadOptions = CardReadOptions()): DetailedCardReadResult {
        val techSet = tag.techList.toSet()
        val idBytes = tag.id ?: ByteArray(0)
        val idHex = HexUtils.bytesToHex(idBytes)

        var nfcASpec = NfcASpec(enabled = false)
        var nfcBSpec = NfcBSpec(enabled = false)
        var nfcFSpec = NfcFSpec(enabled = false)
        var nfcVSpec = NfcVSpec(enabled = false)
        val notes = mutableListOf<String>()
        val warnings = mutableListOf<String>()
        var suggestedCategory = "物理读卡导入"
        var suggestedName = "已读取卡片 ${idHex.take(8)}"

        val mifareSectors = mutableListOf<MifareSectorDump>()
        val pagesHex = mutableListOf<String>()
        val felicaSpadHex = mutableListOf<String>()
        val felicaSysBlocks = linkedMapOf<String, String>()
        val iso15693Blocks = mutableListOf<String>()
        var ndefSummary = ""

        // 0. 尝试读取 NDEF 缓存（无需破坏后续 MIFARE 连接状态）
        Ndef.get(tag)?.let { ndef ->
            val msg = runCatching { ndef.cachedNdefMessage }.getOrNull()
            if (msg != null) {
                ndefSummary = formatNdefRecords(msg.records)
            }
        }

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
            notes += "厂商: $mfgDesc | 卡种: ${sak.describeCardType()}"
            suggestedCategory = "NFC-A · ${sak.describeCardType().substringBefore(' ')}"
            suggestedName = when {
                MifareClassic.get(tag) != null -> "MIFARE Classic (${idHex.take(8)})"
                MifareUltralight.get(tag) != null -> "Ultralight/NTAG (${idHex.take(8)})"
                IsoDep.get(tag) != null -> "ISO-DEP (${idHex.take(8)})"
                else -> "NFC-A (${idHex.take(8)})"
            }
        }

        // 1.1 MIFARE Classic 扇区读取（支持自定义密钥与忽略加密扇区）
        MifareClassic.get(tag)?.let { mc ->
            readMifareClassic(mc, options, mifareSectors, warnings, notes)
        }

        // 1.2 MIFARE Ultralight / NTAG 页读取
        if (mifareSectors.isEmpty()) {
            MifareUltralight.get(tag)?.let { ul ->
                readMifareUltralight(ul, pagesHex, warnings, notes)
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

        // 3. 解析 NFC-F (JIS X 6319-4 / FeliCa) 并读取全部明文系统块与 SPAD0..13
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

                    // 读取 SPAD0..13 (0x00..0x0D) 与 REG (0x0E)
                    val spadChunks = listOf(
                        intArrayOf(0x00, 0x01, 0x02, 0x03),
                        intArrayOf(0x04, 0x05, 0x06, 0x07),
                        intArrayOf(0x08, 0x09, 0x0A, 0x0B),
                        intArrayOf(0x0C, 0x0D, 0x0E)
                    )
                    for (blkList in spadChunks) {
                        val blocks = transceiveFeliCaRead(nfcF, idBytes, blkList)
                        blkList.forEachIndexed { idx, blkNum ->
                            blocks.getOrNull(idx)?.let { data ->
                                val hex = HexUtils.bytesToHex(data)
                                if (blkNum <= 0x0D) {
                                    felicaSpadHex += "SPAD${blkNum.toString().padStart(2, '0')}: $hex"
                                    if (blkNum == 0x00) spad0Hex = hex
                                } else {
                                    felicaSysBlocks["REG(0x0E)"] = hex
                                }
                            }
                        }
                    }

                    // 读取系统块 ID(0x82), D_ID(0x83), SYS_OP(0x88)
                    val sysList = intArrayOf(0x82, 0x83, 0x88)
                    val sysData = transceiveFeliCaRead(nfcF, idBytes, sysList)
                    sysData.getOrNull(0)?.let { data ->
                        val hex = HexUtils.bytesToHex(data)
                        felicaSysBlocks["ID(0x82)"] = hex
                        if (data.size >= 10) {
                            dfcHex = HexUtils.bytesToHex(data.copyOfRange(8, 10))
                        }
                    }
                    sysData.getOrNull(1)?.let { felicaSysBlocks["D_ID(0x83)"] = HexUtils.bytesToHex(it) }
                    sysData.getOrNull(2)?.let { felicaSysBlocks["SYS_OP(0x88)"] = HexUtils.bytesToHex(it) }
                }.onFailure { e ->
                    warnings += "NFC-F 块读取未完整完成: ${e.message}"
                }.also {
                    runCatching { nfcF.close() }
                }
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
            notes += "IDm=$idmHex PMm=$pmmHex SC=$sysCodeHex DFC=$dfcHex (SPAD ${felicaSpadHex.size} 块)"
        }

        // 4. 解析 NFC-V (ISO 15693) 并尝试读取 SysInfo + 块内容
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

            readIso15693(nfcV, idBytes, iso15693Blocks, warnings, notes)
        }

        val techSummary = techSet.joinToString(", ") { it.substringAfterLast('.') }
        val dump = CardMemoryDump(
            techSummary = techSummary,
            mifareSectors = mifareSectors,
            pagesHex = pagesHex,
            felicaSpadHex = felicaSpadHex,
            felicaSysBlocksHex = felicaSysBlocks,
            iso15693BlocksHex = iso15693Blocks,
            ndefSummary = ndefSummary,
            warnings = warnings
        )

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

        val profile = NfcCardProfile(
            id = "read-${UUID.randomUUID().toString().take(8)}",
            name = suggestedName,
            category = suggestedCategory,
            notes = notes.joinToString("\n"),
            nfcA = nfcASpec,
            nfcB = nfcBSpec,
            nfcF = nfcFSpec,
            nfcV = nfcVSpec,
            discoveryPolicy = discovery,
            routingPolicy = routing,
            memoryDump = dump.takeIf { it.hasContent() }
        )

        val summaryMessage = buildString {
            append(suggestedName)
            if (mifareSectors.isNotEmpty()) {
                append(" · MIFARE 扇区 ${dump.unlockedSectorCount}/${mifareSectors.size}")
            } else if (pagesHex.isNotEmpty()) {
                append(" · ${pagesHex.size} 页")
            } else if (felicaSpadHex.isNotEmpty()) {
                append(" · FeliCa ${felicaSpadHex.size} SPAD")
            } else if (iso15693Blocks.isNotEmpty()) {
                append(" · 15693 ${iso15693Blocks.size} 块")
            }
        }

        LimitlessLog.i(TAG, "Read tag: $summaryMessage techs=$techSummary warnings=${warnings.size}")
        return DetailedCardReadResult(profile = profile, dump = dump, summaryMessage = summaryMessage)
    }

    private fun readMifareClassic(
        mc: MifareClassic,
        options: CardReadOptions,
        outSectors: MutableList<MifareSectorDump>,
        warnings: MutableList<String>,
        notes: MutableList<String>
    ) {
        val candidates = MifareKeyParser.buildCandidateList(options.customKeysText, options.useWellKnownKeys)
        if (candidates.isEmpty() && !options.ignoreEncryptedSectors) {
            warnings += "未配置任何 MIFARE 密钥，且未勾选忽略加密扇区"
        }

        runCatching {
            mc.connect()
            mc.timeout = 800
            val totalSectors = mc.sectorCount
            var consecutiveConnectFailures = 0

            for (sector in 0 until totalSectors) {
                var matchedType: String? = null
                var matchedKeyHex: String? = null
                var abortedByTagLost = false

                for (cand in candidates) {
                    if (cand.tryKeyA) {
                        val res = authenticateWithReconnect(mc, sector, cand.keyBytes(), keyA = true)
                        if (res == AuthAttempt.SUCCESS) {
                            matchedType = "A"
                            matchedKeyHex = cand.keyHex
                            consecutiveConnectFailures = 0
                            break
                        } else if (res == AuthAttempt.CONNECT_FAILED) {
                            consecutiveConnectFailures++
                            if (consecutiveConnectFailures >= 2) {
                                abortedByTagLost = true
                                break
                            }
                        } else {
                            consecutiveConnectFailures = 0
                        }
                    }
                    if (cand.tryKeyB) {
                        val res = authenticateWithReconnect(mc, sector, cand.keyBytes(), keyA = false)
                        if (res == AuthAttempt.SUCCESS) {
                            matchedType = "B"
                            matchedKeyHex = cand.keyHex
                            consecutiveConnectFailures = 0
                            break
                        } else if (res == AuthAttempt.CONNECT_FAILED) {
                            consecutiveConnectFailures++
                            if (consecutiveConnectFailures >= 2) {
                                abortedByTagLost = true
                                break
                            }
                        } else {
                            consecutiveConnectFailures = 0
                        }
                    }
                }

                if (abortedByTagLost) {
                    warnings += "卡片离开感应区，已在扇区 $sector/$totalSectors 处停止继续读取"
                    for (rem in sector until totalSectors) {
                        outSectors += MifareSectorDump(
                            sectorIndex = rem,
                            unlocked = false,
                            note = "卡片移开感应区，未完成认证"
                        )
                    }
                    break
                }

                if (matchedType != null && matchedKeyHex != null) {
                    val startBlk = mc.sectorToBlock(sector)
                    val blkCnt = mc.getBlockCountInSector(sector)
                    val blocks = mutableListOf<String>()
                    var readError = ""
                    for (b in startBlk until (startBlk + blkCnt)) {
                        val blkBytes = runCatching { mc.readBlock(b) }.onFailure {
                            readError = it.message ?: "读块失败"
                        }.getOrNull()
                        blocks += if (blkBytes != null) HexUtils.bytesToHex(blkBytes) else "[ERR:$readError]"
                    }
                    outSectors += MifareSectorDump(
                        sectorIndex = sector,
                        unlocked = true,
                        keyTypeUsed = matchedType,
                        keyHexUsed = matchedKeyHex,
                        blocksHex = blocks
                    )
                } else {
                    val note = if (options.ignoreEncryptedSectors) {
                        "加密扇区（已忽略）"
                    } else {
                        "加密扇区认证失败（可提供自定义密钥或勾选忽略）"
                    }
                    outSectors += MifareSectorDump(
                        sectorIndex = sector,
                        unlocked = false,
                        note = note
                    )
                    if (!options.ignoreEncryptedSectors) {
                        warnings += "扇区 $sector 认证失败"
                    }
                }
            }

            val unlocked = outSectors.count { it.unlocked }
            notes += "MIFARE Classic (${mc.size}B): 成功解锁 $unlocked/$totalSectors 扇区"
        }.onFailure { e ->
            warnings += "MIFARE Classic 连接失败: ${e.message}"
        }.also {
            runCatching { mc.close() }
        }
    }

    private enum class AuthAttempt { SUCCESS, WRONG_KEY, CONNECT_FAILED }

    private fun authenticateWithReconnect(
        mc: MifareClassic,
        sector: Int,
        key: ByteArray,
        keyA: Boolean
    ): AuthAttempt {
        val ok = runCatching {
            if (keyA) mc.authenticateSectorWithKeyA(sector, key)
            else mc.authenticateSectorWithKeyB(sector, key)
        }.getOrNull()

        if (ok == true) return AuthAttempt.SUCCESS

        // MIFARE 认证失败后 PICC 会进入 HALT 状态，必须 close + connect 重新选中后再试下一密钥
        runCatching { mc.close() }
        val reconnected = runCatching {
            mc.connect()
            mc.timeout = 800
            true
        }.getOrDefault(false)
        return if (reconnected) AuthAttempt.WRONG_KEY else AuthAttempt.CONNECT_FAILED
    }

    private fun readMifareUltralight(
        ul: MifareUltralight,
        outPages: MutableList<String>,
        warnings: MutableList<String>,
        notes: MutableList<String>
    ) {
        val maxPages = when (ul.type) {
            MifareUltralight.TYPE_ULTRALIGHT -> 16
            MifareUltralight.TYPE_ULTRALIGHT_C -> 48
            else -> 135
        }
        runCatching {
            ul.connect()
            ul.timeout = 600
            var page = 0
            val firstChunkHex = mutableListOf<String>()
            while (page < maxPages) {
                val raw = runCatching { ul.readPages(page) }.getOrNull() ?: break
                if (raw.size < 4) break
                val chunkHex = (0 until minOf(4, raw.size / 4)).map { idx ->
                    HexUtils.bytesToHex(raw.copyOfRange(idx * 4, idx * 4 + 4))
                }
                if (page == 0) {
                    firstChunkHex.addAll(chunkHex)
                } else if (page >= 16 && firstChunkHex.isNotEmpty() && chunkHex == firstChunkHex) {
                    // 部分 Ultralight 标签越界读取会回卷到第 0 页，检测到回卷即停止
                    break
                }
                for ((offset, hex) in chunkHex.withIndex()) {
                    if (page + offset < maxPages) {
                        outPages += "P%02d: %s".format(page + offset, hex)
                    }
                }
                page += 4
            }
            notes += "Ultralight/NTAG: 共读取 ${outPages.size} 页"
        }.onFailure { e ->
            warnings += "Ultralight 页读取异常: ${e.message}"
        }.also {
            runCatching { ul.close() }
        }
    }

    private fun transceiveFeliCaRead(nfcF: NfcF, idm: ByteArray, blockNumbers: IntArray): List<ByteArray?> {
        val frame = ByteArray(1 + 1 + 8 + 1 + 2 + 1 + blockNumbers.size * 2)
        var p = 0
        frame[p++] = frame.size.toByte()
        frame[p++] = 0x06 // Read Without Encryption
        System.arraycopy(idm, 0, frame, p, 8)
        p += 8
        frame[p++] = 0x01 // Number of Services = 1
        frame[p++] = 0x0B // Service Code 0x000B (little-endian: 0B 00)
        frame[p++] = 0x00
        frame[p++] = blockNumbers.size.toByte()
        for (blk in blockNumbers) {
            frame[p++] = 0x80.toByte() // 2-byte block list element
            frame[p++] = blk.toByte()
        }

        val resp = runCatching { nfcF.transceive(frame) }.getOrNull() ?: return emptyList()
        if (resp.size < 13 || (resp[1].toInt() and 0xFF) != 0x07) return emptyList()
        if (resp[10].toInt() != 0 || resp[11].toInt() != 0) return emptyList()
        val count = resp[12].toInt() and 0xFF
        val out = mutableListOf<ByteArray?>()
        for (i in 0 until count) {
            val start = 13 + i * 16
            if (start + 16 <= resp.size) {
                out += resp.copyOfRange(start, start + 16)
            }
        }
        return out
    }

    private fun readIso15693(
        nfcV: NfcV,
        uid: ByteArray,
        outBlocks: MutableList<String>,
        warnings: MutableList<String>,
        notes: MutableList<String>
    ) {
        if (uid.size < 8) return
        runCatching {
            nfcV.connect()
            nfcV.timeout = 800

            // Get System Information (0x2B, Addressed flag 0x22)
            val sysCmd = byteArrayOf(0x22, 0x2B) + uid
            val sysResp = runCatching { nfcV.transceive(sysCmd) }.getOrNull()
            var blockCount = 16
            if (sysResp != null && sysResp.size >= 12 && (sysResp[0].toInt() and 0x01) == 0) {
                val infoFlags = sysResp[1].toInt() and 0xFF
                var pos = 10 // flags(1) + infoFlags(1) + UID(8)
                if ((infoFlags and 0x01) != 0 && pos < sysResp.size) pos++ // DSFID
                if ((infoFlags and 0x02) != 0 && pos < sysResp.size) pos++ // AFI
                if ((infoFlags and 0x04) != 0 && pos + 1 < sysResp.size) {
                    val viccBlocks = (sysResp[pos].toInt() and 0xFF) + 1
                    val blkSize = (sysResp[pos + 1].toInt() and 0x1F) + 1
                    blockCount = minOf(viccBlocks, 64)
                    notes += "15693 存储: $viccBlocks 块 × ${blkSize}B"
                }
            }

            for (blk in 0 until blockCount) {
                val readCmd = byteArrayOf(0x22, 0x20) + uid + byteArrayOf(blk.toByte())
                val resp = runCatching { nfcV.transceive(readCmd) }.getOrNull() ?: break
                if (resp.isEmpty() || (resp[0].toInt() and 0x01) != 0) break
                val data = resp.copyOfRange(1, resp.size)
                outBlocks += "B%02d: %s".format(blk, HexUtils.bytesToHex(data))
            }
        }.onFailure { e ->
            warnings += "ISO 15693 块读取失败: ${e.message}"
        }.also {
            runCatching { nfcV.close() }
        }
    }

    private fun formatNdefRecords(records: Array<NdefRecord>): String =
        records.mapIndexed { idx, rec ->
            val payloadHex = HexUtils.bytesToHex(rec.payload.take(32).toByteArray())
            val textPreview = when (rec.tnf) {
                NdefRecord.TNF_WELL_KNOWN -> when {
                    rec.type.contentEquals(NdefRecord.RTD_URI) -> runCatching { rec.toUri()?.toString() }.getOrNull()
                    rec.type.contentEquals(NdefRecord.RTD_TEXT) && rec.payload.size > 1 -> {
                        val langLen = rec.payload[0].toInt() and 0x3F
                        if (1 + langLen <= rec.payload.size) {
                            String(rec.payload, 1 + langLen, rec.payload.size - 1 - langLen, StandardCharsets.UTF_8)
                        } else null
                    }
                    else -> null
                }
                NdefRecord.TNF_MIME_MEDIA ->
                    "${String(rec.type, StandardCharsets.US_ASCII)}: $payloadHex"
                else -> null
            }
            "#$idx [TNF=${rec.tnf}] ${textPreview ?: payloadHex}"
        }.joinToString("\n")
}
