package com.limitless.nfc.protocol

import java.io.ByteArrayOutputStream

/**
 * 单条 NCI 配置 TLV 覆写项（已规范化）。
 */
data class CompiledTlvEntry(
    val isExtended2ByteTag: Boolean,
    val tagByte0: Int,
    val tagByte1: Int,
    val value: ByteArray,
    val applyOnIntercept: Boolean = true,
    val pushBeforeDiscover: Boolean = true,
    val isPmm8Byte: Boolean = false
) {
    val tagHex: String
        get() = if (isExtended2ByteTag) {
            HexUtils.byteToHex(tagByte0) + HexUtils.byteToHex(tagByte1)
        } else {
            HexUtils.byteToHex(tagByte0)
        }

    fun encodeAsTlvBytes(): ByteArray {
        val len = value.size.coerceAtMost(240)
        return if (isExtended2ByteTag) {
            byteArrayOf((tagByte0 and 0xFF).toByte(), (tagByte1 and 0xFF).toByte(), len.toByte()) + value.copyOf(len)
        } else {
            byteArrayOf((tagByte0 and 0xFF).toByte(), len.toByte()) + value.copyOf(len)
        }
    }

    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is CompiledTlvEntry) return false
        return isExtended2ByteTag == other.isExtended2ByteTag &&
            tagByte0 == other.tagByte0 &&
            tagByte1 == other.tagByte1 &&
            value.contentEquals(other.value) &&
            applyOnIntercept == other.applyOnIntercept &&
            pushBeforeDiscover == other.pushBeforeDiscover &&
            isPmm8Byte == other.isPmm8Byte
    }

    override fun hashCode(): Int {
        var result = isExtended2ByteTag.hashCode()
        result = 31 * result + tagByte0
        result = 31 * result + tagByte1
        result = 31 * result + value.contentHashCode()
        result = 31 * result + applyOnIntercept.hashCode()
        result = 31 * result + pushBeforeDiscover.hashCode()
        result = 31 * result + isPmm8Byte.hashCode()
        return result
    }
}

/**
 * 供 `NFC_SetConfig(tlv_size, p_param_tlvs)` / `nci_snd_core_set_config` 下发的单块分片。
 */
data class NciConfigChunk(
    val numParams: Int,
    val tlvBytes: ByteArray
)

/**
 * 解码后的 `"LNFC"` v1 二进制配置包，用于交叉测试及日志展示。
 */
data class DecodedBinaryConfig(
    val enabled: Boolean,
    val patchNci20T3tPmm: Boolean,
    val routingPolicy: RoutingPolicy,
    val discoveryMode: DiscoveryFilterMode,
    val discoveryKeepMask: Int,
    val exactDiscoverPairs: List<DiscoveryEntry>,
    val tlvEntries: List<CompiledTlvEntry>
)

/**
 * 将 [NfcCardProfile] 编译为：
 * 1. `"LNFC"` v1 紧凑二进制控制包（与 Native C `tlv_engine.c` 逐字节对齐，经由 `ContentProvider` 跨进程下发到 `com.android.nfc`）；
 * 2. 分片 `CORE_SET_CONFIG_CMD` TLV 包（每片严格 `<= 248` 字节，绝不在 TLV 边界处截断）；
 * 3. 提供与 C 端算法完全对称的 Kotlin TLV 流解析与重写参考实现。
 */
object NciTlvCompiler {

    private const val MAGIC_0 = 'L'.code.toByte()
    private const val MAGIC_1 = 'N'.code.toByte()
    private const val MAGIC_2 = 'F'.code.toByte()
    private const val MAGIC_3 = 'C'.code.toByte()
    private const val FORMAT_VERSION: Byte = 1

    const val FLAG_ENABLED = 0x01
    const val FLAG_PATCH_NCI20_PMM = 0x02
    const val FLAG_ROUTE_TECH_A_DH = 0x04
    const val FLAG_ROUTE_TECH_B_DH = 0x08
    const val FLAG_ROUTE_TECH_F_DH = 0x10
    const val FLAG_ROUTE_ISODEP_DH = 0x20
    const val FLAG_ROUTE_MIFARE_DH = 0x40

    const val ENTRY_FLAG_EXTENDED_2B = 0x01
    const val ENTRY_FLAG_APPLY_ON_INTERCEPT = 0x02
    const val ENTRY_FLAG_PUSH_BEFORE_DISCOVER = 0x04
    const val ENTRY_FLAG_IS_PMM_8B = 0x08

    /**
     * 收集指定卡片配置所需修改的全部 NCI TLV 覆写项（按规范顺序：NFC-A -> ISO-DEP -> NFC-B -> NFC-F -> NFC-DEP -> Raw TLV）。
     */
    fun collectTlvEntries(profile: NfcCardProfile): List<CompiledTlvEntry> {
        val out = LinkedHashMap<String, CompiledTlvEntry>()

        fun putStd(tag: Int, value: ByteArray, isPmm8Byte: Boolean = false) {
            val key = "1:${HexUtils.byteToHex(tag)}"
            out[key] = CompiledTlvEntry(
                isExtended2ByteTag = false,
                tagByte0 = tag and 0xFF,
                tagByte1 = 0,
                value = value,
                applyOnIntercept = true,
                pushBeforeDiscover = true,
                isPmm8Byte = isPmm8Byte
            )
        }

        // 1. NFC-A (ISO/IEC 14443-3A)
        if (profile.nfcA.enabled) {
            putStd(NciSpec.PARAM_LA_BIT_FRAME_SDD, byteArrayOf((profile.nfcA.atqa.byte0BitFrameSdd and 0xFF).toByte()))
            putStd(NciSpec.PARAM_LA_PLATFORM_CONFIG, byteArrayOf((profile.nfcA.atqa.byte1PlatformConfig and 0xFF).toByte()))
            putStd(NciSpec.PARAM_LA_SEL_INFO, byteArrayOf((profile.nfcA.sak.value and 0xFF).toByte()))
            val uidBytes = HexUtils.hexToBytesOrNull(profile.nfcA.uid.sanitizedHex)
            if (uidBytes != null && uidBytes.size in setOf(4, 7, 10)) {
                putStd(NciSpec.PARAM_LA_NFCID1, uidBytes)
            }

            // 2. ISO-DEP / ATS (ISO/IEC 14443-4A)
            if (profile.nfcA.ats.enabled) {
                val ats = profile.nfcA.ats
                if (ats.tb1Present) {
                    putStd(NciSpec.PARAM_LI_A_RATS_TB1, byteArrayOf((ats.tb1Byte and 0xFF).toByte()))
                }
                if (ats.ta1Present) {
                    putStd(NciSpec.PARAM_LI_A_BIT_RATE, byteArrayOf((ats.liABitRate and 0xFF).toByte()))
                }
                if (ats.tc1Present) {
                    putStd(NciSpec.PARAM_LI_A_RATS_TC1, byteArrayOf((ats.tc1Byte and 0xFF).toByte()))
                }
                val histBytes = HexUtils.hexToBytesOrNull(ats.historicalBytesHex) ?: ByteArray(0)
                putStd(NciSpec.PARAM_LA_HIST_BY, histBytes.copyOf(histBytes.size.coerceAtMost(15)))
            }
        }

        // 3. NFC-B (ISO/IEC 14443-3B / 4B)
        if (profile.nfcB.enabled) {
            putStd(NciSpec.PARAM_LB_SENSB_INFO, byteArrayOf((profile.nfcB.sensbInfo and 0xFF).toByte()))
            val pupi = HexUtils.hexToBytesOrNull(profile.nfcB.pupiHex)
            if (pupi != null && pupi.size == 4) {
                putStd(NciSpec.PARAM_LB_NFCID0, pupi)
            }
            val appData = HexUtils.hexToBytesOrNull(profile.nfcB.applicationDataHex)
            if (appData != null && appData.size == 4) {
                putStd(NciSpec.PARAM_LB_APPLICATION_DATA, appData)
            }
            putStd(NciSpec.PARAM_LB_SFGI, byteArrayOf((profile.nfcB.sfgi and 0xFF).toByte()))
            putStd(NciSpec.PARAM_LB_ADC_FO, byteArrayOf((profile.nfcB.fwiAdcFo and 0xFF).toByte()))
            putStd(NciSpec.PARAM_LB_BIT_RATE, byteArrayOf((profile.nfcB.bitRate and 0xFF).toByte()))
            val hInfo = HexUtils.hexToBytesOrNull(profile.nfcB.higherLayerResponseHex) ?: ByteArray(0)
            if (hInfo.isNotEmpty()) {
                putStd(NciSpec.PARAM_LI_B_H_INFO_RESP, hInfo.copyOf(hInfo.size.coerceAtMost(15)))
            }
        }

        // 4. NFC-F (FeliCa / Type 3 Tag)
        if (profile.nfcF.enabled) {
            val pmm = HexUtils.hexToBytesOrNull(profile.nfcF.pmmHex)?.takeIf { it.size == 8 }
            val embeddedPmm = if (profile.nfcF.patchNci20EmbeddedPmm) pmm else null
            for (slot in profile.nfcF.slots.filter { it.enabled }.take(16)) {
                val idBytes = slot.toNciValueBytes(embeddedPmm)
                putStd(slot.paramId, idBytes)
            }
            putStd(NciSpec.PARAM_LF_PROTOCOL_TYPE, byteArrayOf((profile.nfcF.lfProtocolType and 0xFF).toByte()))
            if (pmm != null) {
                putStd(NciSpec.PARAM_LF_T3T_PMM, pmm, isPmm8Byte = true)
            }
            val flags = profile.nfcF.t3tFlags and 0xFFFF
            putStd(
                NciSpec.PARAM_LF_T3T_FLAGS,
                byteArrayOf((flags and 0xFF).toByte(), ((flags ushr 8) and 0xFF).toByte())
            )
            putStd(NciSpec.PARAM_LF_CON_BITR_F, byteArrayOf((profile.nfcF.conBitRateF and 0xFF).toByte()))
            putStd(NciSpec.PARAM_LF_T3T_RD_ALLOWED, byteArrayOf((profile.nfcF.rdAllowed and 0xFF).toByte()))
        }

        // 5. NFC-DEP (ISO/IEC 18092)
        if (profile.nfcDep.enabled) {
            putStd(NciSpec.PARAM_LN_WT, byteArrayOf((profile.nfcDep.waitingTime and 0xFF).toByte()))
            putStd(NciSpec.PARAM_LN_ATR_RES_CONFIG, byteArrayOf((profile.nfcDep.atrResConfig and 0xFF).toByte()))
            val gen = HexUtils.hexToBytesOrNull(profile.nfcDep.generalBytesHex) ?: ByteArray(0)
            putStd(NciSpec.PARAM_LN_ATR_RES_GEN_BYTES, gen.copyOf(gen.size.coerceAtMost(48)))
        }

        // 6. 原始自定义 TLV（后写覆盖同 Tag 标准项，支持 2 字节厂商专有 Tag 如 A0EC）
        for (raw in profile.rawTlvOverrides) {
            if (!raw.enabled) continue
            val tagBytes = HexUtils.hexToBytesOrNull(raw.tagHex) ?: continue
            if (tagBytes.size !in setOf(1, 2)) continue
            val valBytes = HexUtils.hexToBytesOrNull(raw.valueHex) ?: ByteArray(0)
            val isExt = tagBytes.size == 2
            val t0 = tagBytes[0].toInt() and 0xFF
            val t1 = if (isExt) tagBytes[1].toInt() and 0xFF else 0
            val key = if (isExt) "2:${HexUtils.byteToHex(t0)}${HexUtils.byteToHex(t1)}" else "1:${HexUtils.byteToHex(t0)}"
            out[key] = CompiledTlvEntry(
                isExtended2ByteTag = isExt,
                tagByte0 = t0,
                tagByte1 = t1,
                value = valBytes.copyOf(valBytes.size.coerceAtMost(240)),
                applyOnIntercept = raw.applyOnIntercept,
                pushBeforeDiscover = raw.pushBeforeDiscover,
                isPmm8Byte = !isExt && t0 == NciSpec.PARAM_LF_T3T_PMM && valBytes.size == 8
            )
        }

        return out.values.take(NciSpec.MAX_TLV_OVERRIDES).toList()
    }

    /**
     * 将全部待主动推送的 TLV 切分为每个不超过 `maxChunkBytes`（默认 248）的 `CORE_SET_CONFIG_CMD` 载荷片。
     */
    fun buildConfigChunks(
        entries: List<CompiledTlvEntry>,
        maxChunkBytes: Int = NciSpec.MAX_CORE_SET_CONFIG_TLV_BYTES
    ): List<NciConfigChunk> {
        val pushEntries = entries.filter { it.pushBeforeDiscover }
        if (pushEntries.isEmpty()) return emptyList()

        val chunks = mutableListOf<NciConfigChunk>()
        var currentBuf = ByteArrayOutputStream()
        var currentCount = 0

        for (entry in pushEntries) {
            val encoded = entry.encodeAsTlvBytes()
            if (encoded.size > maxChunkBytes) continue
            if (currentBuf.size() + encoded.size > maxChunkBytes && currentCount > 0) {
                chunks += NciConfigChunk(currentCount, currentBuf.toByteArray())
                currentBuf = ByteArrayOutputStream()
                currentCount = 0
            }
            currentBuf.write(encoded)
            currentCount++
        }
        if (currentCount > 0) {
            chunks += NciConfigChunk(currentCount, currentBuf.toByteArray())
        }
        return chunks
    }

    /**
     * 编码 `"LNFC"` v1 二进制配置包，与 Native C `lnfc_config_parse()` 逐字节一致。
     * Header (16 bytes):
     *   [0..3] Magic "LNFC"
     *   [4] Version = 1
     *   [5] Flags
     *   [6] DiscoveryMode (0=passthrough, 1=filter_mask, 2=replace_exact)
     *   [7] Reserved = 0
     *   [8..9] DiscoveryKeepMask (uint16 LE)
     *   [10] DiscoverInjectCount (N <= 16)
     *   [11] TlvEntryCount (M <= 64)
     *   [12..13] TotalPayloadLen (uint16 LE)
     *   [14..15] Reserved = 0
     */
    fun compileBinaryConfig(profile: NfcCardProfile, enabled: Boolean = true): ByteArray {
        val entries = if (enabled) collectTlvEntries(profile) else emptyList()
        val discoverPairs = if (enabled && profile.discoveryPolicy.mode == DiscoveryFilterMode.REPLACE_EXACT) {
            profile.discoveryPolicy.exactEntries.take(NciSpec.MAX_DISCOVER_PAIRS)
        } else {
            emptyList()
        }

        val payload = ByteArrayOutputStream()
        for (pair in discoverPairs) {
            payload.write(pair.type and 0xFF)
            payload.write(pair.frequency and 0xFF)
        }
        for (entry in entries) {
            var entryFlags = 0
            if (entry.isExtended2ByteTag) entryFlags = entryFlags or ENTRY_FLAG_EXTENDED_2B
            if (entry.applyOnIntercept) entryFlags = entryFlags or ENTRY_FLAG_APPLY_ON_INTERCEPT
            if (entry.pushBeforeDiscover) entryFlags = entryFlags or ENTRY_FLAG_PUSH_BEFORE_DISCOVER
            if (entry.isPmm8Byte) entryFlags = entryFlags or ENTRY_FLAG_IS_PMM_8B
            val valLen = entry.value.size.coerceAtMost(240)
            payload.write(entryFlags)
            payload.write(entry.tagByte0 and 0xFF)
            payload.write(if (entry.isExtended2ByteTag) (entry.tagByte1 and 0xFF) else 0)
            payload.write(valLen)
            payload.write(entry.value, 0, valLen)
        }

        val payloadBytes = payload.toByteArray()
        var flags = 0
        if (enabled) flags = flags or FLAG_ENABLED
        if (profile.nfcF.enabled && profile.nfcF.patchNci20EmbeddedPmm) flags = flags or FLAG_PATCH_NCI20_PMM
        if (profile.routingPolicy.forceTechAToDh) flags = flags or FLAG_ROUTE_TECH_A_DH
        if (profile.routingPolicy.forceTechBToDh) flags = flags or FLAG_ROUTE_TECH_B_DH
        if (profile.routingPolicy.forceTechFToDh) flags = flags or FLAG_ROUTE_TECH_F_DH
        if (profile.routingPolicy.forceIsoDepToDh) flags = flags or FLAG_ROUTE_ISODEP_DH
        if (profile.routingPolicy.forceMifareToDh) flags = flags or FLAG_ROUTE_MIFARE_DH

        val discMode = when (profile.discoveryPolicy.mode) {
            DiscoveryFilterMode.PASSTHROUGH -> 0
            DiscoveryFilterMode.FILTER_BY_MASK -> 1
            DiscoveryFilterMode.REPLACE_EXACT -> 2
        }
        val keepMask = profile.discoveryPolicy.toKeepMask()
        val totalLen = payloadBytes.size

        val header = byteArrayOf(
            MAGIC_0, MAGIC_1, MAGIC_2, MAGIC_3,
            FORMAT_VERSION,
            (flags and 0xFF).toByte(),
            (discMode and 0xFF).toByte(),
            0,
            (keepMask and 0xFF).toByte(),
            ((keepMask ushr 8) and 0xFF).toByte(),
            (discoverPairs.size and 0xFF).toByte(),
            (entries.size and 0xFF).toByte(),
            (totalLen and 0xFF).toByte(),
            ((totalLen ushr 8) and 0xFF).toByte(),
            0,
            0
        )
        return header + payloadBytes
    }

    /**
     * 解码 `"LNFC"` v1 二进制配置包，用于校验与交叉测试。
     */
    fun decodeBinaryConfig(raw: ByteArray): DecodedBinaryConfig? {
        if (raw.size < 16) return null
        if (raw[0] != MAGIC_0 || raw[1] != MAGIC_1 || raw[2] != MAGIC_2 || raw[3] != MAGIC_3) return null
        if (raw[4] != FORMAT_VERSION) return null

        val flags = raw[5].toInt() and 0xFF
        val discModeByte = raw[6].toInt() and 0xFF
        val discMode = when (discModeByte) {
            1 -> DiscoveryFilterMode.FILTER_BY_MASK
            2 -> DiscoveryFilterMode.REPLACE_EXACT
            else -> DiscoveryFilterMode.PASSTHROUGH
        }
        val keepMask = (raw[8].toInt() and 0xFF) or ((raw[9].toInt() and 0xFF) shl 8)
        val discoverCount = raw[10].toInt() and 0xFF
        val entryCount = raw[11].toInt() and 0xFF
        val totalPayloadLen = (raw[12].toInt() and 0xFF) or ((raw[13].toInt() and 0xFF) shl 8)
        if (16 + totalPayloadLen > raw.size) return null

        var pos = 16
        val end = 16 + totalPayloadLen
        val pairs = mutableListOf<DiscoveryEntry>()
        repeat(discoverCount) {
            if (pos + 2 > end) return null
            pairs += DiscoveryEntry(type = raw[pos].toInt() and 0xFF, frequency = raw[pos + 1].toInt() and 0xFF)
            pos += 2
        }

        val entries = mutableListOf<CompiledTlvEntry>()
        repeat(entryCount) {
            if (pos + 4 > end) return null
            val eFlags = raw[pos].toInt() and 0xFF
            val t0 = raw[pos + 1].toInt() and 0xFF
            val t1 = raw[pos + 2].toInt() and 0xFF
            val vLen = raw[pos + 3].toInt() and 0xFF
            pos += 4
            if (pos + vLen > end) return null
            val value = raw.copyOfRange(pos, pos + vLen)
            pos += vLen
            entries += CompiledTlvEntry(
                isExtended2ByteTag = (eFlags and ENTRY_FLAG_EXTENDED_2B) != 0,
                tagByte0 = t0,
                tagByte1 = t1,
                value = value,
                applyOnIntercept = (eFlags and ENTRY_FLAG_APPLY_ON_INTERCEPT) != 0,
                pushBeforeDiscover = (eFlags and ENTRY_FLAG_PUSH_BEFORE_DISCOVER) != 0,
                isPmm8Byte = (eFlags and ENTRY_FLAG_IS_PMM_8B) != 0
            )
        }

        return DecodedBinaryConfig(
            enabled = (flags and FLAG_ENABLED) != 0,
            patchNci20T3tPmm = (flags and FLAG_PATCH_NCI20_PMM) != 0,
            routingPolicy = RoutingPolicy(
                forceTechAToDh = (flags and FLAG_ROUTE_TECH_A_DH) != 0,
                forceTechBToDh = (flags and FLAG_ROUTE_TECH_B_DH) != 0,
                forceTechFToDh = (flags and FLAG_ROUTE_TECH_F_DH) != 0,
                forceIsoDepToDh = (flags and FLAG_ROUTE_ISODEP_DH) != 0,
                forceMifareToDh = (flags and FLAG_ROUTE_MIFARE_DH) != 0
            ),
            discoveryMode = discMode,
            discoveryKeepMask = keepMask,
            exactDiscoverPairs = pairs,
            tlvEntries = entries
        )
    }

    /**
     * Kotlin 参考版 TLV 重写器（与 Native C `lnfc_rewrite_tlv_stream()` 完全一致）：
     * 对系统传入的 NCI TLV 字节流先校验精确 TLV 边界（支持标准 1B Tag 与 0xA0..0xFE 2B 扩展 Tag），
     * 命中配置项时支持变长替换；若传入字节流边界无法精确对齐则返回 null（保持原缓冲不变，零破坏）。
     */
    fun rewriteTlvStream(input: ByteArray, config: DecodedBinaryConfig): ByteArray? {
        if (!config.enabled || input.isEmpty()) return null

        val pmmOverride = if (config.patchNci20T3tPmm) {
            config.tlvEntries.firstOrNull { it.isPmm8Byte && it.value.size == 8 }?.value
        } else {
            null
        }

        // 检查整段输入是否可被完全对齐解析为若干 TLV（优先结合已知 2B 扩展覆写消歧 0xA0 xx）
        val parsed = parseTlvTokens(input, config.tlvEntries) ?: return null
        val out = ByteArrayOutputStream()
        var modified = false

        for (tok in parsed) {
            val match = config.tlvEntries.firstOrNull { entry ->
                entry.applyOnIntercept &&
                    entry.isExtended2ByteTag == tok.isExtended &&
                    entry.tagByte0 == tok.t0 &&
                    (!tok.isExtended || entry.tagByte1 == tok.t1)
            }
            if (match != null) {
                val encoded = match.encodeAsTlvBytes()
                out.write(encoded)
                modified = true
            } else if (!tok.isExtended && tok.t0 in NciSpec.PARAM_LF_T3T_ID1..NciSpec.PARAM_LF_T3T_ID16 &&
                tok.value.size == 18 && pmmOverride != null
            ) {
                // NCI 2.0 T3T Identifier 为 18 字节：[0..1]=SC, [2..9]=NFCID2, [10..17]=PMm
                val patched = tok.value.copyOf()
                pmmOverride.copyInto(patched, 10)
                out.write(tok.t0)
                out.write(patched.size)
                out.write(patched)
                modified = true
            } else {
                if (tok.isExtended) {
                    out.write(tok.t0)
                    out.write(tok.t1)
                } else {
                    out.write(tok.t0)
                }
                out.write(tok.value.size)
                out.write(tok.value)
            }
        }

        return if (modified) out.toByteArray() else null
    }

    data class TlvToken(
        val isExtended: Boolean,
        val t0: Int,
        val t1: Int,
        val value: ByteArray
    )

    fun parseTlvTokens(
        input: ByteArray,
        knownOverrides: List<CompiledTlvEntry> = emptyList()
    ): List<TlvToken>? {
        val tokens = mutableListOf<TlvToken>()
        var i = 0
        while (i < input.size) {
            val t0 = input[i].toInt() and 0xFF
            if (t0 >= 0xA0 && i + 2 < input.size && knownOverrides.isNotEmpty()) {
                val candT1 = input[i + 1].toInt() and 0xFF
                val len2 = input[i + 2].toInt() and 0xFF
                val hasExtOverride = knownOverrides.any {
                    it.applyOnIntercept && it.isExtended2ByteTag && it.tagByte0 == t0 && it.tagByte1 == candT1
                }
                if (hasExtOverride && i + 3 + len2 <= input.size && canFinishStream(input, i + 3 + len2)) {
                    tokens += TlvToken(true, t0, candT1, input.copyOfRange(i + 3, i + 3 + len2))
                    i += 3 + len2
                    continue
                }
            }

            // 按 1 字节 Tag 尝试，若后续无法精确闭合且 t0 >= 0xA0 再按 2 字节厂商扩展 Tag 尝试
            if (i + 1 >= input.size) return null
            val len1 = input[i + 1].toInt() and 0xFF
            val can1Byte = (i + 2 + len1 <= input.size) &&
                canFinishStream(input, i + 2 + len1)

            if (can1Byte) {
                tokens += TlvToken(false, t0, 0, input.copyOfRange(i + 2, i + 2 + len1))
                i += 2 + len1
                continue
            }

            if (t0 >= 0xA0 && i + 2 < input.size) {
                val t1 = input[i + 1].toInt() and 0xFF
                val len2 = input[i + 2].toInt() and 0xFF
                if (i + 3 + len2 <= input.size && canFinishStream(input, i + 3 + len2)) {
                    tokens += TlvToken(true, t0, t1, input.copyOfRange(i + 3, i + 3 + len2))
                    i += 3 + len2
                    continue
                }
            }
            return null
        }
        return tokens
    }

    private fun canFinishStream(input: ByteArray, offset: Int): Boolean {
        if (offset == input.size) return true
        var i = offset
        while (i < input.size) {
            val t0 = input[i].toInt() and 0xFF
            if (i + 1 < input.size) {
                val len1 = input[i + 1].toInt() and 0xFF
                if (i + 2 + len1 == input.size) return true
                if (i + 2 + len1 < input.size && canFinishStream(input, i + 2 + len1)) return true
            }
            if (t0 >= 0xA0 && i + 2 < input.size) {
                val len2 = input[i + 2].toInt() and 0xFF
                if (i + 3 + len2 <= input.size) {
                    i += 3 + len2
                    continue
                }
            }
            return false
        }
        return i == input.size
    }
}
