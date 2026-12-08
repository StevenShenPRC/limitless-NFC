package com.limitless.nfc.protocol

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class NciTlvCompilerTest {

    @Test
    fun `binary config roundtrip preserves all flags, discovery mask, routing and tlv entries`() {
        val profile = CardPresets.smartMxComposite().copy(
            rawTlvOverrides = listOf(
                RawTlvOverride(
                    tagHex = "A0EC",
                    valueHex = "010203",
                    description = "NXP proprietary test",
                    enabled = true
                )
            )
        )
        val bin = NciTlvCompiler.compileBinaryConfig(profile, enabled = true)
        val decoded = NciTlvCompiler.decodeBinaryConfig(bin)
        assertNotNull(decoded)
        decoded!!

        assertTrue(decoded.enabled)
        assertTrue(decoded.routingPolicy.forceTechAToDh)
        assertTrue(decoded.routingPolicy.forceIsoDepToDh)
        assertEquals(DiscoveryFilterMode.FILTER_BY_MASK, decoded.discoveryMode)
        assertTrue(decoded.tlvEntries.any { !it.isExtended2ByteTag && it.tagByte0 == NciSpec.PARAM_LA_NFCID1 })
        assertTrue(decoded.tlvEntries.any { !it.isExtended2ByteTag && it.tagByte0 == NciSpec.PARAM_LA_SEL_INFO && it.value.contentEquals(byteArrayOf(0x28)) })
        assertTrue(decoded.tlvEntries.any { it.isExtended2ByteTag && it.tagByte0 == 0xA0 && it.tagByte1 == 0xEC && it.value.contentEquals(byteArrayOf(1, 2, 3)) })
    }

    @Test
    fun `tlv rewriter replaces variable-length uid, atqa, sak, ats and preserves extended tags`() {
        val profile = CardPresets.smartMxComposite() // 4B UID 12345678, ATQA 0400, SAK 28, Hist="JCOP242R2"
        val decoded = NciTlvCompiler.decodeBinaryConfig(NciTlvCompiler.compileBinaryConfig(profile, true))!!

        // 模拟系统下发: 7B 随机 UID + ATQA 4400 + SAK 20 + 空 HIST_BY + NXP 2B Tag A00D (val len=2)
        val systemTlv = HexUtils.hexToBytes(
            "330708112233445566" + // LA_NFCID1 (7B)
                "300144" +           // LA_BIT_FRAME_SDD
                "310100" +           // LA_PLATFORM_CONFIG
                "320120" +           // LA_SEL_INFO
                "5900" +             // LA_HIST_BY (0B -> 将被扩容成 9B)
                "A00D02AABB"         // 厂商 2B 扩展 TLV
        )

        val rewritten = NciTlvCompiler.rewriteTlvStream(systemTlv, decoded)
        assertNotNull(rewritten)
        val tokens = NciTlvCompiler.parseTlvTokens(rewritten!!)
        assertNotNull(tokens)
        assertEquals(6, tokens!!.size)

        assertEquals(0x33, tokens[0].t0)
        assertArrayEquals(HexUtils.hexToBytes("12345678"), tokens[0].value)

        assertEquals(0x30, tokens[1].t0)
        assertArrayEquals(byteArrayOf(0x04), tokens[1].value)

        assertEquals(0x32, tokens[3].t0)
        assertArrayEquals(byteArrayOf(0x28), tokens[3].value)

        assertEquals(0x59, tokens[4].t0)
        assertArrayEquals(HexUtils.hexToBytes("4A434F503234325232"), tokens[4].value)

        assertTrue(tokens[5].isExtended)
        assertEquals(0xA0, tokens[5].t0)
        assertEquals(0x0D, tokens[5].t1)
        assertArrayEquals(byteArrayOf(0xAA.toByte(), 0xBB.toByte()), tokens[5].value)
    }

    @Test
    fun `tlv rewriter patches both nci10 pmm and nci20 embedded 18-byte t3t pmm`() {
        val felica = CardPresets.felicaKonamiAmusement()
        val decoded = NciTlvCompiler.decodeBinaryConfig(NciTlvCompiler.compileBinaryConfig(felica, true))!!

        // 系统下发 18 字节 NCI 2.0 0x40 (SC=4000, IDm=02FE..., PMm=FF*8) + 0x51 FF*8
        val systemTlv = HexUtils.hexToBytes(
            "4012400002FE112233445566FFFFFFFFFFFFFFFF" +
                "5108FFFFFFFFFFFFFFFF"
        )
        val rewritten = NciTlvCompiler.rewriteTlvStream(systemTlv, decoded)!!
        val tokens = NciTlvCompiler.parseTlvTokens(rewritten)!!
        assertEquals(2, tokens.size)
        // 0x40 被替换为 88B4 + 012E000123456789 + 00F1000000014300
        assertEquals("88B4012E00012345678900F1000000014300", HexUtils.bytesToHex(tokens[0].value))
        assertEquals("00F1000000014300", HexUtils.bytesToHex(tokens[1].value))
    }

    @Test
    fun `malformed tlv stream is safely rejected without corruption`() {
        val decoded = NciTlvCompiler.decodeBinaryConfig(
            NciTlvCompiler.compileBinaryConfig(CardPresets.mifareClassic1k4Byte(), true)
        )!!
        // 截断 TLV 长度
        val malformed = HexUtils.hexToBytes("3307041122")
        assertNull(NciTlvCompiler.rewriteTlvStream(malformed, decoded))
    }

    @Test
    fun `config chunks respect 248-byte limit without splitting individual tlvs`() {
        val rawOverrides = (1..25).map { idx ->
            RawTlvOverride(
                tagHex = "%02X".format(0x70 + (idx % 10)) + if (idx >= 10) "00" else "",
                valueHex = "AA".repeat(20),
                enabled = true
            )
        }
        val entries = rawOverrides.mapIndexed { i, _ ->
            CompiledTlvEntry(
                isExtended2ByteTag = false,
                tagByte0 = 0x70 + i,
                tagByte1 = 0,
                value = ByteArray(20) { i.toByte() }
            )
        }
        val chunks = NciTlvCompiler.buildConfigChunks(entries, maxChunkBytes = 248)
        assertTrue(chunks.size >= 2)
        for (chunk in chunks) {
            assertTrue(chunk.tlvBytes.size <= 248)
            assertNotNull(NciTlvCompiler.parseTlvTokens(chunk.tlvBytes))
        }
        assertEquals(entries.size, chunks.sumOf { it.numParams })
    }

    @Test
    fun `ambiguous 2-byte proprietary tag A002 resolves to 2-byte override before 1-byte fallback`() {
        val profile = CardPresets.mifareClassic1k4Byte().copy(
            rawTlvOverrides = listOf(
                RawTlvOverride(tagHex = "A002", valueHex = "5566", description = "Ambiguous 2B NXP tag")
            )
        )
        val decoded = NciTlvCompiler.decodeBinaryConfig(NciTlvCompiler.compileBinaryConfig(profile, true))!!
        // A0 02 01 99 既可按 1B [A0 len=02 val=01 99]，也可按 2B [A002 len=01 val=99] 解析
        val ambiguousInput = HexUtils.hexToBytes("A0020199")
        val rewritten = NciTlvCompiler.rewriteTlvStream(ambiguousInput, decoded)
        assertNotNull(rewritten)
        assertEquals("A002025566", HexUtils.bytesToHex(rewritten!!))
    }
}
