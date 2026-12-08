package com.limitless.nfc.protocol

import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class CardMemoryDumpTest {

    @Test
    fun `parses plain and prefixed MIFARE Classic keys cleanly`() {
        val raw = """
            # 测试密钥文件
            ff ff ff ff ff ff
            A: A0A1A2A3A4A5 // MAD key A
            keyb: D3-F7-D3-F7-D3-F7
            invalid_short_key
            B:1234567890AB, 00:00:00:00:00:00
        """.trimIndent()

        val report = MifareKeyParser.parseCustomKeysWithReport(raw)
        assertEquals(1, report.invalidLines.size)
        assertEquals("invalid_short_key", report.invalidLines.first())
        assertEquals(5, report.candidates.size)

        val c0 = report.candidates[0]
        assertEquals("FFFFFFFFFFFF", c0.keyHex)
        assertTrue(c0.tryKeyA && c0.tryKeyB)

        val c1 = report.candidates[1]
        assertEquals("A0A1A2A3A4A5", c1.keyHex)
        assertTrue(c1.tryKeyA && !c1.tryKeyB)

        val c2 = report.candidates[2]
        assertEquals("D3F7D3F7D3F7", c2.keyHex)
        assertTrue(!c2.tryKeyA && c2.tryKeyB)

        val c3 = report.candidates[3]
        assertEquals("1234567890AB", c3.keyHex)
        assertFalse(c3.tryKeyA)
        assertTrue(c3.tryKeyB)

        val c4 = report.candidates[4]
        assertEquals("000000000000", c4.keyHex)
        assertTrue(c4.tryKeyA && c4.tryKeyB)
    }

    @Test
    fun `custom keys take priority before well-known dictionary`() {
        val list = MifareKeyParser.buildCandidateList("A:112233445566", includeWellKnown = true)
        assertEquals("112233445566", list.first().keyHex)
        assertTrue(list.size > MifareKeyParser.DEFAULT_WELL_KNOWN_KEYS.size)
    }

    @Test
    fun `NfcCardProfile serializes and deserializes optional memoryDump`() {
        val dump = CardMemoryDump(
            techSummary = "NfcA + MifareClassic (1K)",
            mifareSectors = listOf(
                MifareSectorDump(
                    sectorIndex = 0,
                    unlocked = true,
                    keyTypeUsed = "A",
                    keyHexUsed = "FFFFFFFFFFFF",
                    blocksHex = listOf("04112233445566778899AABBCCDDEEFF")
                ),
                MifareSectorDump(
                    sectorIndex = 1,
                    unlocked = false,
                    note = "加密扇区已忽略"
                )
            ),
            ndefSummary = "URI: https://example.com"
        )
        val profile = NfcCardProfile(
            id = "dump-test",
            name = "Dump Card",
            memoryDump = dump
        )
        val json = Json { encodeDefaults = true; ignoreUnknownKeys = true }
        val encoded = json.encodeToString(profile)
        val decoded = json.decodeFromString<NfcCardProfile>(encoded)
        assertEquals(dump, decoded.memoryDump)
        assertEquals(1, decoded.memoryDump?.unlockedSectorCount)
        assertEquals(1, decoded.memoryDump?.lockedSectorCount)
    }
}
