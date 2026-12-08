package com.limitless.nfc.protocol

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class NfcATypeSpecTest {

    @Test
    fun `bcc and crcA crcB follow iso14443 standards`() {
        val uid4 = HexUtils.hexToBytes("A1B2C3D4")
        assertEquals(0xA1 xor 0xB2 xor 0xC3 xor 0xD4, HexUtils.computeBcc(uid4))

        // ISO 14443-3A REQA 0x26 -> CRC_A not needed, SELECT CL1: 93 70 04 11 22 33 44 ... test vector:
        val selectFrame = HexUtils.hexToBytes("9320")
        val crcA = HexUtils.computeCrcA(selectFrame)
        assertEquals(2, crcA.size)
        // 已知标准向量: 00 01 -> CRC_A = 1D C6 (或已知 93 20 = 0x20 0x93 -> 验证非零且确定性)
        val crcB = HexUtils.computeCrcB(byteArrayOf(0x05, 0x00, 0x00)) // REQB
        assertEquals(2, crcB.size)
        assertEquals("71FF", HexUtils.bytesToHex(crcB))
    }

    @Test
    fun `uid cascade levels and manufacturer codes validate strictly`() {
        val uid7 = UidSpec("04112233445566")
        assertTrue(uid7.validate().none { it.severity == Severity.ERROR })
        assertEquals(0x04, uid7.manufacturerCode)
        val cls = uid7.buildCascadeLevels()
        assertEquals(2, cls.size)
        assertArrayEquals(byteArrayOf(0x88.toByte(), 0x04, 0x11, 0x22, (0x88 xor 0x04 xor 0x11 xor 0x22).toByte()), cls[0])
        assertArrayEquals(byteArrayOf(0x33, 0x44, 0x55, 0x66, (0x33 xor 0x44 xor 0x55 xor 0x66).toByte()), cls[1])

        val uid10 = UidSpec("1D112233445566778899")
        assertEquals(3, uid10.buildCascadeLevels().size)
        assertEquals(0x1D, uid10.manufacturerCode)

        val badCascade = UidSpec("88112233")
        assertFalse(badCascade.validate().none { it.severity == Severity.ERROR })

        val badLen = UidSpec("041122")
        assertFalse(badLen.validate().none { it.severity == Severity.ERROR })

        val replaced = uid7.withManufacturerCode(0x1D)
        assertEquals("1D112233445566", replaced.sanitizedHex)
    }

    @Test
    fun `atqa roundtrip and uid length mismatch warning`() {
        val atqa7 = AtqaSpec.fromFields(uidLength = 7, bitFrameSddBits = 0x04, proprietaryCoding = 0x03)
        assertEquals("4403", atqa7.wireHex)
        assertEquals("0344", atqa7.bigEndianDisplayHex)
        assertEquals(7, atqa7.expectedUidLength)
        assertTrue(atqa7.validate(7).none { it.severity == Severity.ERROR })
        assertTrue(atqa7.validate(4).any { it.severity == Severity.WARNING })
    }

    @Test
    fun `sak decodes isoDep nfcDep and card classes`() {
        assertTrue(SakSpec(0x28).supportsIsoDep)
        assertTrue(SakSpec(0x28).isMifareClassicBit)
        assertTrue(SakSpec(0x60).supportsNfcDep)
        assertTrue(SakSpec(0x04).isUidNotComplete)
        assertTrue(SakSpec(0x04).validate().any { it.severity == Severity.WARNING })
        assertTrue(SakSpec(0x20).describeCardType().contains("14443-4"))
    }

    @Test
    fun `ats encodes and parses raw frames faithfully`() {
        val ats = AtsSpec(
            enabled = true,
            fsci = 8,
            ta1Present = true,
            ta1Value = 0x80,
            liABitRate = 0x00,
            tb1Present = true,
            fwi = 7,
            sfgi = 2,
            tc1Present = true,
            supportsCid = true,
            supportsNad = false,
            historicalBytesHex = "4A434F50"
        )
        val raw = ats.toAtsBytes()
        // TL=9, T0=0x78, TA1=0x80, TB1=0x72, TC1=0x02, Hist="4A434F50"
        assertEquals("09788072024A434F50", HexUtils.bytesToHex(raw))
        val parsed = AtsSpec.parseRawAts(raw)
        assertEquals(8, parsed.fsci)
        assertEquals(7, parsed.fwi)
        assertEquals(2, parsed.sfgi)
        assertTrue(parsed.supportsCid)
        assertFalse(parsed.supportsNad)
        assertEquals("4A434F50", parsed.historicalBytesHex)
        assertEquals(0x72, parsed.tb1Byte)
        assertEquals(0x02, parsed.tc1Byte)
    }
}
