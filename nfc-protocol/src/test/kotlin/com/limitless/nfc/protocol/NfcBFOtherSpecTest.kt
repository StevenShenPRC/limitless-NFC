package com.limitless.nfc.protocol

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test

class NfcBFOtherSpecTest {

    @Test
    fun `nfcB builds 12-byte atqb and validates fields`() {
        val spec = NfcBSpec(
            enabled = true,
            pupiHex = "11223344",
            applicationDataHex = "AABBCCDD",
            sensbInfo = 0x01,
            sfgi = 0x03,
            fwiAdcFo = 0x85,
            bitRate = 0x02,
            higherLayerResponseHex = "009000"
        )
        assertTrue(spec.validate().none { it.severity == Severity.ERROR })
        val atqb = spec.buildAtqbPayload()
        assertEquals(12, atqb.size)
        assertEquals("11223344AABBCCDD02018530", HexUtils.bytesToHex(atqb))
        assertEquals(8, spec.fwi)
        assertEquals(1, spec.adc)
        assertEquals(1, spec.fo)
    }

    @Test
    fun `nfcF builds nci10 and nci20 slots and blocks`() {
        val spec = NfcFSpec(
            enabled = true,
            slots = listOf(
                T3tIdentifierSlot(slotIndex = 1, systemCodeHex = "88B4", idmHex = "012E001122334455"),
                T3tIdentifierSlot(slotIndex = 2, systemCodeHex = "0003", idmHex = "0101AABBCCDDEEFF")
            ),
            pmmHex = "00F1000000014300",
            issuerDfcHex = "0068",
            spad0Hex = "11223344556677889900AABBCCDDEEFF"
        )
        assertEquals(0x0003, spec.computeSlotFlagsMask())
        assertEquals(10, spec.slots[0].toNciValueBytes(null).size)
        assertEquals(18, spec.slots[0].toNciValueBytes(HexUtils.hexToBytes(spec.pmmHex)).size)

        val pmm = spec.parsePmm()
        assertNotNull(pmm)
        assertEquals("00F1", pmm!!.icCode)

        val blk00 = spec.buildBlockData(0x00)
        assertEquals("11223344556677889900AABBCCDDEEFF", HexUtils.bytesToHex(blk00))

        val blk82 = spec.buildBlockData(0x82)
        assertArrayEquals(HexUtils.hexToBytes("012E001122334455"), blk82.copyOfRange(0, 8))
        assertArrayEquals(HexUtils.hexToBytes("0068"), blk82.copyOfRange(8, 10))

        val blk83 = spec.buildBlockData(0x83)
        assertArrayEquals(HexUtils.hexToBytes("012E001122334455"), blk83.copyOfRange(0, 8))
        assertArrayEquals(HexUtils.hexToBytes("00F1000000014300"), blk83.copyOfRange(8, 16))
    }

    @Test
    fun `manufacturer registry identifies nxp st and fudan`() {
        assertEquals("NXP Semiconductors", ManufacturerRegistry.findIcManufacturer(0x04).name)
        assertEquals("STMicroelectronics", ManufacturerRegistry.findIcManufacturer(0x02).name)
        assertEquals("Shanghai Fudan Microelectronics", ManufacturerRegistry.findIcManufacturer(0x1D).name)
        val desc = ManufacturerRegistry.extractNfcAUidManufacturerInfo(HexUtils.hexToBytes("1D010203040506"))
        assertTrue(desc.contains("Fudan"))
    }
}
