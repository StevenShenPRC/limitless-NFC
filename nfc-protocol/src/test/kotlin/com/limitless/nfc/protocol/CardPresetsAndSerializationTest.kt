package com.limitless.nfc.protocol

import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class CardPresetsAndSerializationTest {

    private val json = Json {
        prettyPrint = false
        encodeDefaults = true
        ignoreUnknownKeys = true
    }

    @Test
    fun `all built-in presets validate without errors and survive json roundtrip`() {
        assertTrue(CardPresets.all.size >= 12)
        val encoded = json.encodeToString(CardPresets.all)
        val decoded = json.decodeFromString<List<NfcCardProfile>>(encoded)
        assertEquals(CardPresets.all.size, decoded.size)

        for (profile in decoded) {
            val validation = profile.validate()
            assertTrue(
                "预设 ${profile.id} 存在校验错误: ${validation.errors}",
                validation.isValid
            )
            assertTrue(profile.summaryLine().isNotBlank())
        }
    }
}
