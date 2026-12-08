package com.limitless.nfc.nfc

import com.limitless.nfc.protocol.NfcCardProfile
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

data class FrameTraceEvent(
    val timestamp: String,
    val channel: String,
    val direction: String,
    val payloadHex: String,
    val summary: String
)

/**
 * 内存级实时抓包日志与活跃卡片快速缓存（供 HostApduService / HostNfcFService 零延迟应答）。
 */
object NfcDiagStore {
    private const val MAX_EVENTS = 120
    private val timeFmt = SimpleDateFormat("HH:mm:ss.SSS", Locale.ROOT)

    private val _events = MutableStateFlow<List<FrameTraceEvent>>(emptyList())
    val eventsFlow: StateFlow<List<FrameTraceEvent>> = _events.asStateFlow()

    @Volatile
    var activeProfileSnapshot: NfcCardProfile? = null

    @Volatile
    var cardGeneration: Int = 0
        private set

    fun setActiveProfile(profile: NfcCardProfile?) {
        activeProfileSnapshot = profile
        cardGeneration++
    }

    fun recordFrame(channel: String, direction: String, payloadHex: String, summary: String) {
        val evt = FrameTraceEvent(
            timestamp = timeFmt.format(Date()),
            channel = channel,
            direction = direction,
            payloadHex = payloadHex,
            summary = summary
        )
        _events.value = (listOf(evt) + _events.value).take(MAX_EVENTS)
    }

    fun clearEvents() {
        _events.value = emptyList()
    }
}
