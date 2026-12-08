package com.limitless.nfc.system

import android.content.Context
import android.nfc.NfcAdapter
import com.limitless.nfc.util.LimitlessLog
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.withContext
import org.lsposed.hiddenapibypass.HiddenApiBypass

/**
 * Root 兜底 NFC 服务重启工具，并在重启后通过 HiddenApiBypass 清理当前进程过期的静态 Binder 代理缓存。
 */
object NfcRestart {

    private const val TAG = "LimitlessNFC-Restart"

    data class RestartResult(
        val oldPid: Int?,
        val newPid: Int?,
        val nfcReady: Boolean,
        val cacheCleared: Boolean
    )

    fun getNfcPid(): Int? = runCatching {
        val proc = Runtime.getRuntime().exec(arrayOf("su", "-c", "pidof com.android.nfc || pgrep -x com.android.nfc"))
        val out = proc.inputStream.bufferedReader().readText().trim()
        proc.waitFor()
        out.split(Regex("\\s+")).firstOrNull { it.isNotBlank() }?.toIntOrNull()
    }.getOrNull()

    suspend fun restartNfcService(context: Context): RestartResult = withContext(Dispatchers.IO) {
        val oldPid = getNfcPid()
        LimitlessLog.i(TAG, "Starting Root NFC restart, oldPid=$oldPid")
        runSu("killall com.android.nfc 2>/dev/null || pkill -x com.android.nfc 2>/dev/null")
        delay(500)
        runSu("svc nfc disable")
        delay(500)
        runSu("svc nfc enable")
        delay(700)

        val cleared = clearNfcBinderCaches()
        var ready = false
        for (i in 0 until 15) {
            val adapter = runCatching { NfcAdapter.getDefaultAdapter(context) }.getOrNull()
            if (adapter?.isEnabled == true) {
                ready = true
                break
            }
            delay(400)
        }
        val newPid = getNfcPid()
        LimitlessLog.i(TAG, "Finished Root NFC restart: $oldPid -> $newPid, ready=$ready, cacheCleared=$cleared")
        RestartResult(oldPid, newPid, ready, cleared)
    }

    private fun runSu(cmd: String) {
        runCatching {
            val proc = Runtime.getRuntime().exec(arrayOf("su", "-c", cmd))
            val exit = proc.waitFor()
            LimitlessLog.d(TAG, "su cmd [$cmd] exit=$exit")
        }.onFailure { e ->
            LimitlessLog.w(TAG, "su cmd [$cmd] failed", e)
        }
    }

    fun clearNfcBinderCaches(): Boolean {
        runCatching { HiddenApiBypass.setHiddenApiExemptions("L") }
        var cleared = false

        fun clearMap(cls: String, fieldName: String) {
            runCatching {
                val f = Class.forName(cls).getDeclaredField(fieldName).apply { isAccessible = true }
                (f.get(null) as? MutableMap<*, *>)?.clear()
                cleared = true
            }.onFailure { LimitlessLog.w(TAG, "clearMap $cls.$fieldName failed", it) }
        }

        fun clearStatic(cls: String, fieldName: String) {
            runCatching {
                val f = Class.forName(cls).getDeclaredField(fieldName).apply { isAccessible = true }
                f.set(null, null)
                cleared = true
            }.onFailure { LimitlessLog.w(TAG, "clearStatic $cls.$fieldName failed", it) }
        }

        clearMap("android.nfc.cardemulation.NfcFCardEmulation", "sCardEmus")
        clearMap("android.nfc.cardemulation.CardEmulation", "sCardEmus")
        clearStatic("android.nfc.cardemulation.NfcFCardEmulation", "sService")
        clearStatic("android.nfc.cardemulation.CardEmulation", "sService")
        return cleared
    }
}
