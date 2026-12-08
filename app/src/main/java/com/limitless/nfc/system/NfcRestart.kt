package com.limitless.nfc.system

import android.content.Context
import android.nfc.NfcAdapter
import android.util.Log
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
        val proc = Runtime.getRuntime().exec(arrayOf("su", "-c", "pgrep -f com.android.nfc"))
        val out = proc.inputStream.bufferedReader().readText().trim()
        proc.waitFor()
        out.lines().firstOrNull { it.isNotBlank() }?.trim()?.toIntOrNull()
    }.getOrNull()

    suspend fun restartNfcService(context: Context): RestartResult = withContext(Dispatchers.IO) {
        val oldPid = getNfcPid()
        runCatching { Runtime.getRuntime().exec(arrayOf("su", "-c", "pkill -f com.android.nfc")).waitFor() }
        delay(500)
        runCatching { Runtime.getRuntime().exec(arrayOf("su", "-c", "svc nfc disable")).waitFor() }
        delay(500)
        runCatching { Runtime.getRuntime().exec(arrayOf("su", "-c", "svc nfc enable")).waitFor() }
        delay(600)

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
        RestartResult(oldPid, newPid, ready, cleared)
    }

    fun clearNfcBinderCaches(): Boolean {
        runCatching { HiddenApiBypass.setHiddenApiExemptions("L") }
        var cleared = false

        fun clearMap(cls: String, fieldName: String) {
            runCatching {
                val f = Class.forName(cls).getDeclaredField(fieldName).apply { isAccessible = true }
                (f.get(null) as? MutableMap<*, *>)?.clear()
                cleared = true
            }.onFailure { Log.w(TAG, "clearMap $cls.$fieldName: ${it.message}") }
        }

        fun clearStatic(cls: String, fieldName: String) {
            runCatching {
                val f = Class.forName(cls).getDeclaredField(fieldName).apply { isAccessible = true }
                f.set(null, null)
                cleared = true
            }.onFailure { Log.w(TAG, "clearStatic $cls.$fieldName: ${it.message}") }
        }

        clearMap("android.nfc.cardemulation.NfcFCardEmulation", "sCardEmus")
        clearMap("android.nfc.cardemulation.CardEmulation", "sCardEmus")
        clearStatic("android.nfc.cardemulation.NfcFCardEmulation", "sService")
        clearStatic("android.nfc.cardemulation.CardEmulation", "sService")
        return cleared
    }
}
