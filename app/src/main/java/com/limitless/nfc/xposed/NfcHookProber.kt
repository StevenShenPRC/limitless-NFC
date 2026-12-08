package com.limitless.nfc.xposed

import android.content.ComponentName
import android.content.Context
import android.nfc.NfcAdapter
import android.nfc.cardemulation.NfcFCardEmulation
import com.limitless.nfc.nfc.LimitlessNfcFService

/**
 * 使用股票 Android 原生一定会拒绝的系统码 "FFFF" 探测 com.android.nfc 内的 Xposed 验证钩子是否已生效，
 * 并立即恢复原有的 System Code 注册。
 */
object NfcHookProber {
    fun probeSystemCodeHook(context: Context): Boolean {
        val adapter = NfcAdapter.getDefaultAdapter(context) ?: return false
        val emu = runCatching { NfcFCardEmulation.getInstance(adapter) }.getOrNull() ?: return false
        val component = ComponentName(context, LimitlessNfcFService::class.java)
        val prev = runCatching { emu.getSystemCodeForService(component) }.getOrNull()

        return runCatching {
            val accepted = emu.registerSystemCodeForService(component, "FFFF")
            runCatching {
                emu.unregisterSystemCodeForService(component)
                if (!prev.isNullOrBlank() && !prev.equals("NULL", ignoreCase = true)) {
                    emu.registerSystemCodeForService(component, prev)
                }
            }
            accepted
        }.getOrDefault(false)
    }
}
