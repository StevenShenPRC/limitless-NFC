package com.limitless.nfc.xposed

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import com.limitless.nfc.system.LimitlessConfigProvider
import com.limitless.nfc.util.LimitlessLog

class NfcHookReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        if (intent.action != LimitlessNfcModule.ACTION_NFC_HOOKED) return
        val token = intent.getStringExtra("token") ?: return
        if (token != LimitlessConfigProvider.NONCE) {
            LimitlessLog.w("LimitlessNFC-Recv", "Ignored ACTION_NFC_HOOKED with mismatched nonce")
            return
        }

        val states = intent.getIntArrayExtra("hook_states") ?: IntArray(XposedState.HOOK_COUNT)
        val diagSnap = intent.getStringExtra("diag_snapshot")
        val hotReloadReady = intent.getBooleanExtra("hot_reload_ready", false)
        val nativeLogs = intent.getStringExtra("native_logs")
        val xposedTrace = intent.getStringExtra("xposed_trace")
        LimitlessLog.i(
            "LimitlessNFC-Recv",
            "NFC ping: states=${states.joinToString(",")} hotReload=$hotReloadReady snap=$diagSnap"
        )
        XposedState.updateFromNfcPing(states, diagSnap, hotReloadReady, nativeLogs, xposedTrace)
    }
}
