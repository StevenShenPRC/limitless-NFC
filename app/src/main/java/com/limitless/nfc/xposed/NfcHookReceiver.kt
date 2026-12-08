package com.limitless.nfc.xposed

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import com.limitless.nfc.system.LimitlessConfigProvider

class NfcHookReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        if (intent.action != LimitlessNfcModule.ACTION_NFC_HOOKED) return
        val token = intent.getStringExtra("token") ?: return
        if (token != LimitlessConfigProvider.NONCE) return

        val states = intent.getIntArrayExtra("hook_states") ?: IntArray(5)
        val diagSnap = intent.getStringExtra("diag_snapshot")
        val hotReloadReady = intent.getBooleanExtra("hot_reload_ready", false)
        XposedState.updateFromNfcPing(states, diagSnap, hotReloadReady)
    }
}
