package com.limitless.nfc

import android.app.Application
import com.limitless.nfc.xposed.XposedState
import io.github.libxposed.service.XposedService
import io.github.libxposed.service.XposedServiceHelper

class LimitlessNfcApp : Application(), XposedServiceHelper.OnServiceListener {

    override fun onCreate() {
        super.onCreate()
        XposedState.reset()
        XposedServiceHelper.registerListener(this)
    }

    override fun onServiceBind(service: XposedService) {
        val name = runCatching { service.frameworkName }.getOrDefault("LSPosed")
        val ver = runCatching { service.frameworkVersion }.getOrDefault("")
        val hooked = runCatching {
            service.getRunningTargets().any { it.processName == "com.android.nfc" }
        }.getOrDefault(false)
        XposedState.setFrameworkInfo(name, ver, hooked)
    }

    override fun onServiceDied(service: XposedService) {
        XposedState.reset()
    }
}
