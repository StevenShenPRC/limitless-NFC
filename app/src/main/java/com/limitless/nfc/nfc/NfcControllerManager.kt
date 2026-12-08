package com.limitless.nfc.nfc

import android.app.Activity
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.nfc.NfcAdapter
import android.nfc.cardemulation.NfcFCardEmulation
import android.os.Build
import android.util.Base64
import com.limitless.nfc.protocol.HexUtils
import com.limitless.nfc.protocol.NciTlvCompiler
import com.limitless.nfc.protocol.NfcCardProfile
import com.limitless.nfc.system.LimitlessConfigProvider
import com.limitless.nfc.util.LimitlessLog
import com.limitless.nfc.xposed.LimitlessNfcModule

/**
 * 统一协调 Native NCI 参数下发（经 ContentProvider + 广播热更新）、系统 HCE-F 注册以及 Android 15+ 发现技术限制。
 */
object NfcControllerManager {

    private const val TAG = "LimitlessNFC-Ctrl"

    fun applyProfile(context: Context, profile: NfcCardProfile?, activityHost: Activity? = null) {
        if (profile == null) {
            NfcDiagStore.setActiveProfile(null)
            LimitlessConfigProvider.writeConfigBase64(context, "")
            notifyNfcProcess(context, forceReapply = true)
            clearAndroid15DiscoveryOverride(activityHost)
            return
        }

        NfcDiagStore.setActiveProfile(profile)
        val blob = NciTlvCompiler.compileBinaryConfig(profile, enabled = true)
        val b64 = Base64.encodeToString(blob, Base64.NO_WRAP)
        LimitlessConfigProvider.writeConfigBase64(context, b64)
        LimitlessLog.i(TAG, "Applied profile '${profile.name}' (${blob.size}B LNFC blob)")

        // 若启用 NFC-F，同时向系统注册 HCE-F 路由，以便阶段 2 块请求能够转发到 LimitlessNfcFService
        if (profile.nfcF.enabled) {
            syncHceFRegistration(context, profile, activityHost)
        }

        // Android 15+：当模拟纯 NFC-F 时调用官方 API 辅助锁定只监听 F，减少与系统 A 路由竞争
        if (Build.VERSION.SDK_INT >= 35 && activityHost != null &&
            profile.nfcF.enabled && !profile.nfcA.enabled && !profile.nfcB.enabled
        ) {
            runCatching {
                val adapter = NfcAdapter.getDefaultAdapter(context)
                adapter?.setDiscoveryTechnology(
                    activityHost,
                    NfcAdapter.FLAG_READER_DISABLE,
                    NfcAdapter.FLAG_LISTEN_NFC_PASSIVE_F
                )
            }
        } else {
            clearAndroid15DiscoveryOverride(activityHost)
        }

        notifyNfcProcess(context, forceReapply = true)
    }

    private fun syncHceFRegistration(context: Context, profile: NfcCardProfile, host: Activity?) {
        val adapter = NfcAdapter.getDefaultAdapter(context) ?: return
        val emu = runCatching { NfcFCardEmulation.getInstance(adapter) }.getOrNull() ?: return
        val component = ComponentName(context, LimitlessNfcFService::class.java)
        val slot = profile.nfcF.primarySlot
        val sc = HexUtils.sanitizeHex(slot.systemCodeHex).padEnd(4, '0').take(4)
        val idm = HexUtils.sanitizeHex(slot.idmHex).padEnd(16, '0').take(16)

        runCatching { host?.let { emu.disableService(it) } }
        val idmOk = runCatching { emu.setNfcid2ForService(component, idm) }.getOrDefault(false)
        var scOk = runCatching { emu.registerSystemCodeForService(component, sc) }.getOrDefault(false)
        if (!scOk) {
            scOk = runCatching { emu.registerSystemCodeForService(component, "4000") }.getOrDefault(false)
        }
        if (host != null) {
            runCatching { emu.enableService(host, component) }
        }
        LimitlessLog.i(TAG, "HCE-F sync: idmOk=$idmOk scOk=$scOk sc=$sc")
    }

    private fun clearAndroid15DiscoveryOverride(host: Activity?) {
        if (Build.VERSION.SDK_INT >= 35 && host != null) {
            runCatching { NfcAdapter.getDefaultAdapter(host)?.resetDiscoveryTechnology(host) }
        }
    }

    fun notifyNfcProcess(context: Context, forceReapply: Boolean) {
        val action = if (forceReapply) {
            LimitlessNfcModule.ACTION_FORCE_REAPPLY
        } else {
            LimitlessNfcModule.ACTION_CONFIG_UPDATED
        }
        LimitlessLog.i(TAG, "Broadcasting $action to NFC service (forceReapply=$forceReapply)")
        runCatching {
            context.sendBroadcast(Intent(action).setPackage("com.android.nfc"))
        }.onFailure { e ->
            LimitlessLog.w(TAG, "Broadcast to com.android.nfc failed", e)
        }
        val hasMiuiNfc = runCatching {
            context.packageManager.getPackageInfo("com.miui.nfc", 0)
            true
        }.getOrDefault(false)
        if (hasMiuiNfc) {
            runCatching {
                context.sendBroadcast(Intent(action).setPackage("com.miui.nfc"))
            }
        }
    }
}
