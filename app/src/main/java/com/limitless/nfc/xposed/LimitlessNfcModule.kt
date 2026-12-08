package com.limitless.nfc.xposed

import android.app.Application
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.net.Uri
import android.nfc.cardemulation.NfcFCardEmulation
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.util.Base64
import android.util.Log
import io.github.libxposed.api.XposedModule
import io.github.libxposed.api.XposedModuleInterface.ModuleLoadedParam
import io.github.libxposed.api.XposedModuleInterface.PackageLoadedParam
import org.luckypray.dexkit.DexKitBridge
import java.lang.reflect.Method

/**
 * Limitless NFC LSPosed 模块入口（基于 libxposed API 102 + DexKit + ShadowHook）。
 * 作用域：`com.android.nfc`（在部分 MIUI/HyperOS 上承载或交互 `com.miui.nfc`）。
 */
class LimitlessNfcModule : XposedModule() {

    companion object {
        private const val TAG = "LimitlessNFC-Xposed"
        private const val TARGET_NFC_PKG = "com.android.nfc"
        private const val SELF_PKG = "com.limitless.nfc"
        private const val PROVIDER_AUTHORITY = "com.limitless.nfc.configprovider"
        private const val MIUI_TSM_PKG = "com.miui.tsmclient"

        const val ACTION_CONFIG_UPDATED = "com.limitless.nfc.ACTION_CONFIG_UPDATED"
        const val ACTION_FORCE_REAPPLY = "com.limitless.nfc.ACTION_FORCE_REAPPLY"
        const val ACTION_NFC_HOOKED = "com.limitless.nfc.ACTION_NFC_HOOKED"
    }

    enum class HookState(val code: Int, val label: String) {
        NOT_ATTEMPTED(0, "未尝试"),
        INSTALLED(1, "已挂载"),
        WAITING_NCI(2, "等待 NCI 加载"),
        NO_SYMBOL(3, "未找到符号"),
        HOOK_FAILED(4, "Hook 失败"),
        JNI_UNAVAILABLE(5, "Native 库未加载");

        companion object {
            fun fromCode(code: Int): HookState = entries.firstOrNull { it.code == code } ?: NOT_ATTEMPTED
        }
    }

    private data class ResolvedHooks(
        val isInForegroundMethods: List<Method>,
        val entryOnCreateMethods: List<Method>,
        val applyRoutingMethods: List<Method>
    )

    @Volatile
    private var nativeLoaded = false

    @Volatile
    private var receiverRegistered = false

    @Volatile
    private var configActive = false

    @Volatile
    private var blockOemPopup = true

    @Volatile
    private var nfcServiceInstance: Any? = null

    @Volatile
    private var applyRoutingMethod: Method? = null

    override fun onModuleLoaded(param: ModuleLoadedParam) {
        Log.i(TAG, "Loaded in process=${param.processName}")
    }

    override fun onPackageLoaded(param: PackageLoadedParam) {
        if (param.packageName != TARGET_NFC_PKG) return
        Log.i(TAG, "Attached to $TARGET_NFC_PKG pid=${android.os.Process.myPid()}")

        hookNfcFValidation(param)
        val resolved = resolveHooksWithDexKit(param)
        hookForegroundValidation(resolved?.isInForegroundMethods.orEmpty())
        hookEntryPoints(resolved?.entryOnCreateMethods.orEmpty())
        captureNfcServiceForHotReload(resolved?.applyRoutingMethods.orEmpty())
        hookMiuiSwipePopup()
    }

    private fun resolveHooksWithDexKit(param: PackageLoadedParam): ResolvedHooks? {
        val apkPath = param.applicationInfo.sourceDir?.takeIf { it.isNotBlank() } ?: return null
        if (!loadModuleNativeLibrary("dexkit")) return null

        return runCatching {
            DexKitBridge.create(apkPath).use { bridge ->
                val fgMethods = bridge.findMethod {
                    matcher {
                        name = "isInForeground"
                        returnType = "boolean"
                        paramTypes("int")
                    }
                }.mapNotNull { runCatching { it.getMethodInstance(param.defaultClassLoader) }.getOrNull() }

                val appOnCreate = bridge.findClass {
                    matcher { superClass = "android.app.Application" }
                }.flatMap { cls ->
                    cls.findMethod {
                        matcher {
                            name = "onCreate"
                            paramCount = 0
                        }
                    }
                }.mapNotNull { runCatching { it.getMethodInstance(param.defaultClassLoader) }.getOrNull() }

                val nfcSvcOnCreate = bridge.findMethod {
                    matcher {
                        name = "onCreate"
                        paramCount = 0
                        usingStrings("NfcService")
                    }
                }.mapNotNull { runCatching { it.getMethodInstance(param.defaultClassLoader) }.getOrNull() }

                val applyRouting = bridge.findMethod {
                    matcher {
                        name = "applyRouting"
                        paramTypes("boolean")
                    }
                }.mapNotNull { runCatching { it.getMethodInstance(param.defaultClassLoader) }.getOrNull() }

                ResolvedHooks(
                    isInForegroundMethods = fgMethods,
                    entryOnCreateMethods = (appOnCreate + nfcSvcOnCreate).distinct(),
                    applyRoutingMethods = applyRouting
                )
            }
        }.onFailure { e ->
            Log.w(TAG, "DexKit scan failed: ${e.message}")
        }.getOrNull()
    }

    /** 解除系统 NfcFCardEmulation 对 System Code 与 NFCID2 前缀（如 012E/0101）的白名单校验。 */
    private fun hookNfcFValidation(param: PackageLoadedParam) {
        runCatching {
            val cls = Class.forName(NfcFCardEmulation::class.java.name, false, param.defaultClassLoader)
            hook(cls.getDeclaredMethod("isValidSystemCode", String::class.java)).intercept { chain ->
                Log.d(TAG, "isValidSystemCode(${chain.args.firstOrNull()}) -> true")
                syncConfigAndPushBroadcast(nfcContext())
                true
            }
            hook(cls.getDeclaredMethod("isValidNfcid2", String::class.java)).intercept { chain ->
                Log.d(TAG, "isValidNfcid2(${chain.args.firstOrNull()}) -> true")
                true
            }
        }.onFailure { e ->
            Log.e(TAG, "Validation hook failed: ${e.message}")
        }
    }

    /** 放行 Limitless NFC UID 的前台校验，支持后台切卡与快捷设置触发。 */
    private fun hookForegroundValidation(methods: List<Method>) {
        for (method in methods) {
            runCatching {
                hook(method).intercept { chain ->
                    val uid = chain.args.firstOrNull() as? Int
                    val selfUid = runCatching {
                        nfcContext()?.packageManager?.getPackageUid(SELF_PKG, 0)
                    }.getOrNull()
                    if (uid != null && selfUid != null && uid == selfUid) true else chain.proceed()
                }
            }
        }
    }

    private fun hookEntryPoints(entryMethods: List<Method>) {
        val fallback = runCatching { Application::class.java.getDeclaredMethod("onCreate") }.getOrNull()
        val targets = (entryMethods + listOfNotNull(fallback)).distinct()

        for (method in targets) {
            runCatching {
                hook(method).intercept { chain ->
                    val res = chain.proceed()
                    val ctx = nfcContext() ?: chain.thisObject as? Context
                    registerReceivers(ctx)
                    syncConfigAndPushBroadcast(ctx)
                    res
                }
            }
        }
    }

    /** 捕获 NfcService 实例及 applyRouting(boolean) 方法，支持免重启热应用全部射频参数。 */
    private fun captureNfcServiceForHotReload(methods: List<Method>) {
        for (method in methods) {
            runCatching {
                hook(method).intercept { chain ->
                    if (chain.thisObject != null) {
                        nfcServiceInstance = chain.thisObject
                        applyRoutingMethod = method.apply { isAccessible = true }
                    }
                    chain.proceed()
                }
            }
        }
    }

    /** 在模拟激活状态下拦截 MIUI / HyperOS 等厂商的刷卡自动弹窗抢占前台。 */
    private fun hookMiuiSwipePopup() {
        runCatching {
            val method = Class.forName("android.app.ContextImpl")
                .getDeclaredMethod("startService", Intent::class.java)
            hook(method).intercept { chain ->
                val intent = chain.args.firstOrNull() as? Intent
                if (configActive && blockOemPopup &&
                    intent?.`package` == MIUI_TSM_PKG &&
                    intent.getStringExtra("event_source") == "key_rf_on"
                ) {
                    Log.i(TAG, "Dropped OEM swipe-card popup while custom card active")
                    null
                } else {
                    chain.proceed()
                }
            }
        }.onFailure { e ->
            Log.d(TAG, "OEM popup hook unavailable: ${e.message}")
        }
    }

    private fun registerReceivers(ctx: Context?) {
        val context = ctx ?: return
        if (receiverRegistered) return
        val receiver = object : BroadcastReceiver() {
            override fun onReceive(c: Context, intent: Intent) {
                when (intent.action) {
                    ACTION_CONFIG_UPDATED -> syncConfigAndPushBroadcast(c)
                    ACTION_FORCE_REAPPLY -> {
                        syncConfigAndPushBroadcast(c)
                        triggerApplyRoutingHotReload()
                    }
                }
            }
        }
        runCatching {
            val filter = IntentFilter().apply {
                addAction(ACTION_CONFIG_UPDATED)
                addAction(ACTION_FORCE_REAPPLY)
            }
            if (Build.VERSION.SDK_INT >= 33) {
                context.registerReceiver(receiver, filter, Context.RECEIVER_EXPORTED)
            } else {
                @Suppress("UnspecifiedRegisterReceiverFlag")
                context.registerReceiver(receiver, filter)
            }
            receiverRegistered = true
        }.onFailure { e ->
            Log.w(TAG, "Cannot register config receiver: ${e.message}")
        }
    }

    private fun triggerApplyRoutingHotReload() {
        val svc = nfcServiceInstance ?: return
        val method = applyRoutingMethod ?: return
        runCatching {
            method.invoke(svc, true)
            Log.i(TAG, "Triggered NfcService.applyRouting(true) hot reload")
        }.onFailure { e ->
            Log.w(TAG, "Hot reload applyRouting(true) failed: ${e.message}")
        }
    }

    @Synchronized
    private fun syncConfigAndPushBroadcast(ctx: Context?) {
        val context = ctx ?: return
        if (!ensureNativeInjected()) {
            sendStatusBroadcast(context, intArrayOf(HookState.JNI_UNAVAILABLE.code, 0, 0, 0, 0), null)
            return
        }

        val logLevel = queryInt(context, "log_level", 3)
        runCatching { nativeSetLogLevel(logLevel) }

        blockOemPopup = queryInt(context, "block_oem_popup", 1) == 1

        val blobB64 = queryString(context, "config_blob")
        val blobBytes = if (!blobB64.isNullOrBlank()) {
            runCatching { Base64.decode(blobB64, Base64.NO_WRAP) }.getOrNull()
        } else {
            null
        }
        configActive = blobBytes != null && blobBytes.size >= 16 && (blobBytes[5].toInt() and 0x01) != 0
        runCatching { nativeUpdateConfig(blobBytes) }

        runCatching { nativeInitHooks() }
        val states = runCatching { nativeGetHookStates() }.getOrDefault(IntArray(5))
        val snap = runCatching { nativeGetDiagSnapshot() }.getOrNull()
        sendStatusBroadcast(context, states, snap)
    }

    private fun ensureNativeInjected(): Boolean {
        if (nativeLoaded) return true
        if (!loadModuleNativeLibrary("limitless_nci")) return false
        nativeLoaded = true
        runCatching { nativeInitHooks() }
        return true
    }

    private fun sendStatusBroadcast(ctx: Context, states: IntArray, diagSnap: String?) {
        val token = queryString(ctx, "nonce") ?: return
        runCatching {
            ctx.sendBroadcast(
                Intent(ACTION_NFC_HOOKED)
                    .setPackage(SELF_PKG)
                    .putExtra("hook_states", states)
                    .putExtra("diag_snapshot", diagSnap)
                    .putExtra("hot_reload_ready", nfcServiceInstance != null && applyRoutingMethod != null)
                    .putExtra("token", token)
            )
        }
    }

    private fun queryString(ctx: Context, path: String): String? = runCatching {
        ctx.contentResolver.query(
            Uri.parse("content://$PROVIDER_AUTHORITY/$path"), null, null, null, null
        )?.use { c -> if (c.moveToFirst()) c.getString(0) else null }
    }.getOrNull()

    private fun queryInt(ctx: Context, path: String, defaultValue: Int): Int = runCatching {
        ctx.contentResolver.query(
            Uri.parse("content://$PROVIDER_AUTHORITY/$path"), null, null, null, null
        )?.use { c -> if (c.moveToFirst()) c.getInt(0) else defaultValue } ?: defaultValue
    }.getOrDefault(defaultValue)

    private fun nfcContext(): Context? = runCatching {
        Class.forName("android.app.ActivityThread")
            .getDeclaredMethod("currentApplication").invoke(null) as? Context
    }.getOrNull()

    private fun loadModuleNativeLibrary(libName: String): Boolean {
        if (runCatching { System.loadLibrary(libName) }.isSuccess) return true
        val appInfo = runCatching { getModuleApplicationInfo() }.getOrNull()
        val nativeDir = appInfo?.nativeLibraryDir?.takeIf { it.isNotBlank() }
        val sourceDir = appInfo?.sourceDir?.takeIf { it.isNotBlank() }
        val loader = LimitlessNfcModule::class.java.classLoader
        val soName = "lib$libName.so"
        val paths = listOfNotNull(
            nativeDir?.let { "$it/$soName" },
            sourceDir?.let { "$it!/lib/arm64-v8a/$soName" }
        )

        val nativeLoadMethod = runCatching {
            Runtime::class.java.getDeclaredMethod("nativeLoad", String::class.java, ClassLoader::class.java)
                .apply { isAccessible = true }
        }.getOrNull()

        for (path in paths) {
            if (nativeLoadMethod != null &&
                runCatching { nativeLoadMethod.invoke(Runtime.getRuntime(), path, loader) }.isSuccess
            ) {
                return true
            }
            if (runCatching { System.load(path) }.isSuccess) return true
        }
        Log.e(TAG, "Failed to load $soName from module APK/nativeDir")
        return false
    }

    @Suppress("unused")
    private fun onNativeHookState(code: Int) {
        Log.i(TAG, "Native hook state transition -> ${HookState.fromCode(code)}")
        Handler(Looper.getMainLooper()).post { syncConfigAndPushBroadcast(nfcContext()) }
    }

    private external fun nativeInitHooks(): Int
    private external fun nativeUpdateConfig(configBytes: ByteArray?): Boolean
    private external fun nativeSetLogLevel(level: Int)
    private external fun nativeGetHookStates(): IntArray
    private external fun nativeGetDiagSnapshot(): String?
}
