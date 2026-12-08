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
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.concurrent.Executors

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

    @Volatile
    private var nfcClassLoader: ClassLoader? = null

    private val hotReloadExecutor = Executors.newSingleThreadExecutor()
    private val mainHandler = Handler(Looper.getMainLooper())

    private val traceLock = Any()
    private val traceBuffer = ArrayDeque<String>(80)
    private val traceFmt = ThreadLocal.withInitial {
        SimpleDateFormat("HH:mm:ss.SSS", Locale.US)
    }

    private fun trace(msg: String) {
        Log.i(TAG, msg)
        val ts = traceFmt.get()?.format(Date()) ?: "--:--:--.---"
        synchronized(traceLock) {
            if (traceBuffer.size >= 80) traceBuffer.removeFirst()
            traceBuffer.addLast("[$ts] $msg")
        }
    }

    private fun dumpTrace(): String = synchronized(traceLock) {
        traceBuffer.joinToString("\n")
    }

    override fun onModuleLoaded(param: ModuleLoadedParam) {
        Log.i(TAG, "Loaded in process=${param.processName}")
    }

    override fun onPackageLoaded(param: PackageLoadedParam) {
        if (param.packageName != TARGET_NFC_PKG) return
        nfcClassLoader = param.defaultClassLoader
        trace("Attached to $TARGET_NFC_PKG pid=${android.os.Process.myPid()}")

        hookNfcFValidation(param)
        val resolved = resolveHooksWithDexKit(param)
        hookForegroundValidation(resolved?.isInForegroundMethods.orEmpty())
        hookEntryPoints(resolved?.entryOnCreateMethods.orEmpty())
        captureNfcServiceForHotReload(resolved?.applyRoutingMethods.orEmpty())
        hookMiuiSwipePopup()

        // 若 NfcApplication 已在 onPackageLoaded 之前完成 onCreate，立即补挂 Receiver 并同步一次状态
        nfcContext()?.let { ctx ->
            registerReceivers(ctx)
            syncConfigAndPushBroadcast(ctx)
        }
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

                val applyRouting1 = bridge.findMethod {
                    matcher {
                        name = "applyRouting"
                        paramTypes("boolean")
                    }
                }.mapNotNull { runCatching { it.getMethodInstance(param.defaultClassLoader) }.getOrNull() }

                val applyRouting2 = bridge.findMethod {
                    matcher {
                        name = "applyRouting"
                        paramTypes("boolean", "boolean")
                    }
                }.mapNotNull { runCatching { it.getMethodInstance(param.defaultClassLoader) }.getOrNull() }

                val routingAll = (applyRouting1 + applyRouting2).distinct()
                trace("DexKit resolved: fg=${fgMethods.size} entry=${appOnCreate.size + nfcSvcOnCreate.size} applyRouting=${routingAll.size}")

                ResolvedHooks(
                    isInForegroundMethods = fgMethods,
                    entryOnCreateMethods = (appOnCreate + nfcSvcOnCreate).distinct(),
                    applyRoutingMethods = routingAll
                )
            }
        }.onFailure { e ->
            trace("DexKit scan failed: ${e.message}")
        }.getOrNull()
    }

    /** 解除系统 NfcFCardEmulation 对 System Code 与 NFCID2 前缀（如 012E/0101）的白名单校验。 */
    private fun hookNfcFValidation(param: PackageLoadedParam) {
        runCatching {
            val cls = Class.forName(NfcFCardEmulation::class.java.name, false, param.defaultClassLoader)
            hook(cls.getDeclaredMethod("isValidSystemCode", String::class.java)).intercept { chain ->
                Log.d(TAG, "isValidSystemCode(${chain.args.firstOrNull()}) -> true")
                val ctx = nfcContext()
                registerReceivers(ctx)
                syncConfigAndPushBroadcast(ctx)
                true
            }
            hook(cls.getDeclaredMethod("isValidNfcid2", String::class.java)).intercept { chain ->
                Log.d(TAG, "isValidNfcid2(${chain.args.firstOrNull()}) -> true")
                true
            }
        }.onFailure { e ->
            trace("Validation hook failed: ${e.message}")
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

    /** 捕获 NfcService 实例及 applyRouting 方法，支持免重启热应用全部射频参数。 */
    private fun captureNfcServiceForHotReload(methods: List<Method>) {
        for (method in methods) {
            runCatching {
                hook(method).intercept { chain ->
                    if (chain.thisObject != null) {
                        if (nfcServiceInstance == null) {
                            trace("Captured NfcService instance via ${method.declaringClass.simpleName}.${method.name}(${method.parameterCount})")
                        }
                        nfcServiceInstance = chain.thisObject
                        applyRoutingMethod = method.apply { isAccessible = true }
                    }
                    chain.proceed()
                }
            }
        }
    }

    /** 主动反射 NfcService.getInstance()/sService，兜底未触发过 applyRouting 拦截时的热重载。 */
    private fun tryResolveNfcServiceDirect() {
        if (nfcServiceInstance != null && applyRoutingMethod != null) return
        val cl = nfcClassLoader ?: nfcContext()?.classLoader ?: return
        runCatching {
            val svcCls = Class.forName("com.android.nfc.NfcService", false, cl)
            if (nfcServiceInstance == null) {
                val inst = runCatching {
                    svcCls.getDeclaredMethod("getInstance").apply { isAccessible = true }.invoke(null)
                }.getOrNull() ?: runCatching {
                    svcCls.getDeclaredField("sService").apply { isAccessible = true }.get(null)
                }.getOrNull()
                if (inst != null) {
                    nfcServiceInstance = inst
                    trace("Resolved NfcService via direct reflection")
                }
            }
            if (applyRoutingMethod == null) {
                val m = runCatching {
                    svcCls.getDeclaredMethod("applyRouting", Boolean::class.javaPrimitiveType)
                }.getOrNull() ?: runCatching {
                    svcCls.getDeclaredMethod(
                        "applyRouting",
                        Boolean::class.javaPrimitiveType,
                        Boolean::class.javaPrimitiveType
                    )
                }.getOrNull()
                if (m != null) {
                    applyRoutingMethod = m.apply { isAccessible = true }
                    trace("Resolved NfcService.applyRouting(${m.parameterCount}) via direct reflection")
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
                    trace("Dropped OEM swipe-card popup while custom card active")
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
        val context = ctx?.applicationContext ?: ctx ?: return
        if (receiverRegistered) return
        synchronized(this) {
            if (receiverRegistered) return
            val receiver = object : BroadcastReceiver() {
                override fun onReceive(c: Context, intent: Intent) {
                    trace("Broadcast received: ${intent.action}")
                    when (intent.action) {
                        ACTION_CONFIG_UPDATED -> syncConfigAndPushBroadcast(c)
                        ACTION_FORCE_REAPPLY -> {
                            syncConfigAndPushBroadcast(c)
                            triggerApplyRoutingHotReload(c)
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
                trace("Registered config BroadcastReceiver in ${context.packageName}")
            }.onFailure { e ->
                trace("Cannot register config receiver: ${e.message}")
            }
        }
    }

    private fun triggerApplyRoutingHotReload(ctx: Context) {
        hotReloadExecutor.execute {
            tryResolveNfcServiceDirect()
            val svc = nfcServiceInstance
            val method = applyRoutingMethod
            if (svc == null || method == null) {
                trace("Hot reload skipped: svc=${svc != null}, method=${method != null}")
                return@execute
            }
            runCatching {
                when (method.parameterCount) {
                    1 -> method.invoke(svc, true)
                    2 -> method.invoke(svc, true, false)
                    else -> method.invoke(svc)
                }
                trace("Triggered NfcService.applyRouting(${method.parameterCount}) hot reload")
            }.onFailure { e ->
                trace("Hot reload applyRouting failed: ${e.cause?.message ?: e.message}")
            }
            // 等待 NfcService 异步调度到 NCI 层后再次刷新快照给 UI
            mainHandler.postDelayed({
                val states = runCatching { nativeGetHookStates() }.getOrDefault(IntArray(4))
                val snap = runCatching { nativeGetDiagSnapshot() }.getOrNull()
                val nLogs = runCatching { nativeGetNativeLogs() }.getOrNull()
                sendStatusBroadcast(ctx, states, snap, nLogs)
            }, 300L)
        }
    }

    @Synchronized
    private fun syncConfigAndPushBroadcast(ctx: Context?) {
        val context = ctx ?: return
        registerReceivers(context)

        if (!ensureNativeInjected()) {
            sendStatusBroadcast(context, intArrayOf(HookState.JNI_UNAVAILABLE.code, 0, 0, 0), null, null)
            return
        }

        val logLevel = queryInt(context, "log_level", 3)
        runCatching { nativeSetLogLevel(logLevel) }

        blockOemPopup = queryInt(context, "block_oem_popup", 1) == 1
        val preDiscoverInject = queryInt(context, "pre_discover_inject", 1) == 1
        val routingRewrite = queryInt(context, "routing_rewrite", 1) == 1
        runCatching { nativeSetFeatureFlags(preDiscoverInject, routingRewrite) }

        val blobB64 = queryString(context, "config_blob")
        val blobBytes = if (!blobB64.isNullOrBlank()) {
            runCatching { Base64.decode(blobB64, Base64.NO_WRAP) }.getOrNull()
        } else {
            null
        }
        configActive = blobBytes != null && blobBytes.size >= 16 && (blobBytes[5].toInt() and 0x01) != 0
        val cfgOk = runCatching { nativeUpdateConfig(blobBytes) }.getOrDefault(false)
        trace("Synced config: blobLen=${blobBytes?.size ?: 0} active=$configActive ok=$cfgOk preInject=$preDiscoverInject routeHook=$routingRewrite")

        runCatching { nativeInitHooks() }
        tryResolveNfcServiceDirect()
        val states = runCatching { nativeGetHookStates() }.getOrDefault(IntArray(4))
        val snap = runCatching { nativeGetDiagSnapshot() }.getOrNull()
        val nLogs = runCatching { nativeGetNativeLogs() }.getOrNull()
        sendStatusBroadcast(context, states, snap, nLogs)
    }

    private fun ensureNativeInjected(): Boolean {
        if (nativeLoaded) return true
        if (!loadModuleNativeLibrary("limitless_nci")) return false
        nativeLoaded = true
        runCatching { nativeInitHooks() }
        return true
    }

    private fun sendStatusBroadcast(ctx: Context, states: IntArray, diagSnap: String?, nativeLogs: String?) {
        val token = queryString(ctx, "nonce")
        if (token == null) {
            trace("queryString(nonce) returned null; LimitlessConfigProvider unreachable")
            return
        }
        runCatching {
            ctx.sendBroadcast(
                Intent(ACTION_NFC_HOOKED)
                    .setPackage(SELF_PKG)
                    .putExtra("hook_states", states)
                    .putExtra("diag_snapshot", diagSnap)
                    .putExtra("hot_reload_ready", nfcServiceInstance != null && applyRoutingMethod != null)
                    .putExtra("native_logs", nativeLogs)
                    .putExtra("xposed_trace", dumpTrace())
                    .putExtra("token", token)
            )
        }.onFailure { e ->
            trace("sendStatusBroadcast failed: ${e.message}")
        }
    }

    private fun queryString(ctx: Context, path: String): String? = runCatching {
        ctx.contentResolver.query(
            Uri.parse("content://$PROVIDER_AUTHORITY/$path"), null, null, null, null
        )?.use { c -> if (c.moveToFirst()) c.getString(0) else null }
    }.onFailure { e ->
        Log.w(TAG, "Provider queryString($path) failed: ${e.message}")
    }.getOrNull()

    private fun queryInt(ctx: Context, path: String, defaultValue: Int): Int = runCatching {
        ctx.contentResolver.query(
            Uri.parse("content://$PROVIDER_AUTHORITY/$path"), null, null, null, null
        )?.use { c -> if (c.moveToFirst()) c.getInt(0) else defaultValue } ?: defaultValue
    }.onFailure { e ->
        Log.w(TAG, "Provider queryInt($path) failed: ${e.message}")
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
        trace("Failed to load $soName from module APK/nativeDir")
        return false
    }

    @Suppress("unused")
    private fun onNativeHookState(code: Int) {
        trace("Native hook state transition -> ${HookState.fromCode(code)}")
        mainHandler.post { syncConfigAndPushBroadcast(nfcContext()) }
    }

    private external fun nativeInitHooks(): Int
    private external fun nativeUpdateConfig(configBytes: ByteArray?): Boolean
    private external fun nativeSetLogLevel(level: Int)
    private external fun nativeSetFeatureFlags(preDiscoverInject: Boolean, routingRewrite: Boolean)
    private external fun nativeGetHookStates(): IntArray
    private external fun nativeGetDiagSnapshot(): String?
    private external fun nativeGetNativeLogs(): String?
}
