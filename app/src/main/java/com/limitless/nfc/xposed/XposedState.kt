package com.limitless.nfc.xposed

import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow

enum class FrameworkStatus {
    INACTIVE,
    NEEDS_NFC_RESTART,
    ACTIVE
}

/**
 * 进程内全局状态镜像，反映 LSPosed 框架绑定状态与 4 个 Native NCI 符号挂钩状态。
 */
object XposedState {
    const val HOOK_COUNT = 4

    private val _frameworkStatus = MutableStateFlow(FrameworkStatus.INACTIVE)
    private val _frameworkName = MutableStateFlow("")
    private val _frameworkVersion = MutableStateFlow("")
    private val _hookStates = MutableStateFlow(List(HOOK_COUNT) { LimitlessNfcModule.HookState.NOT_ATTEMPTED })
    private val _diagSnapshot = MutableStateFlow("")
    private val _hotReloadReady = MutableStateFlow(false)
    private val _nativeLogs = MutableStateFlow("")
    private val _xposedTrace = MutableStateFlow("")

    val frameworkStatusFlow: StateFlow<FrameworkStatus> = _frameworkStatus.asStateFlow()
    val frameworkNameFlow: StateFlow<String> = _frameworkName.asStateFlow()
    val frameworkVersionFlow: StateFlow<String> = _frameworkVersion.asStateFlow()
    val hookStatesFlow: StateFlow<List<LimitlessNfcModule.HookState>> = _hookStates.asStateFlow()
    val diagSnapshotFlow: StateFlow<String> = _diagSnapshot.asStateFlow()
    val hotReloadReadyFlow: StateFlow<Boolean> = _hotReloadReady.asStateFlow()
    val nativeLogsFlow: StateFlow<String> = _nativeLogs.asStateFlow()
    val xposedTraceFlow: StateFlow<String> = _xposedTrace.asStateFlow()

    @Volatile
    var frameworkConfirmed: Boolean = false
        private set

    fun setFrameworkInfo(name: String, version: String, hookedInNfcProcess: Boolean) {
        _frameworkName.value = name
        _frameworkVersion.value = version
        frameworkConfirmed = hookedInNfcProcess
        _frameworkStatus.value = if (hookedInNfcProcess) {
            FrameworkStatus.ACTIVE
        } else {
            FrameworkStatus.NEEDS_NFC_RESTART
        }
    }

    fun updateFromNfcPing(
        states: IntArray,
        diagSnap: String?,
        hotReloadReady: Boolean,
        nativeLogs: String? = null,
        xposedTrace: String? = null
    ) {
        // 已通过 NONCE 验签，证明 com.android.nfc 进程内模块处于存活状态；即便 NFC 重启过也直接确认激活
        frameworkConfirmed = true
        _hookStates.value = List(HOOK_COUNT) { idx ->
            val code = states.getOrElse(idx) { 0 }
            LimitlessNfcModule.HookState.fromCode(code)
        }
        _diagSnapshot.value = diagSnap.orEmpty()
        _hotReloadReady.value = hotReloadReady
        if (!nativeLogs.isNullOrEmpty()) {
            _nativeLogs.value = nativeLogs
        }
        if (!xposedTrace.isNullOrEmpty()) {
            _xposedTrace.value = xposedTrace
        }
        _frameworkStatus.value = FrameworkStatus.ACTIVE
    }

    fun reset() {
        frameworkConfirmed = false
        _frameworkStatus.value = FrameworkStatus.INACTIVE
        _frameworkName.value = ""
        _frameworkVersion.value = ""
        _hookStates.value = List(HOOK_COUNT) { LimitlessNfcModule.HookState.NOT_ATTEMPTED }
        _diagSnapshot.value = ""
        _hotReloadReady.value = false
        _nativeLogs.value = ""
        _xposedTrace.value = ""
    }
}
