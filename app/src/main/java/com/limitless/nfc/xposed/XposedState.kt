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
 * 进程内全局状态镜像，反映 LSPosed 框架绑定状态与 5 个 Native NCI 符号挂钩状态。
 */
object XposedState {
    private val _frameworkStatus = MutableStateFlow(FrameworkStatus.INACTIVE)
    private val _frameworkName = MutableStateFlow("")
    private val _frameworkVersion = MutableStateFlow("")
    private val _hookStates = MutableStateFlow(List(5) { LimitlessNfcModule.HookState.NOT_ATTEMPTED })
    private val _diagSnapshot = MutableStateFlow("")
    private val _hotReloadReady = MutableStateFlow(false)

    val frameworkStatusFlow: StateFlow<FrameworkStatus> = _frameworkStatus.asStateFlow()
    val frameworkNameFlow: StateFlow<String> = _frameworkName.asStateFlow()
    val frameworkVersionFlow: StateFlow<String> = _frameworkVersion.asStateFlow()
    val hookStatesFlow: StateFlow<List<LimitlessNfcModule.HookState>> = _hookStates.asStateFlow()
    val diagSnapshotFlow: StateFlow<String> = _diagSnapshot.asStateFlow()
    val hotReloadReadyFlow: StateFlow<Boolean> = _hotReloadReady.asStateFlow()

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

    fun updateFromNfcPing(states: IntArray, diagSnap: String?, hotReloadReady: Boolean) {
        if (!frameworkConfirmed) return
        _hookStates.value = List(5) { idx ->
            val code = states.getOrElse(idx) { 0 }
            LimitlessNfcModule.HookState.fromCode(code)
        }
        _diagSnapshot.value = diagSnap.orEmpty()
        _hotReloadReady.value = hotReloadReady
        _frameworkStatus.value = FrameworkStatus.ACTIVE
    }

    fun reset() {
        frameworkConfirmed = false
        _frameworkStatus.value = FrameworkStatus.INACTIVE
        _frameworkName.value = ""
        _frameworkVersion.value = ""
        _hookStates.value = List(5) { LimitlessNfcModule.HookState.NOT_ATTEMPTED }
        _diagSnapshot.value = ""
        _hotReloadReady.value = false
    }
}
