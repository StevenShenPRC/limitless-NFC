package com.limitless.nfc.ui.viewmodel

import android.app.Activity
import android.app.Application
import android.net.Uri
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import com.limitless.nfc.data.ProfileRepository
import com.limitless.nfc.nfc.NfcControllerManager
import com.limitless.nfc.nfc.NfcDiagStore
import com.limitless.nfc.protocol.NfcCardProfile
import com.limitless.nfc.system.LimitlessConfigProvider
import com.limitless.nfc.system.NfcRestart
import com.limitless.nfc.util.DebugLogExporter
import com.limitless.nfc.util.LimitlessLog
import com.limitless.nfc.xposed.NfcHookProber
import com.limitless.nfc.xposed.XposedState
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.stateIn
import kotlinx.coroutines.launch

class MainViewModel(application: Application) : AndroidViewModel(application) {

    private val repo = ProfileRepository(application)

    val profiles: StateFlow<List<NfcCardProfile>> = repo.profilesFlow
        .stateIn(viewModelScope, SharingStarted.WhileSubscribed(5000), emptyList())

    val activeId: StateFlow<String?> = repo.activeIdFlow
        .stateIn(viewModelScope, SharingStarted.WhileSubscribed(5000), null)

    val logLevel: StateFlow<Int> = repo.logLevelFlow
        .stateIn(viewModelScope, SharingStarted.WhileSubscribed(5000), 3)

    val blockOemPopup: StateFlow<Boolean> = repo.blockOemPopupFlow
        .stateIn(viewModelScope, SharingStarted.WhileSubscribed(5000), true)

    val preDiscoverInject: StateFlow<Boolean> = repo.preDiscoverInjectFlow
        .stateIn(viewModelScope, SharingStarted.WhileSubscribed(5000), true)

    val routingRewrite: StateFlow<Boolean> = repo.routingRewriteFlow
        .stateIn(viewModelScope, SharingStarted.WhileSubscribed(5000), true)

    val frameworkStatus = XposedState.frameworkStatusFlow
    val frameworkName = XposedState.frameworkNameFlow
    val frameworkVersion = XposedState.frameworkVersionFlow
    val hookStates = XposedState.hookStatesFlow
    val diagSnapshot = XposedState.diagSnapshotFlow
    val hotReloadReady = XposedState.hotReloadReadyFlow
    val nativeLogs = XposedState.nativeLogsFlow
    val xposedTrace = XposedState.xposedTraceFlow
    val frameEvents = NfcDiagStore.eventsFlow

    private val _statusMessage = MutableStateFlow<String?>(null)
    val statusMessage: StateFlow<String?> = _statusMessage.asStateFlow()

    private val _probeResult = MutableStateFlow<Boolean?>(null)
    val probeResult: StateFlow<Boolean?> = _probeResult.asStateFlow()

    fun clearMessage() {
        _statusMessage.value = null
    }

    fun showMessage(msg: String) {
        _statusMessage.value = msg
    }

    fun upsertProfile(profile: NfcCardProfile, activateImmediately: Boolean = false, host: Activity? = null) {
        viewModelScope.launch {
            val current = profiles.value.toMutableList()
            val idx = current.indexOfFirst { it.id == profile.id }
            if (idx >= 0) current[idx] = profile else current.add(0, profile)
            repo.saveProfiles(current)
            if (activateImmediately || activeId.value == profile.id) {
                activateProfile(profile, host)
            } else {
                _statusMessage.value = "已保存卡片「${profile.name}」"
            }
        }
    }

    fun deleteProfile(id: String, host: Activity? = null) {
        viewModelScope.launch {
            val updated = profiles.value.filterNot { it.id == id }
            repo.saveProfiles(updated)
            if (activeId.value == id) {
                repo.setActiveId(null)
                NfcControllerManager.applyProfile(getApplication(), null, host)
            }
            _statusMessage.value = "已删除卡片配置"
        }
    }

    fun activateProfile(profile: NfcCardProfile, host: Activity? = null) {
        viewModelScope.launch {
            repo.setActiveId(profile.id)
            NfcControllerManager.applyProfile(getApplication(), profile, host)
            _statusMessage.value = "已激活「${profile.name}」并同步 NCI 参数"
        }
    }

    fun deactivateCurrent(host: Activity? = null) {
        viewModelScope.launch {
            repo.setActiveId(null)
            NfcControllerManager.applyProfile(getApplication(), null, host)
            _statusMessage.value = "已停用卡片模拟，恢复系统默认"
        }
    }

    fun forceReapply(host: Activity? = null) {
        viewModelScope.launch {
            val active = profiles.value.firstOrNull { it.id == activeId.value }
            NfcControllerManager.applyProfile(getApplication(), active, host)
            _statusMessage.value = "已向 NFC 服务发送热重载指令"
        }
    }

    fun probeHook() {
        viewModelScope.launch(Dispatchers.IO) {
            val ok = NfcHookProber.probeSystemCodeHook(getApplication())
            _probeResult.value = ok
            _statusMessage.value = if (ok) "探测成功：Xposed 验证钩子已生效" else "探测未通过：未拦截或 NFC 未开启"
        }
    }

    fun restartNfcWithRoot(host: Activity? = null) {
        viewModelScope.launch {
            _statusMessage.value = "正在通过 Root 重启 com.android.nfc..."
            val res = NfcRestart.restartNfcService(getApplication())
            val active = profiles.value.firstOrNull { it.id == activeId.value }
            if (res.nfcReady && active != null) {
                NfcControllerManager.applyProfile(getApplication(), active, host)
            }
            _statusMessage.value = "NFC 重启完成 (PID ${res.oldPid ?: "?"} -> ${res.newPid ?: "?"}，缓存清理=${res.cacheCleared})"
        }
    }

    fun updateLogLevel(level: Int) {
        viewModelScope.launch {
            repo.setLogLevel(level)
            LimitlessConfigProvider.writeLogLevel(getApplication(), level)
            NfcControllerManager.notifyNfcProcess(getApplication(), forceReapply = false)
        }
    }

    fun updateBlockOemPopup(block: Boolean) {
        viewModelScope.launch {
            repo.setBlockOemPopup(block)
            LimitlessConfigProvider.writeBlockOemPopup(getApplication(), block)
            NfcControllerManager.notifyNfcProcess(getApplication(), forceReapply = false)
        }
    }

    fun updatePreDiscoverInject(enable: Boolean) {
        viewModelScope.launch {
            repo.setPreDiscoverInject(enable)
            LimitlessConfigProvider.writePreDiscoverInject(getApplication(), enable)
            NfcControllerManager.notifyNfcProcess(getApplication(), forceReapply = true)
            _statusMessage.value = "前置全参主动注入：${if (enable) "已开启" else "已关闭"}"
        }
    }

    fun updateRoutingRewrite(enable: Boolean) {
        viewModelScope.launch {
            repo.setRoutingRewrite(enable)
            LimitlessConfigProvider.writeRoutingRewrite(getApplication(), enable)
            NfcControllerManager.notifyNfcProcess(getApplication(), forceReapply = true)
            _statusMessage.value = "Listen 路由强转 DH：${if (enable) "已开启" else "已关闭"}"
        }
    }

    fun exportDebugLogs(uri: Uri) {
        viewModelScope.launch {
            _statusMessage.value = "正在采集全量诊断日志与系统 NFC 状态..."
            val active = profiles.value.firstOrNull { it.id == activeId.value }
            val res = DebugLogExporter.exportToUri(getApplication(), uri, active)
            res.onSuccess { summary ->
                val kb = (summary.totalBytes / 1024L).coerceAtLeast(1L)
                val rootHint = if (summary.rootAvailable) "含 Root 完整 logcat & dumpsys" else "未获 Root，仅含本应用层日志"
                _statusMessage.value = "诊断日志导出成功（${summary.entryCount} 个文件，约 ${kb}KB，$rootHint）"
            }.onFailure { e ->
                LimitlessLog.e("LimitlessNFC-VM", "Export logs failed", e)
                _statusMessage.value = "诊断日志导出失败: ${e.message}"
            }
        }
    }

    fun exportAllJson(): String = repo.exportProfilesJson(profiles.value)

    fun importJson(raw: String) {
        viewModelScope.launch {
            val res = repo.importProfilesJson(raw)
            res.onSuccess { imported ->
                val merged = (imported + profiles.value).distinctBy { it.id }
                repo.saveProfiles(merged)
                _statusMessage.value = "成功导入 ${imported.size} 张卡片配置"
            }.onFailure { e ->
                _statusMessage.value = "JSON 导入失败: ${e.message}"
            }
        }
    }
}
