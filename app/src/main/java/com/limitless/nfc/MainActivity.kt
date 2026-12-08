package com.limitless.nfc

import android.app.PendingIntent
import android.content.Intent
import android.nfc.NfcAdapter
import android.nfc.Tag
import android.os.Build
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.compose.setContent
import androidx.activity.result.contract.ActivityResultContracts
import androidx.activity.viewModels
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.padding
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Build
import androidx.compose.material.icons.filled.CreditCard
import androidx.compose.material.icons.filled.MonitorHeart
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.Text
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import com.limitless.nfc.nfc.UniversalTagReader
import com.limitless.nfc.protocol.NfcCardProfile
import com.limitless.nfc.ui.screens.CardEditorScreen
import com.limitless.nfc.ui.screens.CardsScreen
import com.limitless.nfc.ui.screens.DiagnosticsScreen
import com.limitless.nfc.ui.screens.ToolsScreen
import com.limitless.nfc.ui.theme.LimitlessNfcTheme
import com.limitless.nfc.ui.viewmodel.MainViewModel

class MainActivity : ComponentActivity() {

    private val viewModel: MainViewModel by viewModels()
    private var pendingEditFromTag: ((NfcCardProfile) -> Unit)? = null
    private var readerDialogSuspended = false

    fun setReaderDialogSuspended(suspended: Boolean) {
        readerDialogSuspended = suspended
        val adapter = runCatching { NfcAdapter.getDefaultAdapter(this) }.getOrNull() ?: return
        if (suspended) {
            runCatching { adapter.disableForegroundDispatch(this) }
        } else {
            enableForegroundTagDispatch()
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        handleTagIntent(intent)
        setContent {
            LimitlessNfcTheme {
                LimitlessMainScaffold(
                    activity = this,
                    viewModel = viewModel,
                    onRegisterTagCallback = { cb -> pendingEditFromTag = cb }
                )
            }
        }
    }

    override fun onResume() {
        super.onResume()
        enableForegroundTagDispatch()
    }

    override fun onPause() {
        super.onPause()
        runCatching { NfcAdapter.getDefaultAdapter(this)?.disableForegroundDispatch(this) }
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        handleTagIntent(intent)
    }

    private fun enableForegroundTagDispatch() {
        if (readerDialogSuspended) return
        val adapter = NfcAdapter.getDefaultAdapter(this) ?: return
        val intent = Intent(this, javaClass).addFlags(Intent.FLAG_ACTIVITY_SINGLE_TOP)
        val flags = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) PendingIntent.FLAG_MUTABLE else 0
        val pi = PendingIntent.getActivity(this, 0, intent, flags)
        runCatching { adapter.enableForegroundDispatch(this, pi, null, null) }
    }

    private fun handleTagIntent(intent: Intent?) {
        if (intent == null) return
        val tag: Tag? = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            intent.getParcelableExtra(NfcAdapter.EXTRA_TAG, Tag::class.java)
        } else {
            @Suppress("DEPRECATION")
            intent.getParcelableExtra(NfcAdapter.EXTRA_TAG)
        }
        if (tag != null) {
            val profile = UniversalTagReader.readTagAsProfile(tag)
            viewModel.showMessage("已读取物理卡：${profile.name}")
            pendingEditFromTag?.invoke(profile)
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun LimitlessMainScaffold(
    activity: MainActivity,
    viewModel: MainViewModel,
    onRegisterTagCallback: ((NfcCardProfile) -> Unit) -> Unit
) {
    val profiles by viewModel.profiles.collectAsState()
    val activeId by viewModel.activeId.collectAsState()
    val frameworkStatus by viewModel.frameworkStatus.collectAsState()
    val frameworkName by viewModel.frameworkName.collectAsState()
    val frameworkVersion by viewModel.frameworkVersion.collectAsState()
    val hookStates by viewModel.hookStates.collectAsState()
    val diagSnapshot by viewModel.diagSnapshot.collectAsState()
    val hotReloadReady by viewModel.hotReloadReady.collectAsState()
    val probeResult by viewModel.probeResult.collectAsState()
    val frameEvents by viewModel.frameEvents.collectAsState()
    val logLevel by viewModel.logLevel.collectAsState()
    val blockOemPopup by viewModel.blockOemPopup.collectAsState()
    val preDiscoverInject by viewModel.preDiscoverInject.collectAsState()
    val routingRewrite by viewModel.routingRewrite.collectAsState()
    val nativeLogs by viewModel.nativeLogs.collectAsState()
    val xposedTrace by viewModel.xposedTrace.collectAsState()
    val statusMessage by viewModel.statusMessage.collectAsState()

    val exportLogsLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.CreateDocument("application/zip")
    ) { uri ->
        uri?.let { viewModel.exportDebugLogs(it) }
    }
    val launchDebugExport = {
        val ts = SimpleDateFormat("yyyyMMdd_HHmmss", Locale.US).format(Date())
        exportLogsLauncher.launch("limitless_nfc_debug_$ts.zip")
    }

    var selectedTab by remember { mutableIntStateOf(0) }
    var editingProfile by remember { mutableStateOf<NfcCardProfile?>(null) }
    val snackbarHostState = remember { SnackbarHostState() }

    LaunchedEffect(Unit) {
        onRegisterTagCallback { readProfile ->
            editingProfile = readProfile
        }
    }

    LaunchedEffect(statusMessage) {
        statusMessage?.let {
            snackbarHostState.showSnackbar(it)
            viewModel.clearMessage()
        }
    }

    Scaffold(
        topBar = {
            TopAppBar(
                title = { Text("Limitless NFC · 全参数自定义模拟") }
            )
        },
        snackbarHost = { SnackbarHost(snackbarHostState) },
        bottomBar = {
            if (editingProfile == null) {
                NavigationBar {
                    NavigationBarItem(
                        selected = selectedTab == 0,
                        onClick = { selectedTab = 0 },
                        icon = { Icon(Icons.Default.CreditCard, contentDescription = null) },
                        label = { Text("卡片") }
                    )
                    NavigationBarItem(
                        selected = selectedTab == 1,
                        onClick = { selectedTab = 1 },
                        icon = { Icon(Icons.Default.MonitorHeart, contentDescription = null) },
                        label = { Text("NCI 诊断") }
                    )
                    NavigationBarItem(
                        selected = selectedTab == 2,
                        onClick = { selectedTab = 2 },
                        icon = { Icon(Icons.Default.Build, contentDescription = null) },
                        label = { Text("工具/规范") }
                    )
                }
            }
        }
    ) { innerPadding ->
        Box(modifier = Modifier.padding(innerPadding)) {
            val currentEdit = editingProfile
            if (currentEdit != null) {
                CardEditorScreen(
                    initialProfile = currentEdit,
                    activity = activity,
                    onSave = { updated, activateNow ->
                        viewModel.upsertProfile(updated, activateImmediately = activateNow, host = activity)
                        editingProfile = null
                    },
                    onCancel = { editingProfile = null },
                    onReaderModeActiveChange = { active -> activity.setReaderDialogSuspended(active) }
                )
            } else {
                when (selectedTab) {
                    0 -> CardsScreen(
                        profiles = profiles,
                        activeId = activeId,
                        frameworkStatus = frameworkStatus,
                        frameworkName = frameworkName,
                        hookStates = hookStates,
                        activity = activity,
                        onActivate = { viewModel.activateProfile(it, activity) },
                        onDeactivate = { viewModel.deactivateCurrent(activity) },
                        onEdit = { editingProfile = it },
                        onDelete = { viewModel.deleteProfile(it, activity) },
                        onDuplicate = { viewModel.upsertProfile(it, false, activity) },
                        onAddPreset = { editingProfile = it },
                        onExportJson = { viewModel.exportAllJson() },
                        onImportJson = { viewModel.importJson(it) },
                        onReaderModeActiveChange = { active -> activity.setReaderDialogSuspended(active) }
                    )
                    1 -> DiagnosticsScreen(
                        frameworkStatus = frameworkStatus,
                        frameworkName = frameworkName,
                        frameworkVersion = frameworkVersion,
                        hookStates = hookStates,
                        diagSnapshot = diagSnapshot,
                        hotReloadReady = hotReloadReady,
                        probeResult = probeResult,
                        nativeLogs = nativeLogs,
                        xposedTrace = xposedTrace,
                        frameEvents = frameEvents,
                        onForceReapply = { viewModel.forceReapply(activity) },
                        onProbeHook = { viewModel.probeHook() },
                        onRestartNfc = { viewModel.restartNfcWithRoot(activity) },
                        onExportDebugLogs = launchDebugExport
                    )
                    else -> ToolsScreen(
                        logLevel = logLevel,
                        blockOemPopup = blockOemPopup,
                        preDiscoverInject = preDiscoverInject,
                        routingRewrite = routingRewrite,
                        onChangeLogLevel = { viewModel.updateLogLevel(it) },
                        onChangeBlockOemPopup = { viewModel.updateBlockOemPopup(it) },
                        onChangePreDiscoverInject = { viewModel.updatePreDiscoverInject(it) },
                        onChangeRoutingRewrite = { viewModel.updateRoutingRewrite(it) },
                        onExportDebugLogs = launchDebugExport
                    )
                }
            }
        }
    }
}
