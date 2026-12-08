package com.limitless.nfc.ui.screens

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import com.limitless.nfc.BuildConfig
import com.limitless.nfc.nfc.FrameTraceEvent
import com.limitless.nfc.nfc.NfcDiagStore
import com.limitless.nfc.xposed.FrameworkStatus
import com.limitless.nfc.xposed.LimitlessNfcModule

private val HOOK_LABELS = listOf(
    "nfa_dm_check_set_config (NFA TLV 主拦截)",
    "NFC_SetConfig (NCI 核心拦截 & 主动注入)",
    "nci_snd_discover_cmd (主动全参下发 & 发现过滤)",
    "nci_snd_set_routing_cmd (Listen 路由 SE 绕过)"
)

@OptIn(ExperimentalLayoutApi::class)
@Composable
fun DiagnosticsScreen(
    frameworkStatus: FrameworkStatus,
    frameworkName: String,
    frameworkVersion: String,
    hookStates: List<LimitlessNfcModule.HookState>,
    diagSnapshot: String,
    hotReloadReady: Boolean,
    probeResult: Boolean?,
    nativeLogs: String,
    xposedTrace: String,
    frameEvents: List<FrameTraceEvent>,
    onForceReapply: () -> Unit,
    onProbeHook: () -> Unit,
    onRestartNfc: () -> Unit,
    onExportDebugLogs: () -> Unit
) {
    LazyColumn(
        modifier = Modifier.fillMaxSize().padding(horizontal = 16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        item {
            Spacer(modifier = Modifier.height(4.dp))
            Card(modifier = Modifier.fillMaxWidth()) {
                Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    Text("Xposed & Native NCI 状态总览", style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.Bold)
                    Text("框架状态: $frameworkStatus ($frameworkName $frameworkVersion)")
                    Text("免重启热重载 (applyRouting): ${if (hotReloadReady) "已捕获，可直接热生效" else "未捕获（请使用 Root 重启或开关系统 NFC）"}")
                    if (probeResult != null) {
                        Text("isValidSystemCode 探针测试: ${if (probeResult) "通过 (已放行 FFFF)" else "未通过"}")
                    }
                    FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                        Button(onClick = onForceReapply) { Text("免重启热重载") }
                        FilledTonalButton(onClick = onProbeHook) { Text("探针检测钩子") }
                        OutlinedButton(onClick = onRestartNfc) { Text("Root 重启 NFC") }
                        if (BuildConfig.DEBUG) {
                            OutlinedButton(onClick = onExportDebugLogs) { Text("导出诊断日志 (Debug)") }
                        }
                    }
                }
            }
        }

        item {
            Card(modifier = Modifier.fillMaxWidth()) {
                Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    Text("Native C 4 路 NCI 符号钩子", style = MaterialTheme.typography.titleSmall, fontWeight = FontWeight.Bold)
                    HOOK_LABELS.forEachIndexed { idx, label ->
                        val st = hookStates.getOrElse(idx) { LimitlessNfcModule.HookState.NOT_ATTEMPTED }
                        Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
                            Text(label, style = MaterialTheme.typography.bodySmall, modifier = Modifier.weight(1f))
                            Text(
                                text = st.label,
                                style = MaterialTheme.typography.labelMedium,
                                fontWeight = FontWeight.Bold,
                                color = if (st == LimitlessNfcModule.HookState.INSTALLED) {
                                    MaterialTheme.colorScheme.primary
                                } else {
                                    MaterialTheme.colorScheme.error
                                }
                            )
                        }
                    }
                }
            }
        }

        item {
            Card(
                modifier = Modifier.fillMaxWidth(),
                colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceContainerLow)
            ) {
                Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                    Text("Native NCI 实时快照", style = MaterialTheme.typography.titleSmall, fontWeight = FontWeight.Bold)
                    Text(
                        text = diagSnapshot.ifBlank { "尚未收到 com.android.nfc 上报快照" },
                        style = MaterialTheme.typography.bodySmall,
                        fontFamily = FontFamily.Monospace
                    )
                }
            }
        }

        item {
            Card(
                modifier = Modifier.fillMaxWidth(),
                colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceContainerLow)
            ) {
                Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                    Text("Native C 环形日志 (ShadowHook / NCI)", style = MaterialTheme.typography.titleSmall, fontWeight = FontWeight.Bold)
                    Text(
                        text = nativeLogs.ifBlank { "尚无 Native C 日志（触发 NCI 配置或热重载后显示）" },
                        style = MaterialTheme.typography.labelSmall,
                        fontFamily = FontFamily.Monospace
                    )
                }
            }
        }

        item {
            Card(
                modifier = Modifier.fillMaxWidth(),
                colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceContainerLow)
            ) {
                Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                    Text("Xposed 模块进程跟踪 (com.android.nfc)", style = MaterialTheme.typography.titleSmall, fontWeight = FontWeight.Bold)
                    Text(
                        text = xposedTrace.ifBlank { "尚未收到 com.android.nfc Xposed 跟踪日志" },
                        style = MaterialTheme.typography.labelSmall,
                        fontFamily = FontFamily.Monospace
                    )
                }
            }
        }

        item {
            Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
                Text("HCE-A / HCE-F 实时帧抓包 (${frameEvents.size})", style = MaterialTheme.typography.titleSmall, fontWeight = FontWeight.Bold)
                OutlinedButton(onClick = { NfcDiagStore.clearEvents() }) { Text("清空抓包") }
            }
        }

        items(frameEvents) { evt ->
            Card(modifier = Modifier.fillMaxWidth()) {
                Column(modifier = Modifier.padding(10.dp)) {
                    Text("${evt.timestamp} · [${evt.channel}] ${evt.direction} · ${evt.summary}", style = MaterialTheme.typography.labelSmall, fontWeight = FontWeight.SemiBold)
                    Text(evt.payloadHex, style = MaterialTheme.typography.bodySmall, fontFamily = FontFamily.Monospace)
                }
            }
        }
        item { Spacer(modifier = Modifier.height(24.dp)) }
    }
}
