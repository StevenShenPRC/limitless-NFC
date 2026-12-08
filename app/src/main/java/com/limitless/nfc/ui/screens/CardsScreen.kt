package com.limitless.nfc.ui.screens

import android.app.Activity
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
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.AssistChip
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.ElevatedCard
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import com.limitless.nfc.protocol.CardPresets
import com.limitless.nfc.protocol.NfcCardProfile
import com.limitless.nfc.ui.components.PhysicalCardReadDialog
import com.limitless.nfc.xposed.FrameworkStatus
import com.limitless.nfc.xposed.LimitlessNfcModule
import java.util.UUID

@OptIn(ExperimentalLayoutApi::class)
@Composable
fun CardsScreen(
    profiles: List<NfcCardProfile>,
    activeId: String?,
    frameworkStatus: FrameworkStatus,
    frameworkName: String,
    hookStates: List<LimitlessNfcModule.HookState>,
    activity: Activity?,
    onActivate: (NfcCardProfile) -> Unit,
    onDeactivate: () -> Unit,
    onEdit: (NfcCardProfile) -> Unit,
    onDelete: (String) -> Unit,
    onDuplicate: (NfcCardProfile) -> Unit,
    onAddPreset: (NfcCardProfile) -> Unit,
    onExportJson: () -> String,
    onImportJson: (String) -> Unit,
    onReaderModeActiveChange: (Boolean) -> Unit = {}
) {
    var showPresetsDialog by remember { mutableStateOf(false) }
    var showJsonDialog by remember { mutableStateOf(false) }
    var showReadDialog by remember { mutableStateOf(false) }
    var jsonInput by remember { mutableStateOf("") }

    LazyColumn(
        modifier = Modifier.fillMaxSize().padding(horizontal = 16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        item {
            Spacer(modifier = Modifier.height(4.dp))
            StatusBannerCard(frameworkStatus, frameworkName, hookStates)
        }

        item {
            FlowRow(
                horizontalArrangement = Arrangement.spacedBy(8.dp),
                verticalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                Button(onClick = {
                    val blank = NfcCardProfile(
                        id = "card-${UUID.randomUUID().toString().take(8)}",
                        name = "新建全自定义卡片"
                    )
                    onEdit(blank)
                }) {
                    Text("新建卡片")
                }
                FilledTonalButton(onClick = { showReadDialog = true }) {
                    Text("读取已有卡片")
                }
                FilledTonalButton(onClick = { showPresetsDialog = true }) {
                    Text("从规范预设创建 (${CardPresets.all.size})")
                }
                OutlinedButton(onClick = {
                    jsonInput = onExportJson()
                    showJsonDialog = true
                }) {
                    Text("JSON 导入/导出")
                }
            }
            Text(
                text = "提示：点击「读取已有卡片」可直接贴卡抓取参数与 MIFARE 扇区（支持自定义密钥或忽略加密扇区），也可停留在应用内直接贴卡快捷导入。",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                modifier = Modifier.padding(top = 6.dp)
            )
        }

        items(profiles, key = { it.id }) { profile ->
            val isActive = profile.id == activeId
            ElevatedCard(
                modifier = Modifier.fillMaxWidth(),
                colors = CardDefaults.elevatedCardColors(
                    containerColor = if (isActive) {
                        MaterialTheme.colorScheme.primaryContainer
                    } else {
                        MaterialTheme.colorScheme.surfaceContainerLow
                    }
                )
            ) {
                Column(modifier = Modifier.padding(16.dp)) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Column(modifier = Modifier.weight(1f)) {
                            Text(
                                text = profile.name,
                                style = MaterialTheme.typography.titleMedium,
                                fontWeight = FontWeight.Bold
                            )
                            Text(
                                text = profile.category,
                                style = MaterialTheme.typography.labelMedium,
                                color = MaterialTheme.colorScheme.primary
                            )
                        }
                        Switch(
                            checked = isActive,
                            onCheckedChange = { checked ->
                                if (checked) onActivate(profile) else onDeactivate()
                            }
                        )
                    }

                    Spacer(modifier = Modifier.height(6.dp))
                    Text(
                        text = profile.summaryLine().ifBlank { "未启用协议栈" },
                        style = MaterialTheme.typography.bodySmall,
                        fontFamily = FontFamily.Monospace
                    )

                    val validation = remember(profile) { profile.validate() }
                    if (!validation.isValid) {
                        Text(
                            text = "配置错误：${validation.errors.first().message}",
                            style = MaterialTheme.typography.labelSmall,
                            color = MaterialTheme.colorScheme.error,
                            modifier = Modifier.padding(top = 4.dp)
                        )
                    }

                    Spacer(modifier = Modifier.height(8.dp))
                    FlowRow(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                        if (profile.nfcA.enabled) AssistChip(onClick = {}, label = { Text("NFC-A") })
                        if (profile.nfcA.enabled && profile.nfcA.ats.enabled) AssistChip(onClick = {}, label = { Text("ISO-DEP") })
                        if (profile.nfcB.enabled) AssistChip(onClick = {}, label = { Text("NFC-B") })
                        if (profile.nfcF.enabled) AssistChip(onClick = {}, label = { Text("NFC-F") })
                        if (profile.nfcDep.enabled) AssistChip(onClick = {}, label = { Text("P2P") })
                        if (profile.nfcV.enabled) AssistChip(onClick = {}, label = { Text("15693") })
                        if (profile.rawTlvOverrides.any { it.enabled }) {
                            AssistChip(onClick = {}, label = { Text("Raw TLV") })
                        }
                    }

                    Row(
                        modifier = Modifier.fillMaxWidth().padding(top = 6.dp),
                        horizontalArrangement = Arrangement.End
                    ) {
                        TextButton(onClick = {
                            onDuplicate(
                                profile.copy(
                                    id = "copy-${UUID.randomUUID().toString().take(8)}",
                                    name = "${profile.name} (副本)"
                                )
                            )
                        }) { Text("复制") }
                        TextButton(onClick = { onEdit(profile) }) { Text("编辑全参数") }
                        TextButton(onClick = { onDelete(profile.id) }) { Text("删除") }
                    }
                }
            }
        }
        item { Spacer(modifier = Modifier.height(24.dp)) }
    }

    if (showPresetsDialog) {
        AlertDialog(
            onDismissRequest = { showPresetsDialog = false },
            title = { Text("选择规范预设模板") },
            text = {
                LazyColumn(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    items(CardPresets.all) { preset ->
                        Card(
                            onClick = {
                                onAddPreset(preset.copy(id = "card-${UUID.randomUUID().toString().take(8)}"))
                                showPresetsDialog = false
                            },
                            modifier = Modifier.fillMaxWidth()
                        ) {
                            Column(modifier = Modifier.padding(12.dp)) {
                                Text(preset.name, fontWeight = FontWeight.SemiBold)
                                Text(preset.category, style = MaterialTheme.typography.labelSmall)
                                Text(
                                    preset.summaryLine(),
                                    style = MaterialTheme.typography.bodySmall,
                                    fontFamily = FontFamily.Monospace
                                )
                            }
                        }
                    }
                }
            },
            confirmButton = {
                TextButton(onClick = { showPresetsDialog = false }) { Text("关闭") }
            }
        )
    }

    if (showReadDialog) {
        PhysicalCardReadDialog(
            activity = activity,
            onDismiss = { showReadDialog = false },
            onImportProfile = { imported -> onEdit(imported) },
            onReaderModeActiveChange = onReaderModeActiveChange
        )
    }

    if (showJsonDialog) {
        AlertDialog(
            onDismissRequest = { showJsonDialog = false },
            title = { Text("JSON 导入 / 导出") },
            text = {
                OutlinedTextField(
                    value = jsonInput,
                    onValueChange = { jsonInput = it },
                    label = { Text("卡片配置 JSON（可直接粘贴替换后导入）") },
                    modifier = Modifier.fillMaxWidth().height(260.dp),
                    textStyle = MaterialTheme.typography.bodySmall.copy(fontFamily = FontFamily.Monospace)
                )
            },
            confirmButton = {
                Button(onClick = {
                    onImportJson(jsonInput)
                    showJsonDialog = false
                }) { Text("导入并合并") }
            },
            dismissButton = {
                TextButton(onClick = { showJsonDialog = false }) { Text("关闭") }
            }
        )
    }
}

@Composable
private fun StatusBannerCard(
    status: FrameworkStatus,
    frameworkName: String,
    hookStates: List<LimitlessNfcModule.HookState>
) {
    val installedCount = hookStates.count { it == LimitlessNfcModule.HookState.INSTALLED }
    val (title, desc) = when (status) {
        FrameworkStatus.INACTIVE ->
            "Xposed 模块未激活" to "请在 LSPosed 管理器中勾选本模块（作用域 com.android.nfc）并重启 NFC 服务"
        FrameworkStatus.NEEDS_NFC_RESTART ->
            "等待 NFC 服务重启 ($frameworkName)" to "模块已启用，请前往「诊断」页执行 Root 重启 NFC 使钩子注入生效"
        FrameworkStatus.ACTIVE ->
            "LSPosed 已就绪 ($frameworkName) · Native NCI 钩子 $installedCount/${hookStates.size.coerceAtLeast(4)} 已挂载" to
                "支持自定义 UID / ATQA / SAK / ATS / 厂商码 / NFC-B / NFC-F PMm / 路由"
    }
    Card(
        modifier = Modifier.fillMaxWidth(),
        colors = CardDefaults.cardColors(
            containerColor = if (status == FrameworkStatus.ACTIVE && installedCount > 0) {
                MaterialTheme.colorScheme.secondaryContainer
            } else {
                MaterialTheme.colorScheme.errorContainer
            }
        )
    ) {
        Column(modifier = Modifier.padding(14.dp)) {
            Text(title, style = MaterialTheme.typography.titleSmall, fontWeight = FontWeight.Bold)
            Text(desc, style = MaterialTheme.typography.bodySmall)
        }
    }
}
