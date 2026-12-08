package com.limitless.nfc.ui.components

import android.app.Activity
import android.nfc.NfcAdapter
import android.os.Build
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.rememberUpdatedState
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import com.limitless.nfc.nfc.CardReadOptions
import com.limitless.nfc.nfc.DetailedCardReadResult
import com.limitless.nfc.nfc.UniversalTagReader
import com.limitless.nfc.protocol.MifareKeyParser
import com.limitless.nfc.protocol.NfcCardProfile
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/**
 * 在卡配置界面内直接读取物理 NFC 卡片的模态对话框：
 * - 自动启用 `NfcAdapter.enableReaderMode`（并在关闭时释放）
 * - 支持忽略加密扇区、开启默认常用密钥字典、手动输入 MIFARE Key A / Key B 密钥列表
 * - 读取全协议参数及扇区/页/SPAD/15693 内存转储，并可一键导入当前卡片配置。
 */
@Composable
fun PhysicalCardReadDialog(
    activity: Activity?,
    onDismiss: () -> Unit,
    onImportProfile: (NfcCardProfile) -> Unit,
    onReaderModeActiveChange: (Boolean) -> Unit = {}
) {
    val scope = rememberCoroutineScope()

    var ignoreEncryptedSectors by remember { mutableStateOf(true) }
    var useWellKnownKeys by remember { mutableStateOf(true) }
    var customKeysText by remember { mutableStateOf("") }
    var isReading by remember { mutableStateOf(false) }
    var waitingForTag by remember { mutableStateOf(true) }
    var readResult by remember { mutableStateOf<DetailedCardReadResult?>(null) }
    var errorMsg by remember { mutableStateOf<String?>(null) }

    val currentOptions by rememberUpdatedState(
        CardReadOptions(
            ignoreEncryptedSectors = ignoreEncryptedSectors,
            customKeysText = customKeysText,
            useWellKnownKeys = useWellKnownKeys
        )
    )
    val keyReport = remember(customKeysText) {
        MifareKeyParser.parseCustomKeysWithReport(customKeysText)
    }

    val adapter = remember(activity) {
        activity?.let { runCatching { NfcAdapter.getDefaultAdapter(it) }.getOrNull() }
    }
    val nfcEnabled = adapter?.isEnabled == true

    DisposableEffect(activity, waitingForTag, nfcEnabled) {
        if (activity != null && adapter != null && nfcEnabled && waitingForTag) {
            onReaderModeActiveChange(true)
            if (Build.VERSION.SDK_INT >= 35) {
                runCatching { adapter.resetDiscoveryTechnology(activity) }
            }
            val flags = NfcAdapter.FLAG_READER_NFC_A or
                NfcAdapter.FLAG_READER_NFC_B or
                NfcAdapter.FLAG_READER_NFC_F or
                NfcAdapter.FLAG_READER_NFC_V or
                NfcAdapter.FLAG_READER_NO_PLATFORM_SOUNDS

            runCatching {
                adapter.enableReaderMode(
                    activity,
                    { tag ->
                        if (isReading) return@enableReaderMode
                        isReading = true
                        errorMsg = null
                        val optsSnapshot = currentOptions
                        scope.launch {
                            val res = withContext(Dispatchers.IO) {
                                runCatching { UniversalTagReader.readTagDetailed(tag, optsSnapshot) }
                            }
                            res.onSuccess { detail ->
                                readResult = detail
                                waitingForTag = false
                            }.onFailure { e ->
                                errorMsg = "读取失败：${e.message}"
                            }
                            isReading = false
                        }
                    },
                    flags,
                    null
                )
            }.onFailure { e ->
                errorMsg = "无法启动读卡器模式: ${e.message}"
            }
        }
        onDispose {
            if (activity != null && adapter != null) {
                runCatching { adapter.disableReaderMode(activity) }
            }
            onReaderModeActiveChange(false)
        }
    }

    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text("读取已有物理 NFC 卡片") },
        text = {
            LazyColumn(
                modifier = Modifier.fillMaxWidth().heightIn(max = 460.dp),
                verticalArrangement = Arrangement.spacedBy(10.dp)
            ) {
                item {
                    Card(
                        colors = CardDefaults.cardColors(
                            containerColor = when {
                                !nfcEnabled -> MaterialTheme.colorScheme.errorContainer
                                isReading -> MaterialTheme.colorScheme.tertiaryContainer
                                readResult != null -> MaterialTheme.colorScheme.secondaryContainer
                                else -> MaterialTheme.colorScheme.primaryContainer
                            }
                        ),
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Column(modifier = Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                            Text(
                                text = when {
                                    !nfcEnabled -> "系统 NFC 未开启，请先在系统设置中打开 NFC"
                                    isReading -> "正在读取卡片射频参数与内存扇区..."
                                    readResult != null -> "读取成功：${readResult?.summaryMessage}"
                                    else -> "请将物理卡片贴近手机背面 NFC 天线区域"
                                },
                                fontWeight = FontWeight.Bold,
                                style = MaterialTheme.typography.bodyMedium
                            )
                            if (!errorMsg.isNullOrBlank()) {
                                Text(errorMsg!!, color = MaterialTheme.colorScheme.error, style = MaterialTheme.typography.bodySmall)
                            }
                        }
                    }
                }

                item {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Column(modifier = Modifier.weight(1f)) {
                            Text("忽略加密扇区", fontWeight = FontWeight.Medium)
                            Text("跳过无法通过当前密钥认证的扇区并保留其余明文", style = MaterialTheme.typography.bodySmall)
                        }
                        Switch(checked = ignoreEncryptedSectors, onCheckedChange = { ignoreEncryptedSectors = it })
                    }
                }

                item {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Column(modifier = Modifier.weight(1f)) {
                            Text("尝试常用默认密钥字典", fontWeight = FontWeight.Medium)
                            Text("自动尝试 FFFFFFFFFFFF / A0A1A2A3A4A5 / D3F7D3F7D3F7 等", style = MaterialTheme.typography.bodySmall)
                        }
                        Switch(checked = useWellKnownKeys, onCheckedChange = { useWellKnownKeys = it })
                    }
                }

                item {
                    OutlinedTextField(
                        value = customKeysText,
                        onValueChange = { customKeysText = it },
                        label = { Text("自定义 MIFARE 密钥（每行一个，支持 A:/B: 前缀）") },
                        placeholder = { Text("A:112233445566\nB:AABBCCDDEEFF\nFFFFFFFFFFFF") },
                        modifier = Modifier.fillMaxWidth().height(110.dp),
                        textStyle = MaterialTheme.typography.bodySmall.copy(fontFamily = FontFamily.Monospace)
                    )
                    if (customKeysText.isNotBlank()) {
                        val validCount = keyReport.candidates.size
                        val invalidCount = keyReport.invalidLines.size
                        Text(
                            text = "已解析 $validCount 条自定义密钥" + if (invalidCount > 0) "（${invalidCount} 行格式无效，需 12 位 Hex）" else "",
                            style = MaterialTheme.typography.labelSmall,
                            color = if (invalidCount > 0) MaterialTheme.colorScheme.error else MaterialTheme.colorScheme.primary
                        )
                    }
                }

                val detail = readResult
                if (detail != null) {
                    val dump = detail.dump
                    item {
                        Card(
                            modifier = Modifier.fillMaxWidth(),
                            colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceContainerLow)
                        ) {
                            Column(modifier = Modifier.padding(10.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                                Text("技术栈: ${dump.techSummary}", style = MaterialTheme.typography.labelMedium, fontWeight = FontWeight.Bold)
                                Text(detail.profile.summaryLine(), fontFamily = FontFamily.Monospace, style = MaterialTheme.typography.bodySmall)
                                if (detail.profile.notes.isNotBlank()) {
                                    Text(detail.profile.notes, style = MaterialTheme.typography.bodySmall)
                                }
                                if (dump.ndefSummary.isNotBlank()) {
                                    Text("NDEF:\n${dump.ndefSummary}", fontFamily = FontFamily.Monospace, style = MaterialTheme.typography.bodySmall)
                                }
                                if (dump.warnings.isNotEmpty()) {
                                    Text(
                                        dump.warnings.joinToString("\n"),
                                        color = MaterialTheme.colorScheme.error,
                                        style = MaterialTheme.typography.bodySmall
                                    )
                                }
                            }
                        }
                    }

                    if (dump.mifareSectors.isNotEmpty()) {
                        item {
                            Text(
                                "MIFARE 扇区转储 (${dump.unlockedSectorCount}/${dump.mifareSectors.size} 已解锁)",
                                style = MaterialTheme.typography.labelLarge,
                                fontWeight = FontWeight.Bold
                            )
                        }
                        items(dump.mifareSectors) { sec ->
                            Card(modifier = Modifier.fillMaxWidth()) {
                                Column(modifier = Modifier.padding(8.dp)) {
                                    Text(
                                        text = if (sec.unlocked) {
                                            "Sector %02d [已解锁 Key%s:%s]".format(sec.sectorIndex, sec.keyTypeUsed ?: "?", sec.keyHexUsed ?: "")
                                        } else {
                                            "Sector %02d [%s]".format(sec.sectorIndex, sec.note)
                                        },
                                        style = MaterialTheme.typography.labelSmall,
                                        fontWeight = FontWeight.SemiBold,
                                        color = if (sec.unlocked) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.onSurfaceVariant
                                    )
                                    sec.blocksHex.forEachIndexed { bIdx, hex ->
                                        Text("  B$bIdx: $hex", fontFamily = FontFamily.Monospace, style = MaterialTheme.typography.labelSmall)
                                    }
                                }
                            }
                        }
                    }

                    if (dump.pagesHex.isNotEmpty()) {
                        item {
                            Card(modifier = Modifier.fillMaxWidth()) {
                                Column(modifier = Modifier.padding(8.dp)) {
                                    Text("Ultralight / NTAG 页内存 (${dump.pagesHex.size} 页)", style = MaterialTheme.typography.labelSmall, fontWeight = FontWeight.Bold)
                                    Text(
                                        dump.pagesHex.joinToString("\n"),
                                        fontFamily = FontFamily.Monospace,
                                        style = MaterialTheme.typography.labelSmall
                                    )
                                }
                            }
                        }
                    }

                    if (dump.felicaSpadHex.isNotEmpty() || dump.felicaSysBlocksHex.isNotEmpty()) {
                        item {
                            Card(modifier = Modifier.fillMaxWidth()) {
                                Column(modifier = Modifier.padding(8.dp)) {
                                    Text("FeliCa 内存块", style = MaterialTheme.typography.labelSmall, fontWeight = FontWeight.Bold)
                                    Text(
                                        (dump.felicaSysBlocksHex.entries.map { "${it.key}: ${it.value}" } + dump.felicaSpadHex)
                                            .joinToString("\n"),
                                        fontFamily = FontFamily.Monospace,
                                        style = MaterialTheme.typography.labelSmall
                                    )
                                }
                            }
                        }
                    }

                    if (dump.iso15693BlocksHex.isNotEmpty()) {
                        item {
                            Card(modifier = Modifier.fillMaxWidth()) {
                                Column(modifier = Modifier.padding(8.dp)) {
                                    Text("ISO 15693 数据块 (${dump.iso15693BlocksHex.size} 块)", style = MaterialTheme.typography.labelSmall, fontWeight = FontWeight.Bold)
                                    Text(
                                        dump.iso15693BlocksHex.joinToString("\n"),
                                        fontFamily = FontFamily.Monospace,
                                        style = MaterialTheme.typography.labelSmall
                                    )
                                }
                            }
                        }
                    }
                }
            }
        },
        confirmButton = {
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                if (readResult != null) {
                    OutlinedButton(onClick = {
                        readResult = null
                        errorMsg = null
                        waitingForTag = true
                    }) {
                        Text("重新贴卡")
                    }
                    Button(onClick = {
                        onImportProfile(readResult!!.profile)
                        onDismiss()
                    }) {
                        Text("导入到配置")
                    }
                }
            }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) { Text("关闭") }
        }
    )
}
