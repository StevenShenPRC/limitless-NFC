package com.limitless.nfc.ui.screens

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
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
import androidx.compose.material3.FilterChip
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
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
import com.limitless.nfc.BuildConfig
import com.limitless.nfc.protocol.HexUtils
import com.limitless.nfc.protocol.ManufacturerRegistry

@Composable
fun ToolsScreen(
    logLevel: Int,
    blockOemPopup: Boolean,
    preDiscoverInject: Boolean,
    routingRewrite: Boolean,
    onChangeLogLevel: (Int) -> Unit,
    onChangeBlockOemPopup: (Boolean) -> Unit,
    onChangePreDiscoverInject: (Boolean) -> Unit,
    onChangeRoutingRewrite: (Boolean) -> Unit,
    onExportDebugLogs: () -> Unit
) {
    var crcInput by remember { mutableStateOf("9320") }
    var mfgQuery by remember { mutableStateOf("") }

    val crcBytes = remember(crcInput) { HexUtils.hexToBytesOrNull(crcInput) }
    val filteredMfg = remember(mfgQuery) {
        val q = mfgQuery.trim().lowercase()
        if (q.isEmpty()) ManufacturerRegistry.icManufacturers
        else ManufacturerRegistry.icManufacturers.filter {
            it.codeHex.lowercase().contains(q) || it.name.lowercase().contains(q) || it.notes.lowercase().contains(q)
        }
    }

    LazyColumn(
        modifier = Modifier.fillMaxSize().padding(horizontal = 16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        item {
            Spacer(modifier = Modifier.height(4.dp))
            Card(modifier = Modifier.fillMaxWidth()) {
                Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text("模块运行时设置", style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.Bold)
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Column(modifier = Modifier.weight(1f)) {
                            Text("拦截 OEM 刷卡弹窗 (MIUI/HyperOS)", fontWeight = FontWeight.Medium)
                            Text("防止读卡时系统弹出自带钱包刷卡页抢占前台", style = MaterialTheme.typography.bodySmall)
                        }
                        Switch(checked = blockOemPopup, onCheckedChange = onChangeBlockOemPopup)
                    }
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Column(modifier = Modifier.weight(1f)) {
                            Text("RF_DISCOVER 前置全参主动注入", fontWeight = FontWeight.Medium)
                            Text("在 NFCC 每次启动发现前主动分片下发全部自定义 TLV 参数", style = MaterialTheme.typography.bodySmall)
                        }
                        Switch(checked = preDiscoverInject, onCheckedChange = onChangePreDiscoverInject)
                    }
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Column(modifier = Modifier.weight(1f)) {
                            Text("Listen 路由强转 DH (绕过 SE/eSE 抢占)", fontWeight = FontWeight.Medium)
                            Text("改写 RF_SET_LISTEN_MODE_ROUTING 中的技术与协议路由至 Host(0x00)", style = MaterialTheme.typography.bodySmall)
                        }
                        Switch(checked = routingRewrite, onCheckedChange = onChangeRoutingRewrite)
                    }
                    Text("Native NCI 日志等级", style = MaterialTheme.typography.labelMedium)
                    Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                        listOf(0 to "关闭", 1 to "错误", 3 to "信息", 4 to "调试").forEach { (lv, name) ->
                            FilterChip(
                                selected = logLevel == lv,
                                onClick = { onChangeLogLevel(lv) },
                                label = { Text(name) }
                            )
                        }
                    }
                }
            }
        }

        if (BuildConfig.DEBUG) {
            item {
                Card(
                    modifier = Modifier.fillMaxWidth(),
                    colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.secondaryContainer)
                ) {
                    Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                        Text("Debug 全量诊断日志导出", style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.Bold)
                        Text(
                            "仅在 Debug 构建中显示：一键导出包含设备环境、LNFC Hex、应用环形日志、HCE 抓包、Native C 日志、Xposed 跟踪、logcat（含 crash）与 dumpsys nfc 的 ZIP 诊断包。",
                            style = MaterialTheme.typography.bodySmall
                        )
                        Button(onClick = onExportDebugLogs) {
                            Text("导出完整诊断 ZIP 包")
                        }
                    }
                }
            }
        }

        item {
            Card(modifier = Modifier.fillMaxWidth()) {
                Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    Text("ISO 14443 BCC / CRC_A / CRC_B 计算器", style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.Bold)
                    OutlinedTextField(
                        value = crcInput,
                        onValueChange = { crcInput = it },
                        label = { Text("输入十六进制字节流") },
                        modifier = Modifier.fillMaxWidth()
                    )
                    if (crcBytes != null && crcBytes.isNotEmpty()) {
                        val bcc = HexUtils.byteToHex(HexUtils.computeBcc(crcBytes))
                        val crcA = HexUtils.bytesToHex(HexUtils.computeCrcA(crcBytes))
                        val crcB = HexUtils.bytesToHex(HexUtils.computeCrcB(crcBytes))
                        Text(
                            text = "BCC(XOR)=$bcc | CRC_A=$crcA | CRC_B=$crcB",
                            fontFamily = FontFamily.Monospace,
                            style = MaterialTheme.typography.bodyMedium,
                            color = MaterialTheme.colorScheme.primary
                        )
                    } else {
                        Text("请输入合法偶数长度 Hex", color = MaterialTheme.colorScheme.error, style = MaterialTheme.typography.bodySmall)
                    }
                }
            }
        }

        item {
            OutlinedTextField(
                value = mfgQuery,
                onValueChange = { mfgQuery = it },
                label = { Text("搜索 ISO/IEC 7816-6 IC 厂商码（如 04 / NXP / 1D / 复旦）") },
                modifier = Modifier.fillMaxWidth()
            )
        }

        items(filteredMfg) { mfg ->
            Card(
                modifier = Modifier.fillMaxWidth(),
                colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceContainerLow)
            ) {
                Column(modifier = Modifier.padding(12.dp)) {
                    Text("0x${mfg.codeHex} — ${mfg.name} (${mfg.country})", fontWeight = FontWeight.SemiBold)
                    if (mfg.notes.isNotBlank()) {
                        Text(mfg.notes, style = MaterialTheme.typography.bodySmall)
                    }
                }
            }
        }
        item { Spacer(modifier = Modifier.height(24.dp)) }
    }
}
