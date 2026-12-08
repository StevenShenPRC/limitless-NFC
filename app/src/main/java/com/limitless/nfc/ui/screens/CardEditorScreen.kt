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
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.FilterChip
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
import com.limitless.nfc.protocol.ApduMatchMode
import com.limitless.nfc.protocol.ApduRule
import com.limitless.nfc.protocol.AtsSpec
import com.limitless.nfc.protocol.AtqaSpec
import com.limitless.nfc.protocol.DiscoveryFilterMode
import com.limitless.nfc.protocol.HexUtils
import com.limitless.nfc.protocol.ManufacturerRegistry
import com.limitless.nfc.protocol.NciTlvCompiler
import com.limitless.nfc.protocol.NfcCardProfile
import com.limitless.nfc.protocol.RawTlvOverride
import com.limitless.nfc.protocol.SakSpec
import com.limitless.nfc.protocol.Severity
import com.limitless.nfc.protocol.T3tIdentifierSlot
import com.limitless.nfc.protocol.UidSpec
import com.limitless.nfc.ui.components.PhysicalCardReadDialog
import java.util.Locale

@OptIn(ExperimentalLayoutApi::class)
@Composable
fun CardEditorScreen(
    initialProfile: NfcCardProfile,
    activity: Activity? = null,
    onSave: (NfcCardProfile, Boolean) -> Unit,
    onCancel: () -> Unit,
    onReaderModeActiveChange: (Boolean) -> Unit = {}
) {
    var profile by remember(initialProfile.id) { mutableStateOf(initialProfile) }
    var showMfgPicker by remember { mutableStateOf(false) }
    var showRawAtsDialog by remember { mutableStateOf(false) }
    var showReadDialog by remember { mutableStateOf(false) }
    var rawAtsInput by remember { mutableStateOf(profile.nfcA.ats.toAtsHex()) }

    val validation = remember(profile) { profile.validate() }
    val compiledEntries = remember(profile) { NciTlvCompiler.collectTlvEntries(profile) }

    LazyColumn(
        modifier = Modifier.fillMaxSize().padding(horizontal = 16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        item {
            Spacer(modifier = Modifier.height(4.dp))
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text("全规范卡片参数编辑", style = MaterialTheme.typography.titleLarge, fontWeight = FontWeight.Bold)
                FlowRow(
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                    verticalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    FilledTonalButton(onClick = { showReadDialog = true }) {
                        Text("读取已有卡片")
                    }
                    OutlinedButton(onClick = onCancel) { Text("返回") }
                    Button(
                        enabled = validation.isValid,
                        onClick = { onSave(profile, true) }
                    ) { Text("保存并应用") }
                }
            }
        }

        // 实时校验提示条
        if (validation.issues.isNotEmpty()) {
            item {
                Card(
                    colors = CardDefaults.cardColors(
                        containerColor = if (validation.errors.isNotEmpty()) {
                            MaterialTheme.colorScheme.errorContainer
                        } else {
                            MaterialTheme.colorScheme.tertiaryContainer
                        }
                    )
                ) {
                    Column(modifier = Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                        Text("规范校验报告 (${validation.errors.size} 错误 / ${validation.warnings.size} 警告)", fontWeight = FontWeight.Bold)
                        validation.issues.take(6).forEach { issue ->
                            val prefix = when (issue.severity) {
                                Severity.ERROR -> "[错误]"
                                Severity.WARNING -> "[警告]"
                                Severity.INFO -> "[提示]"
                            }
                            Text("$prefix [${issue.field}] ${issue.message}", style = MaterialTheme.typography.bodySmall)
                        }
                    }
                }
            }
        }

        // 基础信息
        item {
            SectionCard("基本信息") {
                OutlinedTextField(
                    value = profile.name,
                    onValueChange = { profile = profile.copy(name = it) },
                    label = { Text("卡片名称") },
                    modifier = Modifier.fillMaxWidth()
                )
                OutlinedTextField(
                    value = profile.category,
                    onValueChange = { profile = profile.copy(category = it) },
                    label = { Text("分类标签") },
                    modifier = Modifier.fillMaxWidth()
                )
            }
        }

        // 1. NFC-A (ISO 14443-3A): UID, 厂商码, ATQA, SAK
        item {
            val a = profile.nfcA
            SectionCard(
                title = "1. NFC-A (ISO/IEC 14443-3A) — UID / 厂商码 / ATQA / SAK",
                checked = a.enabled,
                onCheckedChange = { profile = profile.copy(nfcA = a.copy(enabled = it)) }
            ) {
                if (a.enabled) {
                    OutlinedTextField(
                        value = a.uid.hex,
                        onValueChange = { profile = profile.copy(nfcA = a.copy(uid = UidSpec(it))) },
                        label = { Text("UID / NFCID1 (NCI 0x33 · 支持 4 / 7 / 10 字节 Hex)") },
                        modifier = Modifier.fillMaxWidth()
                    )
                    val uidBytes = HexUtils.hexToBytesOrNull(a.uid.sanitizedHex) ?: ByteArray(0)
                    Text(
                        text = ManufacturerRegistry.extractNfcAUidManufacturerInfo(uidBytes),
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.primary
                    )
                    FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        OutlinedButton(onClick = { showMfgPicker = true }) {
                            Text("选择 ISO 7816-6 厂商码")
                        }
                        OutlinedButton(onClick = {
                            val newUid = UidSpec.random(4, a.uid.manufacturerCode)
                            profile = profile.copy(nfcA = a.copy(uid = newUid, atqa = AtqaSpec(0x04, 0x00)))
                        }) { Text("随机 4B UID") }
                        OutlinedButton(onClick = {
                            val newUid = UidSpec.random(7, a.uid.manufacturerCode ?: 0x04)
                            profile = profile.copy(nfcA = a.copy(uid = newUid, atqa = AtqaSpec(0x44, 0x00)))
                        }) { Text("随机 7B UID") }
                        OutlinedButton(onClick = {
                            val newUid = UidSpec.random(10, a.uid.manufacturerCode ?: 0x04)
                            profile = profile.copy(nfcA = a.copy(uid = newUid, atqa = AtqaSpec(0x84, 0x00)))
                        }) { Text("随机 10B UID") }
                    }

                    val cls = a.uid.buildCascadeLevels()
                    if (cls.isNotEmpty()) {
                        Text(
                            text = "BCC 级联帧: " + cls.mapIndexed { idx, bytes ->
                                "CL${idx + 1}=${HexUtils.bytesToHex(bytes)}"
                            }.joinToString(" | "),
                            style = MaterialTheme.typography.bodySmall,
                            fontFamily = FontFamily.Monospace
                        )
                    }

                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        OutlinedTextField(
                            value = HexUtils.byteToHex(a.atqa.byte0BitFrameSdd),
                            onValueChange = { s ->
                                val v = s.toIntOrNull(16)?.coerceIn(0, 255) ?: a.atqa.byte0BitFrameSdd
                                profile = profile.copy(nfcA = a.copy(atqa = a.atqa.copy(byte0BitFrameSdd = v)))
                            },
                            label = { Text("ATQA B0 (0x30)") },
                            modifier = Modifier.weight(1f)
                        )
                        OutlinedTextField(
                            value = HexUtils.byteToHex(a.atqa.byte1PlatformConfig),
                            onValueChange = { s ->
                                val v = s.toIntOrNull(16)?.coerceIn(0, 255) ?: a.atqa.byte1PlatformConfig
                                profile = profile.copy(nfcA = a.copy(atqa = a.atqa.copy(byte1PlatformConfig = v)))
                            },
                            label = { Text("ATQA B1 (0x31)") },
                            modifier = Modifier.weight(1f)
                        )
                        OutlinedTextField(
                            value = HexUtils.byteToHex(a.sak.value),
                            onValueChange = { s ->
                                val v = s.toIntOrNull(16)?.coerceIn(0, 255) ?: a.sak.value
                                profile = profile.copy(nfcA = a.copy(sak = SakSpec(v)))
                            },
                            label = { Text("SAK (0x32)") },
                            modifier = Modifier.weight(1f)
                        )
                    }
                    Text(
                        text = "ATQA 线序=${a.atqa.wireHex} / 反序=${a.atqa.bigEndianDisplayHex} | SAK 语义: ${a.sak.describeCardType()}",
                        style = MaterialTheme.typography.bodySmall,
                        fontFamily = FontFamily.Monospace
                    )
                    FlowRow(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                        listOf(0x00 to "UL(00)", 0x08 to "M1-1K(08)", 0x18 to "M1-4K(18)", 0x20 to "ISO-DEP(20)", 0x28 to "复合(28)", 0x60 to "双模(60)")
                            .forEach { (sakVal, label) ->
                                FilterChip(
                                    selected = a.sak.value == sakVal,
                                    onClick = { profile = profile.copy(nfcA = a.copy(sak = SakSpec(sakVal))) },
                                    label = { Text(label) }
                                )
                            }
                    }
                }
            }
        }

        // 2. ISO-DEP / ATS (ISO 14443-4A)
        item {
            val ats = profile.nfcA.ats
            SectionCard(
                title = "2. ISO-DEP / ATS (ISO/IEC 14443-4A)",
                checked = ats.enabled,
                onCheckedChange = { profile = profile.copy(nfcA = profile.nfcA.copy(ats = ats.copy(enabled = it))) }
            ) {
                if (ats.enabled) {
                    Text(
                        text = "完整 ATS 帧预览: ${ats.toAtsHex()} | FSC=${ats.fscBytes}B | FWT=${"%.2f".format(Locale.ROOT, ats.fwtMillis)}ms",
                        style = MaterialTheme.typography.bodySmall,
                        fontFamily = FontFamily.Monospace,
                        color = MaterialTheme.colorScheme.primary
                    )
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        OutlinedTextField(
                            value = ats.fsci.toString(),
                            onValueChange = { s ->
                                val v = s.toIntOrNull()?.coerceIn(0, 12) ?: ats.fsci
                                profile = profile.copy(nfcA = profile.nfcA.copy(ats = ats.copy(fsci = v)))
                            },
                            label = { Text("FSCI (0..12)") },
                            modifier = Modifier.weight(1f)
                        )
                        OutlinedTextField(
                            value = ats.fwi.toString(),
                            onValueChange = { s ->
                                val v = s.toIntOrNull()?.coerceIn(0, 14) ?: ats.fwi
                                profile = profile.copy(nfcA = profile.nfcA.copy(ats = ats.copy(fwi = v)))
                            },
                            label = { Text("FWI (0..14)") },
                            modifier = Modifier.weight(1f)
                        )
                        OutlinedTextField(
                            value = ats.sfgi.toString(),
                            onValueChange = { s ->
                                val v = s.toIntOrNull()?.coerceIn(0, 14) ?: ats.sfgi
                                profile = profile.copy(nfcA = profile.nfcA.copy(ats = ats.copy(sfgi = v)))
                            },
                            label = { Text("SFGI (0..14)") },
                            modifier = Modifier.weight(1f)
                        )
                    }
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        FilterChip(
                            selected = ats.supportsCid,
                            onClick = { profile = profile.copy(nfcA = profile.nfcA.copy(ats = ats.copy(supportsCid = !ats.supportsCid))) },
                            label = { Text("CID (TC1 bit1)") }
                        )
                        FilterChip(
                            selected = ats.supportsNad,
                            onClick = { profile = profile.copy(nfcA = profile.nfcA.copy(ats = ats.copy(supportsNad = !ats.supportsNad))) },
                            label = { Text("NAD (TC1 bit0)") }
                        )
                        OutlinedButton(onClick = {
                            rawAtsInput = ats.toAtsHex()
                            showRawAtsDialog = true
                        }) { Text("粘贴原始 ATS 拆解") }
                    }
                    Text("ISO-DEP 通信速率 (LI_A_BIT_RATE 0x5B)：", style = MaterialTheme.typography.labelMedium)
                    FlowRow(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                        listOf(0x00 to "106 kbps", 0x01 to "212 kbps", 0x02 to "424 kbps", 0x03 to "848 kbps")
                            .forEach { (rate, label) ->
                                FilterChip(
                                    selected = ats.liABitRate == rate,
                                    onClick = { profile = profile.copy(nfcA = profile.nfcA.copy(ats = ats.copy(liABitRate = rate))) },
                                    label = { Text(label) }
                                )
                            }
                    }
                    OutlinedTextField(
                        value = ats.historicalBytesHex,
                        onValueChange = { profile = profile.copy(nfcA = profile.nfcA.copy(ats = ats.copy(historicalBytesHex = it))) },
                        label = { Text("Historical Bytes (LA_HIST_BY 0x59 · 最多 15 字节 Hex)") },
                        modifier = Modifier.fillMaxWidth()
                    )
                }
            }
        }

        // 3. NFC-B (ISO 14443-3B/4B)
        item {
            val b = profile.nfcB
            SectionCard(
                title = "3. NFC-B (ISO/IEC 14443-3B/4B) — PUPI / AppData / SENSB / ATTRIB",
                checked = b.enabled,
                onCheckedChange = { profile = profile.copy(nfcB = b.copy(enabled = it)) }
            ) {
                if (b.enabled) {
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        OutlinedTextField(
                            value = b.pupiHex,
                            onValueChange = { profile = profile.copy(nfcB = b.copy(pupiHex = it)) },
                            label = { Text("PUPI 4B (0x39)") },
                            modifier = Modifier.weight(1f)
                        )
                        OutlinedTextField(
                            value = b.applicationDataHex,
                            onValueChange = { profile = profile.copy(nfcB = b.copy(applicationDataHex = it)) },
                            label = { Text("AppData 4B (0x3A)") },
                            modifier = Modifier.weight(1f)
                        )
                    }
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        OutlinedTextField(
                            value = HexUtils.byteToHex(b.sensbInfo),
                            onValueChange = { s ->
                                val v = s.toIntOrNull(16)?.coerceIn(0, 255) ?: b.sensbInfo
                                profile = profile.copy(nfcB = b.copy(sensbInfo = v))
                            },
                            label = { Text("SENSB (0x38)") },
                            modifier = Modifier.weight(1f)
                        )
                        OutlinedTextField(
                            value = HexUtils.byteToHex(b.fwiAdcFo),
                            onValueChange = { s ->
                                val v = s.toIntOrNull(16)?.coerceIn(0, 255) ?: b.fwiAdcFo
                                profile = profile.copy(nfcB = b.copy(fwiAdcFo = v))
                            },
                            label = { Text("FWI/ADC/FO (0x3C)") },
                            modifier = Modifier.weight(1f)
                        )
                        OutlinedTextField(
                            value = HexUtils.byteToHex(b.sfgi),
                            onValueChange = { s ->
                                val v = s.toIntOrNull(16)?.coerceIn(0, 255) ?: b.sfgi
                                profile = profile.copy(nfcB = b.copy(sfgi = v))
                            },
                            label = { Text("SFGI (0x3B)") },
                            modifier = Modifier.weight(1f)
                        )
                        OutlinedTextField(
                            value = HexUtils.byteToHex(b.bitRate),
                            onValueChange = { s ->
                                val v = s.toIntOrNull(16)?.coerceIn(0, 255) ?: b.bitRate
                                profile = profile.copy(nfcB = b.copy(bitRate = v))
                            },
                            label = { Text("BitRate (0x3E)") },
                            modifier = Modifier.weight(1f)
                        )
                    }
                    OutlinedTextField(
                        value = b.higherLayerResponseHex,
                        onValueChange = { profile = profile.copy(nfcB = b.copy(higherLayerResponseHex = it)) },
                        label = { Text("ATTRIB Higher Layer Response (0x5A)") },
                        modifier = Modifier.fillMaxWidth()
                    )
                    Text(
                        text = "ATQB (SENSB_RES 12B) 预览: ${HexUtils.bytesToHex(b.buildAtqbPayload())}",
                        style = MaterialTheme.typography.bodySmall,
                        fontFamily = FontFamily.Monospace
                    )
                }
            }
        }

        // 4. NFC-F / FeliCa
        item {
            val f = profile.nfcF
            val slot = f.primarySlot
            SectionCard(
                title = "4. NFC-F (FeliCa / JIS X 6319-4) — System Code / IDm / PMm / DFC / SPAD0",
                checked = f.enabled,
                onCheckedChange = { profile = profile.copy(nfcF = f.copy(enabled = it)) }
            ) {
                if (f.enabled) {
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        OutlinedTextField(
                            value = slot.systemCodeHex,
                            onValueChange = { sc ->
                                val updated = f.slots.toMutableList()
                                if (updated.isEmpty()) updated += T3tIdentifierSlot(systemCodeHex = sc)
                                else updated[0] = updated[0].copy(systemCodeHex = sc)
                                profile = profile.copy(nfcF = f.copy(slots = updated))
                            },
                            label = { Text("System Code (2B)") },
                            modifier = Modifier.weight(1f)
                        )
                        OutlinedTextField(
                            value = slot.idmHex,
                            onValueChange = { idm ->
                                val updated = f.slots.toMutableList()
                                if (updated.isEmpty()) updated += T3tIdentifierSlot(idmHex = idm)
                                else updated[0] = updated[0].copy(idmHex = idm)
                                profile = profile.copy(nfcF = f.copy(slots = updated))
                            },
                            label = { Text("IDm / NFCID2 (8B)") },
                            modifier = Modifier.weight(2f)
                        )
                    }
                    OutlinedTextField(
                        value = f.pmmHex,
                        onValueChange = { profile = profile.copy(nfcF = f.copy(pmmHex = it)) },
                        label = { Text("PMm 8B (0x51 + NCI 2.0 嵌入式 0x40)") },
                        modifier = Modifier.fillMaxWidth()
                    )
                    f.parsePmm()?.let { p ->
                        Text(p.maxResponseTimeDesc, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.primary)
                    }
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        OutlinedTextField(
                            value = f.issuerDfcHex,
                            onValueChange = { profile = profile.copy(nfcF = f.copy(issuerDfcHex = it)) },
                            label = { Text("Issuer DFC (Block 82)") },
                            modifier = Modifier.weight(1f)
                        )
                        OutlinedTextField(
                            value = f.spad0Hex,
                            onValueChange = { profile = profile.copy(nfcF = f.copy(spad0Hex = it)) },
                            label = { Text("SPAD0 (Block 0x00 · 16B)") },
                            modifier = Modifier.weight(2f)
                        )
                    }
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        OutlinedTextField(
                            value = HexUtils.byteToHex(f.conBitRateF),
                            onValueChange = { s ->
                                val v = s.toIntOrNull(16)?.coerceIn(0, 255) ?: f.conBitRateF
                                profile = profile.copy(nfcF = f.copy(conBitRateF = v))
                            },
                            label = { Text("BitRateF (0x54)") },
                            modifier = Modifier.weight(1f)
                        )
                        OutlinedTextField(
                            value = HexUtils.byteToHex(f.rdAllowed),
                            onValueChange = { s ->
                                val v = s.toIntOrNull(16)?.coerceIn(0, 255) ?: f.rdAllowed
                                profile = profile.copy(nfcF = f.copy(rdAllowed = v))
                            },
                            label = { Text("RD_ALLOWED (0x55)") },
                            modifier = Modifier.weight(1f)
                        )
                    }
                    FlowRow(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                        FilterChip(
                            selected = f.patchNci20EmbeddedPmm,
                            onClick = { profile = profile.copy(nfcF = f.copy(patchNci20EmbeddedPmm = !f.patchNci20EmbeddedPmm)) },
                            label = { Text("同步补丁 NCI 2.0 18B 内嵌 PMm") }
                        )
                        FilterChip(
                            selected = f.handleHostPackets,
                            onClick = { profile = profile.copy(nfcF = f.copy(handleHostPackets = !f.handleHostPackets)) },
                            label = { Text("HCE-F 响应 0x06/0x08 块读写") }
                        )
                    }
                }
            }
        }

        // 4B. NFC-DEP (P2P) 与 NFC-V (ISO 15693)
        item {
            val dep = profile.nfcDep
            SectionCard(
                title = "4A. NFC-DEP (ISO/IEC 18092 P2P) — WT / ATR_RES",
                checked = dep.enabled,
                onCheckedChange = { profile = profile.copy(nfcDep = dep.copy(enabled = it)) }
            ) {
                if (dep.enabled) {
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        OutlinedTextField(
                            value = dep.waitingTime.toString(),
                            onValueChange = { s ->
                                val v = s.toIntOrNull()?.coerceIn(0, 14) ?: dep.waitingTime
                                profile = profile.copy(nfcDep = dep.copy(waitingTime = v))
                            },
                            label = { Text("LN_WT (0x60 · 0..14)") },
                            modifier = Modifier.weight(1f)
                        )
                        OutlinedTextField(
                            value = HexUtils.byteToHex(dep.atrResConfig),
                            onValueChange = { s ->
                                val v = s.toIntOrNull(16)?.coerceIn(0, 255) ?: dep.atrResConfig
                                profile = profile.copy(nfcDep = dep.copy(atrResConfig = v))
                            },
                            label = { Text("ATR_CFG (0x62)") },
                            modifier = Modifier.weight(1f)
                        )
                    }
                    OutlinedTextField(
                        value = dep.generalBytesHex,
                        onValueChange = { profile = profile.copy(nfcDep = dep.copy(generalBytesHex = it)) },
                        label = { Text("ATR_RES General Bytes (0x61 · 如 46666D)") },
                        modifier = Modifier.fillMaxWidth()
                    )
                }
            }
        }

        item {
            val v = profile.nfcV
            SectionCard(
                title = "4B. NFC-V (ISO/IEC 15693) — 8B UID / DSFID / AFI",
                checked = v.enabled,
                onCheckedChange = { profile = profile.copy(nfcV = v.copy(enabled = it)) }
            ) {
                if (v.enabled) {
                    OutlinedTextField(
                        value = v.uidHex,
                        onValueChange = { profile = profile.copy(nfcV = v.copy(uidHex = it)) },
                        label = { Text("15693 UID (8 字节 · E0 + 厂商码 + 序列号)") },
                        modifier = Modifier.fillMaxWidth()
                    )
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        OutlinedTextField(
                            value = HexUtils.byteToHex(v.dsfid),
                            onValueChange = { s ->
                                val dv = s.toIntOrNull(16)?.coerceIn(0, 255) ?: v.dsfid
                                profile = profile.copy(nfcV = v.copy(dsfid = dv))
                            },
                            label = { Text("DSFID") },
                            modifier = Modifier.weight(1f)
                        )
                        OutlinedTextField(
                            value = HexUtils.byteToHex(v.afi),
                            onValueChange = { s ->
                                val av = s.toIntOrNull(16)?.coerceIn(0, 255) ?: v.afi
                                profile = profile.copy(nfcV = v.copy(afi = av))
                            },
                            label = { Text("AFI") },
                            modifier = Modifier.weight(1f)
                        )
                    }
                }
            }
        }

        // 5. RF 发现与 Listen 路由策略
        item {
            SectionCard("5. RF 发现技术过滤 & Listen Mode 路由策略 (SE 绕过)") {
                FlowRow(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                    DiscoveryFilterMode.entries.forEach { mode ->
                        FilterChip(
                            selected = profile.discoveryPolicy.mode == mode,
                            onClick = { profile = profile.copy(discoveryPolicy = profile.discoveryPolicy.copy(mode = mode)) },
                            label = {
                                Text(
                                    when (mode) {
                                        DiscoveryFilterMode.PASSTHROUGH -> "透传系统发现"
                                        DiscoveryFilterMode.FILTER_BY_MASK -> "按掩码过滤发现"
                                        DiscoveryFilterMode.REPLACE_EXACT -> "精确替换发现表"
                                    }
                                )
                            }
                        )
                    }
                }
                if (profile.discoveryPolicy.mode == DiscoveryFilterMode.FILTER_BY_MASK) {
                    val dp = profile.discoveryPolicy
                    FlowRow(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                        FilterChip(selected = dp.keepListenA, onClick = { profile = profile.copy(discoveryPolicy = dp.copy(keepListenA = !dp.keepListenA)) }, label = { Text("LISTEN_A") })
                        FilterChip(selected = dp.keepListenB, onClick = { profile = profile.copy(discoveryPolicy = dp.copy(keepListenB = !dp.keepListenB)) }, label = { Text("LISTEN_B") })
                        FilterChip(selected = dp.keepListenF, onClick = { profile = profile.copy(discoveryPolicy = dp.copy(keepListenF = !dp.keepListenF)) }, label = { Text("LISTEN_F") })
                        FilterChip(selected = dp.keepPollA, onClick = { profile = profile.copy(discoveryPolicy = dp.copy(keepPollA = !dp.keepPollA)) }, label = { Text("POLL_A") })
                    }
                }
                val rp = profile.routingPolicy
                Text("强制路由到 Device Host (绕过 eSE/SIM)：", style = MaterialTheme.typography.labelMedium)
                FlowRow(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                    FilterChip(selected = rp.forceTechAToDh, onClick = { profile = profile.copy(routingPolicy = rp.copy(forceTechAToDh = !rp.forceTechAToDh)) }, label = { Text("Tech A -> DH") })
                    FilterChip(selected = rp.forceTechBToDh, onClick = { profile = profile.copy(routingPolicy = rp.copy(forceTechBToDh = !rp.forceTechBToDh)) }, label = { Text("Tech B -> DH") })
                    FilterChip(selected = rp.forceTechFToDh, onClick = { profile = profile.copy(routingPolicy = rp.copy(forceTechFToDh = !rp.forceTechFToDh)) }, label = { Text("Tech F -> DH") })
                    FilterChip(selected = rp.forceIsoDepToDh, onClick = { profile = profile.copy(routingPolicy = rp.copy(forceIsoDepToDh = !rp.forceIsoDepToDh)) }, label = { Text("ISO-DEP -> DH") })
                    FilterChip(selected = rp.forceMifareToDh, onClick = { profile = profile.copy(routingPolicy = rp.copy(forceMifareToDh = !rp.forceMifareToDh)) }, label = { Text("MIFARE -> DH") })
                }
            }
        }

        // 6. 原始 NCI / 厂商扩展 TLV & APDU 规则摘要
        item {
            SectionCard("6. 原始 NCI TLV (${profile.rawTlvOverrides.size}) & HCE-A APDU 规则 (${profile.hostApduConfig.rules.size})") {
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedButton(onClick = {
                        val next = profile.rawTlvOverrides + RawTlvOverride("A0EC", "01", "自定义扩展 TLV")
                        profile = profile.copy(rawTlvOverrides = next)
                    }) { Text("+ 添加原始 TLV") }
                    OutlinedButton(onClick = {
                        val next = profile.hostApduConfig.rules + ApduRule("自定义规则", "00A40400", "9000", ApduMatchMode.PREFIX)
                        profile = profile.copy(hostApduConfig = profile.hostApduConfig.copy(rules = next))
                    }) { Text("+ 添加 APDU 规则") }
                }
                profile.rawTlvOverrides.forEachIndexed { idx, item ->
                    Row(horizontalArrangement = Arrangement.spacedBy(6.dp), verticalAlignment = Alignment.CenterVertically) {
                        OutlinedTextField(
                            value = item.tagHex,
                            onValueChange = { v ->
                                val m = profile.rawTlvOverrides.toMutableList()
                                m[idx] = item.copy(tagHex = v)
                                profile = profile.copy(rawTlvOverrides = m)
                            },
                            label = { Text("Tag(1/2B)") },
                            modifier = Modifier.weight(1f)
                        )
                        OutlinedTextField(
                            value = item.valueHex,
                            onValueChange = { v ->
                                val m = profile.rawTlvOverrides.toMutableList()
                                m[idx] = item.copy(valueHex = v)
                                profile = profile.copy(rawTlvOverrides = m)
                            },
                            label = { Text("Value Hex") },
                            modifier = Modifier.weight(2f)
                        )
                        TextButton(onClick = {
                            profile = profile.copy(rawTlvOverrides = profile.rawTlvOverrides.filterIndexed { i, _ -> i != idx })
                        }) { Text("删") }
                    }
                }
                OutlinedTextField(
                    value = profile.hostApduConfig.ndefText,
                    onValueChange = { txt ->
                        profile = profile.copy(hostApduConfig = profile.hostApduConfig.copy(ndefText = txt))
                    },
                    label = { Text("内置 Type 4A NDEF 文本应答（留空则仅走下方规则）") },
                    modifier = Modifier.fillMaxWidth()
                )
                profile.hostApduConfig.rules.forEachIndexed { idx, rule ->
                    Row(horizontalArrangement = Arrangement.spacedBy(6.dp), verticalAlignment = Alignment.CenterVertically) {
                        OutlinedTextField(
                            value = rule.commandHex,
                            onValueChange = { v ->
                                val m = profile.hostApduConfig.rules.toMutableList()
                                m[idx] = rule.copy(commandHex = v)
                                profile = profile.copy(hostApduConfig = profile.hostApduConfig.copy(rules = m))
                            },
                            label = { Text("APDU CMD") },
                            modifier = Modifier.weight(1.2f)
                        )
                        OutlinedTextField(
                            value = rule.responseHex,
                            onValueChange = { v ->
                                val m = profile.hostApduConfig.rules.toMutableList()
                                m[idx] = rule.copy(responseHex = v)
                                profile = profile.copy(hostApduConfig = profile.hostApduConfig.copy(rules = m))
                            },
                            label = { Text("RESP+SW") },
                            modifier = Modifier.weight(1f)
                        )
                        FilterChip(
                            selected = rule.matchMode == ApduMatchMode.PREFIX,
                            onClick = {
                                val nextMode = if (rule.matchMode == ApduMatchMode.PREFIX) ApduMatchMode.EXACT else ApduMatchMode.PREFIX
                                val m = profile.hostApduConfig.rules.toMutableList()
                                m[idx] = rule.copy(matchMode = nextMode)
                                profile = profile.copy(hostApduConfig = profile.hostApduConfig.copy(rules = m))
                            },
                            label = { Text(if (rule.matchMode == ApduMatchMode.PREFIX) "前缀" else "精确") }
                        )
                        TextButton(onClick = {
                            val next = profile.hostApduConfig.rules.filterIndexed { i, _ -> i != idx }
                            profile = profile.copy(hostApduConfig = profile.hostApduConfig.copy(rules = next))
                        }) { Text("删") }
                    }
                }
                Text(
                    text = "已编译将下发 ${compiledEntries.size} 条 NCI TLV 参数：" +
                        compiledEntries.joinToString(", ") { "${it.tagHex}(${it.value.size}B)" },
                    style = MaterialTheme.typography.bodySmall,
                    fontFamily = FontFamily.Monospace
                )
            }
        }

        val dump = profile.memoryDump
        if (dump != null && dump.hasContent()) {
            item {
                SectionCard("物理卡内存与扇区转储 (${dump.techSummary})") {
                    if (dump.ndefSummary.isNotBlank()) {
                        Text("NDEF:\n${dump.ndefSummary}", fontFamily = FontFamily.Monospace, style = MaterialTheme.typography.bodySmall)
                    }
                    if (dump.mifareSectors.isNotEmpty()) {
                        Text(
                            "MIFARE Classic 扇区: ${dump.unlockedSectorCount}/${dump.mifareSectors.size} 已解锁",
                            style = MaterialTheme.typography.labelMedium,
                            fontWeight = FontWeight.SemiBold
                        )
                        dump.mifareSectors.forEach { sec ->
                            Text(
                                text = if (sec.unlocked) {
                                    "S%02d [Key%s:%s] ${sec.blocksHex.joinToString(" | ")}".format(
                                        sec.sectorIndex, sec.keyTypeUsed ?: "?", sec.keyHexUsed ?: ""
                                    )
                                } else {
                                    "S%02d [${sec.note}]".format(sec.sectorIndex)
                                },
                                fontFamily = FontFamily.Monospace,
                                style = MaterialTheme.typography.labelSmall
                            )
                        }
                    }
                    if (dump.pagesHex.isNotEmpty()) {
                        Text(
                            "Ultralight/NTAG (${dump.pagesHex.size} 页):\n" + dump.pagesHex.joinToString("\n"),
                            fontFamily = FontFamily.Monospace,
                            style = MaterialTheme.typography.labelSmall
                        )
                    }
                    if (dump.felicaSpadHex.isNotEmpty() || dump.felicaSysBlocksHex.isNotEmpty()) {
                        Text(
                            "FeliCa 块:\n" + (dump.felicaSysBlocksHex.entries.map { "${it.key}: ${it.value}" } + dump.felicaSpadHex).joinToString("\n"),
                            fontFamily = FontFamily.Monospace,
                            style = MaterialTheme.typography.labelSmall
                        )
                    }
                    if (dump.iso15693BlocksHex.isNotEmpty()) {
                        Text(
                            "ISO 15693 (${dump.iso15693BlocksHex.size} 块):\n" + dump.iso15693BlocksHex.joinToString("\n"),
                            fontFamily = FontFamily.Monospace,
                            style = MaterialTheme.typography.labelSmall
                        )
                    }
                    if (dump.warnings.isNotEmpty()) {
                        Text(dump.warnings.joinToString("\n"), color = MaterialTheme.colorScheme.error, style = MaterialTheme.typography.bodySmall)
                    }
                    OutlinedButton(onClick = { profile = profile.copy(memoryDump = null) }) {
                        Text("清除转储数据")
                    }
                }
            }
        }

        item { Spacer(modifier = Modifier.height(24.dp)) }
    }

    if (showReadDialog) {
        PhysicalCardReadDialog(
            activity = activity,
            onDismiss = { showReadDialog = false },
            onImportProfile = { imported ->
                val keepName = profile.name.isNotBlank() && profile.name != "新建全自定义卡片"
                profile = imported.copy(
                    id = profile.id,
                    name = if (keepName) profile.name else imported.name
                )
                rawAtsInput = profile.nfcA.ats.toAtsHex()
            },
            onReaderModeActiveChange = onReaderModeActiveChange
        )
    }

    if (showMfgPicker) {
        AlertDialog(
            onDismissRequest = { showMfgPicker = false },
            title = { Text("选择 ISO/IEC 7816-6 IC 厂商码") },
            text = {
                LazyColumn(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    items(ManufacturerRegistry.icManufacturers) { mfg ->
                        Card(
                            onClick = {
                                val nextUid = profile.nfcA.uid.withManufacturerCode(mfg.code)
                                profile = profile.copy(nfcA = profile.nfcA.copy(uid = nextUid))
                                showMfgPicker = false
                            },
                            modifier = Modifier.fillMaxWidth()
                        ) {
                            Column(modifier = Modifier.padding(10.dp)) {
                                Text("0x${mfg.codeHex} — ${mfg.name} (${mfg.country})", fontWeight = FontWeight.SemiBold)
                                if (mfg.notes.isNotBlank()) {
                                    Text(mfg.notes, style = MaterialTheme.typography.bodySmall)
                                }
                            }
                        }
                    }
                }
            },
            confirmButton = { TextButton(onClick = { showMfgPicker = false }) { Text("关闭") } }
        )
    }

    if (showRawAtsDialog) {
        AlertDialog(
            onDismissRequest = { showRawAtsDialog = false },
            title = { Text("粘贴原始 ATS 字节流拆解") },
            text = {
                OutlinedTextField(
                    value = rawAtsInput,
                    onValueChange = { rawAtsInput = it },
                    label = { Text("ATS Hex (以 TL 开头，如 09788072024A434F50)") },
                    modifier = Modifier.fillMaxWidth()
                )
            },
            confirmButton = {
                Button(onClick = {
                    val bytes = HexUtils.hexToBytesOrNull(rawAtsInput)
                    if (bytes != null && bytes.isNotEmpty()) {
                        val parsed = AtsSpec.parseRawAts(bytes)
                        profile = profile.copy(nfcA = profile.nfcA.copy(ats = parsed))
                    }
                    showRawAtsDialog = false
                }) { Text("解析并填充") }
            },
            dismissButton = { TextButton(onClick = { showRawAtsDialog = false }) { Text("取消") } }
        )
    }
}

@Composable
private fun SectionCard(
    title: String,
    checked: Boolean? = null,
    onCheckedChange: ((Boolean) -> Unit)? = null,
    content: @Composable () -> Unit
) {
    Card(
        modifier = Modifier.fillMaxWidth(),
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceContainerLow)
    ) {
        Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Text(title, style = MaterialTheme.typography.titleSmall, fontWeight = FontWeight.Bold, modifier = Modifier.weight(1f))
                if (checked != null && onCheckedChange != null) {
                    Switch(checked = checked, onCheckedChange = onCheckedChange)
                }
            }
            content()
        }
    }
}
