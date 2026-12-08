package com.limitless.nfc.protocol

import kotlinx.serialization.Serializable

@Serializable
enum class Severity {
    INFO,
    WARNING,
    ERROR
}

@Serializable
data class ValidationIssue(
    val severity: Severity,
    val field: String,
    val message: String
)

data class ProfileValidationResult(
    val issues: List<ValidationIssue>
) {
    val errors: List<ValidationIssue> get() = issues.filter { it.severity == Severity.ERROR }
    val warnings: List<ValidationIssue> get() = issues.filter { it.severity == Severity.WARNING }
    val infos: List<ValidationIssue> get() = issues.filter { it.severity == Severity.INFO }
    val isValid: Boolean get() = errors.isEmpty()
}

@Serializable
enum class ApduMatchMode {
    EXACT,
    PREFIX
}

/**
 * ISO/IEC 7816-4 APDU 自动应答规则（供 Android `HostApduService` 使用）。
 */
@Serializable
data class ApduRule(
    val name: String = "Select AID",
    val commandHex: String = "00A40400",
    val responseHex: String = "9000",
    val matchMode: ApduMatchMode = ApduMatchMode.PREFIX,
    val enabled: Boolean = true
) {
    fun matches(apduHex: String): Boolean {
        if (!enabled) return false
        val cleanInput = HexUtils.sanitizeHex(apduHex)
        val cleanRule = HexUtils.sanitizeHex(commandHex)
        if (cleanRule.isEmpty()) return false
        return when (matchMode) {
            ApduMatchMode.EXACT -> cleanInput == cleanRule
            ApduMatchMode.PREFIX -> cleanInput.startsWith(cleanRule)
        }
    }

    fun validate(): List<ValidationIssue> {
        if (!enabled) return emptyList()
        val issues = mutableListOf<ValidationIssue>()
        if (!HexUtils.isValidHex(commandHex)) {
            issues += ValidationIssue(Severity.ERROR, "APDU", "APDU 规则 '$name' 的指令 Hex 非法")
        }
        if (!HexUtils.isValidHex(responseHex) || HexUtils.sanitizeHex(responseHex).length < 4) {
            issues += ValidationIssue(Severity.ERROR, "APDU", "APDU 规则 '$name' 的响应必须至少包含 2 字节 SW1SW2 (如 9000)")
        }
        return issues
    }
}

/**
 * HCE-A (ISO-DEP) 应用层模拟配置。
 */
@Serializable
data class HostApduConfig(
    val handleHostApdus: Boolean = true,
    val passthroughUnknownToNull: Boolean = false,
    val defaultUnknownResponseHex: String = "6A82",
    val ndefText: String = "",
    val rules: List<ApduRule> = listOf(
        ApduRule(
            name = "Select PPSE",
            commandHex = "00A404000E325041592E5359532E4444463031",
            responseHex = "6F009000",
            matchMode = ApduMatchMode.PREFIX
        )
    )
) {
    fun validate(): List<ValidationIssue> {
        val issues = mutableListOf<ValidationIssue>()
        if (!HexUtils.isValidHex(defaultUnknownResponseHex) || HexUtils.sanitizeHex(defaultUnknownResponseHex).length < 4) {
            issues += ValidationIssue(Severity.ERROR, "APDU", "默认未知 APDU 响应至少需包含 SW1SW2 (例如 6A82)")
        }
        rules.forEach { issues += it.validate() }
        return issues
    }
}

/**
 * 全参数 NFC 卡片模拟配置档（覆盖 NFC-A / ISO-DEP / NFC-B / NFC-F / NFC-DEP / NFC-V / 路由 / 发现 / 原始 TLV）。
 */
@Serializable
data class NfcCardProfile(
    val id: String,
    val name: String,
    val category: String = "自定义卡片",
    val notes: String = "",
    val nfcA: NfcASpec = NfcASpec(),
    val nfcB: NfcBSpec = NfcBSpec(),
    val nfcF: NfcFSpec = NfcFSpec(),
    val nfcDep: NfcDepSpec = NfcDepSpec(),
    val nfcV: NfcVSpec = NfcVSpec(),
    val discoveryPolicy: DiscoveryPolicy = DiscoveryPolicy(),
    val routingPolicy: RoutingPolicy = RoutingPolicy(),
    val rawTlvOverrides: List<RawTlvOverride> = emptyList(),
    val hostApduConfig: HostApduConfig = HostApduConfig(),
    val memoryDump: CardMemoryDump? = null
) {
    fun validate(): ProfileValidationResult {
        val issues = mutableListOf<ValidationIssue>()
        if (name.isBlank()) {
            issues += ValidationIssue(Severity.ERROR, "Profile", "卡片名称不能为空")
        }
        if (!nfcA.enabled && !nfcB.enabled && !nfcF.enabled && !nfcDep.enabled && !nfcV.enabled && rawTlvOverrides.none { it.enabled }) {
            issues += ValidationIssue(Severity.ERROR, "Profile", "至少需要启用一种 NFC 协议栈或提供一条原始 NCI TLV 覆写")
        }
        issues += nfcA.validate()
        issues += nfcB.validate()
        issues += nfcF.validate()
        issues += nfcDep.validate()
        issues += nfcV.validate()
        issues += hostApduConfig.validate()
        rawTlvOverrides.forEach { issues += it.validate() }

        // 交叉协议提示
        if (nfcA.enabled && !nfcA.sak.supportsIsoDep && nfcA.ats.enabled) {
            issues += ValidationIssue(
                Severity.INFO,
                "交叉校验",
                "SAK (0x${nfcA.sak.hex}) 未置位 ISO-DEP (0x20)，读卡器在防冲突后不会发送 RATS 请求 ATS（ATS 参数将不会触发）"
            )
        }
        if (nfcA.enabled && nfcF.enabled && discoveryPolicy.mode == DiscoveryFilterMode.FILTER_BY_MASK &&
            discoveryPolicy.keepListenA && discoveryPolicy.keepListenF
        ) {
            issues += ValidationIssue(
                Severity.WARNING,
                "RF 发现",
                "同时保留 LISTEN_A 与 LISTEN_F 时，双模读卡器通常会优先激活先应答的 NFC-A 而忽略 FeliCa"
            )
        }
        return ProfileValidationResult(issues)
    }

    /** 生成人类可读的射频参数摘要，用于卡片列表与通知展示。 */
    fun summaryLine(): String = buildList {
        if (nfcA.enabled) {
            val uidStr = nfcA.uid.sanitizedHex
            val mfg = nfcA.uid.manufacturerCode?.let { HexUtils.byteToHex(it) } ?: "--"
            add("A: UID=$uidStr(MFG=$mfg) ATQA=${nfcA.atqa.wireHex} SAK=${nfcA.sak.hex}")
        }
        if (nfcB.enabled) {
            add("B: PUPI=${HexUtils.sanitizeHex(nfcB.pupiHex)} SENSB=${HexUtils.byteToHex(nfcB.sensbInfo)}")
        }
        if (nfcF.enabled) {
            val slot = nfcF.primarySlot
            add("F: SC=${HexUtils.sanitizeHex(slot.systemCodeHex)} IDm=${HexUtils.sanitizeHex(slot.idmHex)} PMm=${HexUtils.sanitizeHex(nfcF.pmmHex)}")
        }
        if (nfcV.enabled) {
            add("V: UID=${HexUtils.sanitizeHex(nfcV.uidHex)}")
        }
    }.joinToString(" | ")
}
