package com.limitless.nfc.protocol

/**
 * NFC Forum NCI (NFC Controller Interface) 1.0 / 2.0 / 2.2 / 2.3 规范常量与参数字典。
 * 覆盖设备配置 (`CORE_SET_CONFIG_CMD`)、RF 发现 (`RF_DISCOVER_CMD`) 与 Listen Mode 路由 (`RF_SET_LISTEN_MODE_ROUTING_CMD`)。
 */
object NciSpec {

    const val MAX_CORE_SET_CONFIG_TLV_BYTES = 248
    const val MAX_TLV_OVERRIDES = 64
    const val MAX_DISCOVER_PAIRS = 16

    // ── 核心与通用配置参数 ──
    const val PARAM_TOTAL_DURATION = 0x00
    const val PARAM_CON_DEVICES_LIMIT = 0x01
    const val PARAM_CON_DISCOVERY_PARAM = 0x02
    const val PARAM_POWER_STATE = 0x03

    // ── Poll 模式配置参数 (0x08..0x29) ──
    const val PARAM_PA_BAIL_OUT = 0x08
    const val PARAM_PA_DEVICES_LIMIT = 0x09
    const val PARAM_PB_AFI = 0x10
    const val PARAM_PB_BAIL_OUT = 0x11
    const val PARAM_PB_ATTRIB_PARAM1 = 0x12
    const val PARAM_PB_SENSB_REQ_PARAM = 0x13
    const val PARAM_PB_DEVICES_LIMIT = 0x14
    const val PARAM_PF_BIT_RATE = 0x18
    const val PARAM_PF_BAIL_OUT = 0x19
    const val PARAM_PF_DEVICES_LIMIT = 0x1A
    const val PARAM_PI_B_H_INFO = 0x20
    const val PARAM_PI_BIT_RATE = 0x21
    const val PARAM_PN_NFC_DEP_SPEED = 0x28
    const val PARAM_PN_ATR_REQ_GEN_BYTES = 0x29
    const val PARAM_PN_ATR_REQ_CONFIG = 0x2A

    // ── Listen-A (NFC-A) 配置参数 (0x30..0x35) ──
    const val PARAM_LA_BIT_FRAME_SDD = 0x30      // ATQA Byte 0 (Bit Frame SDD + UID Size bits)
    const val PARAM_LA_PLATFORM_CONFIG = 0x31    // ATQA Byte 1 (Proprietary Coding)
    const val PARAM_LA_SEL_INFO = 0x32           // SAK (SEL_RES)
    const val PARAM_LA_NFCID1 = 0x33             // UID (4 / 7 / 10 bytes)

    // ── Listen-B (NFC-B) 配置参数 (0x38..0x3E) ──
    const val PARAM_LB_SENSB_INFO = 0x38         // Protocol Info Byte 0 (Bit Rate / Protocol Type)
    const val PARAM_LB_NFCID0 = 0x39             // PUPI (4 bytes)
    const val PARAM_LB_APPLICATION_DATA = 0x3A   // Application Data (4 bytes: AFI + CRC_B + NumApps)
    const val PARAM_LB_SFGI = 0x3B               // Start-Up Frame Guard Time Integer (1 byte)
    const val PARAM_LB_ADC_FO = 0x3C             // FWI + ADC + FO (Protocol Info Byte 2/3, 1 byte)
    const val PARAM_LB_BIT_RATE = 0x3E           // Listen-B Bit Rate (NCI 2.0+, 1 byte)

    // ── Listen-F (NFC-F / FeliCa) 配置参数 (0x40..0x55) ──
    const val PARAM_LF_T3T_ID1 = 0x40
    const val PARAM_LF_T3T_ID16 = 0x4F
    const val PARAM_LF_PROTOCOL_TYPE = 0x50      // bit0=NFC-DEP, bit1=T3T
    const val PARAM_LF_T3T_PMM = 0x51            // NCI 1.0 独立 8 字节 PMm
    const val PARAM_LF_T3T_MAX = 0x52            // 只读（NFCC 报告的最大 T3T 槽位数）
    const val PARAM_LF_T3T_FLAGS = 0x53          // 2 字节使能位图（指示启用哪些 T3T_ID1..16）
    const val PARAM_LF_CON_BITR_F = 0x54         // FeliCa 连接比特率
    const val PARAM_LF_T3T_RD_ALLOWED = 0x55     // NCI 2.0 LF_CON_ADV_FEAT (bit0=RD_ALLOWED)

    // ── Listen ISO-DEP (Type 4A/4B) 配置参数 (0x58..0x5C) ──
    const val PARAM_LI_A_RATS_TB1 = 0x58         // ATS TB(1): FWI(高4位) + SFGI(低4位)
    const val PARAM_LA_HIST_BY = 0x59            // ATS Historical Bytes (0..15 bytes)
    const val PARAM_LI_B_H_INFO_RESP = 0x5A      // NFC-B ATTRIB Higher Layer Response (0..15 bytes)
    const val PARAM_LI_A_BIT_RATE = 0x5B         // ATS TA(1): ISO-DEP 最大比特率
    const val PARAM_LI_A_RATS_TC1 = 0x5C         // ATS TC(1): bit1=CID, bit0=NAD

    // ── Listen NFC-DEP (P2P) 配置参数 (0x60..0x62) ──
    const val PARAM_LN_WT = 0x60                 // Waiting Time Integer
    const val PARAM_LN_ATR_RES_GEN_BYTES = 0x61  // ATR_RES General Bytes
    const val PARAM_LN_ATR_RES_CONFIG = 0x62     // ATR_RES PPt / Config

    // ── 其他核心/RF 控制参数 (0x80..0x85) ──
    const val PARAM_RF_FIELD_INFO = 0x80
    const val PARAM_RF_NFCEE_ACTION = 0x81
    const val PARAM_NFCDEP_OP = 0x82
    const val PARAM_LLCP_VERSION = 0x83
    const val PARAM_NFCC_CONFIG_CONTROL = 0x85

    // ── NCI RF Discovery Technology & Mode (RF_DISCOVER_CMD) ──
    const val DISCOVER_POLL_A = 0x00
    const val DISCOVER_POLL_B = 0x01
    const val DISCOVER_POLL_F = 0x02
    const val DISCOVER_POLL_A_ACTIVE = 0x03
    const val DISCOVER_POLL_F_ACTIVE = 0x05
    const val DISCOVER_POLL_V = 0x06
    const val DISCOVER_LISTEN_A = 0x80
    const val DISCOVER_LISTEN_B = 0x81
    const val DISCOVER_LISTEN_F = 0x82
    const val DISCOVER_LISTEN_A_ACTIVE = 0x83
    const val DISCOVER_LISTEN_F_ACTIVE = 0x85
    const val DISCOVER_LISTEN_V = 0x86

    // ── NCI Listen Mode Routing Entry Type ──
    const val ROUTE_TYPE_TECHNOLOGY = 0x00
    const val ROUTE_TYPE_PROTOCOL = 0x01
    const val ROUTE_TYPE_AID = 0x02
    const val ROUTE_TYPE_SYSTEM_CODE = 0x03

    // ── NCI RF Technology / Protocol 常量 ──
    const val RF_TECH_A = 0x00
    const val RF_TECH_B = 0x01
    const val RF_TECH_F = 0x02
    const val RF_TECH_V = 0x03

    const val RF_PROTOCOL_UNDETERMINED = 0x00
    const val RF_PROTOCOL_T1T = 0x01
    const val RF_PROTOCOL_T2T = 0x02
    const val RF_PROTOCOL_T3T = 0x03
    const val RF_PROTOCOL_ISO_DEP = 0x04
    const val RF_PROTOCOL_NFC_DEP = 0x05
    const val RF_PROTOCOL_T5T = 0x06
    const val RF_PROTOCOL_MIFARE_EXT = 0x80 // NXP 扩展 MIFARE Classic 协议

    const val NFCEE_DH = 0x00

    data class ParameterMeta(
        val id: Int,
        val name: String,
        val category: String,
        val description: String
    )

    val standardParamCatalog: Map<Int, ParameterMeta> = listOf(
        ParameterMeta(PARAM_TOTAL_DURATION, "TOTAL_DURATION", "Common", "单次发现轮询周期总时长 (2B LE ms)"),
        ParameterMeta(PARAM_CON_DISCOVERY_PARAM, "CON_DISCOVERY_PARAM", "Common", "发现控制选项 (NCI 2.0+)"),
        ParameterMeta(PARAM_LA_BIT_FRAME_SDD, "LA_BIT_FRAME_SDD", "Listen-A", "ATQA 第 1 字节 (Bit Frame SDD 与 UID 长度位)"),
        ParameterMeta(PARAM_LA_PLATFORM_CONFIG, "LA_PLATFORM_CONFIG", "Listen-A", "ATQA 第 2 字节 (专有平台编码)"),
        ParameterMeta(PARAM_LA_SEL_INFO, "LA_SEL_INFO", "Listen-A", "SAK (SEL_RES，定义卡种与 ISO-DEP/NFC-DEP 支持)"),
        ParameterMeta(PARAM_LA_NFCID1, "LA_NFCID1", "Listen-A", "NFC-A UID (4 / 7 / 10 字节)"),
        ParameterMeta(PARAM_LB_SENSB_INFO, "LB_SENSB_INFO", "Listen-B", "NFC-B SENSB_RES 协议信息首字节"),
        ParameterMeta(PARAM_LB_NFCID0, "LB_NFCID0", "Listen-B", "NFC-B 4 字节 PUPI"),
        ParameterMeta(PARAM_LB_APPLICATION_DATA, "LB_APPLICATION_DATA", "Listen-B", "NFC-B 4 字节 Application Data"),
        ParameterMeta(PARAM_LB_SFGI, "LB_SFGI", "Listen-B", "NFC-B SFGI 启动保护时间整数"),
        ParameterMeta(PARAM_LB_ADC_FO, "LB_ADC_FO", "Listen-B", "NFC-B FWI / ADC / FO 字段"),
        ParameterMeta(PARAM_LB_BIT_RATE, "LB_BIT_RATE", "Listen-B", "NFC-B 监听最大比特率 (NCI 2.0+)"),
        ParameterMeta(PARAM_LF_PROTOCOL_TYPE, "LF_PROTOCOL_TYPE", "Listen-F", "NFC-F 监听协议掩码 (T3T / NFC-DEP)"),
        ParameterMeta(PARAM_LF_T3T_PMM, "LF_T3T_PMM", "Listen-F", "FeliCa 8 字节 PMm 制造参数 (NCI 1.0)"),
        ParameterMeta(PARAM_LF_T3T_FLAGS, "LF_T3T_FLAGS", "Listen-F", "FeliCa 16 槽位使能掩码 (2B LE)"),
        ParameterMeta(PARAM_LF_CON_BITR_F, "LF_CON_BITR_F", "Listen-F", "FeliCa 连接比特率 (212/424 kbps)"),
        ParameterMeta(PARAM_LF_T3T_RD_ALLOWED, "LF_T3T_RD_ALLOWED", "Listen-F", "Type 3 Tag 监听高级特性 / RD 允许标志"),
        ParameterMeta(PARAM_LI_A_RATS_TB1, "LI_A_RATS_TB1", "Listen-ISO-DEP", "ATS TB(1): 高 4 位 FWI, 低 4 位 SFGI"),
        ParameterMeta(PARAM_LA_HIST_BY, "LA_HIST_BY", "Listen-ISO-DEP", "ATS Historical Bytes (0..15 字节)"),
        ParameterMeta(PARAM_LI_B_H_INFO_RESP, "LI_B_H_INFO_RESP", "Listen-ISO-DEP", "NFC-B ATTRIB 应答高层数据"),
        ParameterMeta(PARAM_LI_A_BIT_RATE, "LI_A_BIT_RATE", "Listen-ISO-DEP", "ATS TA(1): ISO-DEP 通信速率位"),
        ParameterMeta(PARAM_LI_A_RATS_TC1, "LI_A_RATS_TC1", "Listen-ISO-DEP", "ATS TC(1): CID 与 NAD 支持标志"),
        ParameterMeta(PARAM_LN_WT, "LN_WT", "Listen-NFC-DEP", "P2P Waiting Time Integer"),
        ParameterMeta(PARAM_LN_ATR_RES_GEN_BYTES, "LN_ATR_RES_GEN_BYTES", "Listen-NFC-DEP", "ATR_RES General Bytes"),
        ParameterMeta(PARAM_LN_ATR_RES_CONFIG, "LN_ATR_RES_CONFIG", "Listen-NFC-DEP", "ATR_RES 配置字节 (PPt)")
    ).associateBy { it.id }

    fun describeParamId(id: Int): String = when {
        id in PARAM_LF_T3T_ID1..PARAM_LF_T3T_ID16 -> "LF_T3T_IDENTIFIERS_${id - PARAM_LF_T3T_ID1 + 1}"
        else -> standardParamCatalog[id]?.name ?: "PARAM_0x${HexUtils.byteToHex(id)}"
    }

    fun describeDiscoveryType(type: Int): String = when (type and 0xFF) {
        DISCOVER_POLL_A -> "POLL_A(0x00)"
        DISCOVER_POLL_B -> "POLL_B(0x01)"
        DISCOVER_POLL_F -> "POLL_F(0x02)"
        DISCOVER_POLL_A_ACTIVE -> "POLL_A_ACTIVE(0x03)"
        DISCOVER_POLL_F_ACTIVE -> "POLL_F_ACTIVE(0x05)"
        DISCOVER_POLL_V -> "POLL_V(0x06)"
        DISCOVER_LISTEN_A -> "LISTEN_A(0x80)"
        DISCOVER_LISTEN_B -> "LISTEN_B(0x81)"
        DISCOVER_LISTEN_F -> "LISTEN_F(0x82)"
        DISCOVER_LISTEN_A_ACTIVE -> "LISTEN_A_ACTIVE(0x83)"
        DISCOVER_LISTEN_F_ACTIVE -> "LISTEN_F_ACTIVE(0x85)"
        DISCOVER_LISTEN_V -> "LISTEN_V(0x86)"
        else -> "TECH_0x${HexUtils.byteToHex(type)}"
    }

    /**
     * 将发现技术代码映射为 `"LNFC"` 二进制配置头的 `discoveryKeepMask` 位索引 (`0..15`)；未知返回 -1。
     */
    fun discoveryTypeToMaskBit(type: Int): Int = when (type and 0xFF) {
        DISCOVER_POLL_A -> 0
        DISCOVER_POLL_B -> 1
        DISCOVER_POLL_F -> 2
        DISCOVER_POLL_A_ACTIVE -> 3
        DISCOVER_POLL_F_ACTIVE -> 4
        DISCOVER_POLL_V -> 5
        DISCOVER_LISTEN_A -> 8
        DISCOVER_LISTEN_B -> 9
        DISCOVER_LISTEN_F -> 10
        DISCOVER_LISTEN_A_ACTIVE -> 11
        DISCOVER_LISTEN_F_ACTIVE -> 12
        DISCOVER_LISTEN_V -> 13
        else -> -1
    }
}
