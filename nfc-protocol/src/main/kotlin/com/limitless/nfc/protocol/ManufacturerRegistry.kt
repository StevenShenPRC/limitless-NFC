package com.limitless.nfc.protocol

import java.util.Locale

/**
 * ISO/IEC 7816-6 IC 厂商代码信息。
 * 在 NFC-A 7/10 字节 UID 中位于第 0 字节 (`uid[0]`)，在 ISO/IEC 15693 8 字节 UID 中位于第 6 字节（即倒数第 2 字节）。
 */
data class IcManufacturer(
    val code: Int,
    val name: String,
    val country: String,
    val notes: String = ""
) {
    val codeHex: String get() = "%02X".format(Locale.ROOT, code and 0xFF)
}

/**
 * FeliCa (JIS X 6319-4) IDm 2 字节前导厂商/规范代码。
 */
data class FelicaIdmPrefix(
    val prefixHex: String,
    val name: String,
    val description: String
)

/**
 * FeliCa Lite-S Block `0x82` 第 8..9 字节发行商数据格式代码（Issuer DFC）。
 */
data class FelicaIssuerDfc(
    val hexCode: String,
    val label: String,
    val description: String
)

/**
 * 完整的 ISO/IEC 7816-6 IC 厂商码、FeliCa 前缀与 DFC 注册表。
 */
object ManufacturerRegistry {

    val icManufacturers: List<IcManufacturer> = listOf(
        IcManufacturer(0x00, "Unknown / Unspecified", "—", "未指定厂商"),
        IcManufacturer(0x01, "Motorola", "UK", "摩托罗拉"),
        IcManufacturer(0x02, "STMicroelectronics", "FR", "意法半导体（ST25 / SRX 系列）"),
        IcManufacturer(0x03, "Hitachi, Ltd.", "JP", "日立"),
        IcManufacturer(0x04, "NXP Semiconductors", "DE", "恩智浦（MIFARE Classic / DESFire / NTAG / JCOP）"),
        IcManufacturer(0x05, "Infineon Technologies AG", "DE", "英飞凌（SLE / my-d / SECORA）"),
        IcManufacturer(0x06, "Cylink", "US", "Cylink"),
        IcManufacturer(0x07, "Texas Instruments", "US", "德州仪器（Tag-it HF-I ISO 15693）"),
        IcManufacturer(0x08, "Fujitsu / Sony", "JP", "富士通（部分文档同时用于索尼/日本芯片）"),
        IcManufacturer(0x09, "Matsushita / Panasonic", "JP", "松下"),
        IcManufacturer(0x0A, "NEC", "JP", "日本电气"),
        IcManufacturer(0x0B, "Oki Electric Industry", "JP", "冲电气"),
        IcManufacturer(0x0C, "Toshiba", "JP", "东芝"),
        IcManufacturer(0x0D, "Mitsubishi Electric", "JP", "三菱电机"),
        IcManufacturer(0x0E, "Samsung Electronics", "KR", "三星电子"),
        IcManufacturer(0x0F, "Hynix / Hyundai", "KR", "海力士"),
        IcManufacturer(0x10, "LG Semiconductors", "KR", "LG 半导体"),
        IcManufacturer(0x11, "Emosyn / EM Microelectronic", "US", "Emosyn"),
        IcManufacturer(0x12, "INSIDE Secure", "FR", "INSIDE Contactless（PicoPass / HID iCLASS）"),
        IcManufacturer(0x13, "ORGA Kartensysteme", "DE", "ORGA"),
        IcManufacturer(0x14, "SHARP", "JP", "夏普"),
        IcManufacturer(0x15, "ATMEL (Microchip)", "FR", "爱特梅尔（CryptoRF / AT88SC）"),
        IcManufacturer(0x16, "EM Microelectronic-Marin", "CH", "EM4135 / EM4237"),
        IcManufacturer(0x17, "KSW Microtec", "DE", "KSW"),
        IcManufacturer(0x18, "ZMD AG", "DE", "ZMD"),
        IcManufacturer(0x19, "XICOR", "US", "XICOR"),
        IcManufacturer(0x1A, "Sony Corporation", "JP", "索尼（FeliCa 跨标准常用编码）"),
        IcManufacturer(0x1B, "Malaysia Microelectronic Solutions", "MY", "MMS"),
        IcManufacturer(0x1C, "Emosyn", "US", "Emosyn"),
        IcManufacturer(0x1D, "Shanghai Fudan Microelectronics", "CN", "上海复旦微电子（FM11RF08 / FM1208）"),
        IcManufacturer(0x1E, "Magellan Technology", "AU", "Magellan"),
        IcManufacturer(0x1F, "Melexis NV", "BE", "Melexis"),
        IcManufacturer(0x20, "Renesas Technology", "JP", "瑞萨电子"),
        IcManufacturer(0x21, "TAGSYS", "FR", "TAGSYS"),
        IcManufacturer(0x22, "Transcore", "US", "Transcore"),
        IcManufacturer(0x23, "Shanghai Belling", "CN", "上海贝岭"),
        IcManufacturer(0x24, "Masktech", "DE", "Masktech"),
        IcManufacturer(0x25, "Innovision R&T", "UK", "Innovision（Topaz / Jewel）"),
        IcManufacturer(0x26, "Hitachi ULSI Systems", "JP", "日立 ULSI"),
        IcManufacturer(0x27, "Cypak", "SE", "Cypak"),
        IcManufacturer(0x28, "Ricoh", "JP", "理光"),
        IcManufacturer(0x29, "ASK", "FR", "ASK"),
        IcManufacturer(0x2A, "Unicore Microsystems", "RU", "Unicore"),
        IcManufacturer(0x2B, "Dallas / Maxim Integrated", "US", "Maxim"),
        IcManufacturer(0x2C, "Impinj", "US", "Impinj"),
        IcManufacturer(0x2D, "RightPlug Alliance", "US", "RightPlug"),
        IcManufacturer(0x2E, "Broadcom Corporation", "US", "博通"),
        IcManufacturer(0x2F, "MStar Semiconductor", "TW", "晨星半导体"),
        IcManufacturer(0x30, "BeeDar Technology", "US", "BeeDar"),
        IcManufacturer(0x31, "RFIDsec", "DK", "RFIDsec"),
        IcManufacturer(0x32, "Schweizer Electronic", "DE", "Schweizer"),
        IcManufacturer(0x33, "AMIC Technology", "TW", "AMIC"),
        IcManufacturer(0x34, "Mikron JSC", "RU", "Mikron（俄罗斯 K5016）"),
        IcManufacturer(0x35, "Fraunhofer IPMS", "DE", "Fraunhofer"),
        IcManufacturer(0x36, "Ksenia", "RU", "Ksenia"),
        IcManufacturer(0x37, "Astronord", "RU", "Astronord"),
        IcManufacturer(0x38, "TSEC", "CN", "同方微电子（Tsinghua Tongfang / THD89）"),
        IcManufacturer(0x39, "CEC Huada Electronic Design", "CN", "中电华大电子（HED / CIU98）"),
        IcManufacturer(0x3A, "Feitian Technologies", "CN", "飞天诚信"),
        IcManufacturer(0x3B, "Nationz Technologies", "CN", "国民技术"),
        IcManufacturer(0x48, "Quanray Electronics", "CN", "坤锐电子"),
        IcManufacturer(0x55, "ISSI / Integrated Silicon Solution", "US", "ISSI"),
        IcManufacturer(0x5A, "GigaDevice", "CN", "兆易创新"),
        IcManufacturer(0x6D, "Alibaba / T-Head", "CN", "平头哥 / 物联网芯片"),
        IcManufacturer(0x7A, "Datang Microelectronics", "CN", "大唐微电子"),
        IcManufacturer(0xE0, "ISO/IEC 15693 E0 Prefix (Tag Header)", "—", "注意：15693 8B UID 首字节固定为 E0，厂商码位于次字节")
    )

    private val byCode: Map<Int, IcManufacturer> = icManufacturers.associateBy { it.code and 0xFF }

    val felicaIdmPrefixes: List<FelicaIdmPrefix> = listOf(
        FelicaIdmPrefix("012E", "FeliCa Lite-S / Amusement IC", "实体 e-amusement / Aime / Nesica / Banapassport 常见前缀"),
        FelicaIdmPrefix("02FE", "Android HCE-F Standard", "AOSP 原生 HCE-F 默认允许的 NFCID2 前缀"),
        FelicaIdmPrefix("0101", "Sony FeliCa Standard (Suica/PASMO)", "交通系 IC 卡常见前缀"),
        FelicaIdmPrefix("0110", "Sony FeliCa Mobile / Osaifu-Keitai", "手机端 FeliCa 安全芯片前缀"),
        FelicaIdmPrefix("0114", "Sony FeliCa Plug / RC-S966", "嵌入式 FeliCa 模块前缀"),
        FelicaIdmPrefix("0120", "Octopus / Hong Kong FeliCa", "香港八达通实体卡常见前缀"),
        FelicaIdmPrefix("03FE", "FeliCa Dynamic Random Prefix", "FeliCa 动态随机 IDm 前缀")
    )

    val felicaIssuerDfcs: List<FelicaIssuerDfc> = listOf(
        FelicaIssuerDfc("0000", "NONE (通用空白)", "Block 0x82 Bytes 8..9 保持 0000"),
        FelicaIssuerDfc("0068", "KONAMI (e-amusement)", "科乐美 Amusement IC 发行商标识"),
        FelicaIssuerDfc("0078", "SEGA (Aime)", "世嘉 Amusement IC 发行商标识"),
        FelicaIssuerDfc("002A", "BANDAI NAMCO (Banapassport)", "万代南梦宫 Amusement IC 发行商标识"),
        FelicaIssuerDfc("0079", "TAITO (NESiCA)", "太东 Amusement IC 发行商标识")
    )

    fun findIcManufacturer(code: Int): IcManufacturer =
        byCode[code and 0xFF] ?: IcManufacturer(
            code = code and 0xFF,
            name = "Custom / Proprietary (0x${HexUtils.byteToHex(code)})",
            country = "—",
            notes = "自定义或保留厂商码"
        )

    fun findIcManufacturerOrNull(code: Int): IcManufacturer? = byCode[code and 0xFF]

    /**
     * 从 4/7/10 字节 NFC-A UID 提取 ISO/IEC 7816-6 厂商码。
     * 注意：ISO 14443-3A 规定仅 7/10 字节（双倍/三倍长度）UID 的 Byte 0 为标准厂商码；
     * 4 字节单倍长度 UID（含随机 UID `08` 或早期 MIFARE Classic NUID）虽无规范厂商码，但若首位为 `0x08` 标识随机 UID。
     */
    fun extractNfcAUidManufacturerInfo(uid: ByteArray): String {
        if (uid.isEmpty()) return "空 UID"
        val b0 = uid[0].toInt() and 0xFF
        return when (uid.size) {
            4 -> if (b0 == 0x08) {
                "0x08 — 随机 UID (Random UID / ISO 14443-3A)"
            } else {
                val m = findIcManufacturerOrNull(b0)
                if (m != null) "4B NUID 首字节 0x${m.codeHex}（参考: ${m.name}；注：4B UID 规范上不固定表示厂商）"
                else "4B 单倍长度 NUID (首字节 0x${HexUtils.byteToHex(b0)})"
            }
            7, 10 -> {
                val m = findIcManufacturer(b0)
                "0x${m.codeHex} — ${m.name} (${m.country})"
            }
            else -> "非标准 UID 长度 (${uid.size}B)"
        }
    }
}
