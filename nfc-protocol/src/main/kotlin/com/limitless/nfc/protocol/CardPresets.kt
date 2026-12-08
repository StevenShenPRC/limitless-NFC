package com.limitless.nfc.protocol

/**
 * 依据各 NFC 规范及常见真实物理卡片参数构建的内置卡片预设库。
 */
object CardPresets {

    val all: List<NfcCardProfile> by lazy {
        listOf(
            mifareClassic1k4Byte(),
            mifareClassic1k7ByteNxp(),
            mifareClassic4k4Byte(),
            fudanFm11rf08(),
            ultralightNtag215(),
            desfireEv2IsoDep(),
            smartMxComposite(),
            emvIsoDepContactless(),
            nfcBType4IdStyle(),
            felicaKonamiAmusement(),
            felicaSuicaTransit(),
            felicaOctopusHk(),
            iso15693Type5()
        )
    }

    fun mifareClassic1k4Byte(): NfcCardProfile = NfcCardProfile(
        id = "preset-mfc-1k-4b",
        name = "MIFARE Classic 1K (4B UID)",
        category = "NFC-A · 门禁/校园卡",
        notes = "标准 4 字节 NUID, ATQA 04 00 (反序 0004), SAK 08",
        nfcA = NfcASpec(
            enabled = true,
            uid = UidSpec("A1B2C3D4"),
            atqa = AtqaSpec(0x04, 0x00),
            sak = SakSpec(0x08),
            ats = AtsSpec(enabled = false)
        ),
        discoveryPolicy = DiscoveryPolicy(
            mode = DiscoveryFilterMode.FILTER_BY_MASK,
            keepListenA = true
        ),
        routingPolicy = RoutingPolicy(forceTechAToDh = true, forceMifareToDh = true)
    )

    fun mifareClassic1k7ByteNxp(): NfcCardProfile = NfcCardProfile(
        id = "preset-mfc-1k-7b-nxp",
        name = "MIFARE Classic 1K EV1 (7B NXP)",
        category = "NFC-A · NXP 原厂",
        notes = "7 字节 UID（首字节 04 为 NXP 厂商码）, ATQA 44 00 (反序 0044), SAK 08",
        nfcA = NfcASpec(
            enabled = true,
            uid = UidSpec("04112233445566"),
            atqa = AtqaSpec(0x44, 0x00),
            sak = SakSpec(0x08),
            ats = AtsSpec(enabled = false)
        ),
        discoveryPolicy = DiscoveryPolicy(keepListenA = true),
        routingPolicy = RoutingPolicy(forceTechAToDh = true, forceMifareToDh = true)
    )

    fun mifareClassic4k4Byte(): NfcCardProfile = NfcCardProfile(
        id = "preset-mfc-4k",
        name = "MIFARE Classic 4K",
        category = "NFC-A · 大容量门禁",
        notes = "4 字节 UID, ATQA 02 00 (反序 0002), SAK 18",
        nfcA = NfcASpec(
            enabled = true,
            uid = UidSpec("DEADBEEF"),
            atqa = AtqaSpec(0x02, 0x00),
            sak = SakSpec(0x18),
            ats = AtsSpec(enabled = false)
        ),
        discoveryPolicy = DiscoveryPolicy(keepListenA = true),
        routingPolicy = RoutingPolicy(forceTechAToDh = true, forceMifareToDh = true)
    )

    fun fudanFm11rf08(): NfcCardProfile = NfcCardProfile(
        id = "preset-fudan-fm11rf08",
        name = "复旦微电子 FM11RF08 (厂商码 1D)",
        category = "NFC-A · 国产芯片",
        notes = "7 字节 UID 厂商码 0x1D (上海复旦微电子), ATQA 44 00, SAK 08",
        nfcA = NfcASpec(
            enabled = true,
            uid = UidSpec("1D880102030405"),
            atqa = AtqaSpec(0x44, 0x00),
            sak = SakSpec(0x08),
            ats = AtsSpec(enabled = false)
        ),
        discoveryPolicy = DiscoveryPolicy(keepListenA = true),
        routingPolicy = RoutingPolicy(forceTechAToDh = true, forceMifareToDh = true)
    )

    fun ultralightNtag215(): NfcCardProfile = NfcCardProfile(
        id = "preset-ntag215",
        name = "NTAG215 / MIFARE Ultralight",
        category = "NFC-A · Type 2 Tag",
        notes = "7 字节 NXP UID (04), ATQA 44 00, SAK 00",
        nfcA = NfcASpec(
            enabled = true,
            uid = UidSpec("045E1234987611"),
            atqa = AtqaSpec(0x44, 0x00),
            sak = SakSpec(0x00),
            ats = AtsSpec(enabled = false)
        ),
        discoveryPolicy = DiscoveryPolicy(keepListenA = true),
        routingPolicy = RoutingPolicy(forceTechAToDh = true)
    )

    fun desfireEv2IsoDep(): NfcCardProfile = NfcCardProfile(
        id = "preset-desfire-ev2",
        name = "MIFARE DESFire EV2 (ISO-DEP)",
        category = "NFC-A · Type 4A CPU 卡",
        notes = "7 字节 NXP UID (04), ATQA 44 03 (反序 0344), SAK 20, 完整 DESFire ATS 历史字节",
        nfcA = NfcASpec(
            enabled = true,
            uid = UidSpec("04A1B2C3D4E5F6"),
            atqa = AtqaSpec(0x44, 0x03),
            sak = SakSpec(0x20),
            ats = AtsSpec(
                enabled = true,
                fsci = 5,
                ta1Present = true,
                ta1Value = 0x80,
                liABitRate = 0x00,
                tb1Present = true,
                fwi = 8,
                sfgi = 1,
                tc1Present = false,
                supportsCid = false,
                supportsNad = false,
                historicalBytesHex = "80"
            )
        ),
        discoveryPolicy = DiscoveryPolicy(keepListenA = true),
        routingPolicy = RoutingPolicy(forceTechAToDh = true, forceIsoDepToDh = true)
    )

    fun smartMxComposite(): NfcCardProfile = NfcCardProfile(
        id = "preset-smartmx-28",
        name = "SmartMX / JCOP 复合卡 (SAK 28)",
        category = "NFC-A · MIFARE + ISO-DEP",
        notes = "4 字节 UID, ATQA 04 00, SAK 28 (同时置位 Classic 与 ISO-DEP), 带标准 JCOP Historical Bytes",
        nfcA = NfcASpec(
            enabled = true,
            uid = UidSpec("12345678"),
            atqa = AtqaSpec(0x04, 0x00),
            sak = SakSpec(0x28),
            ats = AtsSpec(
                enabled = true,
                fsci = 8,
                ta1Present = true,
                ta1Value = 0x80,
                tb1Present = true,
                fwi = 8,
                sfgi = 2,
                tc1Present = true,
                supportsCid = true,
                supportsNad = false,
                historicalBytesHex = "4A434F503234325232" // "JCOP242R2"
            )
        ),
        discoveryPolicy = DiscoveryPolicy(keepListenA = true),
        routingPolicy = RoutingPolicy(forceTechAToDh = true, forceIsoDepToDh = true)
    )

    fun emvIsoDepContactless(): NfcCardProfile = NfcCardProfile(
        id = "preset-iso-dep-generic",
        name = "标准 ISO 14443-4A (HCE 固定 UID + 自定义 ATS)",
        category = "NFC-A · Type 4A",
        notes = "7 字节 ST 厂商码 (02) UID, SAK 20, 自定义 FWI/SFGI 与 Historical Bytes",
        nfcA = NfcASpec(
            enabled = true,
            uid = UidSpec("02801122334455"),
            atqa = AtqaSpec(0x44, 0x00),
            sak = SakSpec(0x20),
            ats = AtsSpec(
                enabled = true,
                fsci = 8,
                fwi = 7,
                sfgi = 0,
                supportsCid = true,
                supportsNad = false,
                historicalBytesHex = "80318065B0850300EF12"
            )
        ),
        discoveryPolicy = DiscoveryPolicy(keepListenA = true),
        routingPolicy = RoutingPolicy(forceTechAToDh = true, forceIsoDepToDh = true)
    )

    fun nfcBType4IdStyle(): NfcCardProfile = NfcCardProfile(
        id = "preset-nfcb-type4",
        name = "NFC-B Type 4B (全参数自定义)",
        category = "NFC-B · ISO 14443-3B/4B",
        notes = "自定义 4B PUPI, AppData, SENSB_INFO, SFGI, FWI/ADC/FO 与 ATTRIB H_INFO_RESP",
        nfcA = NfcASpec(enabled = false),
        nfcB = NfcBSpec(
            enabled = true,
            pupiHex = "11223344",
            applicationDataHex = "00000001",
            sensbInfo = 0x01,
            sfgi = 0x02,
            fwiAdcFo = 0x71,
            bitRate = 0x00,
            higherLayerResponseHex = "009000"
        ),
        discoveryPolicy = DiscoveryPolicy(keepListenA = false, keepListenB = true),
        routingPolicy = RoutingPolicy(forceTechBToDh = true, forceIsoDepToDh = true)
    )

    fun felicaKonamiAmusement(): NfcCardProfile = NfcCardProfile(
        id = "preset-felica-eamusement",
        name = "FeliCa Lite-S / Konami e-amusement (012E)",
        category = "NFC-F · 街机/Amusement IC",
        notes = "对应 KonamikU 完整配置：System Code 88B4, 012E IDm, PMm 00F1000000014300, DFC 0068",
        nfcA = NfcASpec(enabled = false),
        nfcF = NfcFSpec(
            enabled = true,
            slots = listOf(
                T3tIdentifierSlot(slotIndex = 1, systemCodeHex = "88B4", idmHex = "012E000123456789")
            ),
            pmmHex = "00F1000000014300",
            issuerDfcHex = "0068",
            spad0Hex = "00000000000000000000000000000000"
        ),
        discoveryPolicy = DiscoveryPolicy(keepListenA = false, keepListenF = true),
        routingPolicy = RoutingPolicy(forceTechFToDh = true)
    )

    fun felicaSuicaTransit(): NfcCardProfile = NfcCardProfile(
        id = "preset-felica-suica",
        name = "FeliCa Standard / Suica (0003)",
        category = "NFC-F · 交通卡",
        notes = "System Code 0003, 0101 Sony FeliCa IDm, Standard PMm",
        nfcA = NfcASpec(enabled = false),
        nfcF = NfcFSpec(
            enabled = true,
            slots = listOf(
                T3tIdentifierSlot(slotIndex = 1, systemCodeHex = "0003", idmHex = "0101011223344556")
            ),
            pmmHex = "01014B024F4993FF",
            issuerDfcHex = "0000"
        ),
        discoveryPolicy = DiscoveryPolicy(keepListenA = false, keepListenF = true),
        routingPolicy = RoutingPolicy(forceTechFToDh = true)
    )

    fun felicaOctopusHk(): NfcCardProfile = NfcCardProfile(
        id = "preset-felica-octopus",
        name = "FeliCa Octopus 八达通 (8008)",
        category = "NFC-F · 交通卡",
        notes = "System Code 8008, 0120 IDm 前缀",
        nfcA = NfcASpec(enabled = false),
        nfcF = NfcFSpec(
            enabled = true,
            slots = listOf(
                T3tIdentifierSlot(slotIndex = 1, systemCodeHex = "8008", idmHex = "0120112233445566")
            ),
            pmmHex = "0120220427679BFF",
            issuerDfcHex = "0000"
        ),
        discoveryPolicy = DiscoveryPolicy(keepListenA = false, keepListenF = true),
        routingPolicy = RoutingPolicy(forceTechFToDh = true)
    )

    fun iso15693Type5(): NfcCardProfile = NfcCardProfile(
        id = "preset-iso15693",
        name = "ISO/IEC 15693 (NFC-V / TI Tag-it)",
        category = "NFC-V · 高频盘点标签",
        notes = "8 字节 UID: E0 + 厂商码 07 (Texas Instruments) + 6 字节序列号",
        nfcA = NfcASpec(enabled = false),
        nfcV = NfcVSpec(
            enabled = true,
            uidHex = "E007001122334455",
            dsfid = 0x00,
            afi = 0x00
        ),
        discoveryPolicy = DiscoveryPolicy(keepListenA = false, keepListenV = true)
    )
}
