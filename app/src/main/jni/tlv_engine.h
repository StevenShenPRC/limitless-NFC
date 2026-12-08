#ifndef LIMITLESS_TLV_ENGINE_H
#define LIMITLESS_TLV_ENGINE_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define LNFC_MAX_DISCOVER_PAIRS 16
#define LNFC_MAX_TLV_ENTRIES    64
#define LNFC_MAX_TLV_VALUE_LEN  240
#define LNFC_MAX_NCI_TLV_CHUNK  248

#define LNFC_FLAG_ENABLED           0x01
#define LNFC_FLAG_PATCH_NCI20_PMM   0x02
#define LNFC_FLAG_ROUTE_TECH_A_DH   0x04
#define LNFC_FLAG_ROUTE_TECH_B_DH   0x08
#define LNFC_FLAG_ROUTE_TECH_F_DH   0x10
#define LNFC_FLAG_ROUTE_ISODEP_DH   0x20
#define LNFC_FLAG_ROUTE_MIFARE_DH   0x40

#define LNFC_ENTRY_EXTENDED_2B          0x01
#define LNFC_ENTRY_APPLY_ON_INTERCEPT   0x02
#define LNFC_ENTRY_PUSH_BEFORE_DISCOVER 0x04
#define LNFC_ENTRY_IS_PMM_8B            0x08

#define LNFC_DISC_MODE_PASSTHROUGH   0
#define LNFC_DISC_MODE_FILTER_MASK   1
#define LNFC_DISC_MODE_REPLACE_EXACT 2

typedef struct {
    uint8_t type;
    uint8_t frequency;
} lnfc_discover_pair_t;

typedef struct {
    uint8_t flags;
    uint8_t tag0;
    uint8_t tag1;
    uint8_t value_len;
    uint8_t value[LNFC_MAX_TLV_VALUE_LEN];
} lnfc_tlv_entry_t;

typedef struct {
    uint8_t enabled;
    uint8_t flags;
    uint8_t discovery_mode;
    uint16_t discovery_keep_mask;
    uint8_t discover_pair_count;
    lnfc_discover_pair_t discover_pairs[LNFC_MAX_DISCOVER_PAIRS];
    uint8_t tlv_count;
    lnfc_tlv_entry_t tlvs[LNFC_MAX_TLV_ENTRIES];
    uint8_t has_pmm_8b;
    uint8_t pmm_8b[8];
} lnfc_config_t;

typedef struct {
    uint8_t data[LNFC_MAX_NCI_TLV_CHUNK];
    uint8_t len;
    uint8_t num_params;
} lnfc_tlv_chunk_t;

/*
 * 解析来自 Kotlin NciTlvCompiler.compileBinaryConfig() 的 "LNFC" v1 二进制配置包。
 * 成功返回 1，格式错误或越界返回 0。
 */
int lnfc_config_parse(const uint8_t *buf, size_t len, lnfc_config_t *out);

/*
 * 校验并重写 NCI CORE_SET_CONFIG TLV 字节流，支持：
 * - 标准 1 字节 Tag（0x00..0xFF）与 NXP 等厂商 2 字节扩展 Tag（>=0xA0）
 * - 变长替换（例如 4B UID -> 7B/10B UID 或 Historical Bytes 扩容）
 * - NCI 2.0 18 字节 LF_T3T_IDENTIFIERS (0x40..0x4F) 内嵌 PMm 同步覆写
 * - 若输入流边界损坏或不合法，返回 0 并不修改 out_buf（确保绝不破坏原缓存）
 * 返回 1 表示发生实际修改（*out_len 为重写后总长度），0 表示无需修改或流格式不合法。
 */
int lnfc_rewrite_tlv_stream(const lnfc_config_t *cfg,
                            const uint8_t *in_buf,
                            size_t in_len,
                            uint8_t *out_buf,
                            size_t out_cap,
                            size_t *out_len);

/*
 * 构建主动推送分片列表（供在 RF_DISCOVER 前通过 NFC_SetConfig 下发自定义全套参数），
 * 每片严格 <= LNFC_MAX_NCI_TLV_CHUNK (248 字节) 且不在单条 TLV 中间截断。
 * 返回实际分片数量（<= max_chunks）。
 */
size_t lnfc_build_inject_chunks(const lnfc_config_t *cfg,
                                lnfc_tlv_chunk_t *chunks,
                                size_t max_chunks);

/*
 * 按严格 TLV 边界将已编码 TLV 流（支持 1B 与 >=0xA0 2B 扩展 Tag）切分为多片 <= 248 字节的分片，
 * 并精确计算每片内 TLV 个数 num_params。绝不在单条 TLV 中间硬切。
 */
size_t lnfc_split_tlv_stream(const uint8_t *buf,
                             size_t len,
                             lnfc_tlv_chunk_t *chunks,
                             size_t max_chunks);

/*
 * 将 RF_DISCOVER_CMD 参数列表按照 discovery_mode（透传/掩码过滤/精确替换）改写到 out_pairs。
 * 返回输出条目数；若返回 0 则调用方应原样发送原参数以避免空发现命令。
 */
uint8_t lnfc_apply_discovery_policy(const lnfc_config_t *cfg,
                                    const lnfc_discover_pair_t *in_pairs,
                                    uint8_t in_num,
                                    lnfc_discover_pair_t *out_pairs,
                                    uint8_t out_cap);

/*
 * 原地检查并改写 NCI RF_SET_LISTEN_MODE_ROUTING_CMD 的 TLV 条目，
 * 将匹配的 Tech (A/B/F) 或 Protocol (ISO-DEP/MIFARE) 的 Route 字节强制设为 0x00 (DH)。
 * 返回本次改写的路由条目数量。
 */
int lnfc_rewrite_routing_tlvs(const lnfc_config_t *cfg,
                              uint8_t num_tlv,
                              uint8_t *tlv_buf,
                              size_t tlv_len);

#ifdef __cplusplus
}
#endif

#endif
