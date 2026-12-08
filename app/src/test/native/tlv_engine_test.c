#include <assert.h>
#include <stdio.h>
#include <string.h>

#include "tlv_engine.h"

static void append_u8(uint8_t *buf, size_t *pos, uint8_t v) {
    buf[(*pos)++] = v;
}

static size_t build_test_lnfc_blob(uint8_t *out) {
    uint8_t payload[256];
    size_t p = 0;

    /* Exact discover pair: LISTEN_A (0x80, 1) */
    append_u8(payload, &p, 0x80);
    append_u8(payload, &p, 1);

    /* Entry 1: LA_NFCID1 (0x33) -> 4B UID DE AD BE EF */
    append_u8(payload, &p, LNFC_ENTRY_APPLY_ON_INTERCEPT | LNFC_ENTRY_PUSH_BEFORE_DISCOVER);
    append_u8(payload, &p, 0x33);
    append_u8(payload, &p, 0x00);
    append_u8(payload, &p, 4);
    append_u8(payload, &p, 0xDE);
    append_u8(payload, &p, 0xAD);
    append_u8(payload, &p, 0xBE);
    append_u8(payload, &p, 0xEF);

    /* Entry 2: LA_SEL_INFO (0x32) -> SAK 0x28 */
    append_u8(payload, &p, LNFC_ENTRY_APPLY_ON_INTERCEPT | LNFC_ENTRY_PUSH_BEFORE_DISCOVER);
    append_u8(payload, &p, 0x32);
    append_u8(payload, &p, 0x00);
    append_u8(payload, &p, 1);
    append_u8(payload, &p, 0x28);

    /* Entry 3: LF_T3T_PMM (0x51) -> 8B 00 F1 00 00 00 01 43 00 */
    append_u8(payload, &p, LNFC_ENTRY_APPLY_ON_INTERCEPT | LNFC_ENTRY_PUSH_BEFORE_DISCOVER | LNFC_ENTRY_IS_PMM_8B);
    append_u8(payload, &p, 0x51);
    append_u8(payload, &p, 0x00);
    append_u8(payload, &p, 8);
    uint8_t pmm[8] = {0x00, 0xF1, 0x00, 0x00, 0x00, 0x01, 0x43, 0x00};
    memcpy(payload + p, pmm, 8);
    p += 8;

    /* Entry 4: 2B Extended Tag A0 EC -> AA BB */
    append_u8(payload, &p, LNFC_ENTRY_EXTENDED_2B | LNFC_ENTRY_APPLY_ON_INTERCEPT | LNFC_ENTRY_PUSH_BEFORE_DISCOVER);
    append_u8(payload, &p, 0xA0);
    append_u8(payload, &p, 0xEC);
    append_u8(payload, &p, 2);
    append_u8(payload, &p, 0xAA);
    append_u8(payload, &p, 0xBB);

    /* Header (16 bytes) */
    out[0] = 'L'; out[1] = 'N'; out[2] = 'F'; out[3] = 'C';
    out[4] = 1;
    out[5] = LNFC_FLAG_ENABLED | LNFC_FLAG_PATCH_NCI20_PMM | LNFC_FLAG_ROUTE_TECH_A_DH | LNFC_FLAG_ROUTE_MIFARE_DH;
    out[6] = LNFC_DISC_MODE_FILTER_MASK;
    out[7] = 0;
    uint16_t keep_mask = (1u << 8); /* LISTEN_A only */
    out[8] = (uint8_t) (keep_mask & 0xFF);
    out[9] = (uint8_t) ((keep_mask >> 8) & 0xFF);
    out[10] = 1; /* discover_pair_count */
    out[11] = 4; /* tlv_count */
    out[12] = (uint8_t) (p & 0xFF);
    out[13] = (uint8_t) ((p >> 8) & 0xFF);
    out[14] = 0;
    out[15] = 0;

    memcpy(out + 16, payload, p);
    return 16 + p;
}

static void test_parse_and_rewrite(void) {
    uint8_t blob[512];
    size_t blob_len = build_test_lnfc_blob(blob);

    lnfc_config_t cfg;
    assert(lnfc_config_parse(blob, blob_len, &cfg) == 1);
    assert(cfg.enabled == 1);
    assert(cfg.tlv_count == 4);
    assert(cfg.has_pmm_8b == 1);

    /* 系统下发: 7B UID (缩成4B) + SAK 20 (改成28) + NCI 2.0 18B T3T_ID1 (同步补PMm) + A0 EC 01 11 */
    uint8_t sys_tlv[] = {
        0x33, 0x07, 0x08, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66,
        0x32, 0x01, 0x20,
        0x40, 0x12, 0x88, 0xB4, 0x01, 0x2E, 0, 0, 0, 0, 0, 1, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
        0xA0, 0xEC, 0x01, 0x11
    };
    uint8_t out_tlv[512];
    size_t out_len = 0;
    int modified = lnfc_rewrite_tlv_stream(&cfg, sys_tlv, sizeof(sys_tlv), out_tlv, sizeof(out_tlv), &out_len);
    assert(modified == 1);
    /* 验证重写后长度: (2+4) + (2+1) + (2+18) + (3+2) = 6 + 3 + 20 + 5 = 34 */
    assert(out_len == 34);
    assert(out_tlv[0] == 0x33 && out_tlv[1] == 0x04 && out_tlv[2] == 0xDE && out_tlv[5] == 0xEF);
    assert(out_tlv[6] == 0x32 && out_tlv[7] == 0x01 && out_tlv[8] == 0x28);
    assert(out_tlv[9] == 0x40 && out_tlv[10] == 0x12 && out_tlv[21] == 0x00 && out_tlv[22] == 0xF1);
    assert(out_tlv[29] == 0xA0 && out_tlv[30] == 0xEC && out_tlv[31] == 0x02 && out_tlv[32] == 0xAA);

    /* 畸形 TLV 必须安全拒绝 */
    uint8_t malformed[] = {0x33, 0x07, 0x01, 0x02};
    assert(lnfc_rewrite_tlv_stream(&cfg, malformed, sizeof(malformed), out_tlv, sizeof(out_tlv), &out_len) == 0);
}

static void test_inject_chunks_and_discovery_and_routing(void) {
    uint8_t blob[512];
    size_t blob_len = build_test_lnfc_blob(blob);
    lnfc_config_t cfg;
    assert(lnfc_config_parse(blob, blob_len, &cfg) == 1);

    lnfc_tlv_chunk_t chunks[4];
    size_t n = lnfc_build_inject_chunks(&cfg, chunks, 4);
    assert(n == 1);
    assert(chunks[0].num_params == 4);
    assert(chunks[0].len == (6 + 3 + 10 + 5));

    lnfc_discover_pair_t in_p[3] = {{0x00, 1}, {0x80, 1}, {0x82, 1}};
    lnfc_discover_pair_t out_p[3];
    uint8_t kept = lnfc_apply_discovery_policy(&cfg, in_p, 3, out_p, 3);
    assert(kept == 1);
    assert(out_p[0].type == 0x80);

    uint8_t route_tlvs[] = {
        0x00, 0x03, 0x01, 0x11, 0x00, /* Tech A -> SE(0x01) -> 应被改为 0x00 */
        0x01, 0x03, 0x02, 0x11, 0x80  /* Proto MIFARE -> SE(0x02) -> 应被改为 0x00 */
    };
    int rw = lnfc_rewrite_routing_tlvs(&cfg, 2, route_tlvs, sizeof(route_tlvs));
    assert(rw == 2);
    assert(route_tlvs[2] == 0x00 && route_tlvs[7] == 0x00);
}

static void test_split_tlv_stream_and_ambiguous_2byte_tag(void) {
    /* 1. 验证超长 TLV 流按严格 TLV 边界切分（不截断单条 TLV） */
    uint8_t long_stream[360];
    size_t pos = 0;
    for (int k = 0; k < 15; ++k) {
        long_stream[pos++] = (uint8_t) (0x70 + k);
        long_stream[pos++] = 22;
        memset(long_stream + pos, k, 22);
        pos += 22;
    }
    lnfc_tlv_chunk_t chunks[8];
    size_t n = lnfc_split_tlv_stream(long_stream, pos, chunks, 8);
    assert(n == 2);
    assert(chunks[0].len == 10 * 24 && chunks[0].num_params == 10);
    assert(chunks[1].len == 5 * 24 && chunks[1].num_params == 5);

    /* 2. 验证 2B 扩展 Tag 歧义序列 (A0 02 01 99: 可同时被 1B A0 len=2 [01 99] 与 2B A002 len=1 [99] 解析) */
    uint8_t payload[64];
    size_t p = 0;
    payload[p++] = LNFC_ENTRY_EXTENDED_2B | LNFC_ENTRY_APPLY_ON_INTERCEPT;
    payload[p++] = 0xA0;
    payload[p++] = 0x02;
    payload[p++] = 2;
    payload[p++] = 0x55;
    payload[p++] = 0x66;

    uint8_t blob[128] = { 'L','N','F','C', 1, LNFC_FLAG_ENABLED, 0, 0, 0, 0, 0, 1, (uint8_t) p, 0, 0, 0 };
    memcpy(blob + 16, payload, p);

    lnfc_config_t cfg;
    assert(lnfc_config_parse(blob, 16 + p, &cfg) == 1);

    uint8_t ambig_in[] = { 0xA0, 0x02, 0x01, 0x99 };
    uint8_t ambig_out[64];
    size_t out_len = 0;
    assert(lnfc_rewrite_tlv_stream(&cfg, ambig_in, sizeof(ambig_in), ambig_out, sizeof(ambig_out), &out_len) == 1);
    assert(out_len == 5);
    assert(ambig_out[0] == 0xA0 && ambig_out[1] == 0x02 && ambig_out[2] == 2 && ambig_out[3] == 0x55 && ambig_out[4] == 0x66);
}

int main(void) {
    test_parse_and_rewrite();
    test_inject_chunks_and_discovery_and_routing();
    test_split_tlv_stream_and_ambiguous_2byte_tag();
    puts("tlv_engine: all checks passed");
    return 0;
}
