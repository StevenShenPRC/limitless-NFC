#include "tlv_engine.h"

#include <string.h>

static int can_finish_stream(const uint8_t *buf, size_t len, size_t offset, int depth) {
    if (offset == len) return 1;
    if (depth > 96) return 0;

    size_t i = offset;
    while (i < len) {
        uint8_t t0 = buf[i];
        if (i + 1 < len) {
            uint8_t len1 = buf[i + 1];
            size_t next1 = i + 2 + (size_t) len1;
            if (next1 <= len && can_finish_stream(buf, len, next1, depth + 1)) {
                return 1;
            }
        }
        if (t0 >= 0xA0 && i + 2 < len) {
            uint8_t len2 = buf[i + 2];
            size_t next2 = i + 3 + (size_t) len2;
            if (next2 <= len) {
                i = next2;
                continue;
            }
        }
        return 0;
    }
    return i == len;
}

static const lnfc_tlv_entry_t *find_intercept_override(const lnfc_config_t *cfg,
                                                       int is_ext,
                                                       uint8_t t0,
                                                       uint8_t t1) {
    for (uint8_t i = 0; i < cfg->tlv_count; ++i) {
        const lnfc_tlv_entry_t *e = &cfg->tlvs[i];
        if (!(e->flags & LNFC_ENTRY_APPLY_ON_INTERCEPT)) continue;
        int e_ext = (e->flags & LNFC_ENTRY_EXTENDED_2B) ? 1 : 0;
        if (e_ext != is_ext) continue;
        if (e->tag0 != t0) continue;
        if (is_ext && e->tag1 != t1) continue;
        return e;
    }
    return NULL;
}

int lnfc_config_parse(const uint8_t *buf, size_t len, lnfc_config_t *out) {
    if (buf == NULL || out == NULL || len < 16) return 0;
    if (buf[0] != 'L' || buf[1] != 'N' || buf[2] != 'F' || buf[3] != 'C') return 0;
    if (buf[4] != 1) return 0;

    uint8_t flags = buf[5];
    uint8_t disc_mode = buf[6];
    uint16_t keep_mask = (uint16_t) buf[8] | ((uint16_t) buf[9] << 8);
    uint8_t disc_count = buf[10];
    uint8_t tlv_count = buf[11];
    uint16_t payload_len = (uint16_t) buf[12] | ((uint16_t) buf[13] << 8);

    if (disc_count > LNFC_MAX_DISCOVER_PAIRS || tlv_count > LNFC_MAX_TLV_ENTRIES) return 0;
    if (16u + (size_t) payload_len > len) return 0;

    lnfc_config_t tmp;
    memset(&tmp, 0, sizeof(tmp));
    tmp.enabled = (flags & LNFC_FLAG_ENABLED) ? 1 : 0;
    tmp.flags = flags;
    tmp.discovery_mode = disc_mode;
    tmp.discovery_keep_mask = keep_mask;
    tmp.discover_pair_count = disc_count;
    tmp.tlv_count = tlv_count;

    size_t pos = 16;
    size_t end = 16u + (size_t) payload_len;

    for (uint8_t i = 0; i < disc_count; ++i) {
        if (pos + 2 > end) return 0;
        tmp.discover_pairs[i].type = buf[pos];
        tmp.discover_pairs[i].frequency = buf[pos + 1];
        pos += 2;
    }

    for (uint8_t i = 0; i < tlv_count; ++i) {
        if (pos + 4 > end) return 0;
        uint8_t e_flags = buf[pos];
        uint8_t t0 = buf[pos + 1];
        uint8_t t1 = buf[pos + 2];
        uint8_t v_len = buf[pos + 3];
        pos += 4;
        if (v_len > LNFC_MAX_TLV_VALUE_LEN || pos + (size_t) v_len > end) return 0;

        tmp.tlvs[i].flags = e_flags;
        tmp.tlvs[i].tag0 = t0;
        tmp.tlvs[i].tag1 = t1;
        tmp.tlvs[i].value_len = v_len;
        if (v_len > 0) {
            memcpy(tmp.tlvs[i].value, buf + pos, v_len);
        }
        pos += v_len;

        if ((e_flags & LNFC_ENTRY_IS_PMM_8B) && v_len == 8) {
            tmp.has_pmm_8b = 1;
            memcpy(tmp.pmm_8b, tmp.tlvs[i].value, 8);
        }
    }

    *out = tmp;
    return 1;
}

int lnfc_rewrite_tlv_stream(const lnfc_config_t *cfg,
                            const uint8_t *in_buf,
                            size_t in_len,
                            uint8_t *out_buf,
                            size_t out_cap,
                            size_t *out_len) {
    if (cfg == NULL || !cfg->enabled || in_buf == NULL || out_buf == NULL || out_len == NULL) {
        return 0;
    }
    if (in_len == 0) return 0;

    if (!can_finish_stream(in_buf, in_len, 0, 0)) {
        return 0;
    }

    size_t i = 0;
    size_t out_pos = 0;
    int modified = 0;

    while (i < in_len) {
        uint8_t t0 = in_buf[i];
        int is_ext = 0;
        uint8_t t1 = 0;
        uint8_t orig_vlen = 0;
        size_t hdr_len = 0;

        /* 若系统 TLV 首字节 >= 0xA0 且与已知 2B 扩展覆写匹配并能精确闭合流，优先按 2B 解析消除歧义 */
        if (t0 >= 0xA0 && i + 2 < in_len) {
            uint8_t cand_t1 = in_buf[i + 1];
            uint8_t len2 = in_buf[i + 2];
            size_t next2 = i + 3 + (size_t) len2;
            if (next2 <= in_len &&
                find_intercept_override(cfg, 1, t0, cand_t1) != NULL &&
                can_finish_stream(in_buf, in_len, next2, 0)) {
                is_ext = 1;
                t1 = cand_t1;
                orig_vlen = len2;
                hdr_len = 3;
            }
        }

        if (hdr_len == 0 && i + 1 < in_len) {
            uint8_t len1 = in_buf[i + 1];
            size_t next1 = i + 2 + (size_t) len1;
            if (next1 <= in_len && can_finish_stream(in_buf, in_len, next1, 0)) {
                is_ext = 0;
                orig_vlen = len1;
                hdr_len = 2;
            }
        }

        if (hdr_len == 0) {
            if (t0 >= 0xA0 && i + 2 < in_len) {
                t1 = in_buf[i + 1];
                orig_vlen = in_buf[i + 2];
                is_ext = 1;
                hdr_len = 3;
            } else {
                return 0;
            }
        }

        if (i + hdr_len + (size_t) orig_vlen > in_len) return 0;
        const uint8_t *orig_val = in_buf + i + hdr_len;

        const lnfc_tlv_entry_t *ovr = find_intercept_override(cfg, is_ext, t0, t1);
        if (ovr != NULL) {
            size_t need = (is_ext ? 3u : 2u) + (size_t) ovr->value_len;
            if (out_pos + need > out_cap) return 0;
            out_buf[out_pos++] = ovr->tag0;
            if (is_ext) out_buf[out_pos++] = ovr->tag1;
            out_buf[out_pos++] = ovr->value_len;
            if (ovr->value_len > 0) {
                memcpy(out_buf + out_pos, ovr->value, ovr->value_len);
                out_pos += ovr->value_len;
            }
            modified = 1;
        } else if (!is_ext && t0 >= 0x40 && t0 <= 0x4F && orig_vlen == 18 &&
                   (cfg->flags & LNFC_FLAG_PATCH_NCI20_PMM) && cfg->has_pmm_8b) {
            /* NCI 2.0 18 字节 LF_T3T_IDENTIFIERS_n: [0..1]SC, [2..9]IDm, [10..17]PMm */
            size_t need = 2u + 18u;
            if (out_pos + need > out_cap) return 0;
            out_buf[out_pos++] = t0;
            out_buf[out_pos++] = 18;
            memcpy(out_buf + out_pos, orig_val, 10);
            memcpy(out_buf + out_pos + 10, cfg->pmm_8b, 8);
            out_pos += 18;
            modified = 1;
        } else {
            size_t need = hdr_len + (size_t) orig_vlen;
            if (out_pos + need > out_cap) return 0;
            memcpy(out_buf + out_pos, in_buf + i, need);
            out_pos += need;
        }

        i += hdr_len + (size_t) orig_vlen;
    }

    if (!modified) return 0;
    *out_len = out_pos;
    return 1;
}

size_t lnfc_build_inject_chunks(const lnfc_config_t *cfg,
                                lnfc_tlv_chunk_t *chunks,
                                size_t max_chunks) {
    if (cfg == NULL || !cfg->enabled || chunks == NULL || max_chunks == 0) return 0;

    size_t chunk_idx = 0;
    memset(&chunks[0], 0, sizeof(chunks[0]));

    for (uint8_t i = 0; i < cfg->tlv_count; ++i) {
        const lnfc_tlv_entry_t *e = &cfg->tlvs[i];
        if (!(e->flags & LNFC_ENTRY_PUSH_BEFORE_DISCOVER)) continue;

        int is_ext = (e->flags & LNFC_ENTRY_EXTENDED_2B) ? 1 : 0;
        size_t encoded_len = (is_ext ? 3u : 2u) + (size_t) e->value_len;
        if (encoded_len > LNFC_MAX_NCI_TLV_CHUNK) continue;

        if ((size_t) chunks[chunk_idx].len + encoded_len > LNFC_MAX_NCI_TLV_CHUNK &&
            chunks[chunk_idx].num_params > 0) {
            if (chunk_idx + 1 >= max_chunks) break;
            chunk_idx++;
            memset(&chunks[chunk_idx], 0, sizeof(chunks[chunk_idx]));
        }

        lnfc_tlv_chunk_t *c = &chunks[chunk_idx];
        c->data[c->len++] = e->tag0;
        if (is_ext) c->data[c->len++] = e->tag1;
        c->data[c->len++] = e->value_len;
        if (e->value_len > 0) {
            memcpy(c->data + c->len, e->value, e->value_len);
            c->len = (uint8_t) (c->len + e->value_len);
        }
        c->num_params++;
    }

    if (chunks[chunk_idx].num_params == 0) {
        return chunk_idx;
    }
    return chunk_idx + 1;
}

size_t lnfc_split_tlv_stream(const uint8_t *buf,
                             size_t len,
                             lnfc_tlv_chunk_t *chunks,
                             size_t max_chunks) {
    if (buf == NULL || len == 0 || chunks == NULL || max_chunks == 0) return 0;
    if (!can_finish_stream(buf, len, 0, 0)) return 0;

    size_t chunk_idx = 0;
    memset(&chunks[0], 0, sizeof(chunks[0]));

    size_t i = 0;
    while (i < len) {
        uint8_t t0 = buf[i];
        size_t item_len = 0;

        if (i + 1 < len) {
            uint8_t len1 = buf[i + 1];
            size_t next1 = i + 2 + (size_t) len1;
            if (next1 <= len && can_finish_stream(buf, len, next1, 0)) {
                item_len = 2u + (size_t) len1;
            }
        }
        if (item_len == 0 && t0 >= 0xA0 && i + 2 < len) {
            uint8_t len2 = buf[i + 2];
            size_t next2 = i + 3 + (size_t) len2;
            if (next2 <= len && can_finish_stream(buf, len, next2, 0)) {
                item_len = 3u + (size_t) len2;
            }
        }
        if (item_len == 0 || item_len > LNFC_MAX_NCI_TLV_CHUNK) return 0;

        if ((size_t) chunks[chunk_idx].len + item_len > LNFC_MAX_NCI_TLV_CHUNK &&
            chunks[chunk_idx].num_params > 0) {
            if (chunk_idx + 1 >= max_chunks) return 0;
            chunk_idx++;
            memset(&chunks[chunk_idx], 0, sizeof(chunks[chunk_idx]));
        }

        memcpy(chunks[chunk_idx].data + chunks[chunk_idx].len, buf + i, item_len);
        chunks[chunk_idx].len = (uint8_t) (chunks[chunk_idx].len + item_len);
        chunks[chunk_idx].num_params++;
        i += item_len;
    }

    return chunks[chunk_idx].num_params == 0 ? chunk_idx : chunk_idx + 1;
}

static int discovery_type_to_mask_bit(uint8_t type) {
    switch (type) {
        case 0x00: return 0;  /* POLL_A */
        case 0x01: return 1;  /* POLL_B */
        case 0x02: return 2;  /* POLL_F */
        case 0x03: return 3;  /* POLL_A_ACTIVE */
        case 0x05: return 4;  /* POLL_F_ACTIVE */
        case 0x06: return 5;  /* POLL_V */
        case 0x80: return 8;  /* LISTEN_A */
        case 0x81: return 9;  /* LISTEN_B */
        case 0x82: return 10; /* LISTEN_F */
        case 0x83: return 11; /* LISTEN_A_ACTIVE */
        case 0x85: return 12; /* LISTEN_F_ACTIVE */
        case 0x86: return 13; /* LISTEN_V */
        default:   return -1;
    }
}

uint8_t lnfc_apply_discovery_policy(const lnfc_config_t *cfg,
                                    const lnfc_discover_pair_t *in_pairs,
                                    uint8_t in_num,
                                    lnfc_discover_pair_t *out_pairs,
                                    uint8_t out_cap) {
    if (cfg == NULL || !cfg->enabled || out_pairs == NULL || out_cap == 0) return 0;

    if (cfg->discovery_mode == LNFC_DISC_MODE_REPLACE_EXACT && cfg->discover_pair_count > 0) {
        uint8_t count = cfg->discover_pair_count < out_cap ? cfg->discover_pair_count : out_cap;
        for (uint8_t i = 0; i < count; ++i) {
            out_pairs[i] = cfg->discover_pairs[i];
        }
        return count;
    }

    if (cfg->discovery_mode == LNFC_DISC_MODE_FILTER_MASK && in_pairs != NULL) {
        uint8_t count = 0;
        for (uint8_t i = 0; i < in_num && count < out_cap; ++i) {
            int bit = discovery_type_to_mask_bit(in_pairs[i].type);
            if (bit >= 0 && (cfg->discovery_keep_mask & (uint16_t) (1u << bit))) {
                out_pairs[count++] = in_pairs[i];
            }
        }
        return count;
    }

    return 0;
}

int lnfc_rewrite_routing_tlvs(const lnfc_config_t *cfg,
                              uint8_t num_tlv,
                              uint8_t *tlv_buf,
                              size_t tlv_len) {
    if (cfg == NULL || !cfg->enabled || tlv_buf == NULL || tlv_len < 4) return 0;
    if (!(cfg->flags & (LNFC_FLAG_ROUTE_TECH_A_DH | LNFC_FLAG_ROUTE_TECH_B_DH |
                        LNFC_FLAG_ROUTE_TECH_F_DH | LNFC_FLAG_ROUTE_ISODEP_DH |
                        LNFC_FLAG_ROUTE_MIFARE_DH))) {
        return 0;
    }

    size_t pos = 0;
    int rewrites = 0;

    for (uint8_t i = 0; i < num_tlv && pos + 2 <= tlv_len; ++i) {
        uint8_t entry_type = tlv_buf[pos];
        uint8_t entry_len = tlv_buf[pos + 1];
        if (pos + 2 + (size_t) entry_len > tlv_len) break;

        /* NCI 路由表条目格式: [0]=Type, [1]=Len, [2]=Route(0x00=DH), [3]=PowerState, [4..]=Qualifier/Value */
        if (entry_len >= 3) {
            uint8_t *route = &tlv_buf[pos + 2];
            uint8_t base_type = (uint8_t) (entry_type & 0x0F);
            uint8_t val = tlv_buf[pos + 4];
            int match = 0;

            if (base_type == 0x00) {
                /* Technology-based routing: 0x00=A, 0x01=B, 0x02=F */
                if (val == 0x00 && (cfg->flags & LNFC_FLAG_ROUTE_TECH_A_DH)) match = 1;
                else if (val == 0x01 && (cfg->flags & LNFC_FLAG_ROUTE_TECH_B_DH)) match = 1;
                else if (val == 0x02 && (cfg->flags & LNFC_FLAG_ROUTE_TECH_F_DH)) match = 1;
            } else if (base_type == 0x01) {
                /* Protocol-based routing: 0x04=ISO-DEP, 0x80=MIFARE */
                if (val == 0x04 && (cfg->flags & LNFC_FLAG_ROUTE_ISODEP_DH)) match = 1;
                else if (val == 0x80 && (cfg->flags & LNFC_FLAG_ROUTE_MIFARE_DH)) match = 1;
            }

            if (match && *route != 0x00) {
                *route = 0x00; /* 强制指向 Device Host */
                rewrites++;
            }
        }
        pos += 2 + (size_t) entry_len;
    }

    return rewrites;
}
