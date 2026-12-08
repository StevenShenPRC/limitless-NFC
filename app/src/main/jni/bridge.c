#include <jni.h>
#include <link.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <android/log.h>
#include <shadowhook.h>

#include "elf_lookup.h"
#include "tlv_engine.h"

#define TAG "LimitlessNFC_NCI"

static atomic_int g_log_level = 3;
#define SHOULD_LOG(level) (atomic_load(&g_log_level) >= (level))
#define LOGI(...) do { if (SHOULD_LOG(3)) __android_log_print(ANDROID_LOG_INFO, TAG, __VA_ARGS__); } while (0)
#define LOGW(...) do { if (SHOULD_LOG(2)) __android_log_print(ANDROID_LOG_WARN, TAG, __VA_ARGS__); } while (0)
#define LOGE(...) do { if (SHOULD_LOG(1)) __android_log_print(ANDROID_LOG_ERROR, TAG, __VA_ARGS__); } while (0)

#define HOOK_STATE_NOT_ATTEMPTED 0
#define HOOK_STATE_INSTALLED     1
#define HOOK_STATE_WAITING_NCI   2
#define HOOK_STATE_NO_SYMBOL     3
#define HOOK_STATE_HOOK_FAILED   4

#define TARGET_SYM_NFA_CHECK_SET_CONFIG "_Z23nfa_dm_check_set_confighPhb"
#define TARGET_SYM_NFC_SET_CONFIG       "_Z13NFC_SetConfighPh"
#define TARGET_SYM_NCI_SND_SET_CONFIG   "_Z23nci_snd_core_set_configPhhh"
#define TARGET_SYM_NCI_SND_DISCOVER     "_Z20nci_snd_discover_cmdhP20tNCI_DISCOVER_PARAMS"
#define TARGET_SYM_NCI_SND_ROUTING      "_Z23nci_snd_set_routing_cmdbhhPh"

typedef int     (*nfa_dm_check_set_config_t)(uint8_t tlv_len, uint8_t *tlv, int flags);
typedef uint8_t (*nfc_set_config_t)(uint8_t tlv_size, uint8_t *p_param_tlvs);
typedef uint8_t (*nci_snd_core_set_config_t)(uint8_t *param_tlvs, uint8_t tlv_size, uint8_t num_params);
typedef uint8_t (*nci_snd_discover_cmd_t)(uint8_t num, lnfc_discover_pair_t *params);
typedef uint8_t (*nci_snd_set_routing_cmd_t)(uint8_t more, uint8_t num_tlv, uint8_t tlv_size, uint8_t *p_param_tlvs);

struct hook_target {
    const char *symbol;
    void *proxy;
    void *orig;
    atomic_int state;
};

static int     hooked_nfa_dm_check_set_config(uint8_t tlv_len, uint8_t *tlv, int flags);
static uint8_t hooked_nfc_set_config(uint8_t tlv_size, uint8_t *p_param_tlvs);
static uint8_t hooked_nci_snd_core_set_config(uint8_t *param_tlvs, uint8_t tlv_size, uint8_t num_params);
static uint8_t hooked_nci_snd_discover_cmd(uint8_t num, lnfc_discover_pair_t *params);
static uint8_t hooked_nci_snd_set_routing_cmd(uint8_t more, uint8_t num_tlv, uint8_t tlv_size, uint8_t *p_param_tlvs);

static struct hook_target g_targets[] = {
    { TARGET_SYM_NFA_CHECK_SET_CONFIG, (void *) hooked_nfa_dm_check_set_config, NULL, HOOK_STATE_NOT_ATTEMPTED },
    { TARGET_SYM_NFC_SET_CONFIG,       (void *) hooked_nfc_set_config,          NULL, HOOK_STATE_NOT_ATTEMPTED },
    { TARGET_SYM_NCI_SND_SET_CONFIG,   (void *) hooked_nci_snd_core_set_config, NULL, HOOK_STATE_NOT_ATTEMPTED },
    { TARGET_SYM_NCI_SND_DISCOVER,     (void *) hooked_nci_snd_discover_cmd,    NULL, HOOK_STATE_NOT_ATTEMPTED },
    { TARGET_SYM_NCI_SND_ROUTING,      (void *) hooked_nci_snd_set_routing_cmd, NULL, HOOK_STATE_NOT_ATTEMPTED }
};
#define TARGET_COUNT (sizeof(g_targets) / sizeof(g_targets[0]))

static pthread_mutex_t g_hook_lock = PTHREAD_MUTEX_INITIALIZER;
static atomic_int g_recheck = 0;

static pthread_mutex_t g_cfg_lock = PTHREAD_MUTEX_INITIALIZER;
static lnfc_config_t g_config;
static int g_has_config = 0;

static __thread int g_in_inject = 0;

static JavaVM *g_vm = NULL;
static jobject g_module = NULL;
static jmethodID g_on_state = NULL;

/* 诊断快照记录 */
static pthread_mutex_t g_diag_lock = PTHREAD_MUTEX_INITIALIZER;
static char g_loaded_nci_lib[128] = {0};
static char g_last_tlv_diag[192] = {0};
static char g_last_discover_diag[160] = {0};
static atomic_int g_intercept_count = 0;
static atomic_int g_inject_count = 0;
static atomic_int g_route_rewrite_count = 0;

static void copy_config_snapshot(lnfc_config_t *dst, int *has_cfg) {
    pthread_mutex_lock(&g_cfg_lock);
    *has_cfg = g_has_config && g_config.enabled;
    if (*has_cfg) {
        *dst = g_config;
    }
    pthread_mutex_unlock(&g_cfg_lock);
}

static void record_tlv_diag(const char *tag, const uint8_t *buf, size_t len) {
    char hex[97];
    size_t show = len < 48 ? len : 48;
    size_t p = 0;
    for (size_t i = 0; i < show && p + 2 < sizeof(hex); ++i) {
        snprintf(hex + p, sizeof(hex) - p, "%02X", buf[i]);
        p += 2;
    }
    hex[p] = '\0';

    pthread_mutex_lock(&g_diag_lock);
    snprintf(g_last_tlv_diag, sizeof(g_last_tlv_diag), "%s(len=%zu): %s%s",
             tag, len, hex, len > show ? "..." : "");
    pthread_mutex_unlock(&g_diag_lock);
}

static void record_discover_diag(uint8_t before_n, const lnfc_discover_pair_t *before,
                                 uint8_t after_n, const lnfc_discover_pair_t *after) {
    char b_str[64] = {0};
    char a_str[64] = {0};
    size_t bp = 0, ap = 0;
    for (uint8_t i = 0; i < before_n && bp + 4 < sizeof(b_str); ++i) {
        bp += (size_t) snprintf(b_str + bp, sizeof(b_str) - bp, "%02X ", before[i].type);
    }
    for (uint8_t i = 0; i < after_n && ap + 4 < sizeof(a_str); ++i) {
        ap += (size_t) snprintf(a_str + ap, sizeof(a_str) - ap, "%02X ", after[i].type);
    }
    pthread_mutex_lock(&g_diag_lock);
    snprintf(g_last_discover_diag, sizeof(g_last_discover_diag),
             "%u->%u [%s]->[%s]", before_n, after_n, b_str, a_str);
    pthread_mutex_unlock(&g_diag_lock);
}

static void push_custom_tlvs_before_discover(const lnfc_config_t *cfg) {
    void *orig_nfa_chk = __atomic_load_n(&g_targets[0].orig, __ATOMIC_ACQUIRE);
    void *orig_nfc_set = __atomic_load_n(&g_targets[1].orig, __ATOMIC_ACQUIRE);
    void *orig_nci_snd = __atomic_load_n(&g_targets[2].orig, __ATOMIC_ACQUIRE);
    if (orig_nfc_set == NULL && orig_nci_snd == NULL && orig_nfa_chk == NULL) return;

    lnfc_tlv_chunk_t chunks[8];
    size_t n_chunks = lnfc_build_inject_chunks(cfg, chunks, 8);
    if (n_chunks == 0) return;

    g_in_inject = 1;
    for (size_t i = 0; i < n_chunks; ++i) {
        if (orig_nfc_set != NULL) {
            uint8_t st = ((nfc_set_config_t) orig_nfc_set)(chunks[i].len, chunks[i].data);
            LOGI("inject NFC_SetConfig chunk %zu/%zu len=%u params=%u -> status=0x%02X",
                 i + 1, n_chunks, chunks[i].len, chunks[i].num_params, st);
        } else if (orig_nci_snd != NULL) {
            uint8_t st = ((nci_snd_core_set_config_t) orig_nci_snd)(
                    chunks[i].data, chunks[i].len, chunks[i].num_params);
            LOGI("inject nci_snd_core_set_config chunk %zu/%zu len=%u params=%u -> status=0x%02X",
                 i + 1, n_chunks, chunks[i].len, chunks[i].num_params, st);
        } else if (orig_nfa_chk != NULL) {
            int st = ((nfa_dm_check_set_config_t) orig_nfa_chk)(chunks[i].len, chunks[i].data, 0);
            LOGI("inject nfa_dm_check_set_config chunk %zu/%zu len=%u params=%u -> ret=%d",
                 i + 1, n_chunks, chunks[i].len, chunks[i].num_params, st);
        }
        atomic_fetch_add(&g_inject_count, 1);
    }
    g_in_inject = 0;
}

static int hooked_nfa_dm_check_set_config(uint8_t tlv_len, uint8_t *tlv, int flags) {
    void *orig = __atomic_load_n(&g_targets[0].orig, __ATOMIC_ACQUIRE);
    if (orig == NULL) return 0;

    lnfc_config_t cfg;
    int active = 0;
    copy_config_snapshot(&cfg, &active);

    if (active && !g_in_inject && tlv != NULL && tlv_len > 0) {
        uint8_t rewritten[512];
        size_t out_len = 0;
        if (lnfc_rewrite_tlv_stream(&cfg, tlv, (size_t) tlv_len,
                                    rewritten, sizeof(rewritten), &out_len)) {
            atomic_fetch_add(&g_intercept_count, 1);
            record_tlv_diag("nfa_dm_check_set_config", rewritten, out_len);
            if (out_len <= LNFC_MAX_NCI_TLV_CHUNK) {
                g_in_inject = 1;
                int ret = ((nfa_dm_check_set_config_t) orig)((uint8_t) out_len, rewritten, flags);
                g_in_inject = 0;
                return ret;
            }
            lnfc_tlv_chunk_t chunks[8];
            size_t n_chunks = lnfc_split_tlv_stream(rewritten, out_len, chunks, 8);
            if (n_chunks > 0) {
                int last_res = 0;
                g_in_inject = 1;
                for (size_t i = 0; i < n_chunks; ++i) {
                    last_res = ((nfa_dm_check_set_config_t) orig)(chunks[i].len, chunks[i].data, flags);
                }
                g_in_inject = 0;
                return last_res;
            }
        }
    }
    return ((nfa_dm_check_set_config_t) orig)(tlv_len, tlv, flags);
}

static uint8_t hooked_nfc_set_config(uint8_t tlv_size, uint8_t *p_param_tlvs) {
    void *orig = __atomic_load_n(&g_targets[1].orig, __ATOMIC_ACQUIRE);
    if (orig == NULL) return 0x03;

    if (!g_in_inject && p_param_tlvs != NULL && tlv_size > 0) {
        lnfc_config_t cfg;
        int active = 0;
        copy_config_snapshot(&cfg, &active);

        if (active) {
            uint8_t rewritten[512];
            size_t out_len = 0;
            if (lnfc_rewrite_tlv_stream(&cfg, p_param_tlvs, (size_t) tlv_size,
                                        rewritten, sizeof(rewritten), &out_len)) {
                atomic_fetch_add(&g_intercept_count, 1);
                record_tlv_diag("NFC_SetConfig", rewritten, out_len);
                if (out_len <= LNFC_MAX_NCI_TLV_CHUNK) {
                    g_in_inject = 1;
                    uint8_t st = ((nfc_set_config_t) orig)((uint8_t) out_len, rewritten);
                    g_in_inject = 0;
                    return st;
                }
                lnfc_tlv_chunk_t chunks[8];
                size_t n_chunks = lnfc_split_tlv_stream(rewritten, out_len, chunks, 8);
                if (n_chunks > 0) {
                    uint8_t last_st = 0;
                    g_in_inject = 1;
                    for (size_t i = 0; i < n_chunks; ++i) {
                        last_st = ((nfc_set_config_t) orig)(chunks[i].len, chunks[i].data);
                    }
                    g_in_inject = 0;
                    return last_st;
                }
            }
        }
    }
    return ((nfc_set_config_t) orig)(tlv_size, p_param_tlvs);
}

static uint8_t hooked_nci_snd_core_set_config(uint8_t *param_tlvs, uint8_t tlv_size, uint8_t num_params) {
    void *orig = __atomic_load_n(&g_targets[2].orig, __ATOMIC_ACQUIRE);
    if (orig == NULL) return 0x03;

    if (!g_in_inject && param_tlvs != NULL && tlv_size > 0) {
        lnfc_config_t cfg;
        int active = 0;
        copy_config_snapshot(&cfg, &active);

        if (active) {
            uint8_t rewritten[512];
            size_t out_len = 0;
            if (lnfc_rewrite_tlv_stream(&cfg, param_tlvs, (size_t) tlv_size,
                                        rewritten, sizeof(rewritten), &out_len)) {
                atomic_fetch_add(&g_intercept_count, 1);
                record_tlv_diag("nci_snd_core_set_config", rewritten, out_len);
                if (out_len <= LNFC_MAX_NCI_TLV_CHUNK) {
                    g_in_inject = 1;
                    uint8_t st = ((nci_snd_core_set_config_t) orig)(rewritten, (uint8_t) out_len, num_params);
                    g_in_inject = 0;
                    return st;
                }
                lnfc_tlv_chunk_t chunks[8];
                size_t n_chunks = lnfc_split_tlv_stream(rewritten, out_len, chunks, 8);
                if (n_chunks > 0) {
                    uint8_t last_st = 0;
                    g_in_inject = 1;
                    for (size_t i = 0; i < n_chunks; ++i) {
                        last_st = ((nci_snd_core_set_config_t) orig)(
                                chunks[i].data, chunks[i].len, chunks[i].num_params);
                    }
                    g_in_inject = 0;
                    return last_st;
                }
            }
        }
    }
    return ((nci_snd_core_set_config_t) orig)(param_tlvs, tlv_size, num_params);
}

static uint8_t hooked_nci_snd_discover_cmd(uint8_t num, lnfc_discover_pair_t *params) {
    void *orig = __atomic_load_n(&g_targets[3].orig, __ATOMIC_ACQUIRE);
    if (orig == NULL) return 0x03;

    lnfc_config_t cfg;
    int active = 0;
    copy_config_snapshot(&cfg, &active);

    if (active) {
        /* NFCC 正处于 RFST_IDLE 状态（即将开始 RF_DISCOVER）：主动下发全参数 TLV 分片 */
        push_custom_tlvs_before_discover(&cfg);

        lnfc_discover_pair_t out_pairs[LNFC_MAX_DISCOVER_PAIRS];
        uint8_t new_num = lnfc_apply_discovery_policy(&cfg, params, num, out_pairs, LNFC_MAX_DISCOVER_PAIRS);
        if (new_num > 0) {
            record_discover_diag(num, params, new_num, out_pairs);
            LOGI("RF_DISCOVER policy: %u -> %u entries", num, new_num);
            return ((nci_snd_discover_cmd_t) orig)(new_num, out_pairs);
        }
    }
    if (params != NULL && num > 0) {
        record_discover_diag(num, params, num, params);
    }
    return ((nci_snd_discover_cmd_t) orig)(num, params);
}

static uint8_t hooked_nci_snd_set_routing_cmd(uint8_t more, uint8_t num_tlv, uint8_t tlv_size, uint8_t *p_param_tlvs) {
    void *orig = __atomic_load_n(&g_targets[4].orig, __ATOMIC_ACQUIRE);
    if (orig == NULL) return 0x03;

    lnfc_config_t cfg;
    int active = 0;
    copy_config_snapshot(&cfg, &active);

    if (active && p_param_tlvs != NULL && tlv_size > 0) {
        int count = lnfc_rewrite_routing_tlvs(&cfg, num_tlv, p_param_tlvs, (size_t) tlv_size);
        if (count > 0) {
            atomic_fetch_add(&g_route_rewrite_count, count);
            LOGI("RF_SET_LISTEN_MODE_ROUTING: forced %d entry route(s) -> DH(0x00)", count);
        }
    }
    return ((nci_snd_set_routing_cmd_t) orig)(more, num_tlv, tlv_size, p_param_tlvs);
}

static int is_terminal(int state) {
    return state == HOOK_STATE_INSTALLED || state == HOOK_STATE_HOOK_FAILED;
}

static const char *file_name(const char *path) {
    const char *slash = strrchr(path, '/');
    return slash != NULL ? slash + 1 : path;
}

static int is_nci_object(const char *name) {
    return strstr(name, "nfc") != NULL && strstr(name, "nci") != NULL;
}

static int install_at_locked(struct hook_target *target, void *addr, const char *object) {
    void *stub = shadowhook_hook_sym_addr_2(
            addr, target->proxy, &target->orig, SHADOWHOOK_HOOK_WITH_UNIQUE_MODE);
    int err = shadowhook_get_errno();
    int state = stub != NULL ? HOOK_STATE_INSTALLED : HOOK_STATE_HOOK_FAILED;
    atomic_store(&target->state, state);
    if (stub != NULL) {
        LOGI("hook %s live in %s @ %p", target->symbol, object, addr);
        pthread_mutex_lock(&g_diag_lock);
        if (g_loaded_nci_lib[0] == '\0' && object != NULL) {
            snprintf(g_loaded_nci_lib, sizeof(g_loaded_nci_lib), "%s", file_name(object));
        }
        pthread_mutex_unlock(&g_diag_lock);
    } else {
        LOGW("hook %s failed in %s @ %p: %d - %s",
             target->symbol, object, addr, err, shadowhook_to_errmsg(err));
    }
    return state;
}

static void try_install_hooks(void) {
    for (;;) {
        void *addr[TARGET_COUNT] = {0};
        const char *object[TARGET_COUNT] = {0};
        int missing = 0;

        for (size_t i = 0; i < TARGET_COUNT; ++i) {
            if (is_terminal(atomic_load(&g_targets[i].state))) continue;
            addr[i] = elf_find_loaded_symbol(g_targets[i].symbol, &object[i]);
            if (addr[i] == NULL) missing = 1;
        }
        int nci_loaded = missing && elf_loaded_object_matching(is_nci_object);

        pthread_mutex_lock(&g_hook_lock);
        for (size_t i = 0; i < TARGET_COUNT; ++i) {
            struct hook_target *target = &g_targets[i];
            if (is_terminal(atomic_load(&target->state))) continue;
            if (addr[i] != NULL) {
                install_at_locked(target, addr[i], object[i]);
            } else {
                atomic_store(&target->state, nci_loaded ? HOOK_STATE_NO_SYMBOL : HOOK_STATE_WAITING_NCI);
            }
        }
        pthread_mutex_unlock(&g_hook_lock);

        if (!atomic_exchange(&g_recheck, 0)) {
            return;
        }
    }
}

static void notify_java(int primary_state) {
    jobject module = __atomic_load_n(&g_module, __ATOMIC_ACQUIRE);
    if (g_vm == NULL || module == NULL || g_on_state == NULL) return;

    JNIEnv *env = NULL;
    int attached = 0;
    jint got = (*g_vm)->GetEnv(g_vm, (void **) &env, JNI_VERSION_1_6);
    if (got == JNI_EDETACHED) {
        if ((*g_vm)->AttachCurrentThread(g_vm, &env, NULL) != JNI_OK) return;
        attached = 1;
    } else if (got != JNI_OK) {
        return;
    }
    (*env)->CallVoidMethod(env, module, g_on_state, (jint) primary_state);
    if ((*env)->ExceptionCheck(env)) (*env)->ExceptionClear(env);
    if (attached) (*g_vm)->DetachCurrentThread(g_vm);
}

static void on_dl_init(struct dl_phdr_info *info, size_t size, void *data) {
    (void) size;
    (void) data;
    int pending = 0;
    for (size_t i = 0; i < TARGET_COUNT; ++i) {
        if (!is_terminal(atomic_load(&g_targets[i].state))) pending = 1;
    }
    if (!pending) return;

    const char *path = info->dlpi_name;
    if (path == NULL || !is_nci_object(file_name(path))) return;

    void *addr[TARGET_COUNT];
    for (size_t i = 0; i < TARGET_COUNT; ++i) {
        addr[i] = elf_object_symbol(info, g_targets[i].symbol);
    }

    if (pthread_mutex_trylock(&g_hook_lock) != 0) {
        atomic_store(&g_recheck, 1);
        return;
    }
    int before0 = atomic_load(&g_targets[0].state);
    for (size_t i = 0; i < TARGET_COUNT; ++i) {
        struct hook_target *target = &g_targets[i];
        if (is_terminal(atomic_load(&target->state))) continue;
        if (addr[i] != NULL) {
            install_at_locked(target, addr[i], path);
        } else {
            atomic_store(&target->state, HOOK_STATE_NO_SYMBOL);
        }
    }
    int after0 = atomic_load(&g_targets[0].state);
    pthread_mutex_unlock(&g_hook_lock);

    if (after0 != before0) {
        notify_java(after0);
    }
}

JNIEXPORT jint JNICALL
Java_com_limitless_nfc_xposed_LimitlessNfcModule_nativeInitHooks(JNIEnv *env, jobject thiz) {
    if (__atomic_load_n(&g_module, __ATOMIC_ACQUIRE) == NULL) {
        jobject ref = (*env)->NewGlobalRef(env, thiz);
        jobject expected = NULL;
        if (!__atomic_compare_exchange_n(&g_module, &expected, ref, 0,
                                         __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
            (*env)->DeleteGlobalRef(env, ref);
        }
    }
    try_install_hooks();
    return atomic_load(&g_targets[0].state);
}

JNIEXPORT jboolean JNICALL
Java_com_limitless_nfc_xposed_LimitlessNfcModule_nativeUpdateConfig(
        JNIEnv *env, jobject thiz, jbyteArray configBytes) {
    (void) thiz;
    if (configBytes == NULL) {
        pthread_mutex_lock(&g_cfg_lock);
        g_has_config = 0;
        pthread_mutex_unlock(&g_cfg_lock);
        return JNI_TRUE;
    }

    jsize len = (*env)->GetArrayLength(env, configBytes);
    if (len <= 0 || len > 16384) return JNI_FALSE;

    jbyte *raw = (*env)->GetByteArrayElements(env, configBytes, NULL);
    if (raw == NULL) return JNI_FALSE;

    lnfc_config_t parsed;
    int ok = lnfc_config_parse((const uint8_t *) raw, (size_t) len, &parsed);
    (*env)->ReleaseByteArrayElements(env, configBytes, raw, JNI_ABORT);

    if (!ok) {
        LOGW("nativeUpdateConfig rejected invalid LNFC blob (len=%d)", (int) len);
        return JNI_FALSE;
    }

    pthread_mutex_lock(&g_cfg_lock);
    g_config = parsed;
    g_has_config = 1;
    pthread_mutex_unlock(&g_cfg_lock);
    LOGI("nativeUpdateConfig loaded: enabled=%d tlvs=%u disc_mode=%u mask=0x%04X",
         parsed.enabled, parsed.tlv_count, parsed.discovery_mode, parsed.discovery_keep_mask);
    return JNI_TRUE;
}

JNIEXPORT void JNICALL
Java_com_limitless_nfc_xposed_LimitlessNfcModule_nativeSetLogLevel(
        JNIEnv *env, jobject thiz, jint level) {
    (void) env;
    (void) thiz;
    atomic_store(&g_log_level, level);
}

JNIEXPORT jintArray JNICALL
Java_com_limitless_nfc_xposed_LimitlessNfcModule_nativeGetHookStates(
        JNIEnv *env, jobject thiz) {
    (void) thiz;
    jint buf[TARGET_COUNT];
    for (size_t i = 0; i < TARGET_COUNT; ++i) {
        buf[i] = atomic_load(&g_targets[i].state);
    }
    jintArray arr = (*env)->NewIntArray(env, (jsize) TARGET_COUNT);
    if (arr != NULL) {
        (*env)->SetIntArrayRegion(env, arr, 0, (jsize) TARGET_COUNT, buf);
    }
    return arr;
}

JNIEXPORT jstring JNICALL
Java_com_limitless_nfc_xposed_LimitlessNfcModule_nativeGetDiagSnapshot(
        JNIEnv *env, jobject thiz) {
    (void) thiz;
    char out[512];
    pthread_mutex_lock(&g_diag_lock);
    snprintf(out, sizeof(out),
             "lib=%s|intercepts=%d|injects=%d|routeRewrites=%d|tlv=%s|disc=%s",
             g_loaded_nci_lib[0] ? g_loaded_nci_lib : "none",
             atomic_load(&g_intercept_count),
             atomic_load(&g_inject_count),
             atomic_load(&g_route_rewrite_count),
             g_last_tlv_diag[0] ? g_last_tlv_diag : "none",
             g_last_discover_diag[0] ? g_last_discover_diag : "none");
    pthread_mutex_unlock(&g_diag_lock);
    return (*env)->NewStringUTF(env, out);
}

static JNINativeMethod g_native_methods[] = {
    { "nativeInitHooks", "()I",
      (void *) Java_com_limitless_nfc_xposed_LimitlessNfcModule_nativeInitHooks },
    { "nativeUpdateConfig", "([B)Z",
      (void *) Java_com_limitless_nfc_xposed_LimitlessNfcModule_nativeUpdateConfig },
    { "nativeSetLogLevel", "(I)V",
      (void *) Java_com_limitless_nfc_xposed_LimitlessNfcModule_nativeSetLogLevel },
    { "nativeGetHookStates", "()[I",
      (void *) Java_com_limitless_nfc_xposed_LimitlessNfcModule_nativeGetHookStates },
    { "nativeGetDiagSnapshot", "()Ljava/lang/String;",
      (void *) Java_com_limitless_nfc_xposed_LimitlessNfcModule_nativeGetDiagSnapshot },
};

JNIEXPORT jint JNI_OnLoad(JavaVM *vm, void *reserved) {
    (void) reserved;
    JNIEnv *env = NULL;
    if ((*vm)->GetEnv(vm, (void **) &env, JNI_VERSION_1_6) != JNI_OK) {
        return JNI_ERR;
    }
    g_vm = vm;

    int init_ret = shadowhook_init(SHADOWHOOK_MODE_UNIQUE, false);
    LOGI("shadowhook_init=%d (%s)", init_ret, shadowhook_to_errmsg(init_ret));

    jclass cls = (*env)->FindClass(env, "com/limitless/nfc/xposed/LimitlessNfcModule");
    if (cls != NULL) {
        jint ret = (*env)->RegisterNatives(
                env, cls, g_native_methods,
                sizeof(g_native_methods) / sizeof(g_native_methods[0]));
        if (ret != JNI_OK) {
            LOGE("RegisterNatives failed: %d", ret);
        }
        g_on_state = (*env)->GetMethodID(env, cls, "onNativeHookState", "(I)V");
        if (g_on_state == NULL) {
            (*env)->ExceptionClear(env);
        }
        (*env)->DeleteLocalRef(env, cls);
    } else {
        LOGE("LimitlessNfcModule class not found");
    }

    if (init_ret == 0) {
        shadowhook_register_dl_init_callback(NULL, on_dl_init, NULL);
        try_install_hooks();
    }
    return JNI_VERSION_1_6;
}
