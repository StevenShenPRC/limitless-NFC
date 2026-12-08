package com.limitless.nfc.data

import android.content.Context
import androidx.datastore.preferences.core.booleanPreferencesKey
import androidx.datastore.preferences.core.edit
import androidx.datastore.preferences.core.intPreferencesKey
import androidx.datastore.preferences.core.stringPreferencesKey
import androidx.datastore.preferences.preferencesDataStore
import com.limitless.nfc.protocol.CardPresets
import com.limitless.nfc.protocol.NfcCardProfile
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.map
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json

private val Context.limitlessDataStore by preferencesDataStore(name = "limitless_nfc_store")

/**
 * 基于 DataStore + kotlinx.serialization 的卡片配置档持久化仓库，支持 JSON 导出与导入。
 */
class ProfileRepository(private val context: Context) {

    companion object {
        private val KEY_PROFILES_JSON = stringPreferencesKey("profiles_json")
        private val KEY_ACTIVE_ID = stringPreferencesKey("active_profile_id")
        private val KEY_LOG_LEVEL = intPreferencesKey("log_level")
        private val KEY_BLOCK_OEM_POPUP = booleanPreferencesKey("block_oem_popup")
        private val KEY_PRE_DISCOVER_INJECT = booleanPreferencesKey("pre_discover_inject")
        private val KEY_ROUTING_REWRITE = booleanPreferencesKey("routing_rewrite")

        val json = Json {
            prettyPrint = true
            encodeDefaults = true
            ignoreUnknownKeys = true
        }
    }

    val profilesFlow: Flow<List<NfcCardProfile>> = context.limitlessDataStore.data.map { prefs ->
        val raw = prefs[KEY_PROFILES_JSON]
        if (raw.isNullOrBlank()) {
            CardPresets.all.take(4)
        } else {
            runCatching { json.decodeFromString<List<NfcCardProfile>>(raw) }
                .getOrElse { CardPresets.all.take(4) }
        }
    }

    val activeIdFlow: Flow<String?> = context.limitlessDataStore.data.map { prefs ->
        prefs[KEY_ACTIVE_ID]
    }

    val logLevelFlow: Flow<Int> = context.limitlessDataStore.data.map { prefs ->
        prefs[KEY_LOG_LEVEL] ?: 3
    }

    val blockOemPopupFlow: Flow<Boolean> = context.limitlessDataStore.data.map { prefs ->
        prefs[KEY_BLOCK_OEM_POPUP] ?: true
    }

    val preDiscoverInjectFlow: Flow<Boolean> = context.limitlessDataStore.data.map { prefs ->
        prefs[KEY_PRE_DISCOVER_INJECT] ?: true
    }

    val routingRewriteFlow: Flow<Boolean> = context.limitlessDataStore.data.map { prefs ->
        prefs[KEY_ROUTING_REWRITE] ?: true
    }

    suspend fun saveProfiles(list: List<NfcCardProfile>) {
        val encoded = json.encodeToString(list)
        context.limitlessDataStore.edit { prefs ->
            prefs[KEY_PROFILES_JSON] = encoded
        }
    }

    suspend fun setActiveId(id: String?) {
        context.limitlessDataStore.edit { prefs ->
            if (id == null) prefs.remove(KEY_ACTIVE_ID) else prefs[KEY_ACTIVE_ID] = id
        }
    }

    suspend fun setLogLevel(level: Int) {
        context.limitlessDataStore.edit { prefs ->
            prefs[KEY_LOG_LEVEL] = level
        }
    }

    suspend fun setBlockOemPopup(block: Boolean) {
        context.limitlessDataStore.edit { prefs ->
            prefs[KEY_BLOCK_OEM_POPUP] = block
        }
    }

    suspend fun setPreDiscoverInject(enable: Boolean) {
        context.limitlessDataStore.edit { prefs ->
            prefs[KEY_PRE_DISCOVER_INJECT] = enable
        }
    }

    suspend fun setRoutingRewrite(enable: Boolean) {
        context.limitlessDataStore.edit { prefs ->
            prefs[KEY_ROUTING_REWRITE] = enable
        }
    }

    fun exportProfilesJson(profiles: List<NfcCardProfile>): String = json.encodeToString(profiles)

    fun importProfilesJson(raw: String): Result<List<NfcCardProfile>> = runCatching {
        val trimmed = raw.trim()
        if (trimmed.startsWith("[")) {
            json.decodeFromString<List<NfcCardProfile>>(trimmed)
        } else {
            listOf(json.decodeFromString<NfcCardProfile>(trimmed))
        }
    }
}
