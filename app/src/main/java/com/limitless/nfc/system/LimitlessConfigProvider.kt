package com.limitless.nfc.system

import android.content.ContentProvider
import android.content.ContentValues
import android.content.Context
import android.content.UriMatcher
import android.database.Cursor
import android.database.MatrixCursor
import android.net.Uri
import android.os.Binder
import android.os.Process
import java.util.UUID

/**
 * 跨进程安全配置提供者（运行于 Limitless NFC 主进程，供 com.android.nfc 进程内的 Xposed 模块同步读取）。
 */
class LimitlessConfigProvider : ContentProvider() {

    companion object {
        const val AUTHORITY = "com.limitless.nfc.configprovider"
        private const val NFC_UID = 1027
        private const val PATH_CONFIG_BLOB = "config_blob"
        private const val PATH_LOG_LEVEL = "log_level"
        private const val PATH_BLOCK_OEM_POPUP = "block_oem_popup"
        private const val PATH_NONCE = "nonce"
        private const val PATH_PRE_DISCOVER_INJECT = "pre_discover_inject"
        private const val PATH_ROUTING_REWRITE = "routing_rewrite"

        private const val CODE_CONFIG_BLOB = 1
        private const val CODE_LOG_LEVEL = 2
        private const val CODE_BLOCK_OEM_POPUP = 3
        private const val CODE_NONCE = 4
        private const val CODE_PRE_DISCOVER_INJECT = 5
        private const val CODE_ROUTING_REWRITE = 6

        private val URI_MATCHER = UriMatcher(UriMatcher.NO_MATCH).apply {
            addURI(AUTHORITY, PATH_CONFIG_BLOB, CODE_CONFIG_BLOB)
            addURI(AUTHORITY, PATH_LOG_LEVEL, CODE_LOG_LEVEL)
            addURI(AUTHORITY, PATH_BLOCK_OEM_POPUP, CODE_BLOCK_OEM_POPUP)
            addURI(AUTHORITY, PATH_NONCE, CODE_NONCE)
            addURI(AUTHORITY, PATH_PRE_DISCOVER_INJECT, CODE_PRE_DISCOVER_INJECT)
            addURI(AUTHORITY, PATH_ROUTING_REWRITE, CODE_ROUTING_REWRITE)
        }

        val NONCE: String = UUID.randomUUID().toString()

        private const val PREFS_NAME = "limitless_nfc_bridge_prefs"
        private const val KEY_CONFIG_B64 = "config_blob_b64"
        private const val KEY_LOG_LEVEL = "log_level"
        private const val KEY_BLOCK_OEM = "block_oem_popup"
        private const val KEY_PRE_DISCOVER_INJECT = "pre_discover_inject"
        private const val KEY_ROUTING_REWRITE = "routing_rewrite"

        fun writeConfigBase64(context: Context, b64: String) {
            context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
                .edit().putString(KEY_CONFIG_B64, b64).apply()
        }

        fun readConfigBase64(context: Context): String =
            context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
                .getString(KEY_CONFIG_B64, "") ?: ""

        fun writeLogLevel(context: Context, level: Int) {
            context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
                .edit().putInt(KEY_LOG_LEVEL, level).apply()
        }

        fun readLogLevel(context: Context): Int =
            context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
                .getInt(KEY_LOG_LEVEL, 3)

        fun writeBlockOemPopup(context: Context, block: Boolean) {
            context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
                .edit().putBoolean(KEY_BLOCK_OEM, block).apply()
        }

        fun readBlockOemPopup(context: Context): Boolean =
            context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
                .getBoolean(KEY_BLOCK_OEM, true)

        fun writePreDiscoverInject(context: Context, enable: Boolean) {
            context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
                .edit().putBoolean(KEY_PRE_DISCOVER_INJECT, enable).apply()
        }

        fun readPreDiscoverInject(context: Context): Boolean =
            context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
                .getBoolean(KEY_PRE_DISCOVER_INJECT, true)

        fun writeRoutingRewrite(context: Context, enable: Boolean) {
            context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
                .edit().putBoolean(KEY_ROUTING_REWRITE, enable).apply()
        }

        fun readRoutingRewrite(context: Context): Boolean =
            context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
                .getBoolean(KEY_ROUTING_REWRITE, true)
    }

    override fun onCreate(): Boolean = true

    override fun query(
        uri: Uri,
        projection: Array<out String>?,
        selection: String?,
        selectionArgs: Array<out String>?,
        sortOrder: String?
    ): Cursor? {
        val code = URI_MATCHER.match(uri)
        if (!callerIsNfcOrSelf()) return null
        val ctx = context ?: return null
        return when (code) {
            CODE_CONFIG_BLOB -> MatrixCursor(arrayOf("config_blob")).apply {
                addRow(arrayOf(readConfigBase64(ctx)))
            }
            CODE_LOG_LEVEL -> MatrixCursor(arrayOf("level")).apply {
                addRow(arrayOf(readLogLevel(ctx)))
            }
            CODE_BLOCK_OEM_POPUP -> MatrixCursor(arrayOf("block")).apply {
                addRow(arrayOf(if (readBlockOemPopup(ctx)) 1 else 0))
            }
            CODE_NONCE -> MatrixCursor(arrayOf("nonce")).apply {
                addRow(arrayOf(NONCE))
            }
            CODE_PRE_DISCOVER_INJECT -> MatrixCursor(arrayOf("enable")).apply {
                addRow(arrayOf(if (readPreDiscoverInject(ctx)) 1 else 0))
            }
            CODE_ROUTING_REWRITE -> MatrixCursor(arrayOf("enable")).apply {
                addRow(arrayOf(if (readRoutingRewrite(ctx)) 1 else 0))
            }
            else -> null
        }
    }

    override fun update(uri: Uri, values: ContentValues?, selection: String?, selectionArgs: Array<out String>?): Int {
        if (!callerIsSelf()) return 0
        val ctx = context ?: return 0
        return when (URI_MATCHER.match(uri)) {
            CODE_CONFIG_BLOB -> {
                values?.getAsString("config_blob")?.let { writeConfigBase64(ctx, it) }
                1
            }
            CODE_LOG_LEVEL -> {
                values?.getAsInteger("level")?.let { writeLogLevel(ctx, it) }
                1
            }
            CODE_BLOCK_OEM_POPUP -> {
                values?.getAsInteger("block")?.let { writeBlockOemPopup(ctx, it == 1) }
                1
            }
            CODE_PRE_DISCOVER_INJECT -> {
                values?.getAsInteger("enable")?.let { writePreDiscoverInject(ctx, it == 1) }
                1
            }
            CODE_ROUTING_REWRITE -> {
                values?.getAsInteger("enable")?.let { writeRoutingRewrite(ctx, it == 1) }
                1
            }
            else -> 0
        }
    }

    private fun callerIsSelf(): Boolean = runCatching {
        val uid = Binder.getCallingUid()
        uid == Process.myUid() || uid == Process.SYSTEM_UID
    }.getOrDefault(false)

    private fun callerIsNfcOrSelf(): Boolean = runCatching {
        val uid = Binder.getCallingUid()
        if (uid == Process.myUid() || uid == Process.SYSTEM_UID || uid == NFC_UID) return@runCatching true
        val pm = context?.packageManager ?: return@runCatching false
        val matches = { pkg: String -> runCatching { pm.getApplicationInfo(pkg, 0).uid }.getOrNull() == uid }
        matches("com.android.nfc") || matches("com.miui.nfc")
    }.getOrDefault(false)

    override fun getType(uri: Uri): String? = "vnd.android.cursor.item/vnd.limitless.nfc"
    override fun insert(uri: Uri, values: ContentValues?): Uri? = null
    override fun delete(uri: Uri, selection: String?, selectionArgs: Array<out String>?): Int = 0
}
