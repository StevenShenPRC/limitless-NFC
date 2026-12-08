package com.limitless.nfc.util

import android.content.Context
import android.net.Uri
import android.nfc.NfcAdapter
import android.os.Build
import android.os.Process
import android.util.Base64
import com.limitless.nfc.BuildConfig
import com.limitless.nfc.data.ProfileRepository
import com.limitless.nfc.nfc.NfcDiagStore
import com.limitless.nfc.protocol.HexUtils
import com.limitless.nfc.protocol.NciTlvCompiler
import com.limitless.nfc.protocol.NfcCardProfile
import com.limitless.nfc.system.LimitlessConfigProvider
import com.limitless.nfc.system.NfcRestart
import com.limitless.nfc.xposed.XposedState
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import kotlinx.serialization.encodeToString
import java.io.BufferedOutputStream
import java.io.ByteArrayOutputStream
import java.nio.charset.StandardCharsets
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.concurrent.TimeUnit
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream

/**
 * Debug 版全量诊断日志 ZIP 导出器，汇总环境信息、活跃卡片 LNFC 编译结果、应用环形日志、
 * HCE 帧抓包、Native C 日志、Xposed 跟踪、App/Root Logcat（含 crash 缓冲区）与 `dumpsys nfc`。
 */
object DebugLogExporter {

    private const val MAX_CMD_OUTPUT_BYTES = 512 * 1024

    data class ExportSummary(
        val entryCount: Int,
        val totalBytes: Long,
        val rootAvailable: Boolean
    )

    suspend fun exportToUri(
        context: Context,
        uri: Uri,
        activeProfile: NfcCardProfile?
    ): Result<ExportSummary> = withContext(Dispatchers.IO) {
        runCatching {
            val timestamp = SimpleDateFormat("yyyy-MM-dd HH:mm:ss.SSS Z", Locale.US).format(Date())
            val myPid = Process.myPid()
            val nfcPid = NfcRestart.getNfcPid()

            val selinuxRes = runShell(arrayOf("su", "-c", "getenforce"), 2500)
                ?: runShell(arrayOf("getenforce"), 1500)
            val rootOk = runShell(arrayOf("su", "-c", "id -u"), 2500)?.trim() == "0"

            val envText = buildEnvironmentReport(context, timestamp, myPid, nfcPid, selinuxRes, rootOk)
            val profileText = buildProfileAndLnfcReport(activeProfile)
            val appRingText = buildAppAndHceReport()
            val nativeXposedText = buildNativeAndXposedReport()
            val logcatText = buildLogcatReport(myPid, rootOk)
            val dumpsysText = buildNfcSystemReport(nfcPid, rootOk)

            val entries = listOf(
                "01_environment.txt" to envText,
                "02_active_profile_and_lnfc.txt" to profileText,
                "03_app_ring_and_hce_frames.txt" to appRingText,
                "04_native_and_xposed_logs.txt" to nativeXposedText,
                "05_logcat_app_and_root.txt" to logcatText,
                "06_nfc_system_dumpsys.txt" to dumpsysText
            )

            var rawBytesTotal = 0L
            val os = context.contentResolver.openOutputStream(uri)
                ?: throw IllegalStateException("无法打开导出目标文件流")
            os.use { rawOut ->
                ZipOutputStream(BufferedOutputStream(rawOut)).use { zos ->
                    for ((name, content) in entries) {
                        val bytes = content.toByteArray(StandardCharsets.UTF_8)
                        rawBytesTotal += bytes.size
                        zos.putNextEntry(ZipEntry(name))
                        zos.write(bytes)
                        zos.closeEntry()
                    }
                }
            }

            LimitlessLog.i(
                "LimitlessNFC-Export",
                "Exported debug log bundle: ${entries.size} files, rawBytes=$rawBytesTotal, root=$rootOk"
            )
            ExportSummary(
                entryCount = entries.size,
                totalBytes = rawBytesTotal,
                rootAvailable = rootOk
            )
        }
    }

    private fun buildEnvironmentReport(
        context: Context,
        timestamp: String,
        myPid: Int,
        nfcPid: Int?,
        selinux: String?,
        rootOk: Boolean
    ): String = buildString {
        appendLine("=== Limitless NFC Debug 全量诊断报告 ===")
        appendLine("Export Time   : $timestamp")
        appendLine("Package       : ${context.packageName}")
        appendLine("Version       : ${BuildConfig.VERSION_NAME} (${BuildConfig.VERSION_CODE})")
        appendLine("Build Type    : ${BuildConfig.BUILD_TYPE} (DEBUG=${BuildConfig.DEBUG})")
        appendLine("App PID / UID : $myPid / ${Process.myUid()}")
        appendLine("NFC PID       : ${nfcPid ?: "unknown"}")
        appendLine("Root Access   : $rootOk")
        appendLine("SELinux       : ${selinux?.trim() ?: "unknown"}")
        appendLine()
        appendLine("=== 设备信息 ===")
        appendLine("Manufacturer  : ${Build.MANUFACTURER}")
        appendLine("Brand / Model : ${Build.BRAND} / ${Build.MODEL}")
        appendLine("Device/Product: ${Build.DEVICE} / ${Build.PRODUCT}")
        appendLine("Android       : ${Build.VERSION.RELEASE} (SDK ${Build.VERSION.SDK_INT})")
        appendLine("Fingerprint   : ${Build.FINGERPRINT}")
        appendLine("ABIs          : ${Build.SUPPORTED_ABIS.joinToString(", ")}")
        appendLine()
        appendLine("=== NFC 与 Xposed 状态 ===")
        val adapter = runCatching { NfcAdapter.getDefaultAdapter(context) }.getOrNull()
        appendLine("NfcAdapter    : present=${adapter != null}, enabled=${adapter?.isEnabled}")
        appendLine("Framework     : ${XposedState.frameworkStatusFlow.value} (${XposedState.frameworkNameFlow.value} ${XposedState.frameworkVersionFlow.value})")
        appendLine("Confirmed     : ${XposedState.frameworkConfirmed}")
        appendLine("HotReloadReady: ${XposedState.hotReloadReadyFlow.value}")
        appendLine("Hook States   :")
        val labels = listOf(
            "nfa_dm_check_set_config",
            "NFC_SetConfig",
            "nci_snd_discover_cmd",
            "nci_snd_set_routing_cmd"
        )
        XposedState.hookStatesFlow.value.forEachIndexed { idx, st ->
            appendLine("  [$idx] ${labels.getOrElse(idx) { "hook_$idx" }} -> $st (${st.label})")
        }
        appendLine()
        appendLine("=== ConfigProvider 持久化状态 ===")
        val b64 = LimitlessConfigProvider.readConfigBase64(context)
        val blobBytes = if (b64.isNotBlank()) runCatching { Base64.decode(b64, Base64.NO_WRAP) }.getOrNull() else null
        appendLine("config_blob   : bytes=${blobBytes?.size ?: 0} hex=${blobBytes?.let { HexUtils.bytesToHex(it) } ?: "(empty)"}")
        appendLine("log_level     : ${LimitlessConfigProvider.readLogLevel(context)}")
        appendLine("block_oem     : ${LimitlessConfigProvider.readBlockOemPopup(context)}")
        appendLine("pre_inject    : ${LimitlessConfigProvider.readPreDiscoverInject(context)}")
        appendLine("route_rewrite : ${LimitlessConfigProvider.readRoutingRewrite(context)}")
        appendLine("NONCE         : ${LimitlessConfigProvider.NONCE}")
    }

    private fun buildProfileAndLnfcReport(active: NfcCardProfile?): String = buildString {
        appendLine("=== 当前活跃卡片配置 ===")
        if (active == null) {
            appendLine("(无激活卡片配置 / 已停用自定义模拟)")
            return@buildString
        }
        appendLine("ID: ${active.id}")
        appendLine("Name: ${active.name}")
        appendLine("Summary: ${active.summaryLine()}")
        appendLine()
        appendLine("--- JSON ---")
        appendLine(ProfileRepository.json.encodeToString(active))
        appendLine()
        appendLine("--- LNFC 二进制编译结果 ---")
        val blob = NciTlvCompiler.compileBinaryConfig(active, enabled = true)
        appendLine("Total Bytes: ${blob.size}")
        appendLine("Hex: ${HexUtils.bytesToHex(blob, " ")}")
        appendLine()
        appendLine("--- TLV 条目明细 ---")
        NciTlvCompiler.collectTlvEntries(active).forEachIndexed { idx, e ->
            appendLine(
                "[$idx] tag=0x${e.tagHex} len=${e.value.size} val=${HexUtils.bytesToHex(e.value)} " +
                    "| intercept=${e.applyOnIntercept} preDiscover=${e.pushBeforeDiscover} pmm8=${e.isPmm8Byte}"
            )
        }
    }

    private fun buildAppAndHceReport(): String = buildString {
        appendLine("=== Limitless NFC 应用进程环形日志 (${LimitlessLog.count()} 条) ===")
        appendLine(LimitlessLog.dumpText())
        appendLine()
        val frames = NfcDiagStore.eventsFlow.value
        appendLine("=== HCE-A / HCE-F 实时帧抓包 (${frames.size} 条) ===")
        if (frames.isEmpty()) {
            appendLine("(暂无 HCE-A / HCE-F 帧记录)")
        } else {
            frames.forEach { evt ->
                appendLine("${evt.timestamp} [${evt.channel}] ${evt.direction} | ${evt.summary} | ${evt.payloadHex}")
            }
        }
    }

    private fun buildNativeAndXposedReport(): String = buildString {
        appendLine("=== Native NCI 运行时快照 ===")
        appendLine(XposedState.diagSnapshotFlow.value.ifBlank { "(尚未收到)" })
        appendLine()
        appendLine("=== Xposed Java 侧跟踪日志 (com.android.nfc 进程) ===")
        appendLine(XposedState.xposedTraceFlow.value.ifBlank { "(尚未收到)" })
        appendLine()
        appendLine("=== Native C 4KB 环形日志 (ShadowHook / NCI Hook) ===")
        appendLine(XposedState.nativeLogsFlow.value.ifBlank { "(尚未收到)" })
    }

    private fun buildLogcatReport(myPid: Int, rootOk: Boolean): String = buildString {
        appendLine("=== 本应用进程 Logcat (--pid=$myPid) ===")
        appendLine(runShell(arrayOf("logcat", "-d", "-v", "threadtime", "-t", "1000", "--pid=$myPid"), 4000)
            ?: "(无输出或执行失败)")
        appendLine()
        if (!rootOk) {
            appendLine("=== Root Logcat (未授予 Root，已跳过系统进程与 crash 缓冲区采集) ===")
            return@buildString
        }
        appendLine("=== Root 过滤 Logcat (LimitlessNFC / NFC / NCI) ===")
        val filtered = runShell(
            arrayOf(
                "su", "-c",
                "logcat -d -v threadtime -t 2500 | grep -iE 'LimitlessNFC|shadowhook|dexkit|libnfc|nfa_dm|NFC_SetConfig|nci_snd|NfcService|com\\.android\\.nfc|com\\.miui\\.nfc'"
            ),
            5000
        )
        appendLine(filtered ?: "(无匹配输出)")
        appendLine()
        appendLine("=== Root Crash 缓冲区 (logcat -b crash -d -t 400) ===")
        val crash = runShell(arrayOf("su", "-c", "logcat -b crash -d -v threadtime -t 400"), 4000)
        appendLine(crash ?: "(无 crash 记录)")
    }

    private fun buildNfcSystemReport(nfcPid: Int?, rootOk: Boolean): String = buildString {
        if (!rootOk) {
            appendLine("(未授予 Root 权限，跳过 dumpsys nfc 与 /proc/<pid>/maps 采集)")
            return@buildString
        }
        appendLine("=== NFC 进程 PID 检测 ===")
        appendLine("detected_nfc_pid=$nfcPid")
        val psOut = runShell(arrayOf("su", "-c", "ps -ef | grep -i nfc"), 3000)
        appendLine(psOut ?: "(ps 无输出)")
        appendLine()
        if (nfcPid != null) {
            appendLine("=== /proc/$nfcPid/maps (nfc/nci/limitless/shadowhook/dexkit) ===")
            val mapsOut = runShell(
                arrayOf("su", "-c", "grep -iE 'nfc|nci|limitless|shadowhook|dexkit' /proc/$nfcPid/maps"),
                3500
            )
            appendLine(mapsOut ?: "(无法读取 /proc/$nfcPid/maps)")
            appendLine()
        }
        appendLine("=== dumpsys nfc ===")
        val dumpsys = runShell(arrayOf("su", "-c", "dumpsys nfc"), 5000)
        appendLine(dumpsys ?: "(dumpsys nfc 无输出或超时)")
    }

    private fun runShell(cmd: Array<String>, timeoutMs: Long): String? = runCatching {
        val proc = Runtime.getRuntime().exec(cmd)
        val out = ByteArrayOutputStream()
        val buf = ByteArray(4096)
        val stream = proc.inputStream
        val errStream = proc.errorStream

        val readerThread = Thread {
            runCatching {
                while (out.size() < MAX_CMD_OUTPUT_BYTES) {
                    val read = stream.read(buf)
                    if (read <= 0) break
                    val allowed = minOf(read, MAX_CMD_OUTPUT_BYTES - out.size())
                    out.write(buf, 0, allowed)
                }
            }
        }.apply { start() }

        val errBuf = StringBuilder()
        val errThread = Thread {
            runCatching {
                errStream.bufferedReader().use { r ->
                    var count = 0
                    while (count < 4096) {
                        val line = r.readLine() ?: break
                        errBuf.appendLine(line)
                        count += line.length + 1
                    }
                }
            }
        }.apply { start() }

        val finished = proc.waitFor(timeoutMs, TimeUnit.MILLISECONDS)
        if (!finished) {
            proc.destroyForcibly()
        }
        readerThread.join(300)
        errThread.join(300)

        val text = out.toString(StandardCharsets.UTF_8.name())
        if (text.isBlank() && errBuf.isNotBlank()) {
            "[stderr] $errBuf"
        } else {
            text
        }
    }.getOrNull()
}
