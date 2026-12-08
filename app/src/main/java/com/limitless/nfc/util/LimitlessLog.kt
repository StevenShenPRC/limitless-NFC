package com.limitless.nfc.util

import android.util.Log
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

/**
 * 进程内线程安全环形日志缓冲（最多保留 2000 条），同步输出至 Android Logcat，
 * 供 Debug 全量诊断日志导出与 UI 查看使用。
 */
object LimitlessLog {

    private const val MAX_ENTRIES = 2000
    private val buffer = ArrayDeque<String>(MAX_ENTRIES)
    private val lock = Any()
    private val timeFmt = ThreadLocal.withInitial {
        SimpleDateFormat("HH:mm:ss.SSS", Locale.US)
    }

    fun d(tag: String, msg: String) {
        Log.d(tag, msg)
        record("D", tag, msg)
    }

    fun i(tag: String, msg: String) {
        Log.i(tag, msg)
        record("I", tag, msg)
    }

    fun w(tag: String, msg: String, tr: Throwable? = null) {
        if (tr != null) Log.w(tag, msg, tr) else Log.w(tag, msg)
        val full = if (tr != null) "$msg | ${tr.javaClass.simpleName}: ${tr.message}" else msg
        record("W", tag, full)
    }

    fun e(tag: String, msg: String, tr: Throwable? = null) {
        if (tr != null) Log.e(tag, msg, tr) else Log.e(tag, msg)
        val full = if (tr != null) "$msg | ${tr.javaClass.simpleName}: ${tr.message}" else msg
        record("E", tag, full)
    }

    private fun record(level: String, tag: String, msg: String) {
        val ts = timeFmt.get()?.format(Date()) ?: "--:--:--.---"
        val line = "[$ts][$level/$tag] $msg"
        synchronized(lock) {
            if (buffer.size >= MAX_ENTRIES) {
                buffer.removeFirst()
            }
            buffer.addLast(line)
        }
    }

    fun dumpText(): String = synchronized(lock) {
        if (buffer.isEmpty()) "(无应用进程日志)" else buffer.joinToString("\n")
    }

    fun count(): Int = synchronized(lock) { buffer.size }
}
