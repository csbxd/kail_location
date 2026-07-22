package com.kail.locationxposed.xposed.utils

import android.content.Context
import android.os.SystemClock
import android.util.Log
import androidx.preference.PreferenceManager
import java.io.File
import java.io.FileOutputStream
import java.io.PrintWriter
import java.io.StringWriter
import java.util.TimeZone
import java.util.concurrent.ArrayBlockingQueue
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.ThreadPoolExecutor
import java.util.concurrent.TimeUnit

/**
 * KailLog —— Xposed 模块统一日志工具。
 *
 * 设计目标：诊断日志不能阻塞或耗尽被 hook 的宿主进程，尤其是 system_server。
 *
 * 写入策略：
 *   - system_server 永不写公共存储，所有级别均按标签限流，且不抓取调用栈。
 *   - 其他进程仅在显式开启时异步落盘，待写队列有固定上限。
 *   - 高频/V 级别日志仅在「详细调试」开启时输出，被丢弃的条数会在下次输出时标注。
 *
 * 注意：不能在非标准线程（native hook 线程）中使用 SimpleDateFormat，避免 ICU 崩溃。
 */
object KailLog {
    private const val TAG_PREFIX = "KailLog/"
    private const val HIGH_FREQ_FILE_INTERVAL_MS = 1000L
    private const val MAX_THROTTLE_KEYS = 512
    private const val MAX_PENDING_FILE_LOGS = 128
    private const val PUBLIC_LOG_DIR = "/sdcard/Documents/KailLocation/logs"

    @Volatile
    var fileLogEnabled = false
        set(value) {
            field = value
            if (value) fileWriteAvailable = true
        }

    @Volatile var detailedLogEnabled = false

    // Never allow diagnostic logging to retain an unbounded number of messages.
    private val logExecutor = ThreadPoolExecutor(
        1,
        1,
        30L,
        TimeUnit.SECONDS,
        ArrayBlockingQueue(MAX_PENDING_FILE_LOGS),
        { runnable -> Thread(runnable, "KailLogWriter").apply { isDaemon = true } },
        ThreadPoolExecutor.DiscardPolicy()
    ).apply {
        allowCoreThreadTimeOut(true)
    }
    private val highFreqLastWriteMs = ConcurrentHashMap<String, Long>()
    private val highFreqSuppressed = ConcurrentHashMap<String, Int>()
    private val callerCache = ConcurrentHashMap<String, String>()

    @Volatile private var fileWriteAvailable = true
    @Volatile private var cachedProcessName: String? = null
    @Volatile private var cachedIsSystemServer: Boolean? = null

    private val xposedLogMethod by lazy(LazyThreadSafetyMode.PUBLICATION) {
        kotlin.runCatching {
            Class.forName("de.robv.android.xposed.XposedBridge")
                .getDeclaredMethod("log", String::class.java)
        }.getOrNull()
    }

    /**
     * 输出日志。
     *
     * @param context 上下文，用于读取偏好设置。若为 null 则尝试自动获取或仅输出到控制台。
     * @param tag 日志标签。
     * @param message 日志内容。
     * @param isHighFrequency 是否为高频日志。高频日志仅在详细调试开启时输出并限流，不落盘。
     * @param level 日志级别：'v', 'd', 'i', 'w', 'e'。
     */
    fun log(context: Context?, tag: String, message: String, isHighFrequency: Boolean = false, level: Char = 'd') {
        val systemServer = isSystemServerProcess()
        val contextLogEnabled = kotlin.runCatching {
            if (context != null && context.packageName != "android") {
                PreferenceManager.getDefaultSharedPreferences(context)
                    .getBoolean("setting_log_enabled", false)
            } else {
                false
            }
        }.getOrDefault(false)

        val normalizedLevel = level.lowercaseChar()
        val isWarningOrError = normalizedLevel == 'w' || normalizedLevel == 'e'
        val verboseLike = isHighFrequency || normalizedLevel == 'v'
        val regularLogEnabled = if (systemServer) {
            detailedLogEnabled
        } else {
            detailedLogEnabled || fileLogEnabled || contextLogEnabled
        }

        // W/E may still reach Logcat, but ordinary and verbose logs are opt-in.
        if (!isWarningOrError && !regularLogEnabled) return
        if (verboseLike && !isWarningOrError && !detailedLogEnabled) return

        // system_server is a latency-critical process. Cap every tag regardless
        // of the caller's frequency annotation so a mislabeled hook cannot flood it.
        val throttleKey = when {
            systemServer -> "system:$normalizedLevel:$tag"
            verboseLike -> "verbose:$normalizedLevel:$tag"
            else -> null
        }

        var suffix = ""
        if (throttleKey != null) {
            val dropped = highFreqGate(throttleKey)
            if (dropped < 0) return
            if (dropped > 0) suffix = " (+$dropped suppressed)"
        }

        // Capturing Thread.stackTrace allocates heavily and previously blocked
        // location locks during GC. Never do it inside system_server.
        val caller = if (detailedLogEnabled && !systemServer) getCallerInfo() else ""
        val levelChar = normalizedLevel.uppercaseChar()
        val thread = Thread.currentThread().name
        val logcatTag = "$TAG_PREFIX$tag"
        val callerPrefix = if (caller.isEmpty()) "" else "$caller | "
        val logcatMessage = "[$thread] $callerPrefix$message$suffix"

        kotlin.runCatching { xposedLogMethod?.invoke(null, "$logcatTag: $logcatMessage") }

        when (normalizedLevel) {
            'v' -> Log.v(logcatTag, logcatMessage)
            'i' -> Log.i(logcatTag, logcatMessage)
            'w' -> Log.w(logcatTag, logcatMessage)
            'e' -> Log.e(logcatTag, logcatMessage)
            else -> Log.d(logcatTag, logcatMessage)
        }

        // Injected system processes must never touch shared storage or invoke su.
        if (!systemServer && !verboseLike && fileLogEnabled && fileWriteAvailable) {
            val fileMessage = "$levelChar [${processName()}/$thread] $tag $caller | $message$suffix"
            saveLogToPublicFile(fileMessage)
        }
    }

    fun v(context: Context?, tag: String, message: String, isHighFrequency: Boolean = true) = log(context, tag, message, isHighFrequency, 'v')
    fun d(context: Context?, tag: String, message: String, isHighFrequency: Boolean = false) = log(context, tag, message, isHighFrequency, 'd')
    fun i(context: Context?, tag: String, message: String, isHighFrequency: Boolean = false) = log(context, tag, message, isHighFrequency, 'i')
    fun w(context: Context?, tag: String, message: String, isHighFrequency: Boolean = false) = log(context, tag, message, isHighFrequency, 'w')
    fun e(context: Context?, tag: String, message: String, isHighFrequency: Boolean = false) = log(context, tag, message, isHighFrequency, 'e')

    fun e(context: Context?, tag: String, message: String, tr: Throwable, isHighFrequency: Boolean = false) {
        log(context, tag, throwableMessage(message, tr), isHighFrequency, 'e')
    }

    fun w(context: Context?, tag: String, message: String, tr: Throwable, isHighFrequency: Boolean = false) {
        log(context, tag, throwableMessage(message, tr), isHighFrequency, 'w')
    }

    private fun throwableMessage(message: String, tr: Throwable): String {
        return if (isSystemServerProcess() || !detailedLogEnabled) {
            "$message (${tr.javaClass.simpleName}: ${tr.message})"
        } else {
            "$message\n${stackTraceString(tr)}"
        }
    }

    private fun stackTraceString(tr: Throwable): String {
        val sw = StringWriter()
        PrintWriter(sw).use { tr.printStackTrace(it) }
        return sw.toString().trimEnd()
    }

    /** 进程名（被 hook 的宿主进程名），用于区分日志来源。 */
    private fun processName(): String {
        cachedProcessName?.let { return it }
        val name = kotlin.runCatching {
            File("/proc/self/cmdline").readText().trim().trim('\u0000')
        }.getOrNull()?.takeIf { it.isNotEmpty() }
            ?: kotlin.runCatching {
                val at = Class.forName("android.app.ActivityThread")
                at.getDeclaredMethod("currentProcessName").invoke(null) as? String
            }.getOrNull()
            ?: "?"
        return name.also { cachedProcessName = it }
    }

    private fun isSystemServerProcess(): Boolean {
        cachedIsSystemServer?.let { return it }
        return (processName() == "system_server").also { cachedIsSystemServer = it }
    }

    /**
     * 获取调用者的「文件名:行号#方法名」。
     */
    private fun getCallerInfo(): String {
        val stackTrace = Thread.currentThread().stackTrace
        for (i in 2 until stackTrace.size) {
            val frame = stackTrace[i]
            if (frame.className != KailLog::class.java.name && !frame.className.contains("java.lang.Thread")) {
                val fileName = callerCache.getOrPut(frame.className) {
                    val fn = frame.fileName
                    if (fn == null || fn.startsWith("r8-")) frame.className.substringAfterLast('.') + ".java" else fn
                }
                val line = frame.lineNumber
                return if (line > 0) "$fileName:$line#${frame.methodName}" else "$fileName#${frame.methodName}"
            }
        }
        return "Unknown"
    }

    /**
     * 高频日志限流门：同一调用点 [HIGH_FREQ_FILE_INTERVAL_MS] 内只放行一条。
     * @return -1 表示被限流丢弃；>=0 表示放行，值为被丢弃的条数。
     */
    private fun highFreqGate(key: String): Int {
        val now = SystemClock.elapsedRealtime()
        if (highFreqLastWriteMs.size > MAX_THROTTLE_KEYS) {
            highFreqLastWriteMs.clear()
            highFreqSuppressed.clear()
        }
        val last = highFreqLastWriteMs[key] ?: 0L
        if (now - last < HIGH_FREQ_FILE_INTERVAL_MS) {
            highFreqSuppressed.merge(key, 1) { a, b -> a + b }
            return -1
        }
        highFreqLastWriteMs[key] = now
        return highFreqSuppressed.remove(key) ?: 0
    }

    /**
     * 将日志保存到外部存储的公共目录（Documents/KailLocation/logs）
     * 仅使用硬编码路径以避开 Environment API 在系统进程中的限制。
     */
    private fun saveLogToPublicFile(message: String) {
        logExecutor.execute {
            val ts = System.currentTimeMillis()
            val day = ts / 86_400_000L
            val fileName = "kail_log_${day}.txt"
            val logEntry = "${formatTime(ts)} $message\n"
            try {
                val publicDir = File(PUBLIC_LOG_DIR)
                if (!publicDir.exists()) {
                    publicDir.mkdirs()
                }
                val logFile = File(publicDir, fileName)
                FileOutputStream(logFile, true).use { fos ->
                    fos.write(logEntry.toByteArray())
                }
            } catch (e: Exception) {
                // A logging failure must never trigger process creation or retry storms.
                fileWriteAvailable = false
                Log.w("${TAG_PREFIX}File", "File logging disabled: ${e.javaClass.simpleName}: ${e.message}")
            }
        }
    }

    /** 不依赖 SimpleDateFormat 的轻量时间格式化：HH:mm:ss.SSS（本地时区）。 */
    private fun formatTime(ts: Long): String {
        val dayMs = 86_400_000L
        val localMs = ((ts + TimeZone.getDefault().getOffset(ts).toLong()) % dayMs + dayMs) % dayMs
        val hour = localMs / 3_600_000L
        val minute = (localMs % 3_600_000L) / 60_000L
        val second = (localMs % 60_000L) / 1000L
        val ms = localMs % 1000L
        return buildString(12) {
            appendPadded(hour, 2)
            append(':')
            appendPadded(minute, 2)
            append(':')
            appendPadded(second, 2)
            append('.')
            appendPadded(ms, 3)
        }
    }

    private fun StringBuilder.appendPadded(value: Long, width: Int) {
        val text = value.toString()
        repeat(width - text.length) { append('0') }
        append(text)
    }
}
