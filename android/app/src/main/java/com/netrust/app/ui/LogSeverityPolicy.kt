package com.netrust.app.ui

import java.util.Locale

/** Single severity classifier shared by the Android log chips and row tinting. */
enum class LogSeverity(val label: String) {
    DEBUG("DEBUG"),
    INFO("INFO"),
    WARN("WARN"),
    ERROR("ERROR"),
    UNKNOWN(""),
}

object LogSeverityPolicy {
    private val token = Regex(
        "(?i)(?:^|[\\[\\s:])(DEBUG|DBG|INFO|INF|WARN|WARNING|ERROR|ERR)(?:[\\]\\s:]|$)",
    )

    fun classify(line: String): LogSeverity {
        val prefix = line.take(120)
        val raw = token.find(prefix)?.groupValues?.getOrNull(1)?.uppercase(Locale.US)
            ?: return LogSeverity.UNKNOWN
        return when (raw) {
            "DEBUG", "DBG" -> LogSeverity.DEBUG
            "INFO", "INF" -> LogSeverity.INFO
            "WARN", "WARNING" -> LogSeverity.WARN
            "ERROR", "ERR" -> LogSeverity.ERROR
            else -> LogSeverity.UNKNOWN
        }
    }

    fun matches(line: String, filter: String): Boolean {
        if (filter == "ALL") return true
        val severity = classify(line)
        if (severity == LogSeverity.UNKNOWN) return false
        return severity.label == filter
    }

    fun counts(logs: List<String>): Map<String, Int> {
        val result = mutableMapOf(
            "ALL" to logs.size,
            "DEBUG" to 0,
            "INFO" to 0,
            "WARN" to 0,
            "ERROR" to 0,
        )
        for (line in logs) {
            val severity = classify(line)
            if (severity != LogSeverity.UNKNOWN) {
                result[severity.label] = (result[severity.label] ?: 0) + 1
            }
        }
        return result
    }
}
