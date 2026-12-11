package com.github.teamjegl.auth

import ch.qos.logback.classic.Logger
import ch.qos.logback.classic.spi.ILoggingEvent
import ch.qos.logback.core.AppenderBase
import org.slf4j.LoggerFactory
import java.util.concurrent.CopyOnWriteArrayList

/**
 * Captures every event reaching a logger (the root logger by default), from any thread.
 *
 * Logback's ListAppender stores events in a plain ArrayList. A root appender also receives events from threads
 * the test does not own (@Scheduled outbox pollers of cached Spring contexts, HTTP client and server threads),
 * so iterating ListAppender.list can throw ConcurrentModificationException. Here events go into a
 * CopyOnWriteArrayList and readers only ever see a point-in-time copy.
 */
class CapturedLogs private constructor(
    private val logger: Logger,
) : AppenderBase<ILoggingEvent>(),
    AutoCloseable {
    private val captured = CopyOnWriteArrayList<ILoggingEvent>()

    /** A snapshot of the events captured so far; safe to iterate while other threads keep logging. */
    val events: List<ILoggingEvent>
        get() = captured.toList()

    override fun append(event: ILoggingEvent) {
        // Freeze the formatted message, thread name and MDC on the logging thread.
        event.prepareForDeferredProcessing()
        captured.add(event)
    }

    /**
     * Detaches and stops the appender. AppenderBase.doAppend checks `started` under the appender's lock, so a
     * thread that picked up this appender just before the detach cannot add an event once this returns.
     */
    override fun close() {
        logger.detachAppender(this)
        stop()
        synchronized(this) {}
    }

    companion object {
        fun attach(loggerName: String = org.slf4j.Logger.ROOT_LOGGER_NAME): CapturedLogs {
            val logger = LoggerFactory.getLogger(loggerName) as Logger
            return CapturedLogs(logger).apply {
                context = logger.loggerContext
                name = "captured-logs"
                start()
                logger.addAppender(this)
            }
        }
    }
}
