package com.github.teamjegl.auth

import ch.qos.logback.classic.Level
import ch.qos.logback.classic.Logger
import ch.qos.logback.classic.spi.ILoggingEvent
import ch.qos.logback.core.read.ListAppender
import org.assertj.core.api.Assertions.assertThat
import org.assertj.core.api.Assertions.assertThatThrownBy
import org.junit.jupiter.api.AfterEach
import org.junit.jupiter.api.Test
import org.slf4j.LoggerFactory
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean

class CapturedLogsTest {
    // A private, non-additive logger: nothing else logs to it and the stress test stays off the console.
    private val log =
        (LoggerFactory.getLogger("${CapturedLogsTest::class.java.name}.${System.nanoTime()}") as Logger).apply {
            level = Level.INFO
            isAdditive = false
        }

    @AfterEach
    fun reset() {
        log.detachAndStopAllAppenders()
        log.level = null
        log.isAdditive = true
    }

    @Test
    fun `a ListAppender throws when another thread logs during iteration`() {
        // The flaky NotificationAuthenticationTest failure made deterministic: an event appended mid-iteration.
        val logs = ListAppender<ILoggingEvent>().apply { start() }
        log.addAppender(logs)
        log.info("first")

        assertThatThrownBy { logs.list.forEach { _ -> logFromAnotherThread("late") } }
            .isInstanceOf(ConcurrentModificationException::class.java)
    }

    @Test
    fun `captured events can be iterated while another thread logs`() {
        CapturedLogs.attach(log.name).use { logs ->
            log.info("first")
            val seen = logs.events.map { event -> event.formattedMessage.also { logFromAnotherThread("late") } }

            assertThat(seen).containsExactly("first")
            assertThat(logs.events.map { it.formattedMessage }).containsExactly("first", "late")
        }
    }

    @Test
    fun `readers never fail under concurrent logging`() {
        val writers = Executors.newFixedThreadPool(WRITERS)
        val running = AtomicBoolean(true)
        val started = CountDownLatch(WRITERS)
        CapturedLogs.attach(log.name).use { logs ->
            try {
                repeat(WRITERS) { writer ->
                    writers.execute {
                        started.countDown()
                        var sequence = 0
                        while (running.get()) log.info("writer {} event {}", writer, sequence++)
                    }
                }
                assertThat(started.await(5, TimeUnit.SECONDS)).isTrue()
                repeat(READS) {
                    logs.events.forEach { event -> assertThat(event.formattedMessage).startsWith("writer") }
                }
            } finally {
                running.set(false)
                writers.shutdown()
                assertThat(writers.awaitTermination(5, TimeUnit.SECONDS)).isTrue()
            }
            assertThat(logs.events).isNotEmpty()
        }
    }

    @Test
    fun `closing stops the capture`() {
        val logs = CapturedLogs.attach(log.name)
        log.info("before")
        logs.close()
        log.info("after")
        logFromAnotherThread("after, elsewhere")

        assertThat(logs.events.map { it.formattedMessage }).containsExactly("before")
    }

    private fun logFromAnotherThread(message: String) {
        val thread = Thread { log.info(message) }
        thread.start()
        thread.join(TimeUnit.SECONDS.toMillis(5))
        check(!thread.isAlive) { "logging thread did not finish" }
    }

    private companion object {
        const val WRITERS = 4
        const val READS = 200
    }
}
