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
import java.util.concurrent.Future
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicReference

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
        val firstWritten = CountDownLatch(WRITERS)
        val reading = CountDownLatch(1)
        val logs = CapturedLogs.attach(log.name)
        try {
            val done = (0 until WRITERS).map { writer -> writers.submit { write(writer, firstWritten, reading) } }
            assertThat(firstWritten.await(5, TimeUnit.SECONDS)).isTrue()
            assertThat(logs.events).hasSizeGreaterThanOrEqualTo(WRITERS)
            reading.countDown()
            assertThat(readUntilDone(logs, done)).isPositive()
            done.forEach { it.get(5, TimeUnit.SECONDS) }
        } finally {
            logs.close()
            writers.shutdownNow()
            assertThat(writers.awaitTermination(5, TimeUnit.SECONDS)).isTrue()
        }
        val messages = logs.events.map { it.formattedMessage }
        assertThat(messages).hasSize(WRITERS * EVENTS_PER_WRITER)
        (0 until WRITERS).forEach { writer ->
            assertThat(messages.filter { it.startsWith("writer $writer ") })
                .containsExactlyElementsOf((0 until EVENTS_PER_WRITER).map { "writer $writer event $it" })
        }
    }

    /** Logs one event, then the rest only once the reader is iterating, so reads and writes overlap. */
    private fun write(
        writer: Int,
        firstWritten: CountDownLatch,
        reading: CountDownLatch,
    ) {
        log.info("writer {} event {}", writer, 0)
        firstWritten.countDown()
        check(reading.await(5, TimeUnit.SECONDS)) { "reader did not start" }
        (1 until EVENTS_PER_WRITER).forEach { sequence -> log.info("writer {} event {}", writer, sequence) }
    }

    /** Iterates snapshots until every writer finished (bounded by a deadline) and returns how many it read. */
    private fun readUntilDone(
        logs: CapturedLogs,
        writers: List<Future<*>>,
    ): Int {
        val deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(10)
        var reads = 0
        do {
            logs.events.forEach { event -> assertThat(event.formattedMessage).startsWith("writer") }
            reads++
        } while (writers.any { !it.isDone } && System.nanoTime() < deadline)
        return reads
    }

    @Test
    fun `close waits for an append already in progress`() {
        val logs = CapturedLogs.attach(log.name)
        val appending = CountDownLatch(1)
        val release = CountDownLatch(1)
        // Formatting happens inside CapturedLogs.append, under the appender lock, so this parks an append mid-way.
        val parked =
            object {
                private val first = AtomicBoolean(true)

                override fun toString(): String {
                    if (first.getAndSet(false)) {
                        appending.countDown()
                        release.await(5, TimeUnit.SECONDS)
                    }
                    return "in-flight"
                }
            }
        val writer = Thread { log.info("{}", parked) }.apply { start() }
        try {
            assertThat(appending.await(5, TimeUnit.SECONDS)).isTrue()
            val afterClose = AtomicReference<List<String>>()
            val closer =
                Thread {
                    logs.close()
                    afterClose.set(logs.events.map { it.formattedMessage })
                }.apply { start() }

            // close() must wait for the lock the parked append holds instead of returning around it.
            assertThat(settledState(closer)).isEqualTo(Thread.State.BLOCKED)
            release.countDown()
            closer.join(TimeUnit.SECONDS.toMillis(5))
            assertThat(closer.isAlive).isFalse()
            assertThat(afterClose.get()).containsExactly("in-flight")
        } finally {
            release.countDown()
            writer.join(TimeUnit.SECONDS.toMillis(5))
        }
        log.info("after")
        assertThat(logs.events.map { it.formattedMessage }).containsExactly("in-flight")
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

    /** Waits until [thread] either blocks on a monitor or finishes, and returns which. */
    private fun settledState(thread: Thread): Thread.State {
        val deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(5)
        while (System.nanoTime() < deadline) {
            val state = thread.state
            if (state == Thread.State.BLOCKED || state == Thread.State.TERMINATED) return state
            Thread.sleep(1)
        }
        return thread.state
    }

    private fun logFromAnotherThread(message: String) {
        val thread = Thread { log.info(message) }
        thread.start()
        thread.join(TimeUnit.SECONDS.toMillis(5))
        check(!thread.isAlive) { "logging thread did not finish" }
    }

    private companion object {
        const val WRITERS = 4
        const val EVENTS_PER_WRITER = 500
    }
}
