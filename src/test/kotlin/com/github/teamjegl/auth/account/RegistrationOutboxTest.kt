package com.github.teamjegl.auth.account

import org.apache.kafka.clients.producer.ProducerRecord
import org.assertj.core.api.Assertions.assertThat
import org.assertj.core.api.Assertions.assertThatThrownBy
import org.flywaydb.core.Flyway
import org.junit.jupiter.api.BeforeEach
import org.junit.jupiter.api.Test
import org.mockito.ArgumentCaptor
import org.mockito.ArgumentMatchers.any
import org.mockito.Mockito.clearInvocations
import org.mockito.Mockito.doReturn
import org.mockito.Mockito.mock
import org.mockito.Mockito.times
import org.mockito.Mockito.verify
import org.springframework.beans.factory.annotation.Autowired
import org.springframework.context.annotation.Bean
import org.springframework.context.annotation.Configuration
import org.springframework.context.annotation.Import
import org.springframework.dao.DataIntegrityViolationException
import org.springframework.jdbc.core.simple.JdbcClient
import org.springframework.jdbc.datasource.DriverManagerDataSource
import org.springframework.jdbc.support.JdbcTransactionManager
import org.springframework.kafka.core.KafkaTemplate
import org.springframework.test.context.junit.jupiter.SpringJUnitConfig
import org.springframework.transaction.annotation.EnableTransactionManagement
import org.testcontainers.junit.jupiter.Container
import org.testcontainers.junit.jupiter.Testcontainers
import org.testcontainers.postgresql.PostgreSQLContainer
import tools.jackson.databind.JsonNode
import tools.jackson.databind.json.JsonMapper
import java.nio.charset.StandardCharsets.UTF_8
import java.time.Instant
import java.time.OffsetDateTime
import java.util.Base64
import java.util.UUID
import java.util.concurrent.CompletableFuture
import javax.sql.DataSource

@Testcontainers
@SpringJUnitConfig(RegistrationOutboxTest.Config::class)
class RegistrationOutboxTest {
    @Autowired
    private lateinit var store: AccountStore

    @Autowired
    private lateinit var outbox: ActivationOutbox

    @Autowired
    private lateinit var jdbc: JdbcClient

    @Autowired
    private lateinit var kafka: KafkaTemplate<String, String>

    @BeforeEach
    fun reset() {
        jdbc.sql("truncate verification_email_outbox, activation_outbox, account cascade").update()
        clearInvocations(kafka)
    }

    @Test
    fun `registration and activation reach the same topic with their respective contracts`() {
        val id = Accounts.uuidV7(Instant.now())
        store.register(id, EMAIL, "test hash", "token", FUTURE)
        val registeredAt =
            jdbc
                .sql("select created_at from account where id = :id")
                .param("id", id)
                .query(OffsetDateTime::class.java)
                .single()
                .toInstant()
        assertThat(store.activate(Accounts.digest("token"), ACTIVATED_AT)).isTrue()

        @Suppress("UNCHECKED_CAST")
        val sent = ArgumentCaptor.forClass(ProducerRecord::class.java) as ArgumentCaptor<ProducerRecord<String, String>>
        doReturn(CompletableFuture.completedFuture<Any>(null)).`when`(kafka).send(any<ProducerRecord<String, String>>())
        repeat(2) { outbox.publish() }
        verify(kafka, times(2)).send(sent.capture())
        val records = sent.allValues
        assertEvent(
            records[0],
            id,
            "auth.account.registered.v1",
            registeredAt,
            mapOf("registrationMethod" to "EMAIL", "status" to "PENDING_VERIFICATION", "registeredAt" to registeredAt.toString()),
        )
        assertEvent(
            records[1],
            id,
            "auth.account.activated.v1",
            ACTIVATED_AT,
            mapOf("activationReason" to "EMAIL_VERIFIED", "activatedAt" to ACTIVATED_AT.toString()),
        )
        assertThat(count("select count(*) from activation_outbox where published_at is not null")).isEqualTo(2)
    }

    @Test
    fun `retrying an existing registration never enqueues a second registered event`() {
        val id = Accounts.uuidV7(Instant.now())
        store.register(id, EMAIL, "test hash", "expired token", Instant.EPOCH)
        store.register(Accounts.uuidV7(Instant.now()), EMAIL, "test hash", "replacement token", FUTURE)
        store.register(Accounts.uuidV7(Instant.now()), EMAIL, "test hash", "ignored token", FUTURE)

        assertThat(count("select count(*) from account")).isEqualTo(1)
        assertThat(count("select count(*) from activation_outbox where event_type = 'REGISTERED'")).isEqualTo(1)
        assertThat(count("select count(*) from verification_email_outbox")).isEqualTo(2)
        assertThat(store.activate(Accounts.digest("replacement token"), ACTIVATED_AT)).isTrue()
    }

    @Test
    fun `verification outbox failure rolls back account and registered event together`() {
        val id = Accounts.uuidV7(Instant.now())
        val other = Accounts.uuidV7(Instant.now())
        store.register(other, "other@example.test", "test hash", "other token", FUTURE)
        jdbc
            .sql("update verification_email_outbox set id = :id")
            .param("id", id)
            .update()

        assertThatThrownBy { store.register(id, EMAIL, "test hash", "token", FUTURE) }
            .isInstanceOf(DataIntegrityViolationException::class.java)
        assertThat(count("select count(*) from account")).isEqualTo(1)
        assertThat(count("select count(*) from activation_outbox")).isEqualTo(1)
        assertThat(count("select count(*) from verification_email_outbox")).isEqualTo(1)
    }

    private fun count(sql: String): Int = jdbc.sql(sql).query(Int::class.java).single()

    private fun assertEvent(
        record: ProducerRecord<String, String>,
        account: UUID,
        type: String,
        at: Instant,
        data: Map<String, String>,
    ) {
        val accountId = account.toString()
        val envelope = JsonMapper.builder().build().readTree(record.value())
        val eventId = envelope.get("id").asText()
        val uuid = UUID.fromString(eventId)
        assertThat(uuid.version()).isEqualTo(7)
        assertThat(uuid.variant()).isEqualTo(2)
        assertThat(eventId).isEqualTo(uuid.toString())
        assertThat(record.topic()).isEqualTo("auth.account.events")
        assertThat(record.key()).isEqualTo(accountId)
        assertThat(
            record
                .headers()
                .lastHeader("content-type")
                .value()
                .toString(UTF_8),
        ).isEqualTo("application/cloudevents+json; charset=UTF-8")
        val expected =
            JsonMapper
                .builder()
                .build()
                .valueToTree<JsonNode>(
                    mapOf(
                        "specversion" to "1.0",
                        "id" to eventId,
                        "source" to "/auth-service",
                        "type" to type,
                        "subject" to "account/$accountId",
                        "time" to at.toString(),
                        "datacontenttype" to "application/json",
                        "dataschema" to "urn:team-jegl:contracts:auth-service:event:$type",
                        "partitionkey" to accountId,
                        "data" to (data + ("accountId" to accountId)),
                    ),
                )
        assertThat(envelope == expected).isTrue()
    }

    @Configuration(proxyBeanMethods = false)
    @EnableTransactionManagement
    @Import(JdbcAccounts::class, ActivationOutbox::class)
    class Config {
        @Bean
        fun dataSource(): DataSource =
            DriverManagerDataSource(postgres.jdbcUrl, postgres.username, postgres.password).also {
                Flyway
                    .configure()
                    .dataSource(it)
                    .load()
                    .migrate()
            }

        @Bean
        fun jdbc(dataSource: DataSource): JdbcClient = JdbcClient.create(dataSource)

        @Bean
        fun transactionManager(dataSource: DataSource) = JdbcTransactionManager(dataSource)

        @Bean
        fun cipher() = SecretCipher(Base64.getEncoder().encodeToString(ByteArray(32)))

        @Bean
        fun json(): JsonMapper = JsonMapper.builder().build()

        @Bean
        @Suppress("UNCHECKED_CAST")
        fun kafka(): KafkaTemplate<String, String> = mock(KafkaTemplate::class.java) as KafkaTemplate<String, String>
    }

    companion object {
        @Container
        @JvmField
        val postgres = PostgreSQLContainer("postgres:17-alpine")

        private const val EMAIL = "account@example.test"
        private val FUTURE = Instant.parse("2099-01-01T00:00:00Z")
        private val ACTIVATED_AT = Instant.parse("2098-01-01T00:00:00Z")
    }
}
