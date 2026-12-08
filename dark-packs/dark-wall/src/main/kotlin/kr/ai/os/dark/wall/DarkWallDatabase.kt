package kr.ai.os.dark.wall

import com.zaxxer.hikari.HikariConfig
import com.zaxxer.hikari.HikariDataSource
import java.sql.DriverManager
import java.time.LocalDate
import java.util.UUID

data class DarkPgConfig(
    val host: String = System.getenv("OS_PG_HOST") ?: "127.0.0.1",
    val port: Int = (System.getenv("OS_PG_PORT") ?: "55455").toInt(),
    val database: String = System.getenv("OS_DARK_PG_DB") ?: "os_dark_packs_test",
    val superUser: String = System.getenv("OS_PG_ADMIN_USER") ?: System.getenv("USER") ?: "postgres",
    val superPassword: String = System.getenv("OS_PG_ADMIN_PASSWORD") ?: "",
    val darkReadonlyRole: String = "l0_dark_readonly",
    val darkReadonlyPassword: String = System.getenv("OS_DARK_RO_PASSWORD") ?: "l0_dark_readonly_local_pw",
    val darkEphemeralWriterRole: String = "l0_dark_ephemeral_writer",
    val darkEphemeralWriterPassword: String = System.getenv("OS_DARK_WRITER_PASSWORD") ?: "l0_dark_ephemeral_local_pw",
) {
    fun jdbcUrl(dbName: String = database): String = "jdbc:postgresql://$host:$port/$dbName"
}

data class DarkReadOnlyContractViewRow(
    val entityId: String,
    val contractRecordId: UUID,
    val contractCode: String,
    val counterpartyPartyId: String,
    val signedOn: LocalDate,
    val effectiveFromOn: LocalDate?,
    val effectiveToOn: LocalDate?,
    val contractDurationDays: Int?,
    val supplyAmountMinor: Long?,
    val vatIncludedAmountMinor: Long?,
    val currencyCode: String,
    val unitScale: Short,
    val linkageClauseJson: String,
)

data class DarkReadOnlyCounterpartyViewRow(
    val entityId: String,
    val partyId: String,
    val canonicalName: String,
    val bizRegNo: String?,
    val corpRegNo: String?,
    val dartCorpCode: String?,
    val counterpartyTier: String?,
    val isSme: Boolean,
)

data class DarkReadOnlyDeliveryLineViewRow(
    val entityId: String,
    val legId: UUID,
    val eventId: UUID,
    val attributedPeriod: String,
    val occurredOn: LocalDate,
    val bookId: String,
    val recordType: String,
    val partyId: String?,
    val orderOrProjectId: String?,
    val itemId: String,
    val lotId: String,
    val unitCode: String,
    val unitScale: Short,
    val functionalCurrency: String,
    val txnAmount: Long,
    val functionalAmount: Long,
)

object DarkWallDatabase {
    fun createPool(
        cfg: DarkPgConfig,
        username: String,
        password: String?,
        poolName: String,
        maxPoolSize: Int = 8,
        autoCommit: Boolean = false,
    ): HikariDataSource {
        val hc = HikariConfig().apply {
            jdbcUrl = cfg.jdbcUrl()
            this.username = username
            if (!password.isNullOrEmpty()) this.password = password
            this.poolName = poolName
            maximumPoolSize = maxPoolSize
            minimumIdle = minOf(2, maxPoolSize)
            isAutoCommit = autoCommit
            connectionTimeout = 10_000
            addDataSourceProperty("ApplicationName", poolName)
        }
        return HikariDataSource(hc)
    }

    fun loadDarkWallDdl(): String =
        requireNotNull(DarkWallDatabase::class.java.getResourceAsStream("/dark_wall_v1.sql")) {
            "Missing /dark_wall_v1.sql resource on classpath"
        }.bufferedReader().readText()

    /**
     * Applies dark_wall_v1.sql idempotently under admin connection and sets local role passwords.
     */
    fun applyDarkWall(cfg: DarkPgConfig) {
        val ddl = loadDarkWallDdl()
        DriverManager.getConnection(cfg.jdbcUrl(), cfg.superUser, cfg.superPassword).use { adminConn ->
            adminConn.autoCommit = false
            try {
                adminConn.createStatement().use { st ->
                    st.execute(ddl)
                    val roPw = cfg.darkReadonlyPassword.replace("'", "''")
                    val wrPw = cfg.darkEphemeralWriterPassword.replace("'", "''")
                    st.execute("ALTER ROLE ${cfg.darkReadonlyRole} WITH LOGIN PASSWORD '$roPw'")
                    st.execute("ALTER ROLE ${cfg.darkEphemeralWriterRole} WITH LOGIN PASSWORD '$wrPw'")
                }
                adminConn.commit()
            } catch (e: Exception) {
                runCatching { adminConn.rollback() }.onFailure { rbErr -> e.addSuppressed(rbErr) }
                throw e
            }
        }
    }

    fun queryContractsReadOnly(
        readOnlyPool: HikariDataSource,
        entityId: DarkEntityId,
    ): List<DarkReadOnlyContractViewRow> {
        val sql = """
            SELECT
                entity_id, contract_record_id, contract_code, counterparty_party_id,
                signed_on, effective_from_on, effective_to_on, contract_duration_days,
                supply_amount_minor, vat_included_amount_minor, currency_code, unit_scale,
                linkage_clause_json::text
            FROM dark_ro.v1_entity_contracts
            WHERE entity_id = ?
            ORDER BY signed_on ASC, contract_code ASC
        """.trimIndent()
        val rows = mutableListOf<DarkReadOnlyContractViewRow>()
        readOnlyPool.connection.use { conn ->
            conn.prepareStatement(sql).use { ps ->
                ps.setString(1, entityId.value)
                ps.executeQuery().use { rs ->
                    while (rs.next()) {
                        rows.add(
                            DarkReadOnlyContractViewRow(
                                entityId = rs.getString("entity_id"),
                                contractRecordId = rs.getObject("contract_record_id", UUID::class.java),
                                contractCode = rs.getString("contract_code") ?: "",
                                counterpartyPartyId = rs.getString("counterparty_party_id") ?: "",
                                signedOn = rs.getDate("signed_on").toLocalDate(),
                                effectiveFromOn = rs.getDate("effective_from_on")?.toLocalDate(),
                                effectiveToOn = rs.getDate("effective_to_on")?.toLocalDate(),
                                contractDurationDays = rs.getObject("contract_duration_days")?.let { (it as Number).toInt() },
                                supplyAmountMinor = rs.getObject("supply_amount_minor")?.let { (it as Number).toLong() },
                                vatIncludedAmountMinor = rs.getObject("vat_included_amount_minor")?.let { (it as Number).toLong() },
                                currencyCode = rs.getString("currency_code"),
                                unitScale = rs.getShort("unit_scale"),
                                linkageClauseJson = rs.getString("linkage_clause_json") ?: "{}",
                            ),
                        )
                    }
                }
            }
        }
        return rows
    }

    fun queryCounterpartiesReadOnly(
        readOnlyPool: HikariDataSource,
        entityId: DarkEntityId,
    ): List<DarkReadOnlyCounterpartyViewRow> {
        val sql = """
            SELECT
                entity_id, party_id, canonical_name, biz_reg_no, corp_reg_no,
                dart_corp_code, counterparty_tier, is_sme
            FROM dark_ro.v1_counterparties
            WHERE entity_id = ?
            ORDER BY party_id ASC
        """.trimIndent()
        val rows = mutableListOf<DarkReadOnlyCounterpartyViewRow>()
        readOnlyPool.connection.use { conn ->
            conn.prepareStatement(sql).use { ps ->
                ps.setString(1, entityId.value)
                ps.executeQuery().use { rs ->
                    while (rs.next()) {
                        rows.add(
                            DarkReadOnlyCounterpartyViewRow(
                                entityId = rs.getString("entity_id"),
                                partyId = rs.getString("party_id"),
                                canonicalName = rs.getString("canonical_name"),
                                bizRegNo = rs.getString("biz_reg_no"),
                                corpRegNo = rs.getString("corp_reg_no"),
                                dartCorpCode = rs.getString("dart_corp_code"),
                                counterpartyTier = rs.getString("counterparty_tier"),
                                isSme = rs.getBoolean("is_sme"),
                            ),
                        )
                    }
                }
            }
        }
        return rows
    }

    fun queryDeliveryLinesReadOnly(
        readOnlyPool: HikariDataSource,
        entityId: DarkEntityId,
    ): List<DarkReadOnlyDeliveryLineViewRow> {
        val sql = """
            SELECT
                entity_id, leg_id, event_id, attributed_period, occurred_on, book_id,
                record_type, party_id, order_or_project_id, item_id, lot_id,
                unit_code, unit_scale, functional_currency, txn_amount, functional_amount
            FROM dark_ro.v1_delivery_lines
            WHERE entity_id = ?
            ORDER BY occurred_on ASC, recorded_seq ASC
        """.trimIndent()
        val rows = mutableListOf<DarkReadOnlyDeliveryLineViewRow>()
        readOnlyPool.connection.use { conn ->
            conn.prepareStatement(sql).use { ps ->
                ps.setString(1, entityId.value)
                ps.executeQuery().use { rs ->
                    while (rs.next()) {
                        rows.add(
                            DarkReadOnlyDeliveryLineViewRow(
                                entityId = rs.getString("entity_id"),
                                legId = rs.getObject("leg_id", UUID::class.java),
                                eventId = rs.getObject("event_id", UUID::class.java),
                                attributedPeriod = rs.getString("attributed_period"),
                                occurredOn = rs.getDate("occurred_on").toLocalDate(),
                                bookId = rs.getString("book_id"),
                                recordType = rs.getString("record_type"),
                                partyId = rs.getString("party_id"),
                                orderOrProjectId = rs.getString("order_or_project_id"),
                                itemId = rs.getString("item_id"),
                                lotId = rs.getString("lot_id"),
                                unitCode = rs.getString("unit_code"),
                                unitScale = rs.getShort("unit_scale"),
                                functionalCurrency = rs.getString("functional_currency"),
                                txnAmount = rs.getLong("txn_amount"),
                                functionalAmount = rs.getLong("functional_amount"),
                            ),
                        )
                    }
                }
            }
        }
        return rows
    }

    fun countEphemeralRows(ephemeralWriterPool: HikariDataSource): Pair<Long, Long> {
        ephemeralWriterPool.connection.use { conn ->
            val plCount = conn.createStatement().use { st ->
                st.executeQuery("SELECT COUNT(*) FROM dark_packs.price_linkage_draft_packet").use { rs ->
                    rs.next()
                    rs.getLong(1)
                }
            }
            val drCount = conn.createStatement().use { st ->
                st.executeQuery("SELECT COUNT(*) FROM dark_packs.distress_radar_factual_alert").use { rs ->
                    rs.next()
                    rs.getLong(1)
                }
            }
            return plCount to drCount
        }
    }
}
