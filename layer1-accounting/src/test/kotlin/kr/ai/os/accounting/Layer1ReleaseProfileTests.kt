package kr.ai.os.accounting

import com.zaxxer.hikari.HikariDataSource
import kr.ai.os.core.ActorKind
import kr.ai.os.core.ActorRef
import kr.ai.os.core.CanonicalJson
import kr.ai.os.core.DatabasePool
import kr.ai.os.core.EntityId
import kr.ai.os.core.Layer0Error
import kr.ai.os.core.PeriodId
import kr.ai.os.core.PgConfig
import kr.ai.os.core.SourceChannel
import kr.ai.os.core.SubmitBundle
import kr.ai.os.core.WriteGate
import org.testng.annotations.AfterClass
import org.testng.annotations.BeforeClass
import org.testng.annotations.Test
import java.sql.DriverManager
import java.time.Instant
import java.time.LocalDate
import java.util.Base64
import java.util.UUID
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue

/**
 * Live PostgreSQL 18.7 release-profile verification test for `:layer1-accounting` (`T33`).
 */
class Layer1ReleaseProfileTests {
    private lateinit var baseCfg: PgConfig
    private lateinit var testCfg: PgConfig
    private lateinit var dbName: String
    private lateinit var writerPool: HikariDataSource
    private lateinit var writeGate: WriteGate

    private val entityId = EntityId("ENT_L1_RP_T33")
    private val periodNov = PeriodId("2026-11")
    private val cfo = ActorRef(
        actorKind = ActorKind.HUMAN,
        actorId = "human:cfo_t33",
        seatId = "SEAT_CFO",
        personTokenId = "pers_cfo_t33",
        principalKeyId = "pkey_cfo_t33",
        hw2faVerified = true,
    )
    private val treasury = ActorRef(
        actorKind = ActorKind.HUMAN,
        actorId = "human:treasury_t33",
        seatId = "SEAT_TREASURY",
        personTokenId = "pers_treasury_t33",
        principalKeyId = "pkey_treasury_t33",
        hw2faVerified = true,
    )
    private lateinit var authorityActId: UUID

    @BeforeClass
    fun setUp() {
        baseCfg = PgConfig()
        dbName = "os_g4_l1_rp_${UUID.randomUUID().toString().replace("-", "").take(10)}"
        DriverManager.getConnection(baseCfg.jdbcUrl(), baseCfg.superUser, baseCfg.superPassword).use { conn ->
            conn.autoCommit = true
            conn.createStatement().use { st ->
                st.execute("CREATE DATABASE $dbName")
            }
        }
        testCfg = baseCfg.copy(database = dbName)
        DatabasePool.bootstrapSchemaAndRoles(testCfg, resetSchemas = false)
        DatabasePool.preProvisionPeriods(testCfg, listOf(periodNov, PeriodId("2026-12")))
        Layer1AccountingSchema.bootstrap(testCfg, resetLayer1 = false)
        writerPool = DatabasePool.createPool(testCfg, testCfg.writerRole, testCfg.writerPassword, "g4-l1-rp-writer", maxPoolSize = 4)
        writeGate = WriteGate(writerPool)

        writerPool.connection.use { conn ->
            conn.autoCommit = false
            conn.prepareStatement(
                "INSERT INTO t3.entity_chain_head (entity_id, chain_id) VALUES (?,'default') ON CONFLICT DO NOTHING",
            ).use { ps -> ps.setString(1, entityId.value); ps.executeUpdate() }
            conn.prepareStatement(
                "INSERT INTO t1_legal_entity (row_id, entity_id, jurisdiction_code, functional_currency, required_packs, valid_from_seq) VALUES (?,?,'KR','KRW',ARRAY['vendor.finance.v1'],0)",
            ).use { ps -> ps.setObject(1, UUID.randomUUID()); ps.setString(2, entityId.value); ps.executeUpdate() }
            for ((sid, code, ptok, pkey) in listOf(
                listOf("SEAT_CFO", "CFO", "pers_cfo_t33", "pkey_cfo_t33"),
                listOf("SEAT_TREASURY", "TREASURY", "pers_treasury_t33", "pkey_treasury_t33"),
            )) {
                conn.prepareStatement(
                    "INSERT INTO t1_org_seat (row_id, seat_id, entity_id, seat_code, seat_kind, compartment_ids, status, valid_from_seq) VALUES (?,?,?,?,'INDIVIDUAL_SEAT',ARRAY['FINANCE'],'ACTIVE',0)",
                ).use { ps -> ps.setObject(1, UUID.randomUUID()); ps.setString(2, sid); ps.setString(3, entityId.value); ps.setString(4, code); ps.executeUpdate() }
                conn.prepareStatement(
                    "INSERT INTO t1_seat_holding (row_id, holding_id, entity_id, seat_id, person_token_id, principal_key_id, valid_from_seq) VALUES (?,?,?,?,?,?,0)",
                ).use { ps -> ps.setObject(1, UUID.randomUUID()); ps.setString(2, "hold_$sid"); ps.setString(3, entityId.value); ps.setString(4, sid); ps.setString(5, ptok); ps.setString(6, pkey); ps.executeUpdate() }
                conn.prepareStatement(
                    "INSERT INTO t1_person_credential (row_id, entity_id, person_token_id, principal_key_id, hw_key_id, status, valid_from_seq) VALUES (?,?,?,?,?,'ACTIVE',0)",
                ).use { ps -> ps.setObject(1, UUID.randomUUID()); ps.setString(2, entityId.value); ps.setString(3, ptok); ps.setString(4, pkey); ps.setString(5, "hw_$ptok"); ps.executeUpdate() }
            }
            for (mod in listOf(Layer1AccountingModule.MOD_FN01_AP, Layer1AccountingModule.MOD_FN04_PAYOUT)) {
                conn.prepareStatement(
                    """
                    INSERT INTO entitlement_module
                        (row_id, entity_id, module_id, pack_id, subledger_domain, owner_seat_id,
                         activation_state, oracle_class, eval_rung, autonomy_policy_class, eval_passed, valid_from_seq)
                    VALUES (?,?,?,'vendor.finance.v1','gl','SEAT_CFO','LIVE','EXTERNAL_ORACLE','RUNG_3_AUTO_STATUTORY','ORACLE_ELIGIBLE',TRUE,0)
                    """.trimIndent(),
                ).use { ps ->
                    ps.setObject(1, UUID.randomUUID())
                    ps.setString(2, entityId.value)
                    ps.setString(3, mod)
                    ps.executeUpdate()
                }
            }
            conn.commit()
        }

        authorityActId = writeGate.submit(
            SubmitBundle(
                entityId = entityId,
                actor = cfo,
                packId = Layer1AccountingModule.PACK_ID_FINANCE,
                moduleId = Layer1AccountingModule.MOD_FN01_AP,
                recordType = "fin.bank_master_policy_anchor",
                occurredOn = LocalDate.of(2026, 11, 15),
                attributedPeriod = periodNov,
                compartmentId = "FINANCE",
                payload = mapOf("anchor" to "T33_6BANK_MASTER"),
                nowUtc = Instant.parse("2026-11-15T01:00:00Z"),
            ),
        ).t3ActId
    }

    @AfterClass(alwaysRun = true)
    fun tearDown() {
        if (::writerPool.isInitialized) writerPool.close()
        if (::baseCfg.isInitialized && ::dbName.isInitialized) {
            runCatching {
                DriverManager.getConnection(baseCfg.jdbcUrl(), baseCfg.superUser, baseCfg.superPassword).use { conn ->
                    conn.autoCommit = true
                    conn.createStatement().use { st ->
                        st.execute("DROP DATABASE IF EXISTS $dbName WITH (FORCE)")
                    }
                }
            }
        }
    }

    @Test
    fun test01T33Unsigned6BankBulkCsvAndZeroCertOtpCustodyFirewallLivePg18() {
        // 1. Verify exact 6 Korean corporate bank templates (KB/004, SHINHAN/088, WOORI/020, HANA/081, IBK/003, NH/011).
        val all6Banks = KoreanBankTemplate.entries
        assertEquals(
            setOf("004", "088", "020", "081", "003", "011"),
            all6Banks.map { it.bankCode }.toSet(),
            "Expected all 6 Korean corporate banks for unsigned bulk CSV export",
        )

        writerPool.connection.use { conn ->
            conn.autoCommit = false
            // Register dual-human bank master rows for all 6 banks in live PG 18.7 (and prove single-human registration fails).
            assertEquals(
                "ERR_BANK_MASTER_REQUIRES_DUAL_HUMAN_OP",
                assertFailsWith<Layer0Error> {
                    UnsignedBankTransferExporter.registerDualHumanBankMaster(
                        conn = conn,
                        entityId = entityId,
                        partyId = "V_SINGLE_FAIL",
                        bankCode = "004",
                        bankMasterHash = CanonicalJson.sha256Tagged("single"),
                        approver1 = cfo,
                        approver2 = cfo,
                        accountCheckVerified = true,
                        ntsStatus = "ACTIVE_CONTINUING",
                        authorityActId = authorityActId,
                    )
                }.code,
            )

            val linesByBank = linkedMapOf<KoreanBankTemplate, BankPayoutLine>()
            all6Banks.forEachIndexed { idx, bank ->
                val partyId = "VENDOR_BANK_${bank.name}"
                val bankHash = CanonicalJson.sha256Tagged("master:${bank.bankCode}:$partyId")
                UnsignedBankTransferExporter.registerDualHumanBankMaster(
                    conn = conn,
                    entityId = entityId,
                    partyId = partyId,
                    bankCode = bank.bankCode,
                    bankMasterHash = bankHash,
                    approver1 = cfo,
                    approver2 = treasury,
                    accountCheckVerified = true,
                    ntsStatus = "ACTIVE_CONTINUING",
                    authorityActId = authorityActId,
                    nowUtc = Instant.parse("2026-11-15T02:00:00Z"),
                )
                linesByBank[bank] = BankPayoutLine(
                    partyId = partyId,
                    recipientBankCode = bank.bankCode,
                    maskedAccountDisplay = "${bank.bankCode}-***-00${idx + 1}",
                    bankMasterHash = bankHash,
                    amountKrw = (idx + 1).toLong() * 500_000L,
                    beneficiaryLabel = "공급사_${bank.name}",
                    senderLabel = "한빛정밀",
                    referenceCode = "T33-${bank.name}-${idx + 1}",
                )
            }
            conn.commit()

            // Export unsigned bulk transfer CSV for EVERY ONE of the 6 Korean banks and verify payment initiation is hard-blocked!
            for ((bank, line) in linesByBank) {
                assertEquals(
                    "ERR_PAYMENT_INITIATION_FORBIDDEN",
                    assertFailsWith<Layer0Error> {
                        UnsignedBankTransferExporter.generateUnsignedBulkTransferFile(
                            conn = conn,
                            entityId = entityId,
                            bankTemplate = bank,
                            exportBatchKey = "T33-DIRECT-BLOCK-${bank.name}",
                            outboxId = null,
                            lines = listOf(line),
                            initiateDirectPayment = true,
                        )
                    }.code,
                )

                val export = UnsignedBankTransferExporter.generateUnsignedBulkTransferFile(
                    conn = conn,
                    entityId = entityId,
                    bankTemplate = bank,
                    exportBatchKey = "T33-UNSIGNED-${bank.name}",
                    outboxId = null,
                    lines = listOf(line),
                    initiateDirectPayment = false,
                )
                assertEquals(bank, export.bankTemplate)
                assertEquals(1, export.lineCount)
                assertEquals(line.amountKrw, export.totalKrw)
                assertTrue(export.fileSha256.startsWith("sha256:"))
                assertTrue(export.unsignedCsvContent.startsWith("은행코드,입금계좌번호,이체금액,예금주표시,받는분통장표시,내통장표시,참조코드\n"))
                assertTrue(export.unsignedCsvContent.contains("${bank.bankCode},${line.maskedAccountDisplay},${line.amountKrw}"))
                assertEquals(listOf(line.bankMasterHash), export.payeeBankHashes)
            }

            // Formula injection inside bank export label must be hard-blocked!
            val kbLine = linesByBank.getValue(KoreanBankTemplate.KB)
            assertEquals(
                "ERR_CSV_INJECTION_FORBIDDEN",
                assertFailsWith<Layer0Error> {
                    UnsignedBankTransferExporter.generateUnsignedBulkTransferFile(
                        conn = conn,
                        entityId = entityId,
                        bankTemplate = KoreanBankTemplate.KB,
                        exportBatchKey = "T33-CSV-INJ",
                        outboxId = null,
                        lines = listOf(kbLine.copy(beneficiaryLabel = "=CMD|'/C calc'!A0")),
                    )
                }.code,
            )
        }

        // 2. Zero cert / OTP / 공동인증서 / 인감 custody firewall (Spec 11 v1.1 §1.2).
        val pemPrivateHdr = "-----BEGIN PRIVATE " + "KEY-----"
        val hostileCustodyVectors = listOf<Any>(
            mapOf("certFile" to "signCert.der"),
            mapOf("keyFile" to "signPri.key"),
            mapOf("certPassword" to "secret-pw"),
            mapOf("otpCode" to "123456"),
            mapOf("pfx_base64" to "MII..."),
            mapOf("공동인증서" to "corp-joint-cert"),
            mapOf("법인인감" to "seal-material"),
            mapOf("rawDer" to byteArrayOf(0x30.toByte(), 0x82.toByte(), 0x01, 0x00)),
            mapOf("pem" to "$pemPrivateHdr\nMIIE..."),
        )
        for (vec in hostileCustodyVectors) {
            assertEquals(
                "ERR_CERT_CUSTODY_FORBIDDEN",
                assertFailsWith<Layer0Error>("CertCustodyFirewall must block $vec") {
                    CertCustodyFirewall.assertNoCertOrOtpCustody(vec)
                }.code,
            )
        }

        // Valid public XMLDSig certificate on TAX_FEED passes, while base64-smuggled private key inside X509Certificate fails closed.
        val validPublicB64 = Base64.getEncoder().encodeToString("SYNTHETIC_PUBLIC_CERT_T33".toByteArray())
        CertCustodyFirewall.assertNoCertOrOtpCustody(
            mapOf("xml" to "<TaxInvoice><ds:X509Certificate>$validPublicB64</ds:X509Certificate></TaxInvoice>"),
            inboundChannel = SourceChannel.TAX_FEED,
        )
        val smuggledPrivateB64 = Base64.getEncoder().encodeToString("$pemPrivateHdr\nMIIE".toByteArray())
        assertEquals(
            "ERR_CERT_CUSTODY_FORBIDDEN",
            assertFailsWith<Layer0Error> {
                CertCustodyFirewall.assertNoCertOrOtpCustody(
                    mapOf("xml" to "<ds:X509Certificate>$smuggledPrivateB64</ds:X509Certificate>"),
                    inboundChannel = SourceChannel.TAX_FEED,
                )
            }.code,
        )
    }
}
