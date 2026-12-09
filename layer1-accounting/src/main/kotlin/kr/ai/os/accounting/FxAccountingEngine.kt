package kr.ai.os.accounting

import com.zaxxer.hikari.HikariDataSource
import kr.ai.os.core.ActorRef
import kr.ai.os.core.CanonicalJson
import kr.ai.os.core.EntityId
import kr.ai.os.core.Layer0Error
import kr.ai.os.core.LedgerLegInput
import kr.ai.os.core.MinorAmount
import kr.ai.os.core.PeriodId
import kr.ai.os.core.ScaledDecimal
import kr.ai.os.core.SubmitBundle
import kr.ai.os.core.WriteGate
import java.math.BigInteger
import java.sql.Connection
import java.time.Instant
import java.time.LocalDate
import java.time.YearMonth
import java.util.UUID

/**
 * Commercial-safe official Korean FX rate sources (`B4-Expanded` Sweep 3):
 * - `ECOS_731Y001`: Bank of Korea ECOS 731Y001 daily spot `매매기준율`
 * - `KOREAEXIM_3068846_AP01`: Korea Eximbank 3068846 (`oapi.koreaexim.go.kr` `AP01`)
 * - `UNIPASS_15101230_TRIF`: Korea Customs Service UNI-PASS 15101230
 *   (`/1220000/retrieveTrifFxrtInfo/getRetrieveTrifFxrtInfo`) — strictly weekly customs/import-VAT valuation ONLY
 * - `IBK_15047817`: IBK 15047817 closing / monthly-average official feed
 */
enum class OfficialFxRateSource(val code: String) {
    ECOS_731Y001(KoreanStatutoryConstants.FX_RATE_SOURCE_ECOS_731Y001),
    KOREAEXIM_3068846_AP01(KoreanStatutoryConstants.FX_RATE_SOURCE_KOREAEXIM_AP01),
    UNIPASS_15101230_TRIF(KoreanStatutoryConstants.FX_RATE_SOURCE_UNIPASS_TRIF),
    IBK_15047817(KoreanStatutoryConstants.FX_RATE_SOURCE_IBK_15047817),
    ;

    companion object {
        fun requireAllowed(rawCode: String): OfficialFxRateSource {
            val clean = CanonicalJson.normalizeNfc(rawCode).trim().uppercase()
            return entries.firstOrNull { it.code == clean }
                ?: throw Layer0Error(
                    "ERR_FX_RATE_SOURCE_FORBIDDEN",
                    "FX rate source '$rawCode' is forbidden; allowed commercial-safe sources: ${entries.joinToString { it.code }}",
                )
        }
    }
}

enum class FxRatePurpose {
    SPOT_ACCOUNTING,
    MONTH_END_CLOSING,
    CUSTOMS_IMPORT_VAT_WEEKLY,
}

data class OfficialFxRate(
    val rateDate: LocalDate,
    val currencyCode: String,
    val rate: ScaledDecimal,
    val basisUnit: Int = 1,
    val isMonthEndClosing: Boolean = false,
    val rateSource: OfficialFxRateSource = OfficialFxRateSource.ECOS_731Y001,
    val ratePurpose: FxRatePurpose = when {
        rateSource == OfficialFxRateSource.UNIPASS_15101230_TRIF -> FxRatePurpose.CUSTOMS_IMPORT_VAT_WEEKLY
        isMonthEndClosing -> FxRatePurpose.MONTH_END_CLOSING
        else -> FxRatePurpose.SPOT_ACCOUNTING
    },
) {
    init {
        if (currencyCode == "KRW" || !Regex("^[A-Z]{3}$").matches(currencyCode)) {
            throw Layer0Error("ERR_INVALID_FX_CURRENCY", "Official FX currency must be non-KRW ISO-4217, got '$currencyCode'")
        }
        if (rate.v <= 0L) {
            throw Layer0Error("ERR_INVALID_FX_RATE", "Official FX rate must be > 0, got ${rate.v}")
        }
        if (basisUnit != 1 && basisUnit != 100) {
            throw Layer0Error("ERR_INVALID_FX_BASIS_UNIT", "Official FX basisUnit must be 1 or 100, got $basisUnit")
        }
        if (rateSource == OfficialFxRateSource.UNIPASS_15101230_TRIF &&
            (ratePurpose != FxRatePurpose.CUSTOMS_IMPORT_VAT_WEEKLY || isMonthEndClosing)
        ) {
            throw Layer0Error(
                "ERR_FX_RATE_PURPOSE_FORBIDDEN",
                "UNIPASS_15101230_TRIF (${KoreanStatutoryConstants.UNIPASS_TRIF_API_PATH}) is strictly for weekly customs/import-VAT valuation and forbidden for spot/month-end accounting",
            )
        }
        if (rateSource != OfficialFxRateSource.UNIPASS_15101230_TRIF &&
            ratePurpose == FxRatePurpose.CUSTOMS_IMPORT_VAT_WEEKLY
        ) {
            throw Layer0Error(
                "ERR_FX_RATE_PURPOSE_FORBIDDEN",
                "CUSTOMS_IMPORT_VAT_WEEKLY purpose requires UNIPASS_15101230_TRIF (got ${rateSource.code})",
            )
        }
    }
}

data class ExportZeroRatedSaleRequest(
    val bundleId: UUID = UUID.randomUUID(),
    val entityId: EntityId,
    val actor: ActorRef,
    val occurredOn: LocalDate,
    val attributedPeriod: PeriodId,
    val counterpartyId: String,
    val foreignAmount: MinorAmount,
    val zeroRateDocRef: String?,
    val compartmentId: String = "FINANCE",
    val nowUtc: Instant = Instant.now(),
)

data class ExportZeroRatedSaleResult(
    val eventId: UUID,
    val t3ActId: UUID,
    val invoiceId: UUID,
    val krwFunctionalAmount: Long,
    val vatAmountKrw: Long,
    val officialRateUsed: OfficialFxRate,
)

data class ForeignApInvoiceRequest(
    val bundleId: UUID = UUID.randomUUID(),
    val entityId: EntityId,
    val actor: ActorRef,
    val occurredOn: LocalDate,
    val attributedPeriod: PeriodId,
    val counterpartyId: String,
    val foreignAmount: MinorAmount,
    val contractId: String? = null,
    val makerPersonTokenId: String? = null,
    val makerPrincipalKeyId: String? = null,
    val expenseAccountId: String = KoreanAccounts.INVENTORY,
    val executeBankTransfer: Boolean = false,
    val compartmentId: String = "FINANCE",
    val nowUtc: Instant = Instant.now(),
)

data class FxRegulatoryExportPack(
    val packId: UUID,
    val usdEquivCents: Long,
    val krwEquivMinor: Long,
    val exportFormat: String,
    val unsignedPayloadJson: String,
    val unsignedPayloadSha256: String,
    val outboxId: UUID,
)

data class ForeignApInvoiceResult(
    val eventId: UUID,
    val t3ActId: UUID,
    val krwFunctionalAmount: Long,
    val usdEquivCents: Long,
    val triggeredForeignExchangeActAlert: Boolean,
    val unsignedExportPack: FxRegulatoryExportPack?,
)

data class FxRevaluationItemResult(
    val accountId: String,
    val counterpartyId: String,
    val currencyCode: String,
    val unitScale: Short,
    val openForeignTxnBalance: Long,
    val priorCarryingKrw: Long,
    val revaluedClosingKrw: Long,
    val unrealizedGainOrLossKrw: Long,
)

data class MonthEndFxRevaluationResult(
    val eventId: UUID?,
    val t3ActId: UUID?,
    val items: List<FxRevaluationItemResult>,
    val totalUnrealizedGainKrw: Long,
    val totalUnrealizedLossKrw: Long,
)

data class ForeignSettlementRequest(
    val bundleId: UUID = UUID.randomUUID(),
    val entityId: EntityId,
    val actor: ActorRef,
    val settlementDate: LocalDate,
    val attributedPeriod: PeriodId,
    val counterpartyId: String,
    val settledForeignAmount: MinorAmount,
    val originalBookKrw: Long,
    val isAssetReceivable: Boolean,
    val preferredRateSource: OfficialFxRateSource? = null,
    val compartmentId: String = "FINANCE",
    val nowUtc: Instant = Instant.now(),
)

data class ForeignSettlementResult(
    val eventId: UUID,
    val t3ActId: UUID,
    val settledKrw: Long,
    val originalBookKrw: Long,
    val realizedFxGainLossKrw: Long,
    val settlementRateUsed: OfficialFxRate,
)

data class CustomsImportVatValuationResult(
    val customsTaxableBaseKrw: Long,
    val importVatKrw: Long,
    val unipassRateUsed: OfficialFxRate,
    val apiPathReference: String = KoreanStatutoryConstants.UNIPASS_TRIF_API_PATH,
)

/**
 * Pure CS-040 Core FX math using exact integer/BigInteger rational arithmetic and commercial-safe official rates.
 */
object FxCalculator {
    fun toKrw(amount: MinorAmount, officialRate: OfficialFxRate): Long {
        if (amount.unitCode != officialRate.currencyCode) {
            throw Layer0Error("ERR_FX_CURRENCY_MISMATCH", "Amount unit ${amount.unitCode} != rate currency ${officialRate.currencyCode}")
        }
        return ExactMath.convertForeignMinorToKrw(
            txnAmountMinor = amount.amountMinor,
            txnUnitScale = amount.unitScale,
            officialRate = officialRate.rate,
            basisUnit = officialRate.basisUnit,
        )
    }

    private fun exactUsdCentsRational(
        amount: MinorAmount,
        txnRate: OfficialFxRate,
        usdRate: OfficialFxRate,
    ): Pair<BigInteger, BigInteger> {
        if (usdRate.currencyCode != "USD") {
            throw Layer0Error("ERR_FX_CURRENCY_MISMATCH", "USD threshold rate must have currencyCode='USD', got '${usdRate.currencyCode}'")
        }
        if (amount.unitCode == "USD") {
            val num = BigInteger.valueOf(amount.amountMinor).multiply(BigInteger.valueOf(100L))
            val denom = ExactMath.pow10(amount.unitScale.toInt())
            return num to denom
        }
        if (amount.unitCode != txnRate.currencyCode) {
            throw Layer0Error("ERR_FX_CURRENCY_MISMATCH", "Amount unit ${amount.unitCode} != rate currency ${txnRate.currencyCode}")
        }
        val num = BigInteger.valueOf(amount.amountMinor)
            .multiply(BigInteger.valueOf(txnRate.rate.v))
            .multiply(BigInteger.valueOf(100L))
            .multiply(ExactMath.pow10(usdRate.rate.scale.toInt()))
            .multiply(BigInteger.valueOf(usdRate.basisUnit.toLong()))
        val denom = ExactMath.pow10(amount.unitScale.toInt())
            .multiply(ExactMath.pow10(txnRate.rate.scale.toInt()))
            .multiply(BigInteger.valueOf(txnRate.basisUnit.toLong()))
            .multiply(BigInteger.valueOf(usdRate.rate.v))
        return num to denom
    }

    /**
     * Converts any foreign amount to USD cents (scale=2) using ceiling on positive sub-cent remainders
     * so regulatory values strictly above $5,000.00 never truncate down to 500,000 cents.
     */
    fun toUsdEquivCents(amount: MinorAmount, txnRate: OfficialFxRate, usdRate: OfficialFxRate): Long {
        val (num, denom) = exactUsdCentsRational(amount, txnRate, usdRate)
        return if (num >= BigInteger.ZERO) {
            ExactMath.divCeilPositive(num, denom)
        } else {
            num.divide(denom).longValueExact()
        }
    }

    /** 외국환거래법: exact cross-multiplied comparison strictly > $5,000.00 with zero sub-cent truncation. */
    fun exceedsForeignExchangeActThresholdExact(
        amount: MinorAmount,
        txnRate: OfficialFxRate,
        usdRate: OfficialFxRate,
    ): Boolean {
        val (num, denom) = exactUsdCentsRational(amount, txnRate, usdRate)
        val thresholdNum = BigInteger.valueOf(KoreanStatutoryConstants.FX_REGULATORY_THRESHOLD_USD_CENTS).multiply(denom)
        return num > thresholdNum
    }

    fun exceedsForeignExchangeActThreshold(usdEquivCents: Long): Boolean =
        usdEquivCents > KoreanStatutoryConstants.FX_REGULATORY_THRESHOLD_USD_CENTS

    /**
     * Realized FX gain/loss on settlement (`외환차익` / `외환차손`).
     * Positive = gain (`외환차익`), negative = loss (`외환차손`).
     */
    fun computeRealizedFxGainLossKrw(
        settledForeignAmount: MinorAmount,
        originalBookKrw: Long,
        settlementRate: OfficialFxRate,
        isAssetReceivable: Boolean,
    ): Long {
        if (settlementRate.rateSource == OfficialFxRateSource.UNIPASS_15101230_TRIF ||
            settlementRate.ratePurpose == FxRatePurpose.CUSTOMS_IMPORT_VAT_WEEKLY
        ) {
            throw Layer0Error(
                "ERR_FX_RATE_PURPOSE_FORBIDDEN",
                "Weekly customs rate (${settlementRate.rateSource.code}) cannot be used for realized FX settlement gain/loss",
            )
        }
        val settledKrw = toKrw(settledForeignAmount, settlementRate)
        return if (isAssetReceivable) {
            settledKrw - originalBookKrw
        } else {
            originalBookKrw - settledKrw
        }
    }
}

class FxAccountingService(
    private val writerPool: HikariDataSource,
    private val writeGate: WriteGate,
) {
    fun recordOfficialFxRate(
        rate: OfficialFxRate,
        rateSource: String = rate.rateSource.code,
    ) {
        val validatedSource = OfficialFxRateSource.requireAllowed(rateSource)
        if (validatedSource != rate.rateSource) {
            throw Layer0Error(
                "ERR_FX_RATE_SOURCE_FORBIDDEN",
                "Declared rateSource '${validatedSource.code}' mismatches OfficialFxRate.rateSource '${rate.rateSource.code}'",
            )
        }
        writerPool.connection.use { conn ->
            conn.autoCommit = false
            try {
                conn.prepareStatement(
                    """
                    INSERT INTO l1_acct.official_fx_rate
                        (rate_date, currency_code, rate_source, rate_purpose, rate_basis_unit, rate_v, rate_scale, is_month_end_closing)
                    VALUES (?,?,?,?,?,?,?,?)
                    ON CONFLICT (rate_date, currency_code, rate_source, rate_purpose) DO UPDATE SET
                        rate_basis_unit = EXCLUDED.rate_basis_unit,
                        rate_v = EXCLUDED.rate_v,
                        rate_scale = EXCLUDED.rate_scale,
                        is_month_end_closing = EXCLUDED.is_month_end_closing
                    """.trimIndent(),
                ).use { ps ->
                    ps.setObject(1, rate.rateDate)
                    ps.setString(2, rate.currencyCode)
                    ps.setString(3, validatedSource.code)
                    ps.setString(4, rate.ratePurpose.name)
                    ps.setInt(5, rate.basisUnit)
                    ps.setLong(6, rate.rate.v)
                    ps.setShort(7, rate.rate.scale)
                    ps.setBoolean(8, rate.isMonthEndClosing)
                    ps.executeUpdate()
                }
                conn.commit()
            } catch (e: Throwable) {
                runCatching { conn.rollback() }
                throw e
            }
        }
    }

    /**
     * Looks up a commercial-safe spot or month-end closing official FX rate (`ECOS_731Y001`,
     * `KOREAEXIM_3068846_AP01`, or `IBK_15047817`). Strictly excludes `UNIPASS_15101230_TRIF`.
     */
    fun lookupOfficialFxRate(
        conn: Connection,
        asOfDate: LocalDate,
        currencyCode: String,
        closingOnly: Boolean = false,
        preferredSource: OfficialFxRateSource? = null,
    ): OfficialFxRate {
        if (preferredSource == OfficialFxRateSource.UNIPASS_15101230_TRIF) {
            throw Layer0Error(
                "ERR_FX_RATE_PURPOSE_FORBIDDEN",
                "UNIPASS_15101230_TRIF is strictly restricted to weekly customs/import-VAT valuation and forbidden for spot/revaluation accounting",
            )
        }
        val sourceFilter = if (preferredSource != null) {
            "AND rate_source = ?"
        } else {
            "AND rate_source IN ('ECOS_731Y001', 'KOREAEXIM_3068846_AP01', 'IBK_15047817')"
        }
        val sql = if (closingOnly) {
            """
            SELECT rate_date, currency_code, rate_source, rate_purpose, rate_basis_unit, rate_v, rate_scale, is_month_end_closing
            FROM l1_acct.official_fx_rate
            WHERE currency_code = ?
              $sourceFilter
              AND rate_purpose IN ('SPOT_ACCOUNTING', 'MONTH_END_CLOSING')
              AND rate_date >= ? AND rate_date <= ? AND is_month_end_closing = TRUE
            ORDER BY rate_date DESC,
                     CASE rate_source
                         WHEN 'ECOS_731Y001' THEN 1
                         WHEN 'KOREAEXIM_3068846_AP01' THEN 2
                         ELSE 3
                     END ASC
            LIMIT 1
            """.trimIndent()
        } else {
            """
            SELECT rate_date, currency_code, rate_source, rate_purpose, rate_basis_unit, rate_v, rate_scale, is_month_end_closing
            FROM l1_acct.official_fx_rate
            WHERE currency_code = ?
              $sourceFilter
              AND rate_purpose IN ('SPOT_ACCOUNTING', 'MONTH_END_CLOSING')
              AND rate_date <= ?
            ORDER BY rate_date DESC,
                     CASE rate_source
                         WHEN 'ECOS_731Y001' THEN 1
                         WHEN 'KOREAEXIM_3068846_AP01' THEN 2
                         ELSE 3
                     END ASC
            LIMIT 1
            """.trimIndent()
        }
        conn.prepareStatement(sql).use { ps ->
            var idx = 1
            ps.setString(idx++, currencyCode)
            if (preferredSource != null) {
                ps.setString(idx++, preferredSource.code)
            }
            if (closingOnly) {
                val monthStart = YearMonth.from(asOfDate).atDay(1)
                ps.setObject(idx++, monthStart)
                ps.setObject(idx, asOfDate)
            } else {
                ps.setObject(idx, asOfDate)
            }
            ps.executeQuery().use { rs ->
                if (!rs.next()) {
                    throw Layer0Error(
                        "ERR_FX_RATE_NOT_FOUND",
                        if (closingOnly) {
                            "No month-end closing official FX rate for $currencyCode in ${YearMonth.from(asOfDate)}"
                        } else {
                            "No official spot FX rate for $currencyCode on or before $asOfDate"
                        },
                    )
                }
                return OfficialFxRate(
                    rateDate = rs.getObject("rate_date", LocalDate::class.java),
                    currencyCode = rs.getString("currency_code"),
                    rate = ScaledDecimal(rs.getLong("rate_v"), rs.getShort("rate_scale")),
                    basisUnit = rs.getInt("rate_basis_unit"),
                    isMonthEndClosing = rs.getBoolean("is_month_end_closing"),
                    rateSource = OfficialFxRateSource.requireAllowed(rs.getString("rate_source")),
                    ratePurpose = FxRatePurpose.valueOf(rs.getString("rate_purpose")),
                )
            }
        }
    }

    /**
     * Looks up Korea Customs Service UNI-PASS 15101230 weekly customs valuation rate (`UNIPASS_15101230_TRIF`).
     */
    fun lookupCustomsWeeklyFxRate(
        conn: Connection,
        asOfDate: LocalDate,
        currencyCode: String,
    ): OfficialFxRate {
        conn.prepareStatement(
            """
            SELECT rate_date, currency_code, rate_source, rate_purpose, rate_basis_unit, rate_v, rate_scale, is_month_end_closing
            FROM l1_acct.official_fx_rate
            WHERE currency_code = ?
              AND rate_source = 'UNIPASS_15101230_TRIF'
              AND rate_purpose = 'CUSTOMS_IMPORT_VAT_WEEKLY'
              AND rate_date <= ?
            ORDER BY rate_date DESC
            LIMIT 1
            """.trimIndent(),
        ).use { ps ->
            ps.setString(1, currencyCode)
            ps.setObject(2, asOfDate)
            ps.executeQuery().use { rs ->
                if (!rs.next()) {
                    throw Layer0Error(
                        "ERR_FX_RATE_NOT_FOUND",
                        "No UNI-PASS 15101230 weekly customs rate for $currencyCode on or before $asOfDate",
                    )
                }
                return OfficialFxRate(
                    rateDate = rs.getObject("rate_date", LocalDate::class.java),
                    currencyCode = rs.getString("currency_code"),
                    rate = ScaledDecimal(rs.getLong("rate_v"), rs.getShort("rate_scale")),
                    basisUnit = rs.getInt("rate_basis_unit"),
                    isMonthEndClosing = false,
                    rateSource = OfficialFxRateSource.UNIPASS_15101230_TRIF,
                    ratePurpose = FxRatePurpose.CUSTOMS_IMPORT_VAT_WEEKLY,
                )
            }
        }
    }

    /**
     * Weekly customs & import-VAT taxable base valuation strictly using `UNIPASS_15101230_TRIF`
     * (`/1220000/retrieveTrifFxrtInfo/getRetrieveTrifFxrtInfo`). Never used for spot `외화환산손익`.
     */
    fun computeCustomsImportVatValuationKrw(
        customsDeclarationDate: LocalDate,
        cifForeignAmount: MinorAmount,
        customsDutyKrw: Long = 0L,
    ): CustomsImportVatValuationResult {
        if (cifForeignAmount.amountMinor <= 0L) {
            throw Layer0Error("ERR_INVALID_AMOUNT", "CIF foreign amount must be > 0")
        }
        if (customsDutyKrw < 0L) {
            throw Layer0Error("ERR_INVALID_AMOUNT", "Customs duty KRW must be >= 0")
        }
        val unipassRate = writerPool.connection.use { conn ->
            conn.autoCommit = true
            lookupCustomsWeeklyFxRate(conn, customsDeclarationDate, cifForeignAmount.unitCode)
        }
        val cifKrw = FxCalculator.toKrw(cifForeignAmount, unipassRate)
        val taxableBaseKrw = Math.addExact(cifKrw, customsDutyKrw)
        val importVatKrw = ExactMath.applyBpsTruncWon(taxableBaseKrw, KoreanStatutoryConstants.VAT_STANDARD_RATE_BPS)
        return CustomsImportVatValuationResult(
            customsTaxableBaseKrw = taxableBaseKrw,
            importVatKrw = importVatKrw,
            unipassRateUsed = unipassRate,
        )
    }

    /**
     * CS-040 Export Zero-Rated (`영세율` 0% VAT) sale backed by mandatory export declaration or local L/C reference.
     */
    fun postExportZeroRatedSale(req: ExportZeroRatedSaleRequest): ExportZeroRatedSaleResult {
        if (req.foreignAmount.amountMinor <= 0L) {
            throw Layer0Error("ERR_INVALID_AMOUNT", "Export sale amount must be > 0")
        }
        if (req.foreignAmount.unitCode == "KRW") {
            throw Layer0Error("ERR_INVALID_FX_CURRENCY", "Export FX sale requires non-KRW currency")
        }
        val docRef = req.zeroRateDocRef?.trim().orEmpty()
        if (docRef.isEmpty()) {
            throw Layer0Error(
                "ERR_ZERO_RATE_DOC_REQUIRED",
                "Zero-rated VAT (영세율, VAT Act Art. 21) requires 수출신고필증 or 내국신용장/구매확인서 reference",
            )
        }

        val officialRate = writerPool.connection.use { conn ->
            conn.autoCommit = true
            lookupOfficialFxRate(conn, req.occurredOn, req.foreignAmount.unitCode)
        }
        val krwEquiv = FxCalculator.toKrw(req.foreignAmount, officialRate)
        val fxOrderTag = fxCurrencyTag(req.foreignAmount.unitCode, req.foreignAmount.unitScale)
        val generatedInvoiceId = UUID.randomUUID()

        val bundle = SubmitBundle(
            bundleId = req.bundleId,
            entityId = req.entityId,
            actor = req.actor,
            packId = Layer1AccountingModule.PACK_ID_FINANCE,
            moduleId = Layer1AccountingModule.MOD_CS040_FX,
            recordType = "fin.ar_export_zero_rated",
            recordId = req.bundleId,
            occurredOn = req.occurredOn,
            attributedPeriod = req.attributedPeriod,
            compartmentId = req.compartmentId,
            uiLaneLabel = "5C",
            payload = mapOf(
                "counterparty_id" to req.counterpartyId,
                "txn_currency" to req.foreignAmount.unitCode,
                "txn_amount_minor" to req.foreignAmount.amountMinor,
                "txn_unit_scale" to req.foreignAmount.unitScale.toInt(),
                "official_rate_source" to officialRate.rateSource.code,
                "official_rate_date" to officialRate.rateDate.toString(),
                "official_rate" to officialRate.rate.toCanonicalMap(),
                "krw_functional_amount" to krwEquiv,
                "vat_tax_kind" to "ZERO_RATED_EXPORT",
                "vat_amount_krw" to 0L,
                "zero_rate_doc_ref" to docRef,
            ),
            legs = listOf(
                LedgerLegInput(
                    compartmentId = req.compartmentId,
                    accountOrBinId = KoreanAccounts.AR_TRADE,
                    amount = req.foreignAmount,
                    functionalCurrency = "KRW",
                    functionalAmount = krwEquiv,
                    partyId = req.counterpartyId,
                    orderOrProjectId = fxOrderTag,
                ),
                LedgerLegInput(
                    compartmentId = req.compartmentId,
                    accountOrBinId = KoreanAccounts.EXPORT_REVENUE_ZERO_VAT,
                    amount = MinorAmount(-req.foreignAmount.amountMinor, req.foreignAmount.unitCode, req.foreignAmount.unitScale),
                    functionalCurrency = "KRW",
                    functionalAmount = -krwEquiv,
                    partyId = req.counterpartyId,
                    orderOrProjectId = fxOrderTag,
                ),
            ),
            nowUtc = req.nowUtc,
        )

        var persistedInvoiceId: UUID? = null
        val draftArtifact = TaxInvoiceDraftStager.generateUnsignedDraftXml(
            invoiceId = generatedInvoiceId,
            entityId = req.entityId,
            attributedPeriod = req.attributedPeriod,
            counterpartyId = req.counterpartyId,
            taxKind = "ZERO_RATED_EXPORT",
            writeDate = req.occurredOn,
            issueDate = req.occurredOn,
            supplyAmountKrw = krwEquiv,
            vatAmountKrw = 0L,
            totalAmountKrw = krwEquiv,
            zeroRateDocRef = docRef,
            portalStagingBatchKey = "ETAX_DRAFT_FX_EXPORT:${req.entityId.value}:${req.bundleId}",
        )
        val res = writeGate.submit(bundle) { conn, eventId ->
            Layer1PeriodLockGuard.assertPeriodWritableInTx(conn, req.entityId, "STATUTORY", req.attributedPeriod, req.actor)
            val actId = lookupAuthorityActId(conn, req.entityId, req.attributedPeriod, eventId)
            conn.prepareStatement(
                """
                INSERT INTO l1_acct.vat_invoice_registry
                    (invoice_id, entity_id, attributed_period, vat_quarter, direction, tax_kind,
                     counterparty_id, write_date, supply_amount_krw, vat_amount_krw,
                     zero_rate_doc_ref, nts_handoff_mode, nts_state, draft_mode, draft_xml_sha256, event_id, authority_act_id)
                VALUES (?,?,?,?,'SALES_OUTPUT','ZERO_RATED_EXPORT',?,?,?,0,?,'PORTAL_DRAFT_EXPORT','DRAFT_STAGED','PHASE1_DRAFT_ONLY',?,?,?)
                """.trimIndent(),
            ).use { ps ->
                ps.setObject(1, generatedInvoiceId)
                ps.setString(2, req.entityId.value)
                ps.setString(3, req.attributedPeriod.value)
                ps.setString(4, KoreanHolidayCalendar.vatQuarterLabel(req.occurredOn))
                ps.setString(5, req.counterpartyId)
                ps.setObject(6, req.occurredOn)
                ps.setLong(7, krwEquiv)
                ps.setString(8, docRef)
                ps.setString(9, draftArtifact.sha256)
                ps.setObject(10, eventId)
                ps.setObject(11, actId)
                ps.executeUpdate()
            }
            persistedInvoiceId = generatedInvoiceId
        }

        val eventId = res.eventId!!
        val finalInvoiceId = persistedInvoiceId ?: lookupVatInvoiceIdByEvent(req.entityId, eventId)
        return ExportZeroRatedSaleResult(
            eventId = eventId,
            t3ActId = res.t3ActId,
            invoiceId = finalInvoiceId,
            krwFunctionalAmount = krwEquiv,
            vatAmountKrw = 0L,
            officialRateUsed = officialRate,
        )
    }

    /**
     * CS-040 Foreign-currency AP invoice using commercial-safe official FX rate basis.
     * Emits unsigned 외국환거래법 compliance export pack whenever exact USD equivalent strictly exceeds $5,000.00.
     * Enforces atomic period lock, FB-1.3 `전결` & rolling 24h-30d splitting checks in KRW functional units,
     * and permanently blocks direct bank payment execution (`ERR_PAYMENT_INITIATION_FORBIDDEN`).
     */
    fun postForeignApInvoice(req: ForeignApInvoiceRequest): ForeignApInvoiceResult {
        if (req.executeBankTransfer) {
            throw Layer0Error(
                "ERR_PAYMENT_INITIATION_FORBIDDEN",
                "Foreign exchange bank wire execution is permanently forbidden; emit unsigned export pack only",
            )
        }
        val touchesFixedAssets = Layer1FixedAssetOffSwitchGuard.isFixedAssetOrDepreciationAccount(req.expenseAccountId)
        if (touchesFixedAssets) {
            writerPool.connection.use { conn ->
                conn.autoCommit = true
                Layer1FixedAssetOffSwitchGuard.assertFixedAssetsEntitledLive(conn, req.entityId)
            }
        }
        if (req.foreignAmount.amountMinor <= 0L) {
            throw Layer0Error("ERR_INVALID_AMOUNT", "Foreign AP amount must be > 0")
        }
        if (req.foreignAmount.unitCode == "KRW") {
            throw Layer0Error("ERR_INVALID_FX_CURRENCY", "Foreign AP requires non-KRW currency")
        }

        val (txnRate, usdRate) = writerPool.connection.use { conn ->
            conn.autoCommit = true
            val rTxn = lookupOfficialFxRate(conn, req.occurredOn, req.foreignAmount.unitCode)
            val rUsd = if (req.foreignAmount.unitCode == "USD") rTxn else lookupOfficialFxRate(conn, req.occurredOn, "USD")
            rTxn to rUsd
        }

        val krwEquiv = FxCalculator.toKrw(req.foreignAmount, txnRate)
        val overThreshold = FxCalculator.exceedsForeignExchangeActThresholdExact(req.foreignAmount, txnRate, usdRate)
        val usdCents = FxCalculator.toUsdEquivCents(req.foreignAmount, txnRate, usdRate)
        val fxOrderTag = fxCurrencyTag(req.foreignAmount.unitCode, req.foreignAmount.unitScale)
        val generatedPackId = if (overThreshold) UUID.randomUUID() else null

        val unsignedPackJson = if (overThreshold) {
            CanonicalJson.serialize(
                mapOf(
                    "schema" to "KoreanFxActUnsignedDeclarationV1",
                    "execution_mode" to "UNSIGNED_FILE_EXPORT_ONLY",
                    "bank_execution_permitted" to false,
                    "entity_id" to req.entityId.value,
                    "counterparty_id" to req.counterpartyId,
                    "txn_currency" to req.foreignAmount.unitCode,
                    "txn_amount_minor" to req.foreignAmount.amountMinor,
                    "txn_unit_scale" to req.foreignAmount.unitScale.toInt(),
                    "usd_equiv_cents" to usdCents,
                    "krw_equiv_minor" to krwEquiv,
                    "official_rate_source" to txnRate.rateSource.code,
                    "official_rate_date" to txnRate.rateDate.toString(),
                    "official_rate" to txnRate.rate.toCanonicalMap(),
                    "statute_trigger" to "FOREIGN_EXCHANGE_TRANSACTIONS_ACT_GT_5000_USD",
                ),
            )
        } else {
            null
        }
        val unsignedPackSha = unsignedPackJson?.let { CanonicalJson.sha256Tagged(it) }
        val exportBatchKey = if (overThreshold) "FX_DECL:${req.entityId.value}:${req.bundleId}" else null

        val bundle = SubmitBundle(
            bundleId = req.bundleId,
            entityId = req.entityId,
            actor = req.actor,
            packId = Layer1AccountingModule.PACK_ID_FINANCE,
            moduleId = Layer1AccountingModule.MOD_CS040_FX,
            recordType = "fin.ap_foreign_invoice",
            recordId = req.bundleId,
            occurredOn = req.occurredOn,
            attributedPeriod = req.attributedPeriod,
            compartmentId = req.compartmentId,
            uiLaneLabel = "5C",
            payload = mapOf(
                "counterparty_id" to req.counterpartyId,
                "txn_currency" to req.foreignAmount.unitCode,
                "txn_amount_minor" to req.foreignAmount.amountMinor,
                "txn_unit_scale" to req.foreignAmount.unitScale.toInt(),
                "official_rate_source" to txnRate.rateSource.code,
                "official_rate_date" to txnRate.rateDate.toString(),
                "official_rate" to txnRate.rate.toCanonicalMap(),
                "krw_functional_amount" to krwEquiv,
                "usd_equiv_cents" to usdCents,
                "fx_act_alert_gt_5000_usd" to overThreshold,
            ),
            legs = listOf(
                LedgerLegInput(
                    compartmentId = req.compartmentId,
                    accountOrBinId = req.expenseAccountId,
                    amount = req.foreignAmount,
                    functionalCurrency = "KRW",
                    functionalAmount = krwEquiv,
                    partyId = req.counterpartyId,
                    orderOrProjectId = fxOrderTag,
                ),
                LedgerLegInput(
                    compartmentId = req.compartmentId,
                    accountOrBinId = KoreanAccounts.AP_TRADE,
                    amount = MinorAmount(-req.foreignAmount.amountMinor, req.foreignAmount.unitCode, req.foreignAmount.unitScale),
                    functionalCurrency = "KRW",
                    functionalAmount = -krwEquiv,
                    partyId = req.counterpartyId,
                    orderOrProjectId = fxOrderTag,
                ),
            ),
            queueOutboxExportKey = exportBatchKey,
            queueOutboxChannel = if (overThreshold) "UNSIGNED_FX_DECL_EXPORT" else null,
            paymentInitiationRequested = false,
            nowUtc = req.nowUtc,
        )

        var persistedPackId: UUID? = null
        val res = writeGate.submit(bundle) { conn, eventId ->
            if (touchesFixedAssets) {
                Layer1FixedAssetOffSwitchGuard.assertFixedAssetsEntitledLive(conn, req.entityId, lockRowInTx = true)
            }
            Layer1PeriodLockGuard.assertPeriodWritableInTx(conn, req.entityId, "STATUTORY", req.attributedPeriod, req.actor)
            val actId = lookupAuthorityActId(conn, req.entityId, req.attributedPeriod, eventId)
            val recordedAtUtc = Layer1PeriodLockGuard.lookupEventRecordedAt(conn, req.entityId, req.attributedPeriod, eventId)

            JeongyeolAndSplittingGuard.assertAuthorityAndNoSplitting(
                conn = conn,
                req = JeongyeolCheckRequest(
                    entityId = req.entityId,
                    actor = req.actor,
                    packId = Layer1AccountingModule.PACK_ID_FINANCE,
                    recordType = "fin.ap_foreign_invoice",
                    amount = req.foreignAmount,
                    functionalKrwAmount = krwEquiv,
                    rateDate = req.occurredOn,
                    counterpartyId = req.counterpartyId,
                    contractId = req.contractId,
                    makerPersonTokenId = req.makerPersonTokenId,
                    makerPrincipalKeyId = req.makerPrincipalKeyId,
                    nowUtc = recordedAtUtc,
                ),
            )
            JeongyeolAndSplittingGuard.recordCounterpartyContractSpendInTx(
                conn = conn,
                entityId = req.entityId,
                counterpartyId = req.counterpartyId,
                contractId = req.contractId,
                recordType = "fin.ap_foreign_invoice",
                functionalKrwAmount = krwEquiv,
                recordedAtUtc = recordedAtUtc,
                eventId = eventId,
                stagedProposalId = null,
                actorSeatId = req.actor.seatId,
                authorityActId = actId,
            )

            if (overThreshold && generatedPackId != null && unsignedPackSha != null) {
                conn.prepareStatement(
                    """
                    INSERT INTO l1_acct.fx_regulatory_report_pack
                        (pack_id, entity_id, linked_event_id, counterparty_id, txn_currency,
                         txn_amount_minor, txn_unit_scale, usd_equiv_cents, krw_equiv_minor,
                         official_rate_date, official_rate_source, export_format, unsigned_payload_sha256, status, authority_act_id)
                    VALUES (?,?,?,?,?,?,?,?,?,?,?,'UNSIGNED_FX_DECL_JSON',?,'UNSIGNED_EXPORT_READY',?)
                    """.trimIndent(),
                ).use { ps ->
                    ps.setObject(1, generatedPackId)
                    ps.setString(2, req.entityId.value)
                    ps.setObject(3, eventId)
                    ps.setString(4, req.counterpartyId)
                    ps.setString(5, req.foreignAmount.unitCode)
                    ps.setLong(6, req.foreignAmount.amountMinor)
                    ps.setShort(7, req.foreignAmount.unitScale)
                    ps.setLong(8, usdCents)
                    ps.setLong(9, krwEquiv)
                    ps.setObject(10, txnRate.rateDate)
                    ps.setString(11, txnRate.rateSource.code)
                    ps.setString(12, unsignedPackSha)
                    ps.setObject(13, actId)
                    ps.executeUpdate()
                }
                persistedPackId = generatedPackId
            }
        }

        val eventId = res.eventId!!
        val exportPack = if (overThreshold && unsignedPackJson != null && unsignedPackSha != null) {
            val resolvedPackId = persistedPackId ?: lookupFxPackIdByEvent(req.entityId, eventId)
            val resolvedOutboxId = res.outboxId ?: lookupOutboxIdByEvent(req.entityId, eventId)
            FxRegulatoryExportPack(
                packId = resolvedPackId,
                usdEquivCents = usdCents,
                krwEquivMinor = krwEquiv,
                exportFormat = "UNSIGNED_FX_DECL_JSON",
                unsignedPayloadJson = unsignedPackJson,
                unsignedPayloadSha256 = unsignedPackSha,
                outboxId = resolvedOutboxId,
            )
        } else {
            null
        }

        return ForeignApInvoiceResult(
            eventId = eventId,
            t3ActId = res.t3ActId,
            krwFunctionalAmount = krwEquiv,
            usdEquivCents = usdCents,
            triggeredForeignExchangeActAlert = overThreshold,
            unsignedExportPack = exportPack,
        )
    }

    /**
     * End-to-end foreign-currency AR/AP settlement posting realized FX gain/loss (`외환차익` / `외환차손`)
     * directly via `FxCalculator.computeRealizedFxGainLossKrw` while preserving zero-sum multi-currency
     * double-entry conservation per currency and clearing AR/AP carrying KRW to ₩0 (`B1` closure).
     */
    fun settleForeignReceivableOrPayable(req: ForeignSettlementRequest): ForeignSettlementResult {
        if (req.settledForeignAmount.amountMinor <= 0L) {
            throw Layer0Error("ERR_INVALID_AMOUNT", "Settled foreign amount must be > 0")
        }
        if (req.settledForeignAmount.unitCode == "KRW") {
            throw Layer0Error("ERR_INVALID_FX_CURRENCY", "Foreign FX settlement requires non-KRW currency")
        }
        if (req.originalBookKrw <= 0L) {
            throw Layer0Error("ERR_INVALID_AMOUNT", "originalBookKrw must be > 0")
        }

        val settlementRate = writerPool.connection.use { conn ->
            conn.autoCommit = true
            lookupOfficialFxRate(
                conn = conn,
                asOfDate = req.settlementDate,
                currencyCode = req.settledForeignAmount.unitCode,
                closingOnly = false,
                preferredSource = req.preferredRateSource,
            )
        }
        val settledKrw = FxCalculator.toKrw(req.settledForeignAmount, settlementRate)
        val realizedGainLossKrw = FxCalculator.computeRealizedFxGainLossKrw(
            settledForeignAmount = req.settledForeignAmount,
            originalBookKrw = req.originalBookKrw,
            settlementRate = settlementRate,
            isAssetReceivable = req.isAssetReceivable,
        )
        val fxOrderTag = fxCurrencyTag(req.settledForeignAmount.unitCode, req.settledForeignAmount.unitScale)
        val tradeAccount = if (req.isAssetReceivable) KoreanAccounts.AR_TRADE else KoreanAccounts.AP_TRADE

        val legs = mutableListOf<LedgerLegInput>()
        if (req.isAssetReceivable) {
            legs.add(
                LedgerLegInput(
                    compartmentId = req.compartmentId,
                    accountOrBinId = KoreanAccounts.CASH_BANK,
                    amount = req.settledForeignAmount,
                    functionalCurrency = "KRW",
                    functionalAmount = settledKrw,
                    partyId = req.counterpartyId,
                    orderOrProjectId = fxOrderTag,
                    isCashLeg = true,
                ),
            )
            legs.add(
                LedgerLegInput(
                    compartmentId = req.compartmentId,
                    accountOrBinId = KoreanAccounts.AR_TRADE,
                    amount = MinorAmount(-req.settledForeignAmount.amountMinor, req.settledForeignAmount.unitCode, req.settledForeignAmount.unitScale),
                    functionalCurrency = "KRW",
                    functionalAmount = -settledKrw,
                    partyId = req.counterpartyId,
                    orderOrProjectId = fxOrderTag,
                ),
            )
        } else {
            legs.add(
                LedgerLegInput(
                    compartmentId = req.compartmentId,
                    accountOrBinId = KoreanAccounts.AP_TRADE,
                    amount = req.settledForeignAmount,
                    functionalCurrency = "KRW",
                    functionalAmount = settledKrw,
                    partyId = req.counterpartyId,
                    orderOrProjectId = fxOrderTag,
                ),
            )
            legs.add(
                LedgerLegInput(
                    compartmentId = req.compartmentId,
                    accountOrBinId = KoreanAccounts.CASH_BANK,
                    amount = MinorAmount(-req.settledForeignAmount.amountMinor, req.settledForeignAmount.unitCode, req.settledForeignAmount.unitScale),
                    functionalCurrency = "KRW",
                    functionalAmount = -settledKrw,
                    partyId = req.counterpartyId,
                    orderOrProjectId = fxOrderTag,
                    isCashLeg = true,
                ),
            )
        }

        if (realizedGainLossKrw > 0L) {
            legs.add(
                LedgerLegInput(
                    compartmentId = req.compartmentId,
                    accountOrBinId = tradeAccount,
                    amount = MinorAmount(realizedGainLossKrw, "KRW", 0),
                    functionalCurrency = "KRW",
                    functionalAmount = realizedGainLossKrw,
                    partyId = req.counterpartyId,
                    orderOrProjectId = fxOrderTag,
                ),
            )
            legs.add(
                LedgerLegInput(
                    compartmentId = req.compartmentId,
                    accountOrBinId = KoreanAccounts.FX_GAIN_REALIZED,
                    amount = MinorAmount(-realizedGainLossKrw, "KRW", 0),
                    functionalCurrency = "KRW",
                    functionalAmount = -realizedGainLossKrw,
                    partyId = req.counterpartyId,
                    orderOrProjectId = fxOrderTag,
                ),
            )
        } else if (realizedGainLossKrw < 0L) {
            val lossAbs = -realizedGainLossKrw
            legs.add(
                LedgerLegInput(
                    compartmentId = req.compartmentId,
                    accountOrBinId = KoreanAccounts.FX_LOSS_REALIZED,
                    amount = MinorAmount(lossAbs, "KRW", 0),
                    functionalCurrency = "KRW",
                    functionalAmount = lossAbs,
                    partyId = req.counterpartyId,
                    orderOrProjectId = fxOrderTag,
                ),
            )
            legs.add(
                LedgerLegInput(
                    compartmentId = req.compartmentId,
                    accountOrBinId = tradeAccount,
                    amount = MinorAmount(-lossAbs, "KRW", 0),
                    functionalCurrency = "KRW",
                    functionalAmount = -lossAbs,
                    partyId = req.counterpartyId,
                    orderOrProjectId = fxOrderTag,
                ),
            )
        }

        val res = writeGate.submitWithTx(
            SubmitBundle(
                bundleId = req.bundleId,
                entityId = req.entityId,
                actor = req.actor,
                packId = Layer1AccountingModule.PACK_ID_FINANCE,
                moduleId = Layer1AccountingModule.MOD_CS040_FX,
                recordType = if (req.isAssetReceivable) "fin.ar_foreign_settlement" else "fin.ap_foreign_settlement",
                recordId = req.bundleId,
                occurredOn = req.settlementDate,
                attributedPeriod = req.attributedPeriod,
                compartmentId = req.compartmentId,
                uiLaneLabel = "5C",
                payload = mapOf(
                    "counterparty_id" to req.counterpartyId,
                    "is_asset_receivable" to req.isAssetReceivable,
                    "txn_currency" to req.settledForeignAmount.unitCode,
                    "txn_amount_minor" to req.settledForeignAmount.amountMinor,
                    "official_rate_source" to settlementRate.rateSource.code,
                    "official_rate_date" to settlementRate.rateDate.toString(),
                    "original_book_krw" to req.originalBookKrw,
                    "settled_krw" to settledKrw,
                    "realized_fx_gain_loss_krw" to realizedGainLossKrw,
                ),
                legs = legs,
                nowUtc = req.nowUtc,
            ),
        ) { tx, _ ->
            Layer1PeriodLockGuard.assertPeriodWritableInTx(tx.moduleExecutor(), req.entityId, "STATUTORY", req.attributedPeriod, req.actor)
        }

        return ForeignSettlementResult(
            eventId = res.eventId!!,
            t3ActId = res.t3ActId,
            settledKrw = settledKrw,
            originalBookKrw = req.originalBookKrw,
            realizedFxGainLossKrw = realizedGainLossKrw,
            settlementRateUsed = settlementRate,
        )
    }

    /**
     * CS-040 Month-end monetary FX revaluation (`외화환산이익` / `외화환산손실`, K-GAAP Chapter 23)
     * across foreign-currency `AR_TRADE`, `AP_TRADE`, and `CASH_BANK` balances against closing-month
     * commercial-safe official FX rates (`ECOS_731Y001` / `KOREAEXIM_3068846_AP01` / `IBK_15047817`).
     */
    fun runMonthEndFxRevaluation(
        entityId: EntityId,
        actor: ActorRef,
        closingDate: LocalDate,
        attributedPeriod: PeriodId,
        compartmentId: String = "FINANCE",
        nowUtc: Instant = Instant.now(),
    ): MonthEndFxRevaluationResult {
        data class OpenPosition(
            val accountId: String,
            val counterpartyId: String,
            val currencyCode: String,
            val unitScale: Short,
            val openTxnBalance: Long,
            val carryingKrwBalance: Long,
        )

        val positions = mutableListOf<OpenPosition>()
        val closingRates = linkedMapOf<String, OfficialFxRate>()

        writerPool.connection.use { conn ->
            conn.autoCommit = true
            val sql = """
                SELECT
                    account_or_bin_id,
                    COALESCE(party_id, '') AS party_id,
                    order_or_project_id AS fx_tag,
                    SUM(CASE WHEN unit_code <> 'KRW' THEN txn_amount ELSE 0 END)::BIGINT AS open_fx_txn,
                    SUM(functional_amount)::BIGINT AS carrying_krw
                FROM public.ledger_leg
                WHERE entity_id = ?
                  AND book_id = 'STATUTORY'
                  AND resource_class = 'CURRENCY'
                  AND account_or_bin_id IN (?, ?, ?)
                  AND occurred_on <= ?
                  AND order_or_project_id LIKE 'FX_CURR:%'
                GROUP BY account_or_bin_id, COALESCE(party_id, ''), order_or_project_id
                HAVING SUM(CASE WHEN unit_code <> 'KRW' THEN txn_amount ELSE 0 END) <> 0
                ORDER BY account_or_bin_id, party_id, fx_tag
            """.trimIndent()
            conn.prepareStatement(sql).use { ps ->
                ps.setString(1, entityId.value)
                ps.setString(2, KoreanAccounts.AR_TRADE)
                ps.setString(3, KoreanAccounts.AP_TRADE)
                ps.setString(4, KoreanAccounts.CASH_BANK)
                ps.setObject(5, closingDate)
                ps.executeQuery().use { rs ->
                    while (rs.next()) {
                        val tag = rs.getString("fx_tag")
                        val (curr, scale) = parseFxCurrencyTag(tag)
                        positions.add(
                            OpenPosition(
                                accountId = rs.getString("account_or_bin_id"),
                                counterpartyId = rs.getString("party_id"),
                                currencyCode = curr,
                                unitScale = scale,
                                openTxnBalance = rs.getLong("open_fx_txn"),
                                carryingKrwBalance = rs.getLong("carrying_krw"),
                            ),
                        )
                    }
                }
            }
            for (curr in positions.map { it.currencyCode }.distinct()) {
                closingRates[curr] = lookupOfficialFxRate(conn, closingDate, curr, closingOnly = true)
            }
        }

        val legs = mutableListOf<LedgerLegInput>()
        val results = mutableListOf<FxRevaluationItemResult>()
        var totalGain = 0L
        var totalLoss = 0L

        for (pos in positions) {
            val rate = closingRates.getValue(pos.currencyCode)
            val revaluedSignedKrw = ExactMath.convertForeignMinorToKrw(
                txnAmountMinor = pos.openTxnBalance,
                txnUnitScale = pos.unitScale,
                officialRate = rate.rate,
                basisUnit = rate.basisUnit,
            )
            // Under signed-balance convention (assets debit > 0, liabilities credit < 0),
            // signedDelta = revalued - carrying > 0 is always an unrealized FX gain and < 0 is a loss.
            val signedDelta = revaluedSignedKrw - pos.carryingKrwBalance
            val fxTag = fxCurrencyTag(pos.currencyCode, pos.unitScale)

            results.add(
                FxRevaluationItemResult(
                    accountId = pos.accountId,
                    counterpartyId = pos.counterpartyId,
                    currencyCode = pos.currencyCode,
                    unitScale = pos.unitScale,
                    openForeignTxnBalance = pos.openTxnBalance,
                    priorCarryingKrw = pos.carryingKrwBalance,
                    revaluedClosingKrw = revaluedSignedKrw,
                    unrealizedGainOrLossKrw = signedDelta,
                ),
            )

            if (signedDelta > 0L) {
                totalGain += signedDelta
                legs.add(
                    LedgerLegInput(
                        compartmentId = compartmentId,
                        accountOrBinId = pos.accountId,
                        amount = MinorAmount(signedDelta, "KRW", 0),
                        functionalCurrency = "KRW",
                        functionalAmount = signedDelta,
                        partyId = pos.counterpartyId.ifBlank { null },
                        orderOrProjectId = fxTag,
                    ),
                )
                legs.add(
                    LedgerLegInput(
                        compartmentId = compartmentId,
                        accountOrBinId = KoreanAccounts.FX_GAIN_UNREALIZED,
                        amount = MinorAmount(-signedDelta, "KRW", 0),
                        functionalCurrency = "KRW",
                        functionalAmount = -signedDelta,
                        partyId = pos.counterpartyId.ifBlank { null },
                        orderOrProjectId = fxTag,
                    ),
                )
            } else if (signedDelta < 0L) {
                val lossAbs = -signedDelta
                totalLoss += lossAbs
                legs.add(
                    LedgerLegInput(
                        compartmentId = compartmentId,
                        accountOrBinId = KoreanAccounts.FX_LOSS_UNREALIZED,
                        amount = MinorAmount(lossAbs, "KRW", 0),
                        functionalCurrency = "KRW",
                        functionalAmount = lossAbs,
                        partyId = pos.counterpartyId.ifBlank { null },
                        orderOrProjectId = fxTag,
                    ),
                )
                legs.add(
                    LedgerLegInput(
                        compartmentId = compartmentId,
                        accountOrBinId = pos.accountId,
                        amount = MinorAmount(-lossAbs, "KRW", 0),
                        functionalCurrency = "KRW",
                        functionalAmount = -lossAbs,
                        partyId = pos.counterpartyId.ifBlank { null },
                        orderOrProjectId = fxTag,
                    ),
                )
            }
        }

        if (legs.isEmpty()) {
            return MonthEndFxRevaluationResult(null, null, results, 0L, 0L)
        }

        val usedSources = closingRates.values.map { it.rateSource.code }.distinct().sorted()
        val submitRes = writeGate.submit(
            SubmitBundle(
                entityId = entityId,
                actor = actor,
                packId = Layer1AccountingModule.PACK_ID_FINANCE,
                moduleId = Layer1AccountingModule.MOD_CS040_FX,
                recordType = "fin.fx_month_end_revaluation",
                occurredOn = closingDate,
                attributedPeriod = attributedPeriod,
                compartmentId = compartmentId,
                uiLaneLabel = "5C",
                payload = mapOf(
                    "closing_date" to closingDate.toString(),
                    "rate_sources" to usedSources,
                    "position_count" to results.size,
                    "total_unrealized_gain_krw" to totalGain,
                    "total_unrealized_loss_krw" to totalLoss,
                ),
                legs = legs,
                nowUtc = nowUtc,
            ),
        ) { conn, _ ->
            Layer1PeriodLockGuard.assertPeriodWritableInTx(conn, entityId, "STATUTORY", attributedPeriod, actor, allowClosing = true)
        }

        return MonthEndFxRevaluationResult(
            eventId = submitRes.eventId!!,
            t3ActId = submitRes.t3ActId,
            items = results,
            totalUnrealizedGainKrw = totalGain,
            totalUnrealizedLossKrw = totalLoss,
        )
    }

    /**
     * Opening-day auto-reversal (`역분개`) of prior month-end unrealized FX revaluation so subsequent
     * settlements compute clean realized FX gain/loss without orphaned revaluation carrying drift.
     */
    fun reverseMonthEndFxRevaluation(
        entityId: EntityId,
        actor: ActorRef,
        originalRevalEventId: UUID,
        originalRevalPeriod: PeriodId,
        reversalDate: LocalDate,
        reversalPeriod: PeriodId,
        compartmentId: String = "FINANCE",
        nowUtc: Instant = Instant.now(),
    ): Pair<UUID, UUID> {
        val reversalLegs = mutableListOf<LedgerLegInput>()
        writerPool.connection.use { conn ->
            conn.autoCommit = true
            conn.prepareStatement(
                """
                SELECT account_or_bin_id, unit_code, unit_scale, functional_currency,
                       txn_amount, functional_amount, party_id, order_or_project_id
                FROM public.ledger_leg
                WHERE entity_id = ? AND attributed_period = ? AND event_id = ? AND book_id = 'STATUTORY'
                """.trimIndent(),
            ).use { ps ->
                ps.setString(1, entityId.value)
                ps.setString(2, originalRevalPeriod.value)
                ps.setObject(3, originalRevalEventId)
                ps.executeQuery().use { rs ->
                    while (rs.next()) {
                        reversalLegs.add(
                            LedgerLegInput(
                                compartmentId = compartmentId,
                                accountOrBinId = rs.getString("account_or_bin_id"),
                                amount = MinorAmount(-rs.getLong("txn_amount"), rs.getString("unit_code"), rs.getShort("unit_scale")),
                                functionalCurrency = rs.getString("functional_currency"),
                                functionalAmount = -rs.getLong("functional_amount"),
                                partyId = rs.getString("party_id"),
                                orderOrProjectId = rs.getString("order_or_project_id"),
                            ),
                        )
                    }
                }
            }
        }
        if (reversalLegs.isEmpty()) {
            throw Layer0Error("ERR_EVENT_NOT_FOUND", "FX revaluation event $originalRevalEventId not found in $originalRevalPeriod")
        }

        val submitRes = writeGate.submit(
            SubmitBundle(
                entityId = entityId,
                actor = actor,
                packId = Layer1AccountingModule.PACK_ID_FINANCE,
                moduleId = Layer1AccountingModule.MOD_CS040_FX,
                recordType = "fin.fx_revaluation_opening_reversal",
                occurredOn = reversalDate,
                attributedPeriod = reversalPeriod,
                compartmentId = compartmentId,
                status = "REVERSED",
                targetRef = originalRevalEventId,
                uiLaneLabel = "5C",
                payload = mapOf(
                    "reversed_reval_event_id" to originalRevalEventId.toString(),
                    "reversal_date" to reversalDate.toString(),
                ),
                legs = reversalLegs,
                nowUtc = nowUtc,
            ),
        ) { conn, _ ->
            Layer1PeriodLockGuard.assertPeriodWritableInTx(conn, entityId, "STATUTORY", reversalPeriod, actor)
            val revCount = conn.prepareStatement(
                "SELECT COUNT(*) FROM public.event WHERE entity_id = ? AND target_ref = ? AND record_type = 'fin.fx_revaluation_opening_reversal'",
            ).use { ps ->
                ps.setString(1, entityId.value)
                ps.setObject(2, originalRevalEventId)
                ps.executeQuery().use { rs -> rs.next(); rs.getInt(1) }
            }
            if (revCount > 1) {
                throw Layer0Error("ERR_EVENT_ALREADY_UNWOUND", "FX revaluation $originalRevalEventId was already reversed")
            }
        }
        return submitRes.eventId!! to submitRes.t3ActId
    }

    companion object {
        fun fxCurrencyTag(currencyCode: String, unitScale: Short): String = "FX_CURR:$currencyCode:$unitScale"

        fun parseFxCurrencyTag(tag: String): Pair<String, Short> {
            val parts = tag.split(":")
            if (parts.size != 3 || parts[0] != "FX_CURR") {
                throw Layer0Error("ERR_INVALID_FX_TAG", "Malformed FX currency tag: '$tag'")
            }
            return parts[1] to parts[2].toShort()
        }
    }

    private fun lookupAuthorityActId(conn: Connection, entityId: EntityId, period: PeriodId, eventId: UUID): UUID {
        conn.prepareStatement(
            "SELECT authority_act_id FROM event WHERE entity_id = ? AND attributed_period = ? AND event_id = ?",
        ).use { ps ->
            ps.setString(1, entityId.value)
            ps.setString(2, period.value)
            ps.setObject(3, eventId)
            ps.executeQuery().use { rs ->
                rs.next()
                return rs.getObject(1) as UUID
            }
        }
    }

    private fun lookupVatInvoiceIdByEvent(entityId: EntityId, eventId: UUID): UUID {
        writerPool.connection.use { conn ->
            conn.autoCommit = true
            conn.prepareStatement(
                "SELECT invoice_id FROM l1_acct.vat_invoice_registry WHERE entity_id = ? AND event_id = ? LIMIT 1",
            ).use { ps ->
                ps.setString(1, entityId.value)
                ps.setObject(2, eventId)
                ps.executeQuery().use { rs ->
                    if (!rs.next()) throw Layer0Error("ERR_EVENT_NOT_FOUND", "VAT invoice missing for event $eventId")
                    return rs.getObject(1) as UUID
                }
            }
        }
    }

    private fun lookupFxPackIdByEvent(entityId: EntityId, eventId: UUID): UUID {
        writerPool.connection.use { conn ->
            conn.autoCommit = true
            conn.prepareStatement(
                "SELECT pack_id FROM l1_acct.fx_regulatory_report_pack WHERE entity_id = ? AND linked_event_id = ? LIMIT 1",
            ).use { ps ->
                ps.setString(1, entityId.value)
                ps.setObject(2, eventId)
                ps.executeQuery().use { rs ->
                    if (!rs.next()) throw Layer0Error("ERR_EVENT_NOT_FOUND", "FX regulatory pack missing for event $eventId")
                    return rs.getObject(1) as UUID
                }
            }
        }
    }

    private fun lookupOutboxIdByEvent(entityId: EntityId, eventId: UUID): UUID {
        writerPool.connection.use { conn ->
            conn.autoCommit = true
            conn.prepareStatement(
                "SELECT outbox_id FROM public.outbound_dispatch_outbox WHERE entity_id = ? AND linked_event_id = ? LIMIT 1",
            ).use { ps ->
                ps.setString(1, entityId.value)
                ps.setObject(2, eventId)
                ps.executeQuery().use { rs ->
                    if (!rs.next()) throw Layer0Error("ERR_OUTBOX_NOT_FOUND", "Outbox row missing for event $eventId")
                    return rs.getObject(1) as UUID
                }
            }
        }
    }
}
