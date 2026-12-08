package kr.ai.os.accounting

import kr.ai.os.core.ActorKind
import kr.ai.os.core.ActorRef
import kr.ai.os.core.CanonicalJson
import kr.ai.os.core.EntityId
import kr.ai.os.core.Layer0Error
import kr.ai.os.core.ModuleTxExecutor
import kr.ai.os.core.PeriodId
import kr.ai.os.core.ScaledDecimal
import java.math.BigInteger
import java.sql.Connection
import java.time.DayOfWeek
import java.time.Instant
import java.time.LocalDate
import java.time.YearMonth
import java.util.UUID

/**
 * Overflow-safe integer-only math helpers. Zero Float/Double/BigDecimal values on money or quantities.
 */
object ExactMath {
    private val TEN_POWERS: Array<BigInteger> = Array(19) { exp -> BigInteger.TEN.pow(exp) }

    fun pow10(scale: Int): BigInteger {
        if (scale !in 0..18) {
            throw Layer0Error("ERR_INVALID_UNIT_SCALE", "Scale must be in 0..18, got $scale")
        }
        return TEN_POWERS[scale]
    }

    /** Truncates toward zero: exact integer (a * b) / denom. */
    fun mulDivTruncZero(a: Long, b: Long, denom: Long): Long {
        if (denom == 0L) throw Layer0Error("ERR_DIVISION_BY_ZERO", "Denominator must be non-zero")
        val q = BigInteger.valueOf(a).multiply(BigInteger.valueOf(b)).divide(BigInteger.valueOf(denom))
        return q.longValueExact()
    }

    /** Statutory 10-won truncation (국고금 관리법 §47(1) / 지방세기본법 §86). */
    fun truncateToTenWon(krw: Long): Long = (krw / 10L) * 10L

    /** Applies basis points (10_000 bps = 100%) with exact won truncation toward zero. */
    fun applyBpsTruncWon(amountMinor: Long, bps: Long): Long = mulDivTruncZero(amountMinor, bps, 10_000L)

    /**
     * Converts a foreign-currency minor amount using an exact official ScaledDecimal FX rate (KRW per basisUnit).
     * Truncates sub-won fractional KRW toward zero (원 미만 절사).
     */
    fun convertForeignMinorToKrw(
        txnAmountMinor: Long,
        txnUnitScale: Short,
        officialRate: ScaledDecimal,
        basisUnit: Int = 1,
    ): Long {
        if (officialRate.v <= 0L) throw Layer0Error("ERR_INVALID_FX_RATE", "Official FX rate must be positive")
        if (basisUnit != 1 && basisUnit != 100) {
            throw Layer0Error("ERR_INVALID_FX_BASIS_UNIT", "Official FX basis unit must be 1 or 100, got $basisUnit")
        }
        val num = BigInteger.valueOf(txnAmountMinor).multiply(BigInteger.valueOf(officialRate.v))
        val denom = pow10(txnUnitScale.toInt())
            .multiply(pow10(officialRate.scale.toInt()))
            .multiply(BigInteger.valueOf(basisUnit.toLong()))
        return num.divide(denom).longValueExact()
    }

    /**
     * Converts a KRW minor amount into USD cents (unit_scale = 2) using official USD/KRW rate,
     * supporting scale 0..18 and basisUnit 1 or 100 without overflow.
     */
    fun convertKrwToUsdCents(krwAmountMinor: Long, usdToKrwRate: ScaledDecimal, usdBasisUnit: Int = 1): Long {
        if (usdToKrwRate.v <= 0L) throw Layer0Error("ERR_INVALID_FX_RATE", "USD official FX rate must be positive")
        if (usdBasisUnit != 1 && usdBasisUnit != 100) {
            throw Layer0Error("ERR_INVALID_FX_BASIS_UNIT", "Official FX basis unit must be 1 or 100, got $usdBasisUnit")
        }
        val num = BigInteger.valueOf(krwAmountMinor)
            .multiply(BigInteger.valueOf(100L))
            .multiply(pow10(usdToKrwRate.scale.toInt()))
            .multiply(BigInteger.valueOf(usdBasisUnit.toLong()))
        val denom = BigInteger.valueOf(usdToKrwRate.v)
        return num.divide(denom).longValueExact()
    }

    /** Ceiling division of non-negative BigInteger rational num / denom. */
    fun divCeilPositive(num: BigInteger, denom: BigInteger): Long {
        if (denom <= BigInteger.ZERO) throw Layer0Error("ERR_DIVISION_BY_ZERO", "Denominator must be > 0")
        if (num < BigInteger.ZERO) throw Layer0Error("ERR_INVALID_AMOUNT", "Numerator must be >= 0")
        val qr = num.divideAndRemainder(denom)
        val q = if (qr[1] > BigInteger.ZERO) qr[0].add(BigInteger.ONE) else qr[0]
        return q.longValueExact()
    }

    /** Rescales an integer minor amount from one decimal scale to another, truncating toward zero. */
    fun rescaleTruncZero(amountMinor: Long, fromScale: Short, toScale: Short): Long {
        if (fromScale == toScale) return amountMinor
        val v = BigInteger.valueOf(amountMinor)
        val res = if (toScale > fromScale) {
            v.multiply(pow10(toScale - fromScale))
        } else {
            v.divide(pow10(fromScale - toScale))
        }
        return res.longValueExact()
    }
}

/**
 * 100% populated Korean statutory constants (D3 clean-room boundary: law lives in Layer 1;
 * commercial thresholds ship strictly NULL).
 */
object KoreanStatutoryConstants {
    // VAT Act (부가가치세법)
    const val VAT_STANDARD_RATE_BPS: Long = 1_000L
    const val VAT_ZERO_RATE_BPS: Long = 0L
    const val ETAX_ISSUE_DAY_OF_NEXT_MONTH: Int = 10
    const val VAT_RETURN_DAY_OF_FOLLOWING_MONTH: Int = 25
    const val POST_LOCAL_LC_WINDOW_DAYS: Long = 25L

    // Income Tax Act & Local Tax Act (CS-051: AP Contractor Withholding ONLY; HR-03 Excluded)
    const val WHT_BUSINESS_INCOME_NAT_BPS: Long = 300L
    const val WHT_OTHER_INCOME_STATUTORY_EXPENSE_BPS: Long = 6_000L
    const val WHT_OTHER_INCOME_NAT_BPS: Long = 2_000L
    const val WHT_LOCAL_INCOME_SURTAX_BPS: Long = 1_000L
    const val WHT_SMALL_AMOUNT_EXEMPT_KRW: Long = 1_000L // 소득세법 §86(1): < 1,000 KRW exempt
    const val WHT_OTHER_INCOME_MIN_TAXABLE_KRW: Long = 50_000L // 소득세법 §84(3): <= 50,000 KRW exempt
    const val WHT_FILING_DAY_OF_NEXT_MONTH: Int = 10

    // Foreign Exchange Transactions Act & Commercial-Safe Official FX Stack (CS-040 / B4-Expanded Sweep 3)
    const val FX_RATE_SOURCE_ECOS_731Y001: String = "ECOS_731Y001"
    const val FX_RATE_SOURCE_KOREAEXIM_AP01: String = "KOREAEXIM_3068846_AP01"
    const val FX_RATE_SOURCE_UNIPASS_TRIF: String = "UNIPASS_15101230_TRIF"
    const val FX_RATE_SOURCE_IBK_15047817: String = "IBK_15047817"
    const val KOREAEXIM_AP01_HOST: String = "oapi.koreaexim.go.kr"
    const val UNIPASS_TRIF_API_PATH: String = "/1220000/retrieveTrifFxrtInfo/getRetrieveTrifFxrtInfo"
    val ALLOWED_OFFICIAL_FX_RATE_SOURCES: Set<String> = setOf(
        FX_RATE_SOURCE_ECOS_731Y001,
        FX_RATE_SOURCE_KOREAEXIM_AP01,
        FX_RATE_SOURCE_UNIPASS_TRIF,
        FX_RATE_SOURCE_IBK_15047817,
    )
    val SPOT_AND_CLOSING_FX_RATE_SOURCES: Set<String> = setOf(
        FX_RATE_SOURCE_ECOS_731Y001,
        FX_RATE_SOURCE_KOREAEXIM_AP01,
        FX_RATE_SOURCE_IBK_15047817,
    )
    const val FX_REGULATORY_THRESHOLD_USD_CENTS: Long = 500_000L // Strictly > $5,000.00

    // Commercial Act Art. 398 (상법 §398 자기거래)
    const val COMM_ACT_398_QUORUM_NUMERATOR: Int = 2
    const val COMM_ACT_398_QUORUM_DENOMINATOR: Int = 3

    // Subcontracting Act (하도급법 §§3, 9, 13, 13-2 & Act No. 21340 effective 2026-08-11)
    const val SUBCONTRACT_INSPECTION_DAYS: Long = 10L
    const val SUBCONTRACT_PAYMENT_DUE_DAYS: Long = 60L
    val ACT_21340_EFFECTIVE_DATE: LocalDate = LocalDate.of(2026, 8, 11)
    const val ACT_21340_GUARANTEE_EXEMPT_CAP_KRW: Long = 10_000_000L
    const val ACT_21340_MAJOR_ENERGY_THRESHOLD_BPS: Long = 1_000L
    const val SUBCONTRACT_LINKAGE_MIN_CONTRACT_KRW: Long = 100_000_000L
    const val SUBCONTRACT_LINKAGE_MIN_DURATION_DAYS: Long = 90L

    // Spec 11 v1.1 reversible statutory handoff cutoff
    const val ETAX_NEXT_DAY_CANCEL_CUTOFF_HOUR_KST: Int = 14
    const val ETAX_NEXT_DAY_CANCEL_CUTOFF_MINUTE_KST: Int = 30
    const val ETAX_IMMEDIATE_MODE_START_DAY: Int = 9
}

/**
 * Korean statutory public holiday calendar (`관공서의 공휴일에 관한 규정`) driving
 * `국세기본법 §5(1)` (`TAX_NTBA_5`) and `민법 §161` (`CIVIL_ACT_161`) next-business-day shifts.
 */
object KoreanHolidayCalendar {
    private val PUBLIC_HOLIDAYS: Set<LocalDate> = setOf(
        // 2025
        LocalDate.of(2025, 1, 1),
        LocalDate.of(2025, 1, 28), LocalDate.of(2025, 1, 29), LocalDate.of(2025, 1, 30),
        LocalDate.of(2025, 3, 1), LocalDate.of(2025, 3, 3),
        LocalDate.of(2025, 5, 5), LocalDate.of(2025, 5, 6),
        LocalDate.of(2025, 6, 6),
        LocalDate.of(2025, 8, 15),
        LocalDate.of(2025, 10, 3), LocalDate.of(2025, 10, 5), LocalDate.of(2025, 10, 6),
        LocalDate.of(2025, 10, 7), LocalDate.of(2025, 10, 8), LocalDate.of(2025, 10, 9),
        LocalDate.of(2025, 12, 25),
        // 2026
        LocalDate.of(2026, 1, 1),
        LocalDate.of(2026, 2, 16), LocalDate.of(2026, 2, 17), LocalDate.of(2026, 2, 18), // Seollal
        LocalDate.of(2026, 3, 1), LocalDate.of(2026, 3, 2), // Samiljeol + substitute
        LocalDate.of(2026, 5, 5), // Children's Day
        LocalDate.of(2026, 5, 24), LocalDate.of(2026, 5, 25), // Buddha's Birthday + substitute
        LocalDate.of(2026, 6, 3), // Local election day
        LocalDate.of(2026, 6, 6), // Memorial Day
        LocalDate.of(2026, 8, 15), LocalDate.of(2026, 8, 17), // Liberation Day + substitute
        LocalDate.of(2026, 9, 24), LocalDate.of(2026, 9, 25), LocalDate.of(2026, 9, 26), // Chuseok
        LocalDate.of(2026, 10, 3), LocalDate.of(2026, 10, 5), // National Foundation Day + substitute
        LocalDate.of(2026, 10, 9), // Hangul Day
        LocalDate.of(2026, 12, 25), // Christmas
        // 2027
        LocalDate.of(2027, 1, 1),
        LocalDate.of(2027, 2, 6), LocalDate.of(2027, 2, 7), LocalDate.of(2027, 2, 8), LocalDate.of(2027, 2, 9), // Seollal + sub
        LocalDate.of(2027, 3, 1),
        LocalDate.of(2027, 5, 5),
        LocalDate.of(2027, 5, 13), // Buddha's Birthday
        LocalDate.of(2027, 6, 6),
        LocalDate.of(2027, 8, 15), LocalDate.of(2027, 8, 16), // Liberation Day + sub
        LocalDate.of(2027, 9, 14), LocalDate.of(2027, 9, 15), LocalDate.of(2027, 9, 16), // Chuseok
        LocalDate.of(2027, 10, 3), LocalDate.of(2027, 10, 4), // National Foundation Day + sub
        LocalDate.of(2027, 10, 9), LocalDate.of(2027, 10, 11), // Hangul Day + sub
        LocalDate.of(2027, 12, 25), LocalDate.of(2027, 12, 27), // Christmas + sub
    )

    fun isBusinessDay(date: LocalDate): Boolean =
        date.dayOfWeek != DayOfWeek.SATURDAY &&
            date.dayOfWeek != DayOfWeek.SUNDAY &&
            date !in PUBLIC_HOLIDAYS

    /** 국세기본법 §5(1) & 민법 §161: shifts deadlines falling on weekends/holidays forward to next business day. */
    fun nextBusinessDayTaxNtba5(date: LocalDate): LocalDate {
        var cur = date
        while (!isBusinessDay(cur)) {
            cur = cur.plusDays(1)
        }
        return cur
    }

    fun etaxDeadlineForSupplyDate(supplyDate: LocalDate): LocalDate {
        val nextMonth = YearMonth.from(supplyDate).plusMonths(1)
        return nextBusinessDayTaxNtba5(nextMonth.atDay(KoreanStatutoryConstants.ETAX_ISSUE_DAY_OF_NEXT_MONTH))
    }

    fun withholdingDeadlineForPaymentDate(paymentDate: LocalDate): LocalDate {
        val nextMonth = YearMonth.from(paymentDate).plusMonths(1)
        return nextBusinessDayTaxNtba5(nextMonth.atDay(KoreanStatutoryConstants.WHT_FILING_DAY_OF_NEXT_MONTH))
    }

    fun vatPeriodEndDate(year: Int, quarter: Int): LocalDate {
        val endMonth = when (quarter) {
            1 -> 3
            2 -> 6
            3 -> 9
            4 -> 12
            else -> throw Layer0Error("ERR_INVALID_VAT_QUARTER", "Quarter must be 1..4, got $quarter")
        }
        return YearMonth.of(year, endMonth).atEndOfMonth()
    }

    /** 부가가치세법 §5(1): semi-annual statutory VAT taxable period (제1기 Jun 30, 제2기 Dec 31). */
    fun vatTaxablePeriodEndDate(supplyDate: LocalDate): LocalDate =
        if (supplyDate.monthValue <= 6) {
            LocalDate.of(supplyDate.year, 6, 30)
        } else {
            LocalDate.of(supplyDate.year, 12, 31)
        }

    fun vatReturnDeadlineForQuarter(year: Int, quarter: Int): LocalDate {
        val periodEnd = vatPeriodEndDate(year, quarter)
        val filingMonth = YearMonth.from(periodEnd).plusMonths(1)
        return nextBusinessDayTaxNtba5(filingMonth.atDay(KoreanStatutoryConstants.VAT_RETURN_DAY_OF_FOLLOWING_MONTH))
    }

    /** 부가가치세법 시행령 §70(1) 제4호: 25 days after semi-annual 과세기간 end, shifted via 국세기본법 §5(1). */
    fun postLocalLcDeadlineForSupplyDate(supplyDate: LocalDate): LocalDate {
        val taxablePeriodEnd = vatTaxablePeriodEndDate(supplyDate)
        return nextBusinessDayTaxNtba5(taxablePeriodEnd.plusDays(KoreanStatutoryConstants.POST_LOCAL_LC_WINDOW_DAYS))
    }

    fun postLocalLcDeadlineForQuarter(year: Int, quarter: Int): LocalDate =
        postLocalLcDeadlineForSupplyDate(vatPeriodEndDate(year, quarter))

    fun vatQuarterLabel(date: LocalDate): String {
        val q = ((date.monthValue - 1) / 3) + 1
        return "${date.year}-Q$q"
    }
}

/**
 * D3 Commercial Parameter Keys: every key ships strictly NULL in Layer 1 (공정거래법 §40(1)9).
 */
enum class CommercialParamKey(val key: String, val moduleId: String, val valueType: String) {
    AP_PRICE_VARIANCE_TOLERANCE_BPS("ap_price_variance_tolerance_bps", Layer1AccountingModule.MOD_FN01_AP, "BPS_INT"),
    AP_QTY_VARIANCE_TOLERANCE_BPS("ap_qty_variance_tolerance_bps", Layer1AccountingModule.MOD_FN01_AP, "BPS_INT"),
    AR_CREDIT_LIMIT_MINOR("ar_credit_limit_minor", Layer1AccountingModule.MOD_FN05_AR_CASH, "INT64_MINOR"),
    SALES_MARGIN_FLOOR_BPS("sales_margin_floor_bps", Layer1AccountingModule.MOD_SL03_AR_SALES, "BPS_INT"),
    DEFAULT_PAYMENT_TERMS_DAYS("default_payment_terms_days", Layer1AccountingModule.MOD_FN01_AP, "DAYS_INT"),
    JEONGYEOL_SINGLE_CAP_MINOR("jeongyeol_single_cap_minor", Layer1AccountingModule.MOD_FN01_AP, "INT64_MINOR"),
    JEONGYEOL_ROLLING_24H_CAP_MINOR("jeongyeol_rolling_24h_cap_minor", Layer1AccountingModule.MOD_FN01_AP, "INT64_MINOR"),
    JEONGYEOL_ROLLING_30D_CAP_MINOR("jeongyeol_rolling_30d_cap_minor", Layer1AccountingModule.MOD_FN01_AP, "INT64_MINOR"),
    NETTING_PRIORITY_ORDER("netting_priority_order", Layer1AccountingModule.MOD_FN01_AP, "JSON_SCHEDULE"),
    REBATE_TIER_SCHEDULE("rebate_tier_schedule", Layer1AccountingModule.MOD_FN01_AP, "JSON_SCHEDULE"),
}

data class Layer1ParameterDefinition(
    val paramKey: String,
    val moduleId: String,
    val paramClass: String,
    val valueType: String,
    val statuteRef: String?,
    val defaultValue: Any?,
)

/**
 * D3 Clean-Room Policy Store: enforces strictly NULL Layer-1 commercial defaults and fail-closed
 * `ERR_POLICY_UNCONFIGURED` until each tenant configures its own values via CFO 5D approval.
 */
object Layer1PolicyStore {
    val SHIPPED_COMMERCIAL_SCHEMA: List<Layer1ParameterDefinition> = CommercialParamKey.entries.map {
        Layer1ParameterDefinition(
            paramKey = it.key,
            moduleId = it.moduleId,
            paramClass = "COMMERCIAL",
            valueType = it.valueType,
            statuteRef = null,
            defaultValue = null,
        )
    }

    val REQUIRED_MODULE_PARAMS: Map<String, List<CommercialParamKey>> = mapOf(
        Layer1AccountingModule.MOD_FN01_AP to listOf(
            CommercialParamKey.AP_PRICE_VARIANCE_TOLERANCE_BPS,
            CommercialParamKey.AP_QTY_VARIANCE_TOLERANCE_BPS,
            CommercialParamKey.DEFAULT_PAYMENT_TERMS_DAYS,
            CommercialParamKey.JEONGYEOL_SINGLE_CAP_MINOR,
            CommercialParamKey.JEONGYEOL_ROLLING_24H_CAP_MINOR,
            CommercialParamKey.JEONGYEOL_ROLLING_30D_CAP_MINOR,
        ),
        Layer1AccountingModule.MOD_FN05_AR_CASH to listOf(
            CommercialParamKey.AR_CREDIT_LIMIT_MINOR,
        ),
        Layer1AccountingModule.MOD_SL03_AR_SALES to listOf(
            CommercialParamKey.SALES_MARGIN_FLOOR_BPS,
        ),
    )

    fun assertNoLayer1CommercialDefaults(definitions: Collection<Layer1ParameterDefinition>) {
        for (def in definitions) {
            if (def.paramClass == "COMMERCIAL" && def.defaultValue != null) {
                throw Layer0Error(
                    "ERR_L1_COMMERCIAL_DEFAULT_FORBIDDEN",
                    "Layer-1 commercial parameter '${def.paramKey}' MUST ship NULL (got ${def.defaultValue})",
                )
            }
            if (def.paramClass == "STATUTORY" && (def.defaultValue == null || def.statuteRef.isNullOrBlank())) {
                throw Layer0Error(
                    "ERR_STATUTORY_CONSTANT_INCOMPLETE",
                    "Statutory parameter '${def.paramKey}' requires populated value and statute_ref",
                )
            }
        }
    }

    fun configureEntityParam(
        conn: Connection,
        entityId: EntityId,
        paramKey: CommercialParamKey,
        valueMap: Map<String, Any?>,
        cfoApprovalActId: UUID,
        validFromSeq: Long,
        unitCode: String? = null,
        unitScale: Short? = null,
    ): UUID {
        CanonicalJson.assertNoFloats(valueMap)
        Layer1PeriodLockGuard.assertCfo5dHumanAct(conn, entityId, cfoApprovalActId)
        val valueJson = CanonicalJson.serialize(valueMap)

        conn.prepareStatement(
            """
            UPDATE l1_acct.entity_commercial_param
            SET valid_to_seq = ?
            WHERE entity_id = ? AND module_id = ? AND param_key = ? AND valid_to_seq IS NULL
            """.trimIndent(),
        ).use { ps ->
            ps.setLong(1, validFromSeq)
            ps.setString(2, entityId.value)
            ps.setString(3, paramKey.moduleId)
            ps.setString(4, paramKey.key)
            ps.executeUpdate()
        }

        val rowId = UUID.randomUUID()
        conn.prepareStatement(
            """
            INSERT INTO l1_acct.entity_commercial_param
                (row_id, entity_id, module_id, param_key, value_json, unit_code, unit_scale, cfo_approval_act_id, valid_from_seq)
            VALUES (?,?,?,?,?::jsonb,?,?,?,?)
            """.trimIndent(),
        ).use { ps ->
            ps.setObject(1, rowId)
            ps.setString(2, entityId.value)
            ps.setString(3, paramKey.moduleId)
            ps.setString(4, paramKey.key)
            ps.setString(5, valueJson)
            ps.setString(6, unitCode)
            if (unitScale != null) ps.setShort(7, unitScale) else ps.setNull(7, java.sql.Types.SMALLINT)
            ps.setObject(8, cfoApprovalActId)
            ps.setLong(9, validFromSeq)
            ps.executeUpdate()
        }
        return rowId
    }

    fun getEntityParamJsonOrNull(conn: Connection, entityId: EntityId, paramKey: CommercialParamKey): String? {
        conn.prepareStatement(
            """
            SELECT value_json::text
            FROM l1_acct.entity_commercial_param
            WHERE entity_id = ? AND param_key = ? AND valid_to_seq IS NULL
            ORDER BY valid_from_seq DESC LIMIT 1
            """.trimIndent(),
        ).use { ps ->
            ps.setString(1, entityId.value)
            ps.setString(2, paramKey.key)
            ps.executeQuery().use { rs ->
                return if (rs.next()) rs.getString(1) else null
            }
        }
    }

    fun requireLongParam(conn: Connection, entityId: EntityId, paramKey: CommercialParamKey, field: String): Long {
        val raw = getEntityParamJsonOrNull(conn, entityId, paramKey)
            ?: throw Layer0Error(
                "ERR_POLICY_UNCONFIGURED",
                "Commercial parameter '${paramKey.key}' is NULL/unconfigured for entity '${entityId.value}' (D3)",
            )
        val node = CanonicalJson.mapper.readTree(raw)
        val fieldNode = node.get(field)
        if (fieldNode == null || !fieldNode.isIntegralNumber) {
            throw Layer0Error(
                "ERR_POLICY_UNCONFIGURED",
                "Commercial parameter '${paramKey.key}.$field' missing integer value for entity '${entityId.value}'",
            )
        }
        return fieldNode.asLong()
    }

    fun getEntityParamJsonOrNull(exec: ModuleTxExecutor, entityId: EntityId, paramKey: CommercialParamKey): String? =
        exec.queryReadOnly(
            sql = """
                SELECT value_json::text
                FROM l1_acct.entity_commercial_param
                WHERE entity_id = ? AND param_key = ? AND valid_to_seq IS NULL
                ORDER BY valid_from_seq DESC LIMIT 1
            """.trimIndent(),
            binder = { ps ->
                ps.setString(1, entityId.value)
                ps.setString(2, paramKey.key)
            },
            mapper = { rs -> if (rs.next()) rs.getString(1) else null },
        )

    fun requireLongParam(exec: ModuleTxExecutor, entityId: EntityId, paramKey: CommercialParamKey, field: String): Long {
        val raw = getEntityParamJsonOrNull(exec, entityId, paramKey)
            ?: throw Layer0Error(
                "ERR_POLICY_UNCONFIGURED",
                "Commercial parameter '${paramKey.key}' is NULL/unconfigured for entity '${entityId.value}' (D3)",
            )
        val node = CanonicalJson.mapper.readTree(raw)
        val fieldNode = node.get(field)
        if (fieldNode == null || !fieldNode.isIntegralNumber) {
            throw Layer0Error(
                "ERR_POLICY_UNCONFIGURED",
                "Commercial parameter '${paramKey.key}.$field' missing integer value for entity '${entityId.value}'",
            )
        }
        return fieldNode.asLong()
    }

    fun assertModuleReadyForLiveActivation(conn: Connection, entityId: EntityId, moduleId: String) {
        val required = REQUIRED_MODULE_PARAMS[moduleId].orEmpty()
        val missing = required.filter { getEntityParamJsonOrNull(conn, entityId, it) == null }
        if (missing.isNotEmpty()) {
            throw Layer0Error(
                "ERR_POLICY_UNCONFIGURED",
                "Module '$moduleId' cannot activate LIVE for '${entityId.value}'; unconfigured commercial params: ${missing.map { it.key }}",
            )
        }
    }
}

/**
 * Centralized atomic in-transaction period lock, 5D CFO act verification, and monotonic event timestamp guard.
 * Always invoked inside `WriteGate.submit`'s `preCommitHook` (under the entity chain-head advisory lock).
 */
object Layer1PeriodLockGuard {
    private val STATE_ORDER: Map<String, Int> = mapOf(
        "OPEN" to 0,
        "CLOSING" to 1,
        "CLOSED" to 2,
        "CLOSED_CORRECTION_WINDOW" to 2,
        "FILED_LOCKED" to 3,
    )

    private val HARD_LOCKED_CLOSED_STATES: Set<String> = setOf(
        "CLOSED",
        "CLOSED_CORRECTION_WINDOW",
        "FILED_LOCKED",
    )

    fun isClosedState(state: String): Boolean = state in HARD_LOCKED_CLOSED_STATES

    fun lookupPeriodState(conn: Connection, entityId: EntityId, bookId: String, period: PeriodId): String {
        conn.prepareStatement(
            """
            SELECT state FROM public.period
            WHERE entity_id = ? AND book_id = ? AND period_id = ? AND valid_to_seq IS NULL
            ORDER BY valid_from_seq DESC LIMIT 1
            """.trimIndent(),
        ).use { ps ->
            ps.setString(1, entityId.value)
            ps.setString(2, bookId)
            ps.setString(3, period.value)
            ps.executeQuery().use { rs ->
                return if (rs.next()) rs.getString(1) else "OPEN"
            }
        }
    }

    /**
     * WR-01: zero-exception hard-locked closed months. Any closed period (`CLOSED`,
     * `CLOSED_CORRECTION_WINDOW`, or `FILED_LOCKED`) unconditionally rejects direct postings—even by
     * a CFO with HW 2FA. Adjustments must be posted as next-open-period reversing/adjusting entries.
     */
    fun assertPeriodWritableInTx(
        conn: Connection,
        entityId: EntityId,
        bookId: String,
        period: PeriodId,
        actor: ActorRef,
        allowClosing: Boolean = false,
    ): String {
        val state = lookupPeriodState(conn, entityId, bookId, period)
        when (state) {
            "FILED_LOCKED" -> throw Layer0Error(
                "ERR_PERIOD_FILED_LOCKED",
                "WR-01 hard-locked closed period '${period.value}' ($bookId) is permanently FILED_LOCKED; post adjustments in next OPEN period (actor=${actor.seatId})",
            )
            "CLOSED", "CLOSED_CORRECTION_WINDOW" -> throw Layer0Error(
                "ERR_PERIOD_CLOSED_FOR_ROUTINE_POST",
                "WR-01 hard-locked closed period '${period.value}' ($bookId, state=$state) forbids direct posting (even with CFO 2FA); post reversing/adjusting entry in next OPEN period",
            )
            "CLOSING" -> {
                if (!allowClosing) {
                    throw Layer0Error(
                        "ERR_PERIOD_CLOSING_ROUTINE_BLOCKED",
                        "Routine operational posting forbidden while period '${period.value}' ($bookId) is CLOSING",
                    )
                }
            }
        }
        return state
    }

    private fun parsePeriodChronology(period: PeriodId): Triple<Int, Int, Int> {
        val parts = period.value.split("-ADJ")
        val ym = parts[0]
        val year = ym.substring(0, 4).toInt()
        val month = ym.substring(5, 7).toInt()
        val adj = if (parts.size > 1) parts[1].toInt() else 0
        return Triple(year, month, adj)
    }

    private fun isStrictlyLaterPeriod(openPeriod: PeriodId, closedPeriod: PeriodId): Boolean {
        val (oy, om, oAdj) = parsePeriodChronology(openPeriod)
        val (cy, cm, cAdj) = parsePeriodChronology(closedPeriod)
        return when {
            oy != cy -> oy > cy
            om != cm -> om > cm
            else -> oAdj > cAdj
        }
    }

    fun assertClosedPeriodReferenceInTx(
        conn: Connection,
        entityId: EntityId,
        bookId: String,
        openPeriod: PeriodId,
        closedPeriod: PeriodId,
        referencedEventId: UUID,
    ) {
        if (!isStrictlyLaterPeriod(openPeriod, closedPeriod)) {
            throw Layer0Error(
                "ERR_INVALID_ADJUSTMENT_REF",
                "WR-01 requires closed-month adjusting/reversing entry period '${openPeriod.value}' to be strictly later than closed period '${closedPeriod.value}' ($bookId)",
            )
        }
        val closedState = lookupPeriodState(conn, entityId, bookId, closedPeriod)
        if (!isClosedState(closedState)) {
            throw Layer0Error(
                "ERR_INVALID_ADJUSTMENT_REF",
                "Next-open-period closed-month adjustment requires referenced period '${closedPeriod.value}' ($bookId) to be closed, got state='$closedState'",
            )
        }
        val exists = conn.prepareStatement(
            "SELECT 1 FROM public.event WHERE entity_id = ? AND book_id = ? AND attributed_period = ? AND event_id = ? LIMIT 1",
        ).use { ps ->
            ps.setString(1, entityId.value)
            ps.setString(2, bookId)
            ps.setString(3, closedPeriod.value)
            ps.setObject(4, referencedEventId)
            ps.executeQuery().use { rs -> rs.next() }
        }
        if (!exists) {
            throw Layer0Error(
                "ERR_EVENT_NOT_FOUND",
                "Referenced closed-period event $referencedEventId does not exist in '${closedPeriod.value}' ($bookId)",
            )
        }
    }

    fun assertPeriodTransitionAllowedInTx(
        conn: Connection,
        entityId: EntityId,
        bookId: String,
        period: PeriodId,
        targetState: String,
        actor: ActorRef,
    ): String {
        val targetOrder = STATE_ORDER[targetState]
            ?: throw Layer0Error("ERR_INVALID_PERIOD_STATE", "Unknown period state '$targetState'")
        if (actor.actorKind != ActorKind.HUMAN) {
            throw Layer0Error("ERR_AGENT_NO_JEONGYEOL", "Agents cannot transition accounting period states")
        }
        if (targetState in setOf("CLOSED", "CLOSED_CORRECTION_WINDOW", "FILED_LOCKED") && !actor.hw2faVerified) {
            throw Layer0Error("ERR_HW_2FA_REQUIRED", "Transitioning period '${period.value}' to $targetState requires CFO 5D hw2fa")
        }

        val currentState = lookupPeriodState(conn, entityId, bookId, period)
        if (currentState == "FILED_LOCKED") {
            throw Layer0Error("ERR_PERIOD_FILED_LOCKED", "Period '${period.value}' ($bookId) is permanently FILED_LOCKED")
        }
        if (currentState in HARD_LOCKED_CLOSED_STATES && targetState in setOf("OPEN", "CLOSING")) {
            throw Layer0Error(
                "ERR_INVALID_PERIOD_TRANSITION",
                "WR-01 zero-exception closed-month lock forbids reopening closed period '${period.value}' ($bookId, state=$currentState) to '$targetState'",
            )
        }
        val currentOrder = STATE_ORDER[currentState] ?: 0
        if (targetOrder <= currentOrder) {
            throw Layer0Error(
                "ERR_INVALID_PERIOD_TRANSITION",
                "Period '${period.value}' ($bookId) cannot transition backward/no-op from $currentState to $targetState",
            )
        }

        if (bookId == "STATUTORY" && targetState in setOf("CLOSING", "CLOSED_CORRECTION_WINDOW", "FILED_LOCKED")) {
            val tbDrift = conn.prepareStatement(
                """
                SELECT COALESCE(SUM(functional_amount), 0)
                FROM public.ledger_leg
                WHERE entity_id = ? AND book_id = ? AND attributed_period = ? AND resource_class = 'CURRENCY'
                """.trimIndent(),
            ).use { ps ->
                ps.setString(1, entityId.value)
                ps.setString(2, bookId)
                ps.setString(3, period.value)
                ps.executeQuery().use { rs -> rs.next(); rs.getLong(1) }
            }
            if (tbDrift != 0L) {
                throw Layer0Error("ERR_NON_ZERO_SUM_UNIT_LEGS", "Cannot close period '${period.value}' with TB drift $tbDrift")
            }
            if (targetState in setOf("CLOSED_CORRECTION_WINDOW", "FILED_LOCKED")) {
                val clearingNet = conn.prepareStatement(
                    """
                    SELECT COALESCE(SUM(txn_balance), 0)
                    FROM public.balance_current
                    WHERE entity_id = ? AND book_id = 'PHYSICAL' AND resource_class = 'INVENTORY_LOT'
                      AND account_or_bin_id = ?
                    """.trimIndent(),
                ).use { ps ->
                    ps.setString(1, entityId.value)
                    ps.setString(2, KoreanAccounts.PHYSICAL_VIRTUAL_CLEARING_BIN)
                    ps.executeQuery().use { rs -> rs.next(); rs.getLong(1) }
                }
                if (clearingNet != 0L) {
                    throw Layer0Error(
                        "ERR_UNRESOLVED_NEGATIVE_STOCK_BEFORE_CLOSE",
                        "Cannot lock period '${period.value}' while provisional clearing bin '${KoreanAccounts.PHYSICAL_VIRTUAL_CLEARING_BIN}' has unresolved balance $clearingNet",
                    )
                }
            }
        }
        return currentState
    }

    fun assertCfo5dHumanAct(conn: Connection, entityId: EntityId, actId: UUID) {
        conn.prepareStatement(
            """
            SELECT 1 FROM t3.sealed_act
            WHERE act_id = ? AND entity_id = ? AND ui_lane_label = '5D'
              AND actor_ref_json->>'actor_kind' = 'HUMAN'
            """.trimIndent(),
        ).use { ps ->
            ps.setObject(1, actId)
            ps.setString(2, entityId.value)
            ps.executeQuery().use { rs ->
                if (!rs.next()) {
                    throw Layer0Error(
                        "ERR_CFO_5D_APPROVAL_ACT_REQUIRED",
                        "Policy/valuation configuration requires a sealed human 5D act for entity '${entityId.value}' (got $actId)",
                    )
                }
            }
        }
    }

    fun lookupPeriodState(exec: ModuleTxExecutor, entityId: EntityId, bookId: String, period: PeriodId): String =
        exec.queryReadOnly(
            sql = """
                SELECT state FROM public.period
                WHERE entity_id = ? AND book_id = ? AND period_id = ? AND valid_to_seq IS NULL
                ORDER BY valid_from_seq DESC LIMIT 1
            """.trimIndent(),
            binder = { ps ->
                ps.setString(1, entityId.value)
                ps.setString(2, bookId)
                ps.setString(3, period.value)
            },
            mapper = { rs -> if (rs.next()) rs.getString(1) else "OPEN" },
        )

    fun assertPeriodWritableInTx(
        exec: ModuleTxExecutor,
        entityId: EntityId,
        bookId: String,
        period: PeriodId,
        actor: ActorRef,
        allowClosing: Boolean = false,
    ): String {
        val state = lookupPeriodState(exec, entityId, bookId, period)
        when (state) {
            "FILED_LOCKED" -> throw Layer0Error(
                "ERR_PERIOD_FILED_LOCKED",
                "WR-01 hard-locked closed period '${period.value}' ($bookId) is permanently FILED_LOCKED; post adjustments in next OPEN period (actor=${actor.seatId})",
            )
            "CLOSED", "CLOSED_CORRECTION_WINDOW" -> throw Layer0Error(
                "ERR_PERIOD_CLOSED_FOR_ROUTINE_POST",
                "WR-01 hard-locked closed period '${period.value}' ($bookId, state=$state) forbids direct posting (even with CFO 2FA); post reversing/adjusting entry in next OPEN period",
            )
            "CLOSING" -> {
                if (!allowClosing) {
                    throw Layer0Error(
                        "ERR_PERIOD_CLOSING_ROUTINE_BLOCKED",
                        "Routine operational posting forbidden while period '${period.value}' ($bookId) is CLOSING",
                    )
                }
            }
        }
        return state
    }

    fun lookupEventRecordedAt(exec: ModuleTxExecutor, entityId: EntityId, period: PeriodId, eventId: UUID): Instant =
        exec.queryReadOnly(
            sql = "SELECT recorded_at FROM public.event WHERE entity_id = ? AND attributed_period = ? AND event_id = ?",
            binder = { ps ->
                ps.setString(1, entityId.value)
                ps.setString(2, period.value)
                ps.setObject(3, eventId)
            },
            mapper = { rs ->
                if (!rs.next()) {
                    throw Layer0Error("ERR_EVENT_NOT_FOUND", "Event $eventId not found in period '${period.value}'")
                }
                rs.getTimestamp(1).toInstant()
            },
        )

    fun lookupEventRecordedAt(conn: Connection, entityId: EntityId, period: PeriodId, eventId: UUID): Instant {
        conn.prepareStatement(
            "SELECT recorded_at FROM public.event WHERE entity_id = ? AND attributed_period = ? AND event_id = ?",
        ).use { ps ->
            ps.setString(1, entityId.value)
            ps.setString(2, period.value)
            ps.setObject(3, eventId)
            ps.executeQuery().use { rs ->
                if (!rs.next()) {
                    throw Layer0Error("ERR_EVENT_NOT_FOUND", "Event $eventId not found in period '${period.value}'")
                }
                return rs.getTimestamp(1).toInstant()
            }
        }
    }
}

/**
 * Subcontracting Act (하도급법) & Act No. 21340 (법률 제21340호, effective 2026-08-11) statutory guard for FN-01.
 */
data class SubcontractComplianceInput(
    val isSubcontract: Boolean,
    val isConstructionSubcontract: Boolean = false,
    val contractSignedOn: LocalDate? = null,
    val workStartedOn: LocalDate? = null,
    val deliveryReceivedOn: LocalDate? = null,
    val inspectionNotifiedOn: LocalDate? = null,
    val scheduledPaymentOn: LocalDate? = null,
    val contractAmountKrw: Long = 0L,
    val contractDurationDays: Long = 0L,
    val hasPaymentGuarantee: Boolean = false,
    val energyCostShareBps: Long = 0L,
    val hasPriceLinkageClause: Boolean = false,
)

data class SubcontractComplianceResult(
    val violationFlags: List<String>,
    val paymentDueDate: LocalDate?,
)

object SubcontractAct21340Guard {
    fun evaluate(input: SubcontractComplianceInput): SubcontractComplianceResult {
        if (!input.isSubcontract) return SubcontractComplianceResult(emptyList(), null)
        val flags = mutableListOf<String>()

        if (input.contractSignedOn == null) {
            throw Layer0Error(
                "ERR_SUBCONTRACT_WRITTEN_CONTRACT_REQUIRED",
                "Subcontracting Act Art. 3 forbids executing subcontract AP without a signed written contract",
            )
        }
        if (input.workStartedOn != null && input.contractSignedOn.isAfter(input.workStartedOn)) {
            flags.add("SUBCONTRACT_ART3_LATE_WRITTEN_CONTRACT")
        }

        // 하도급법 §9: written inspection result notice due within 10 days of delivery receipt.
        val inspectionDue = input.deliveryReceivedOn?.plusDays(KoreanStatutoryConstants.SUBCONTRACT_INSPECTION_DAYS)
        if (inspectionDue != null && input.inspectionNotifiedOn != null && input.inspectionNotifiedOn.isAfter(inspectionDue)) {
            flags.add("SUBCONTRACT_ART9_LATE_INSPECTION_NOTICE")
        }

        val dueDate = input.deliveryReceivedOn?.let {
            KoreanHolidayCalendar.nextBusinessDayTaxNtba5(it.plusDays(KoreanStatutoryConstants.SUBCONTRACT_PAYMENT_DUE_DAYS))
        }
        if (dueDate != null && input.scheduledPaymentOn != null && input.scheduledPaymentOn.isAfter(dueDate)) {
            flags.add("SUBCONTRACT_ART13_PAYMENT_EXCEEDS_60D")
        }

        if (!input.contractSignedOn.isBefore(KoreanStatutoryConstants.ACT_21340_EFFECTIVE_DATE)) {
            if (input.isConstructionSubcontract &&
                input.contractAmountKrw > KoreanStatutoryConstants.ACT_21340_GUARANTEE_EXEMPT_CAP_KRW &&
                !input.hasPaymentGuarantee
            ) {
                throw Layer0Error(
                    "ERR_ACT21340_PAYMENT_GUARANTEE_REQUIRED",
                    "Act No. 21340 (Subcontracting Act Art. 13-2) requires payment guarantee for construction subcontract > 10,000,000 KRW",
                )
            }
            if (input.contractAmountKrw > KoreanStatutoryConstants.SUBCONTRACT_LINKAGE_MIN_CONTRACT_KRW &&
                input.contractDurationDays > KoreanStatutoryConstants.SUBCONTRACT_LINKAGE_MIN_DURATION_DAYS &&
                input.energyCostShareBps >= KoreanStatutoryConstants.ACT_21340_MAJOR_ENERGY_THRESHOLD_BPS &&
                !input.hasPriceLinkageClause
            ) {
                flags.add("ACT21340_MAJOR_ENERGY_LINKAGE_CLAUSE_MISSING")
            }
        }
        return SubcontractComplianceResult(flags, dueDate)
    }
}
