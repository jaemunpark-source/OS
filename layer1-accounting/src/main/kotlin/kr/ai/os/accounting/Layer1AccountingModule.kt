package kr.ai.os.accounting

import kr.ai.os.core.DatabasePool
import kr.ai.os.core.PgConfig
import java.sql.DriverManager

object Layer1AccountingModule {
    const val MODULE_ID: String = ":layer1-accounting"
    const val PACK_ID_STATUTORY: String = "vendor.kr_statutory.v1"
    const val PACK_ID_FINANCE: String = "vendor.finance.v1"
    const val MOD_TX01_GL_CLOSE: String = "TX-01"
    const val MOD_TX02_VAT: String = "TX-02"
    const val MOD_TX03A_COGS: String = "TX-03a"
    const val MOD_FN01_AP: String = "FN-01"
    const val MOD_FN04_PAYOUT: String = "FN-04"
    const val MOD_FN05_AR_CASH: String = "FN-05"
    const val MOD_SL03_AR_SALES: String = "SL-03"
    const val MOD_CS040_FX: String = "CS-040"
    const val MOD_CS051_WHT: String = "CS-051"
    const val MOD_FA01_FIXED_ASSETS: String = "FA-01"
}

/**
 * Standard K-GAAP Chart of Accounts & physical clearing bins for Layer-1 Korean accounting.
 */
object KoreanAccounts {
    const val CASH_BANK = "10100_CASH_BANK"
    const val AR_TRADE = "10800_AR_TRADE"
    const val ADVANCE_OVERPAYMENT_AR = "11400_ADVANCE_OVERPAYMENT_AR"
    const val VAT_INPUT = "13500_VAT_INPUT"
    const val INVENTORY = "14600_INVENTORY"
    const val AP_TRADE = "25100_AP_TRADE"
    const val WITHHOLDING_NAT_PAYABLE = "25400_WITHHOLDING_NAT_PAYABLE"
    const val WITHHOLDING_LOCAL_PAYABLE = "25410_WITHHOLDING_LOCAL_PAYABLE"
    const val VAT_OUTPUT = "25500_VAT_OUTPUT"
    const val SALES_REVENUE = "40100_SALES_REVENUE"
    const val EXPORT_REVENUE_ZERO_VAT = "40200_EXPORT_REVENUE_ZERO_VAT"
    const val COGS = "50100_COGS"
    const val INVENTORY_SHRINKAGE_LOSS = "51100_INVENTORY_SHRINKAGE_LOSS"
    const val INVENTORY_SURPLUS_GAIN = "51200_INVENTORY_SURPLUS_GAIN"
    const val CONTRACTOR_SERVICE_EXPENSE = "61100_CONTRACTOR_SERVICE_EXPENSE"
    const val FX_GAIN_REALIZED = "71100_FX_GAIN_REALIZED"
    const val FX_GAIN_UNREALIZED = "71200_FX_GAIN_UNREALIZED"
    const val FX_LOSS_REALIZED = "72100_FX_LOSS_REALIZED"
    const val FX_LOSS_UNREALIZED = "72200_FX_LOSS_UNREALIZED"
    const val POST_CASH_RECOVERY_OFFSET = "71900_OVERPAYMENT_RECOVERY_OFFSET"

    const val PHYSICAL_WAREHOUSE_MAIN = "WH_MAIN"
    const val PHYSICAL_VENDOR_SUPPLY_BIN = "V_VENDOR_SUPPLY_CLEARING"
    const val PHYSICAL_CUSTOMER_SHIP_BIN = "V_CUSTOMER_SHIP_CLEARING"
    const val PHYSICAL_VIRTUAL_CLEARING_BIN = "99100_INVENTORY_CLEARING_BIN"
    const val PHYSICAL_STOCK_ADJ_BIN = "V_STOCK_COUNT_ADJUSTMENT"
}

/**
 * Applies additive Layer-1 accounting DDL (`schema_layer1_v1.sql`) on top of frozen `:core-layer0` schema_v52.sql
 * without mutating any Layer-0 base table.
 */
object Layer1AccountingSchema {
    fun bootstrap(cfg: PgConfig, resetLayer1: Boolean = false) {
        val ddl = requireNotNull(
            Layer1AccountingSchema::class.java.getResourceAsStream("/sql/schema_layer1_v1.sql"),
        ) { "Missing /sql/schema_layer1_v1.sql resource" }.bufferedReader().readText()

        DriverManager.getConnection(cfg.jdbcUrl(), cfg.superUser, cfg.superPassword).use { adminConn ->
            adminConn.autoCommit = false
            adminConn.createStatement().use { st ->
                if (resetLayer1) {
                    st.execute("DROP SCHEMA IF EXISTS l1_acct CASCADE")
                }
                st.execute(ddl)
                st.execute("REVOKE ALL ON SCHEMA l1_acct FROM PUBLIC")
                st.execute("REVOKE ALL ON ALL TABLES IN SCHEMA l1_acct FROM PUBLIC, ${cfg.writerRole}")
                st.execute("GRANT USAGE ON SCHEMA l1_acct TO ${cfg.writerRole}")
                st.execute("GRANT SELECT, INSERT, UPDATE ON ALL TABLES IN SCHEMA l1_acct TO ${cfg.writerRole}")

                st.execute("REVOKE ALL ON SCHEMA l1_acct FROM ${cfg.readerRole}")
                st.execute("GRANT USAGE ON SCHEMA l1_acct TO ${cfg.readerRole}")
                st.execute(
                    """
                    GRANT SELECT ON
                        l1_acct.l1_parameter_catalog,
                        l1_acct.v_trial_balance_period,
                        l1_acct.v_vat_quarter_summary,
                        l1_acct.v_withholding_monthly_summary,
                        l1_acct.v_physical_inventory_position
                    TO ${cfg.readerRole}
                    """.trimIndent(),
                )
                DatabasePool.enforcePostExtensionPrivilegeLockdown(st, cfg)
            }
            adminConn.commit()
        }
    }
}
