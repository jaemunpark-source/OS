-- Forward Migration V004: Fail-Closed FORCE ROW LEVEL SECURITY across all 15 `onboarding.*` tables (B-03),
-- composite tenant FK on `rule_reply_voucher_transform`, TX-03a staging batch ref, and strict SQL CHECK invariants (B-09, B-10, M-08).
-- Strictly additive & forward-only in schema `onboarding`; zero mutations to `:core-layer0` 41-table schema_v52.sql.

-- 1. TX-03a read-only staging batch reference on `onboarding.plant_ingest_batch` (B-10)
ALTER TABLE onboarding.plant_ingest_batch
    ADD COLUMN IF NOT EXISTS tx03a_staging_batch_ref TEXT;

-- 2. Composite tenant parent FK on `onboarding.rule_reply_voucher_transform`
--    and fail-closed CHECK invariants on `plant_cogs_lot_staging`, `sw00_scan_run`, `sbs_reconciliation_run`.
DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE conname = 'uq_rule_reply_comp_entity_id'
          AND conrelid = 'onboarding.rule_reply_compilation'::regclass
    ) THEN
        ALTER TABLE onboarding.rule_reply_compilation
            ADD CONSTRAINT uq_rule_reply_comp_entity_id UNIQUE (entity_id, compilation_id);
    END IF;

    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE conname = 'fk_rule_reply_xform_comp_tenant'
          AND conrelid = 'onboarding.rule_reply_voucher_transform'::regclass
    ) THEN
        ALTER TABLE onboarding.rule_reply_voucher_transform
            ADD CONSTRAINT fk_rule_reply_xform_comp_tenant
            FOREIGN KEY (entity_id, compilation_ref)
            REFERENCES onboarding.rule_reply_compilation(entity_id, compilation_id) NOT VALID;
        ALTER TABLE onboarding.rule_reply_voucher_transform
            VALIDATE CONSTRAINT fk_rule_reply_xform_comp_tenant;
    END IF;

    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE conname = 'chk_plant_qty_positive_and_scrap_bounded'
          AND conrelid = 'onboarding.plant_cogs_lot_staging'::regclass
    ) THEN
        ALTER TABLE onboarding.plant_cogs_lot_staging
            ADD CONSTRAINT chk_plant_qty_positive_and_scrap_bounded
            CHECK (qty_minor > 0 AND scrap_qty_minor <= qty_minor) NOT VALID;
        ALTER TABLE onboarding.plant_cogs_lot_staging
            VALIDATE CONSTRAINT chk_plant_qty_positive_and_scrap_bounded;
    END IF;

    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE conname = 'chk_sw00_red_zeroes_headline_tiers_and_ebit'
          AND conrelid = 'onboarding.sw00_scan_run'::regclass
    ) THEN
        ALTER TABLE onboarding.sw00_scan_run
            ADD CONSTRAINT chk_sw00_red_zeroes_headline_tiers_and_ebit
            CHECK (
                bouncer_tier <> 'RED'
                OR (
                    tier1_settled_hard_won_krw = 0
                    AND tier2_working_capital_krw = 0
                    AND tier3_control_exposure_krw = 0
                    AND ebit_krw = 0
                )
            ) NOT VALID;
        ALTER TABLE onboarding.sw00_scan_run
            VALIDATE CONSTRAINT chk_sw00_red_zeroes_headline_tiers_and_ebit;
    END IF;

    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE conname = 'chk_sbs_clean_requires_tb_verified'
          AND conrelid = 'onboarding.sbs_reconciliation_run'::regclass
    ) THEN
        ALTER TABLE onboarding.sbs_reconciliation_run
            ADD CONSTRAINT chk_sbs_clean_requires_tb_verified
            CHECK (status <> 'RECONCILED_CLEAN' OR tb_verified = TRUE) NOT VALID;
        ALTER TABLE onboarding.sbs_reconciliation_run
            VALIDATE CONSTRAINT chk_sbs_clean_requires_tb_verified;
    END IF;
END
$$;

-- 3. Fail-closed ENABLE + FORCE ROW LEVEL SECURITY on ALL 15 `onboarding.*` tenant tables (B-03).
DO $$
DECLARE
    v_tbl TEXT;
BEGIN
    FOREACH v_tbl IN ARRAY ARRAY[
        'sw00_zero_pii_certificate',
        'sw00_scan_run',
        'sw00_diagnostic_finding',
        'sbs_erp_master_snapshot',
        'sbs_export_batch',
        'sbs_export_voucher',
        'sbs_reconciliation_run',
        'plant_ingest_batch',
        'plant_cogs_lot_staging',
        'bt17_discovered_mapper',
        'bt17_quarantine_log',
        'rule_reply_compilation',
        'rule_reply_voucher_transform',
        'convention_cluster_rule',
        'g53_monthly_snapshot'
    ]
    LOOP
        EXECUTE format('ALTER TABLE onboarding.%I ENABLE ROW LEVEL SECURITY', v_tbl);
        EXECUTE format('ALTER TABLE onboarding.%I FORCE ROW LEVEL SECURITY', v_tbl);
        EXECUTE format('DROP POLICY IF EXISTS %I ON onboarding.%I', 'p_rls_tenant_' || v_tbl, v_tbl);
        EXECUTE format(
            'CREATE POLICY %I ON onboarding.%I AS PERMISSIVE FOR ALL ' ||
            'USING (entity_id = NULLIF(current_setting(''app.current_entity_id'', true), '''')) ' ||
            'WITH CHECK (entity_id = NULLIF(current_setting(''app.current_entity_id'', true), ''''))',
            'p_rls_tenant_' || v_tbl,
            v_tbl
        );
    END LOOP;
END
$$;
