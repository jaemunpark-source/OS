-- Forward Migration V002: BT-17 Unseen-Schema ERP Profile Evolution & Phase-2 Migration Seams
-- Strictly additive & forward-only in schema `onboarding`; zero edits to `:core-layer0` 41-table schema_v52.sql.

-- 1. Relax hardcoded 4-ERP CHECK constraints on `erp_profile` (schema_onboarding_v1.sql:21,44,125,147)
--    so discovered/normalized BT-17 unseen-firm profile IDs persist cleanly without SQLSTATE 23514,
--    while continuing to fail closed on blank, lowercase, whitespace, or malformed profile strings.
DO $$
DECLARE
    v_tbl TEXT;
    v_con RECORD;
BEGIN
    FOREACH v_tbl IN ARRAY ARRAY[
        'sw00_zero_pii_certificate',
        'sw00_scan_run',
        'sbs_erp_master_snapshot',
        'sbs_export_batch'
    ]
    LOOP
        FOR v_con IN
            SELECT c.conname
            FROM pg_constraint c
            JOIN pg_class r ON r.oid = c.conrelid
            JOIN pg_namespace n ON n.oid = r.relnamespace
            WHERE n.nspname = 'onboarding'
              AND r.relname = v_tbl
              AND c.contype = 'c'
              AND pg_get_constraintdef(c.oid) LIKE '%erp_profile%'
        LOOP
            EXECUTE format('ALTER TABLE onboarding.%I DROP CONSTRAINT IF EXISTS %I', v_tbl, v_con.conname);
        END LOOP;

        EXECUTE format(
            'ALTER TABLE onboarding.%I ADD CONSTRAINT %I CHECK (btrim(erp_profile) <> '''' AND erp_profile ~ ''^[A-Z0-9][A-Z0-9_.-]{1,63}$'')',
            v_tbl,
            'chk_' || v_tbl || '_erp_profile_id'
        );
    END LOOP;
END
$$;

-- 2. BT-17 Frozen Deterministic Unseen-Schema Mapper Registry (append-only, immutable once frozen)
CREATE TABLE IF NOT EXISTS onboarding.bt17_discovered_mapper (
    mapper_id UUID PRIMARY KEY,
    entity_id TEXT NOT NULL,
    erp_profile TEXT NOT NULL
        CHECK (btrim(erp_profile) <> '' AND erp_profile ~ '^[A-Z0-9][A-Z0-9_.-]{1,63}$'),
    input_format TEXT NOT NULL CHECK (input_format IN ('CSV', 'TSV', 'XLSX', 'XML')),
    header_fingerprint_sha256 TEXT NOT NULL,
    discovery_provider_id TEXT NOT NULL,
    column_map_json JSONB NOT NULL,
    mapper_sha256 TEXT NOT NULL,
    frozen_at_utc TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (entity_id, erp_profile, header_fingerprint_sha256)
);
CREATE INDEX IF NOT EXISTS idx_bt17_mapper_lookup
    ON onboarding.bt17_discovered_mapper (entity_id, header_fingerprint_sha256);
DROP TRIGGER IF EXISTS trg_bt17_mapper_immutable ON onboarding.bt17_discovered_mapper;
CREATE TRIGGER trg_bt17_mapper_immutable
    BEFORE UPDATE OR DELETE ON onboarding.bt17_discovered_mapper
    FOR EACH ROW EXECUTE FUNCTION public.fn_forbid_mutation();

-- 3. BT-17 Fail-Closed Quarantine Log for unmappable columns / broken tie-outs
CREATE TABLE IF NOT EXISTS onboarding.bt17_quarantine_log (
    quarantine_id UUID PRIMARY KEY,
    entity_id TEXT NOT NULL,
    erp_profile TEXT NOT NULL
        CHECK (btrim(erp_profile) <> '' AND erp_profile ~ '^[A-Z0-9][A-Z0-9_.-]{1,63}$'),
    header_fingerprint_sha256 TEXT NOT NULL,
    reason_code TEXT NOT NULL,
    unmapped_columns TEXT[] NOT NULL DEFAULT '{}',
    detail_json JSONB NOT NULL DEFAULT '{}'::jsonb,
    quarantined_at_utc TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_bt17_quarantine_entity
    ON onboarding.bt17_quarantine_log (entity_id, quarantined_at_utc DESC);
DROP TRIGGER IF EXISTS trg_bt17_quarantine_immutable ON onboarding.bt17_quarantine_log;
CREATE TRIGGER trg_bt17_quarantine_immutable
    BEFORE UPDATE OR DELETE ON onboarding.bt17_quarantine_log
    FOR EACH ROW EXECUTE FUNCTION public.fn_forbid_mutation();

-- 4. Seam 1: Ratified Accounting-Manager Rule-Reply Compilation & Batch Transform Audit
CREATE TABLE IF NOT EXISTS onboarding.rule_reply_compilation (
    compilation_id UUID PRIMARY KEY,
    entity_id TEXT NOT NULL,
    run_key TEXT NOT NULL,
    ratified_by_seat_id TEXT NOT NULL CHECK (ratified_by_seat_id !~* '^(AI_|AGENT_)'),
    ratified_at_utc TIMESTAMPTZ NOT NULL,
    rule_count INTEGER NOT NULL CHECK (rule_count >= 1),
    total_voucher_count INTEGER NOT NULL CHECK (total_voucher_count >= 0),
    matched_voucher_count INTEGER NOT NULL CHECK (matched_voucher_count >= 0),
    transformed_voucher_count INTEGER NOT NULL CHECK (transformed_voucher_count = matched_voucher_count),
    total_debit_krw BIGINT NOT NULL CHECK (total_debit_krw >= 0),
    total_credit_krw BIGINT NOT NULL CHECK (total_credit_krw = total_debit_krw),
    tb_drift_krw BIGINT NOT NULL CHECK (tb_drift_krw = 0),
    compiled_rules_json JSONB NOT NULL,
    compilation_sha256 TEXT NOT NULL,
    created_at_utc TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (entity_id, run_key)
);
CREATE INDEX IF NOT EXISTS idx_rule_reply_comp_entity
    ON onboarding.rule_reply_compilation (entity_id, created_at_utc DESC);
DROP TRIGGER IF EXISTS trg_rule_reply_comp_immutable ON onboarding.rule_reply_compilation;
CREATE TRIGGER trg_rule_reply_comp_immutable
    BEFORE UPDATE OR DELETE ON onboarding.rule_reply_compilation
    FOR EACH ROW EXECUTE FUNCTION public.fn_forbid_mutation();

CREATE TABLE IF NOT EXISTS onboarding.rule_reply_voucher_transform (
    transform_id UUID PRIMARY KEY,
    compilation_ref UUID NOT NULL,
    entity_id TEXT NOT NULL,
    voucher_no TEXT NOT NULL,
    applied_rule_ids TEXT[] NOT NULL CHECK (cardinality(applied_rule_ids) >= 1),
    debit_krw BIGINT NOT NULL CHECK (debit_krw >= 0),
    credit_krw BIGINT NOT NULL CHECK (credit_krw = debit_krw),
    before_sha256 TEXT NOT NULL,
    after_sha256 TEXT NOT NULL,
    created_at_utc TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (entity_id, compilation_ref, voucher_no)
);
CREATE INDEX IF NOT EXISTS idx_rule_reply_xform_comp
    ON onboarding.rule_reply_voucher_transform (entity_id, compilation_ref);
DROP TRIGGER IF EXISTS trg_rule_reply_xform_immutable ON onboarding.rule_reply_voucher_transform;
CREATE TRIGGER trg_rule_reply_xform_immutable
    BEFORE UPDATE OR DELETE ON onboarding.rule_reply_voucher_transform
    FOR EACH ROW EXECUTE FUNCTION public.fn_forbid_mutation();

-- 5. Seam 2: Recurring Firm-Wide Convention Cluster Deduplication & Resolution Registry
CREATE TABLE IF NOT EXISTS onboarding.convention_cluster_rule (
    cluster_rule_id UUID PRIMARY KEY,
    entity_id TEXT NOT NULL,
    cluster_key TEXT NOT NULL,
    convention_category TEXT NOT NULL CHECK (
        convention_category IN (
            'CONV_MISSING_COST_CENTER',
            'CONV_VENDOR_ALIAS_VARIANT',
            'CONV_MEMO_FORMAT_CONVENTION',
            'CONV_PAYMENT_TERMS_CONVENTION',
            'CONV_ACCOUNT_MAPPING_CONVENTION'
        )
    ),
    resolution_disposition TEXT NOT NULL CHECK (
        resolution_disposition IN ('ACCEPT_FIRM_CONVENTION', 'PROMOTE_TO_RULE_REPLY')
    ),
    resolved_by_seat_id TEXT NOT NULL CHECK (resolved_by_seat_id !~* '^(AI_|AGENT_)'),
    collapsed_row_count INTEGER NOT NULL CHECK (collapsed_row_count >= 1),
    sample_doc_ids TEXT[] NOT NULL DEFAULT '{}',
    rule_sha256 TEXT NOT NULL,
    resolved_at_utc TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (entity_id, cluster_key)
);
CREATE INDEX IF NOT EXISTS idx_conv_cluster_entity
    ON onboarding.convention_cluster_rule (entity_id, convention_category);
DROP TRIGGER IF EXISTS trg_conv_cluster_immutable ON onboarding.convention_cluster_rule;
CREATE TRIGGER trg_conv_cluster_immutable
    BEFORE UPDATE OR DELETE ON onboarding.convention_cluster_rule
    FOR EACH ROW EXECUTE FUNCTION public.fn_forbid_mutation();

-- 6. Immutable 12-month synthetic onboarding snapshot source (v1 shape; evolved v1 -> v2 by V003)
CREATE TABLE IF NOT EXISTS onboarding.g53_monthly_snapshot (
    snapshot_id UUID PRIMARY KEY,
    entity_id TEXT NOT NULL,
    period_ym TEXT NOT NULL CHECK (period_ym ~ '^[0-9]{4}-(0[1-9]|1[0-2])$'),
    erp_profile TEXT NOT NULL
        CHECK (btrim(erp_profile) <> '' AND erp_profile ~ '^[A-Z0-9][A-Z0-9_.-]{1,63}$'),
    voucher_count INTEGER NOT NULL CHECK (voucher_count > 0),
    total_debit_krw BIGINT NOT NULL CHECK (total_debit_krw > 0),
    total_credit_krw BIGINT NOT NULL CHECK (total_credit_krw = total_debit_krw),
    snapshot_sha256 TEXT NOT NULL,
    created_at_utc TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (entity_id, period_ym)
);
CREATE INDEX IF NOT EXISTS idx_g53_monthly_entity
    ON onboarding.g53_monthly_snapshot (entity_id, period_ym);
DROP TRIGGER IF EXISTS trg_g53_monthly_immutable ON onboarding.g53_monthly_snapshot;
CREATE TRIGGER trg_g53_monthly_immutable
    BEFORE UPDATE OR DELETE ON onboarding.g53_monthly_snapshot
    FOR EACH ROW EXECUTE FUNCTION public.fn_forbid_mutation();
