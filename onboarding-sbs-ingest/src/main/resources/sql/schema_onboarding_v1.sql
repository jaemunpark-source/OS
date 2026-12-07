-- Wave-2 Additive SQL Migration for :onboarding-sbs-ingest (kr.ai.os.onboarding)
-- Strictly additive in dedicated schema `onboarding`; ZERO mutations to :core-layer0 41-table schema_v52.sql.
-- Covers:
--   1. SW00 Multi-ERP Free Scan Engine (CS-021 flat-file wall, WR-01 private CFO/회계팀장 mode, PIPA §58-2/§24-2 zero-PII cert,
--      Joinability & Unexplained-Residual Bouncer, 12-workflow Day-1 Finance diagnostic)
--   2. Daily Side-by-Side (SBS) Balanced CSV ERP Transfer & 1-Click Reconciler (W7 / r15 / IN10, 15-byte [FB/FR] prefix tag,
--      SHA-256 tamper-evident manifest, DELTA_RETRY & balanced 역분개 TB parity, UTC mirror_sync_watermark)
--   3. IN07B Generic Read-Only Plant-Ingest Adapter (CS-006 CSV/SFTP/REST/OPC-UA staging COGS/lot tables, EX-H04 write-control wall)

CREATE SCHEMA IF NOT EXISTS onboarding;

-- ============================================================================
-- 1. SW00 MULTI-ERP FREE SCAN (CS-021 + WR-01 + E4 + Spec 4E B1)
-- ============================================================================

CREATE TABLE IF NOT EXISTS onboarding.sw00_zero_pii_certificate (
    cert_id UUID PRIMARY KEY,
    entity_id TEXT NOT NULL,
    scan_id UUID NOT NULL,
    input_format TEXT NOT NULL CHECK (input_format IN ('CSV', 'TSV', 'XLSX', 'XML')),
    erp_profile TEXT NOT NULL CHECK (erp_profile IN ('DOUZONE', 'YOUNGLIMWON', 'ECOUNT', 'SAP_KR')),
    input_sha256 TEXT NOT NULL,
    scrubbed_output_sha256 TEXT NOT NULL,
    redaction_counts_json JSONB NOT NULL,
    total_redactions INTEGER NOT NULL CHECK (total_redactions >= 0),
    residual_leak_count INTEGER NOT NULL CHECK (residual_leak_count = 0),
    pipa_basis TEXT NOT NULL DEFAULT 'PIPA_58_2_LOCAL_ZERO_PII'
        CHECK (pipa_basis = 'PIPA_58_2_LOCAL_ZERO_PII'),
    certificate_sha256 TEXT NOT NULL,
    created_at_utc TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (entity_id, cert_id),
    UNIQUE (entity_id, scan_id, scrubbed_output_sha256)
);
CREATE INDEX IF NOT EXISTS idx_sw00_cert_entity
    ON onboarding.sw00_zero_pii_certificate (entity_id, scan_id);
DROP TRIGGER IF EXISTS trg_sw00_cert_immutable ON onboarding.sw00_zero_pii_certificate;
CREATE TRIGGER trg_sw00_cert_immutable
    BEFORE UPDATE OR DELETE ON onboarding.sw00_zero_pii_certificate
    FOR EACH ROW EXECUTE FUNCTION public.fn_forbid_mutation();

CREATE TABLE IF NOT EXISTS onboarding.sw00_scan_run (
    scan_id UUID PRIMARY KEY,
    entity_id TEXT NOT NULL,
    erp_profile TEXT NOT NULL CHECK (erp_profile IN ('DOUZONE', 'YOUNGLIMWON', 'ECOUNT', 'SAP_KR')),
    zero_pii_cert_id UUID NOT NULL,
    audience_roles TEXT[] NOT NULL
        CHECK (audience_roles <@ ARRAY['CFO', 'ACCOUNTING_MANAGER']::TEXT[] AND cardinality(audience_roles) >= 1),
    public_privacy_policy_edit_required BOOLEAN NOT NULL DEFAULT FALSE
        CHECK (public_privacy_policy_edit_required = FALSE),
    bouncer_tier TEXT NOT NULL CHECK (bouncer_tier IN ('GREEN', 'YELLOW', 'RED')),
    abstained_for_lumped_books BOOLEAN NOT NULL DEFAULT FALSE,
    joinable_rate_bps INTEGER NOT NULL CHECK (joinable_rate_bps BETWEEN 0 AND 10000),
    lumped_summary_rate_bps INTEGER NOT NULL CHECK (lumped_summary_rate_bps BETWEEN 0 AND 10000),
    unexplained_residual_rate_bps INTEGER NOT NULL CHECK (unexplained_residual_rate_bps BETWEEN 0 AND 10000),
    total_voucher_count INTEGER NOT NULL CHECK (total_voucher_count >= 0),
    total_line_count INTEGER NOT NULL CHECK (total_line_count >= 0),
    total_debit_krw BIGINT NOT NULL CHECK (total_debit_krw >= 0),
    total_credit_krw BIGINT NOT NULL CHECK (total_credit_krw >= 0),
    trial_balance_drift_krw BIGINT NOT NULL,
    tier1_settled_hard_won_krw BIGINT NOT NULL DEFAULT 0 CHECK (tier1_settled_hard_won_krw >= 0),
    tier2_working_capital_krw BIGINT NOT NULL DEFAULT 0 CHECK (tier2_working_capital_krw >= 0),
    tier3_control_exposure_krw BIGINT NOT NULL DEFAULT 0 CHECK (tier3_control_exposure_krw >= 0),
    tier4_statement_bridge_krw BIGINT NOT NULL DEFAULT 0 CHECK (tier4_statement_bridge_krw >= 0),
    ebit_krw BIGINT NOT NULL DEFAULT 0,
    working_capital_net_krw BIGINT NOT NULL DEFAULT 0,
    workflows_executed_count SMALLINT NOT NULL CHECK (workflows_executed_count = 12),
    scorecard_sha256 TEXT NOT NULL,
    created_at_utc TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (entity_id, scan_id),
    FOREIGN KEY (entity_id, zero_pii_cert_id)
        REFERENCES onboarding.sw00_zero_pii_certificate(entity_id, cert_id),
    CONSTRAINT chk_sw00_tb_drift_exact CHECK (trial_balance_drift_krw = total_debit_krw - total_credit_krw),
    CONSTRAINT chk_sw00_red_on_tb_drift CHECK (trial_balance_drift_krw = 0 OR bouncer_tier = 'RED'),
    CONSTRAINT chk_sw00_red_on_abstain CHECK (abstained_for_lumped_books = FALSE OR bouncer_tier = 'RED'),
    CONSTRAINT chk_sw00_lumped_abstain_threshold CHECK (
        lumped_summary_rate_bps <= 1500 OR (abstained_for_lumped_books = TRUE AND bouncer_tier = 'RED')
    )
);
CREATE INDEX IF NOT EXISTS idx_sw00_scan_entity
    ON onboarding.sw00_scan_run (entity_id, created_at_utc DESC);
DROP TRIGGER IF EXISTS trg_sw00_scan_immutable ON onboarding.sw00_scan_run;
CREATE TRIGGER trg_sw00_scan_immutable
    BEFORE UPDATE OR DELETE ON onboarding.sw00_scan_run
    FOR EACH ROW EXECUTE FUNCTION public.fn_forbid_mutation();

CREATE TABLE IF NOT EXISTS onboarding.sw00_diagnostic_finding (
    finding_id UUID PRIMARY KEY,
    scan_id UUID NOT NULL,
    entity_id TEXT NOT NULL,
    workflow_row_no SMALLINT NOT NULL CHECK (workflow_row_no IN (4, 5, 6, 13, 14, 15, 16, 22, 29, 32, 36, 37)),
    workflow_code TEXT NOT NULL,
    reporting_tier TEXT NOT NULL CHECK (
        reporting_tier IN (
            'TIER1_SETTLED_HARD_WON',
            'TIER2_WORKING_CAPITAL_SPEED',
            'TIER3_STATUTORY_CONTROL_FLOOR',
            'TIER4_STATEMENT_BRIDGE'
        )
    ),
    source_doc_id TEXT NOT NULL,
    amount_krw BIGINT NOT NULL CHECK (amount_krw >= 0),
    lag_days INTEGER,
    is_misconduct_or_statutory BOOLEAN NOT NULL DEFAULT FALSE,
    collapsed_by_brake_b BOOLEAN NOT NULL DEFAULT FALSE,
    brake_b_cluster_key TEXT,
    detail_json JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at_utc TIMESTAMPTZ NOT NULL DEFAULT now(),
    FOREIGN KEY (entity_id, scan_id)
        REFERENCES onboarding.sw00_scan_run(entity_id, scan_id)
);
CREATE INDEX IF NOT EXISTS idx_sw00_finding_scan
    ON onboarding.sw00_diagnostic_finding (scan_id, workflow_row_no, reporting_tier);
DROP TRIGGER IF EXISTS trg_sw00_finding_immutable ON onboarding.sw00_diagnostic_finding;
CREATE TRIGGER trg_sw00_finding_immutable
    BEFORE UPDATE OR DELETE ON onboarding.sw00_diagnostic_finding
    FOR EACH ROW EXECUTE FUNCTION public.fn_forbid_mutation();

-- ============================================================================
-- 2. DAILY SIDE-BY-SIDE (SBS) BALANCED ERP TRANSFER & 1-CLICK RECONCILER
-- ============================================================================

CREATE TABLE IF NOT EXISTS onboarding.sbs_erp_master_snapshot (
    snapshot_id UUID PRIMARY KEY,
    entity_id TEXT NOT NULL,
    erp_profile TEXT NOT NULL CHECK (erp_profile IN ('DOUZONE', 'YOUNGLIMWON', 'ECOUNT', 'SAP_B1_DTW', 'GENERIC_KR_ERP')),
    captured_at_utc TIMESTAMPTZ NOT NULL,
    account_codes TEXT[] NOT NULL,
    partner_codes TEXT[] NOT NULL,
    cost_center_codes TEXT[] NOT NULL DEFAULT '{}',
    vat_codes TEXT[] NOT NULL DEFAULT '{}',
    snapshot_sha256 TEXT NOT NULL,
    created_at_utc TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_sbs_master_entity
    ON onboarding.sbs_erp_master_snapshot (entity_id, erp_profile, captured_at_utc DESC);
DROP TRIGGER IF EXISTS trg_sbs_master_immutable ON onboarding.sbs_erp_master_snapshot;
CREATE TRIGGER trg_sbs_master_immutable
    BEFORE UPDATE OR DELETE ON onboarding.sbs_erp_master_snapshot
    FOR EACH ROW EXECUTE FUNCTION public.fn_forbid_mutation();

CREATE TABLE IF NOT EXISTS onboarding.sbs_export_batch (
    batch_id TEXT PRIMARY KEY,
    entity_id TEXT NOT NULL,
    business_date DATE NOT NULL,
    batch_kind TEXT NOT NULL CHECK (batch_kind IN ('INITIAL', 'DELTA_RETRY', 'CONTRA_REVERSAL')),
    parent_batch_id TEXT,
    erp_profile TEXT NOT NULL CHECK (erp_profile IN ('DOUZONE', 'YOUNGLIMWON', 'ECOUNT', 'SAP_B1_DTW', 'GENERIC_KR_ERP')),
    encoding_name TEXT NOT NULL CHECK (encoding_name IN ('UTF8_BOM', 'CP949_STRICT')),
    outbox_id UUID REFERENCES public.outbound_dispatch_outbox(outbox_id),
    voucher_count INTEGER NOT NULL CHECK (voucher_count > 0),
    line_count INTEGER NOT NULL CHECK (line_count >= 2),
    total_debit_krw BIGINT NOT NULL CHECK (total_debit_krw > 0),
    total_credit_krw BIGINT NOT NULL CHECK (total_credit_krw = total_debit_krw),
    payload_sha256 TEXT NOT NULL,
    manifest_sha256 TEXT NOT NULL,
    manifest_json JSONB NOT NULL,
    created_at_utc TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (entity_id, batch_id),
    FOREIGN KEY (entity_id, parent_batch_id)
        REFERENCES onboarding.sbs_export_batch(entity_id, batch_id),
    CONSTRAINT chk_sbs_parent_by_kind CHECK (
        (batch_kind = 'INITIAL' AND parent_batch_id IS NULL)
        OR (batch_kind IN ('DELTA_RETRY', 'CONTRA_REVERSAL') AND parent_batch_id IS NOT NULL)
    )
);
CREATE INDEX IF NOT EXISTS idx_sbs_batch_entity_date
    ON onboarding.sbs_export_batch (entity_id, business_date DESC, created_at_utc DESC);
DROP TRIGGER IF EXISTS trg_sbs_batch_immutable ON onboarding.sbs_export_batch;
CREATE TRIGGER trg_sbs_batch_immutable
    BEFORE UPDATE OR DELETE ON onboarding.sbs_export_batch
    FOR EACH ROW EXECUTE FUNCTION public.fn_forbid_mutation();

CREATE TABLE IF NOT EXISTS onboarding.sbs_export_voucher (
    batch_id TEXT NOT NULL,
    entity_id TEXT NOT NULL,
    short_ref_tag TEXT NOT NULL
        CHECK (octet_length(short_ref_tag) = 15 AND short_ref_tag ~ '^\[F[BR][0-9]{6}-[0-9]{4}\]$'),
    voucher_idempotency_key TEXT NOT NULL,
    posting_date DATE NOT NULL,
    debit_krw BIGINT NOT NULL CHECK (debit_krw > 0),
    credit_krw BIGINT NOT NULL CHECK (credit_krw = debit_krw),
    line_count INTEGER NOT NULL CHECK (line_count >= 2),
    is_reversal BOOLEAN NOT NULL DEFAULT FALSE,
    reversal_of_tag TEXT,
    reversal_of_key TEXT,
    tagged_memo_20b_safe TEXT NOT NULL,
    PRIMARY KEY (batch_id, short_ref_tag),
    FOREIGN KEY (entity_id, batch_id)
        REFERENCES onboarding.sbs_export_batch(entity_id, batch_id),
    CONSTRAINT chk_sbs_reversal_tag_prefix CHECK (
        (is_reversal = FALSE AND short_ref_tag LIKE '[FB%' AND reversal_of_tag IS NULL)
        OR (is_reversal = TRUE AND short_ref_tag LIKE '[FR%' AND reversal_of_tag IS NOT NULL AND reversal_of_key IS NOT NULL)
    )
);
CREATE INDEX IF NOT EXISTS idx_sbs_voucher_entity_tag
    ON onboarding.sbs_export_voucher (entity_id, posting_date, short_ref_tag);
DROP TRIGGER IF EXISTS trg_sbs_voucher_immutable ON onboarding.sbs_export_voucher;
CREATE TRIGGER trg_sbs_voucher_immutable
    BEFORE UPDATE OR DELETE ON onboarding.sbs_export_voucher
    FOR EACH ROW EXECUTE FUNCTION public.fn_forbid_mutation();

CREATE TABLE IF NOT EXISTS onboarding.sbs_reconciliation_run (
    reconcile_id UUID PRIMARY KEY,
    entity_id TEXT NOT NULL,
    batch_id TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('RECONCILED_CLEAN', 'ACTION_REQUIRED')),
    matched_count INTEGER NOT NULL CHECK (matched_count >= 0),
    missing_count INTEGER NOT NULL CHECK (missing_count >= 0),
    unresolved_duplicate_count INTEGER NOT NULL CHECK (unresolved_duplicate_count >= 0),
    resolved_duplicate_count INTEGER NOT NULL CHECK (resolved_duplicate_count >= 0),
    pending_unapproved_count INTEGER NOT NULL CHECK (pending_unapproved_count >= 0),
    mismatch_count INTEGER NOT NULL CHECK (mismatch_count >= 0),
    net_debit_drift_krw BIGINT NOT NULL,
    tb_verified BOOLEAN NOT NULL DEFAULT FALSE,
    tb_account_drift_count INTEGER NOT NULL DEFAULT 0 CHECK (tb_account_drift_count >= 0),
    watermark_stamped_utc TIMESTAMPTZ,
    report_json JSONB NOT NULL,
    created_at_utc TIMESTAMPTZ NOT NULL DEFAULT now(),
    FOREIGN KEY (entity_id, batch_id)
        REFERENCES onboarding.sbs_export_batch(entity_id, batch_id),
    CONSTRAINT chk_sbs_clean_invariants CHECK (
        status <> 'RECONCILED_CLEAN'
        OR (
            missing_count = 0
            AND unresolved_duplicate_count = 0
            AND pending_unapproved_count = 0
            AND mismatch_count = 0
            AND net_debit_drift_krw = 0
            AND tb_account_drift_count = 0
            AND watermark_stamped_utc IS NOT NULL
        )
    )
);
CREATE INDEX IF NOT EXISTS idx_sbs_recon_entity
    ON onboarding.sbs_reconciliation_run (entity_id, batch_id, created_at_utc DESC);
DROP TRIGGER IF EXISTS trg_sbs_recon_immutable ON onboarding.sbs_reconciliation_run;
CREATE TRIGGER trg_sbs_recon_immutable
    BEFORE UPDATE OR DELETE ON onboarding.sbs_reconciliation_run
    FOR EACH ROW EXECUTE FUNCTION public.fn_forbid_mutation();

-- ============================================================================
-- 3. IN07B GENERIC READ-ONLY PLANT-INGEST STAGING (CS-006 + EX-H04)
-- ============================================================================

CREATE TABLE IF NOT EXISTS onboarding.plant_ingest_batch (
    ingest_uuid UUID PRIMARY KEY,
    entity_id TEXT NOT NULL,
    batch_id TEXT NOT NULL,
    input_format TEXT NOT NULL CHECK (input_format IN ('CSV', 'SFTP_BATCH', 'REST_JSON', 'OPC_UA_JSON')),
    transport_mode TEXT NOT NULL CHECK (
        transport_mode IN ('READ_ONLY_FILE', 'SFTP_PULL_READONLY', 'HTTP_GET_READONLY', 'OPCUA_READ_ONLY')
    ),
    source_channel TEXT NOT NULL DEFAULT 'EXTERNAL_SYSTEM_SNAPSHOT_READ'
        CHECK (source_channel = 'EXTERNAL_SYSTEM_SNAPSHOT_READ'),
    origin_taint TEXT NOT NULL DEFAULT 'EXTERNAL_UNTRUSTED'
        CHECK (origin_taint = 'EXTERNAL_UNTRUSTED'),
    source_uri TEXT NOT NULL,
    payload_sha256 TEXT NOT NULL,
    row_count INTEGER NOT NULL CHECK (row_count > 0),
    total_cogs_krw BIGINT NOT NULL CHECK (total_cogs_krw >= 0),
    ingested_at_utc TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (entity_id, ingest_uuid),
    UNIQUE (entity_id, batch_id)
);
CREATE INDEX IF NOT EXISTS idx_plant_batch_entity
    ON onboarding.plant_ingest_batch (entity_id, ingested_at_utc DESC);
DROP TRIGGER IF EXISTS trg_plant_batch_immutable ON onboarding.plant_ingest_batch;
CREATE TRIGGER trg_plant_batch_immutable
    BEFORE UPDATE OR DELETE ON onboarding.plant_ingest_batch
    FOR EACH ROW EXECUTE FUNCTION public.fn_forbid_mutation();

CREATE TABLE IF NOT EXISTS onboarding.plant_cogs_lot_staging (
    staging_id UUID PRIMARY KEY,
    ingest_uuid UUID NOT NULL,
    entity_id TEXT NOT NULL,
    batch_id TEXT NOT NULL,
    work_order_no TEXT NOT NULL,
    plant_code TEXT NOT NULL,
    line_code TEXT NOT NULL DEFAULT '',
    occurred_on DATE NOT NULL,
    attributed_period TEXT NOT NULL CHECK (attributed_period ~ '^[0-9]{4}-(0[1-9]|1[0-2])(-ADJ[1-9][0-9]?)?$'),
    item_id TEXT NOT NULL,
    lot_id TEXT NOT NULL,
    parent_lot_id TEXT,
    movement_kind TEXT NOT NULL CHECK (
        movement_kind IN ('MATERIAL_ISSUE', 'WIP_CONSUME', 'FINISHED_GOODS_RECEIPT', 'SCRAP_YIELD', 'OVERHEAD_ALLOC')
    ),
    qty_minor BIGINT NOT NULL CHECK (qty_minor >= 0),
    unit_code TEXT NOT NULL,
    unit_scale SMALLINT NOT NULL DEFAULT 0 CHECK (unit_scale BETWEEN 0 AND 18),
    scrap_qty_minor BIGINT NOT NULL DEFAULT 0 CHECK (scrap_qty_minor >= 0),
    material_cost_krw BIGINT NOT NULL DEFAULT 0 CHECK (material_cost_krw >= 0),
    labor_cost_krw BIGINT NOT NULL DEFAULT 0 CHECK (labor_cost_krw >= 0),
    overhead_cost_krw BIGINT NOT NULL DEFAULT 0 CHECK (overhead_cost_krw >= 0),
    total_cogs_krw BIGINT NOT NULL
        CHECK (total_cogs_krw = material_cost_krw + labor_cost_krw + overhead_cost_krw),
    source_line_no INTEGER NOT NULL CHECK (source_line_no >= 1),
    created_at_utc TIMESTAMPTZ NOT NULL DEFAULT now(),
    FOREIGN KEY (entity_id, ingest_uuid)
        REFERENCES onboarding.plant_ingest_batch(entity_id, ingest_uuid)
);
CREATE INDEX IF NOT EXISTS idx_plant_staging_lot
    ON onboarding.plant_cogs_lot_staging (entity_id, attributed_period, item_id, lot_id);
CREATE INDEX IF NOT EXISTS idx_plant_staging_batch
    ON onboarding.plant_cogs_lot_staging (entity_id, batch_id);
DROP TRIGGER IF EXISTS trg_plant_staging_immutable ON onboarding.plant_cogs_lot_staging;
CREATE TRIGGER trg_plant_staging_immutable
    BEFORE UPDATE OR DELETE ON onboarding.plant_cogs_lot_staging
    FOR EACH ROW EXECUTE FUNCTION public.fn_forbid_mutation();
