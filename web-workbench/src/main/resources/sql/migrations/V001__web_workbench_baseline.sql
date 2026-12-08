-- Forward Migration V001: Baseline `:web-workbench` Schema (`web_workbench`)
-- Strictly additive in dedicated schema `web_workbench`; ZERO mutations to `:core-layer0` 41-table schema_v52.sql.
-- Enforces Firm #1 narrowed shadow workflow (`BT-01`, `BT-02`, `BT-03`, `BT-05`, `CS-021`, `FB-Skip-Update`).

CREATE SCHEMA IF NOT EXISTS web_workbench;

CREATE TABLE IF NOT EXISTS web_workbench.shadow_workflow_case (
    case_id UUID PRIMARY KEY,
    entity_id TEXT NOT NULL,
    workflow_code TEXT NOT NULL CHECK (workflow_code = 'P2P_AP_VOUCHER_SHADOW'),
    source_format TEXT NOT NULL CHECK (source_format IN ('CSV', 'TSV', 'XLSX', 'XML')),
    source_file_name TEXT NOT NULL,
    source_sha256 TEXT NOT NULL,
    stage TEXT NOT NULL CHECK (
        stage IN ('SOURCE_DOC', 'DRAFT_READY', 'DIFF_READY', 'REVIEWER_SIGNED', 'SW01_VERIFIED')
    ),
    lane5a_mode TEXT NOT NULL DEFAULT 'SIMULATED_ONLY' CHECK (lane5a_mode = 'SIMULATED_ONLY'),
    staff_ai_enabled BOOLEAN NOT NULL DEFAULT FALSE CHECK (staff_ai_enabled = FALSE),
    daily_double_approval_enabled BOOLEAN NOT NULL DEFAULT FALSE CHECK (daily_double_approval_enabled = FALSE),
    total_debit_krw BIGINT NOT NULL CHECK (total_debit_krw > 0),
    total_credit_krw BIGINT NOT NULL CHECK (total_credit_krw = total_debit_krw),
    voucher_count INTEGER NOT NULL CHECK (voucher_count > 0),
    normalized_lines_json JSONB NOT NULL,
    draft_json JSONB,
    diff_json JSONB,
    diff_exception_count INTEGER NOT NULL DEFAULT 0 CHECK (diff_exception_count >= 0),
    reviewer_seat_id TEXT CHECK (reviewer_seat_id IS NULL OR reviewer_seat_id !~* '^(AI_|AGENT_)'),
    reviewer_decision TEXT CHECK (
        reviewer_decision IS NULL
        OR reviewer_decision IN ('ACCEPT_OS_DRAFT', 'ACCEPT_INCUMBENT_OVERRIDE', 'FLAG_EXCEPTION')
    ),
    reviewer_note TEXT,
    signed_t3_ref UUID,
    signed_b1_ref UUID,
    sw01_verdict TEXT CHECK (sw01_verdict IS NULL OR sw01_verdict IN ('PASS', 'FAIL')),
    sw01_manifest_sha256 TEXT,
    sw01_checks_passed INTEGER,
    sw01_checks_total INTEGER,
    sw01_receipt_json JSONB,
    created_at_utc TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at_utc TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_wb_case_entity_stage
    ON web_workbench.shadow_workflow_case (entity_id, stage, created_at_utc DESC);

CREATE TABLE IF NOT EXISTS web_workbench.shadow_stage_audit (
    audit_id UUID PRIMARY KEY,
    case_ref UUID NOT NULL,
    entity_id TEXT NOT NULL,
    stage TEXT NOT NULL CHECK (
        stage IN ('SOURCE_DOC', 'DRAFT_READY', 'DIFF_READY', 'REVIEWER_SIGNED', 'SW01_VERIFIED')
    ),
    actor_label TEXT NOT NULL,
    detail_json JSONB NOT NULL DEFAULT '{}'::jsonb,
    recorded_at_utc TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_wb_audit_case
    ON web_workbench.shadow_stage_audit (entity_id, case_ref, recorded_at_utc ASC);
DROP TRIGGER IF EXISTS trg_wb_audit_immutable ON web_workbench.shadow_stage_audit;
CREATE TRIGGER trg_wb_audit_immutable
    BEFORE UPDATE OR DELETE ON web_workbench.shadow_stage_audit
    FOR EACH ROW EXECUTE FUNCTION public.fn_forbid_mutation();

-- Immutable 12-month synthetic workbench summary source (v1 shape; evolved v1 -> v2 by V002 for G5-3 drill)
CREATE TABLE IF NOT EXISTS web_workbench.g53_workbench_monthly_summary (
    summary_id UUID PRIMARY KEY,
    entity_id TEXT NOT NULL,
    period_ym TEXT NOT NULL CHECK (period_ym ~ '^[0-9]{4}-(0[1-9]|1[0-2])$'),
    cases_reviewed INTEGER NOT NULL CHECK (cases_reviewed >= 0),
    diff_exceptions_resolved INTEGER NOT NULL CHECK (diff_exceptions_resolved >= 0),
    verified_krw_total BIGINT NOT NULL CHECK (verified_krw_total >= 0),
    summary_sha256 TEXT NOT NULL,
    created_at_utc TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (entity_id, period_ym)
);
CREATE INDEX IF NOT EXISTS idx_wb_g53_monthly_entity
    ON web_workbench.g53_workbench_monthly_summary (entity_id, period_ym);
DROP TRIGGER IF EXISTS trg_wb_g53_monthly_immutable ON web_workbench.g53_workbench_monthly_summary;
CREATE TRIGGER trg_wb_g53_monthly_immutable
    BEFORE UPDATE OR DELETE ON web_workbench.g53_workbench_monthly_summary
    FOR EACH ROW EXECUTE FUNCTION public.fn_forbid_mutation();
