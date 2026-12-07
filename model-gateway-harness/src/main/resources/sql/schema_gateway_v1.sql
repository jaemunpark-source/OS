-- Wave-2 Additive SQL Migration for :model-gateway-harness (kr.ai.os.gateway)
-- Strictly additive in dedicated `gateway` schema; ZERO edits to :core-layer0 41-table schema_v52.sql
-- (`public`, `t3`, `pii_vault` remain untouched).
-- Enforces:
--   * WR-01 100% Seoul residency (`ap-northeast-2` / `asia-northeast3`), quarterly model pinning & F-10 1-day recall
--   * A1 + FB-1.6 Chinese open-weight & derivative ban (`ERR_CN_MODEL_BANNED`) + CS-003 synthetic-only ban
--   * FB-1.4 Zero provider-managed thread/state/compaction keys
--   * D5-03 / A-02 Runaway-loop circuit breakers & atomic in-flight won reservations strictly off B1
--   * FB-1.8 5-bucket token telemetry & eval-gated thinking effort
--   * FB-1.2/2.6 Two-Box Trace Boundary (Box 1 Seoul PG18 gated by time-bound triage grants; Box 2 Store-3 audit)
--   * CS-013 Room-2 -> Room-1 mandatory STAGED_UNVERIFIED air-lock log
--   * WR-05 100% in-house security monitoring alerts & deterministic enclave freeze

CREATE SCHEMA IF NOT EXISTS gateway;

CREATE OR REPLACE FUNCTION gateway.fn_forbid_delete() RETURNS trigger AS $$
BEGIN
    RAISE EXCEPTION 'ERR_DELETE_FORBIDDEN: DELETE on gateway.% is forbidden', TG_TABLE_NAME;
END;
$$ LANGUAGE plpgsql;

-- ============================================================================
-- 1. WR-01 Quarterly Model-Version Pinning & F-10 1-Day Emergency Recall
-- ============================================================================

CREATE TABLE IF NOT EXISTS gateway.model_version_pin (
    pin_id UUID PRIMARY KEY,
    entity_id TEXT NOT NULL,
    model_slot TEXT NOT NULL CHECK (model_slot IN ('PRIMARY_STANDARD', 'ESCALATION_COMPLEX', 'EMBEDDING_SEOUL')),
    provider TEXT NOT NULL CHECK (provider IN ('AWS_BEDROCK_SEOUL', 'GCP_VERTEX_SEOUL')),
    endpoint_region TEXT NOT NULL CHECK (endpoint_region IN ('ap-northeast-2', 'asia-northeast3')),
    model_origin TEXT NOT NULL,
    model_snapshot_id TEXT NOT NULL,
    quarter_tag TEXT NOT NULL CHECK (quarter_tag ~ '^[0-9]{4}-Q[1-4]$'),
    pinned_from_utc TIMESTAMPTZ NOT NULL,
    pinned_until_utc TIMESTAMPTZ NOT NULL,
    approval_act_id UUID REFERENCES t3.sealed_act(act_id),
    valid_from_seq BIGINT NOT NULL,
    valid_to_seq BIGINT,
    CONSTRAINT chk_gw_pin_quarter_bound CHECK (
        pinned_until_utc > pinned_from_utc
        AND pinned_until_utc <= pinned_from_utc + INTERVAL '95 days'
    ),
    CONSTRAINT chk_gw_pin_provider_region CHECK (
        (provider = 'AWS_BEDROCK_SEOUL' AND endpoint_region = 'ap-northeast-2')
        OR (provider = 'GCP_VERTEX_SEOUL' AND endpoint_region = 'asia-northeast3')
    ),
    CONSTRAINT chk_gw_pin_no_cross_region_arn CHECK (
        model_snapshot_id !~* '(^|[:/])(apac|global|us|eu|jp|au|ca|sa|me|af)\.'
        AND model_snapshot_id !~* '^arn:aws-(cn|us-gov):'
        AND (model_snapshot_id !~* '^arn:aws:bedrock:' OR model_snapshot_id ~* '^arn:aws:bedrock:ap-northeast-2:')
    ),
    CONSTRAINT chk_gw_pin_no_floating_alias CHECK (
        model_snapshot_id !~* '(^|[:/._-])(latest|auto|default|rolling)$'
    ),
    CONSTRAINT chk_gw_pin_no_banned_lineage CHECK (
        lower(model_origin) !~ '(^|[^a-z0-9])cn([^a-z0-9]|$)'
        AND regexp_replace(lower(model_origin || ' ' || model_snapshot_id), '[^a-z0-9]+', '', 'g')
            !~ '(qwen|glm|chatglm|zhipu|deepseek|kimi|moonshot|baichuan|01ai|minimax|doubao|bytedance|ernie|baidu|hunyuan|tencent|sensenova|sparkdesk|alibaba|stepfun|internlm|telechat|joey1|clef|swe17|swe2|swe15|upstage|solar|claudeopus55)'
        AND lower(model_origin || ' ' || model_snapshot_id) !~ '(^|[^a-z0-9])yi[-_.[[:space:]]]?[0-9]'
    )
);

CREATE UNIQUE INDEX IF NOT EXISTS uq_gw_model_pin_open
    ON gateway.model_version_pin (entity_id, model_slot)
    WHERE valid_to_seq IS NULL;
CREATE INDEX IF NOT EXISTS idx_gw_model_pin_lookup
    ON gateway.model_version_pin (entity_id, model_snapshot_id, valid_from_seq DESC);

DROP TRIGGER IF EXISTS trg_gw_model_pin_temporal ON gateway.model_version_pin;
CREATE TRIGGER trg_gw_model_pin_temporal
    BEFORE UPDATE OR DELETE ON gateway.model_version_pin
    FOR EACH ROW EXECUTE FUNCTION public.fn_t1_temporal_guard();

CREATE TABLE IF NOT EXISTS gateway.model_emergency_recall (
    recall_id UUID PRIMARY KEY,
    entity_id TEXT NOT NULL CHECK (btrim(entity_id) <> ''),
    model_snapshot_id TEXT NOT NULL CHECK (btrim(model_snapshot_id) <> ''),
    reason_code TEXT NOT NULL CHECK (btrim(reason_code) <> ''),
    recalled_by_actor TEXT NOT NULL CHECK (btrim(recalled_by_actor) <> ''),
    recalled_at_utc TIMESTAMPTZ NOT NULL DEFAULT now(),
    recall_deadline_utc TIMESTAMPTZ NOT NULL,
    replacement_snapshot_id TEXT,
    approval_act_id UUID REFERENCES t3.sealed_act(act_id),
    CONSTRAINT chk_gw_recall_one_day_sla CHECK (
        recall_deadline_utc >= recalled_at_utc
        AND recall_deadline_utc <= recalled_at_utc + INTERVAL '24 hours'
    )
);

CREATE INDEX IF NOT EXISTS idx_gw_recall_lookup
    ON gateway.model_emergency_recall (model_snapshot_id, entity_id, recalled_at_utc DESC);

DROP TRIGGER IF EXISTS trg_gw_recall_immutable ON gateway.model_emergency_recall;
CREATE TRIGGER trg_gw_recall_immutable
    BEFORE UPDATE OR DELETE ON gateway.model_emergency_recall
    FOR EACH ROW EXECUTE FUNCTION public.fn_forbid_mutation();

-- ============================================================================
-- 2. FB-1.8 / FB-1.1 Eval-Gate Receipts (Gating Lower Thinking Effort)
-- ============================================================================

CREATE TABLE IF NOT EXISTS gateway.eval_gate_receipt (
    receipt_id UUID PRIMARY KEY,
    entity_id TEXT NOT NULL,
    model_snapshot_id TEXT NOT NULL,
    eval_suite_kind TEXT NOT NULL CHECK (eval_suite_kind = 'FULL_ACCOUNTING_EVAL_1'),
    approved_effort_level TEXT NOT NULL CHECK (approved_effort_level IN ('HIGH', 'MEDIUM', 'LOW', 'MINIMAL')),
    all_must_passed BOOLEAN NOT NULL,
    behavior_specs_passed BOOLEAN NOT NULL,
    shadow_checks_passed BOOLEAN NOT NULL,
    eval_suite_sha256 TEXT NOT NULL CHECK (eval_suite_sha256 ~ '^sha256:[0-9a-f]{64}$'),
    receipt_sha256 TEXT NOT NULL CHECK (receipt_sha256 ~ '^sha256:[0-9a-f]{64}$'),
    issued_at_utc TIMESTAMPTZ NOT NULL,
    expires_at_utc TIMESTAMPTZ NOT NULL,
    CONSTRAINT chk_gw_eval_window CHECK (expires_at_utc > issued_at_utc),
    CONSTRAINT chk_gw_eval_downgrade_requires_full_pass CHECK (
        approved_effort_level = 'HIGH'
        OR (all_must_passed = TRUE AND behavior_specs_passed = TRUE AND shadow_checks_passed = TRUE)
    )
);

CREATE INDEX IF NOT EXISTS idx_gw_eval_receipt_lookup
    ON gateway.eval_gate_receipt (entity_id, model_snapshot_id, approved_effort_level, expires_at_utc DESC);

DROP TRIGGER IF EXISTS trg_gw_eval_receipt_immutable ON gateway.eval_gate_receipt;
CREATE TRIGGER trg_gw_eval_receipt_immutable
    BEFORE UPDATE OR DELETE ON gateway.eval_gate_receipt
    FOR EACH ROW EXECUTE FUNCTION public.fn_forbid_mutation();

-- ============================================================================
-- 3. D5-03 / A-02 Runaway-Loop Circuit Breakers & 5-Bucket Spend (Off B1)
-- ============================================================================

CREATE TABLE IF NOT EXISTS gateway.gateway_entity_policy (
    entity_id TEXT PRIMARY KEY,
    max_steps_per_run INTEGER NOT NULL DEFAULT 25 CHECK (max_steps_per_run > 0),
    max_retries_per_step INTEGER NOT NULL DEFAULT 3 CHECK (max_retries_per_step >= 0),
    daily_compute_won_cap BIGINT NOT NULL DEFAULT 500000 CHECK (daily_compute_won_cap > 0),
    per_workflow_hourly_won_alert BIGINT NOT NULL DEFAULT 50000 CHECK (per_workflow_hourly_won_alert > 0),
    vertex_seoul_activation_cleared BOOLEAN NOT NULL DEFAULT FALSE,
    counsel_q32_cleared BOOLEAN NOT NULL DEFAULT FALSE,
    q32_infra_only_fallback BOOLEAN NOT NULL DEFAULT FALSE,
    updated_at_utc TIMESTAMPTZ NOT NULL DEFAULT now()
);

DROP TRIGGER IF EXISTS trg_gw_entity_policy_no_delete ON gateway.gateway_entity_policy;
CREATE TRIGGER trg_gw_entity_policy_no_delete
    BEFORE DELETE ON gateway.gateway_entity_policy
    FOR EACH ROW EXECUTE FUNCTION gateway.fn_forbid_delete();

CREATE TABLE IF NOT EXISTS gateway.run_circuit_breaker_state (
    run_id UUID PRIMARY KEY,
    entity_id TEXT NOT NULL,
    work_unit_id TEXT NOT NULL,
    workflow_id TEXT NOT NULL,
    trigger_kind TEXT NOT NULL CHECK (
        trigger_kind IN ('USER_INTERACTIVE', 'CRON_SCHEDULED', 'EVENT_WEBHOOK', 'RETRY_LOOP', 'FREE_SCAN_REPLAY')
    ),
    max_steps_per_run INTEGER NOT NULL CHECK (max_steps_per_run > 0),
    max_retries_per_step INTEGER NOT NULL CHECK (max_retries_per_step >= 0),
    steps_executed INTEGER NOT NULL DEFAULT 0 CHECK (steps_executed >= 0),
    total_attempts_executed INTEGER NOT NULL DEFAULT 0 CHECK (total_attempts_executed >= 0),
    current_step_id TEXT,
    current_step_retries INTEGER NOT NULL DEFAULT 0 CHECK (current_step_retries >= 0),
    step_retry_counts_json JSONB NOT NULL DEFAULT '{}'::jsonb CHECK (jsonb_typeof(step_retry_counts_json) = 'object'),
    total_cost_won BIGINT NOT NULL DEFAULT 0 CHECK (total_cost_won >= 0),
    halted BOOLEAN NOT NULL DEFAULT FALSE,
    halt_reason_code TEXT,
    updated_at_utc TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_gw_run_breaker_entity
    ON gateway.run_circuit_breaker_state (entity_id, workflow_id, updated_at_utc DESC);

DROP TRIGGER IF EXISTS trg_gw_breaker_no_delete ON gateway.run_circuit_breaker_state;
CREATE TRIGGER trg_gw_breaker_no_delete
    BEFORE DELETE ON gateway.run_circuit_breaker_state
    FOR EACH ROW EXECUTE FUNCTION gateway.fn_forbid_delete();

CREATE TABLE IF NOT EXISTS gateway.daily_compute_reservation (
    reservation_id UUID PRIMARY KEY,
    entity_id TEXT NOT NULL,
    utc_day DATE NOT NULL,
    run_id UUID NOT NULL,
    reserved_won BIGINT NOT NULL CHECK (reserved_won > 0),
    status TEXT NOT NULL CHECK (status IN ('ACTIVE', 'SETTLED', 'RELEASED')),
    created_at_utc TIMESTAMPTZ NOT NULL DEFAULT now(),
    settled_at_utc TIMESTAMPTZ
);

CREATE INDEX IF NOT EXISTS idx_gw_res_active_day
    ON gateway.daily_compute_reservation (entity_id, utc_day)
    WHERE status = 'ACTIVE';

DROP TRIGGER IF EXISTS trg_gw_res_no_delete ON gateway.daily_compute_reservation;
CREATE TRIGGER trg_gw_res_no_delete
    BEFORE DELETE ON gateway.daily_compute_reservation
    FOR EACH ROW EXECUTE FUNCTION gateway.fn_forbid_delete();

CREATE TABLE IF NOT EXISTS gateway.daily_compute_spend (
    usage_id UUID PRIMARY KEY,
    entity_id TEXT NOT NULL,
    work_unit_id TEXT NOT NULL,
    workflow_id TEXT NOT NULL,
    trigger_kind TEXT NOT NULL CHECK (
        trigger_kind IN ('USER_INTERACTIVE', 'CRON_SCHEDULED', 'EVENT_WEBHOOK', 'RETRY_LOOP', 'FREE_SCAN_REPLAY')
    ),
    run_id UUID NOT NULL,
    call_id UUID NOT NULL UNIQUE,
    utc_day DATE NOT NULL,
    utc_hour_bucket TEXT NOT NULL CHECK (utc_hour_bucket ~ '^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}$'),
    model_origin TEXT NOT NULL,
    model_snapshot_id TEXT NOT NULL,
    network_state TEXT NOT NULL CHECK (network_state IN ('ROOM1_ZERO_EGRESS', 'ROOM2_QUARANTINED_EGRESS')),
    thinking_effort TEXT NOT NULL CHECK (thinking_effort IN ('HIGH', 'MEDIUM', 'LOW', 'MINIMAL')),
    input_tokens BIGINT NOT NULL CHECK (input_tokens >= 0),
    output_tokens BIGINT NOT NULL CHECK (output_tokens >= 0),
    cache_read_tokens BIGINT NOT NULL CHECK (cache_read_tokens >= 0),
    cache_write_tokens BIGINT NOT NULL CHECK (cache_write_tokens >= 0),
    reasoning_tokens BIGINT NOT NULL CHECK (reasoning_tokens >= 0),
    est_cost_won BIGINT NOT NULL CHECK (est_cost_won >= 0),
    latency_ms BIGINT NOT NULL CHECK (latency_ms >= 0),
    error_code TEXT NOT NULL DEFAULT 'NONE',
    recorded_at_utc TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_gw_spend_daily_cap
    ON gateway.daily_compute_spend (entity_id, utc_day);
CREATE INDEX IF NOT EXISTS idx_gw_spend_hourly_alert
    ON gateway.daily_compute_spend (entity_id, workflow_id, utc_hour_bucket);
CREATE INDEX IF NOT EXISTS idx_gw_spend_5bucket_rollup
    ON gateway.daily_compute_spend (entity_id, work_unit_id, workflow_id, trigger_kind);

DROP TRIGGER IF EXISTS trg_gw_spend_immutable ON gateway.daily_compute_spend;
CREATE TRIGGER trg_gw_spend_immutable
    BEFORE UPDATE OR DELETE ON gateway.daily_compute_spend
    FOR EACH ROW EXECUTE FUNCTION public.fn_forbid_mutation();

-- ============================================================================
-- 4. FB-1.2/2.6 Two-Box Trace Boundary (Box 1 Seoul Enclave & Box 2 Store 3)
-- ============================================================================

CREATE TABLE IF NOT EXISTS gateway.box1_enclave_trace (
    trace_id UUID PRIMARY KEY,
    call_id UUID NOT NULL UNIQUE,
    entity_id TEXT NOT NULL,
    work_unit_id TEXT NOT NULL,
    workflow_id TEXT NOT NULL,
    trigger_kind TEXT NOT NULL CHECK (
        trigger_kind IN ('USER_INTERACTIVE', 'CRON_SCHEDULED', 'EVENT_WEBHOOK', 'RETRY_LOOP', 'FREE_SCAN_REPLAY')
    ),
    enclave_region TEXT NOT NULL CHECK (enclave_region IN ('ap-northeast-2', 'asia-northeast3')),
    model_origin TEXT NOT NULL,
    model_snapshot_id TEXT NOT NULL,
    network_state TEXT NOT NULL CHECK (network_state IN ('ROOM1_ZERO_EGRESS', 'ROOM2_QUARANTINED_EGRESS')),
    endpoint_region TEXT NOT NULL CHECK (endpoint_region IN ('ap-northeast-2', 'asia-northeast3')),
    cache_mode TEXT NOT NULL CHECK (cache_mode = 'EPHEMERAL'),
    thinking_effort TEXT NOT NULL CHECK (thinking_effort IN ('HIGH', 'MEDIUM', 'LOW', 'MINIMAL')),
    prompt_template_sha256 TEXT NOT NULL,
    prompt_prefix_sha256 TEXT NOT NULL,
    taint_origin TEXT NOT NULL CHECK (
        taint_origin IN ('INTERNAL_TRUSTED', 'EXTERNAL_ORACLE_VERIFIED', 'EXTERNAL_UNTRUSTED')
    ),
    input_tokens BIGINT NOT NULL CHECK (input_tokens >= 0),
    output_tokens BIGINT NOT NULL CHECK (output_tokens >= 0),
    cache_read_tokens BIGINT NOT NULL CHECK (cache_read_tokens >= 0),
    cache_write_tokens BIGINT NOT NULL CHECK (cache_write_tokens >= 0),
    reasoning_tokens BIGINT NOT NULL CHECK (reasoning_tokens >= 0),
    latency_ms BIGINT NOT NULL CHECK (latency_ms >= 0),
    http_status INTEGER NOT NULL,
    error_code TEXT NOT NULL DEFAULT 'NONE',
    detailed_trace_json JSONB NOT NULL,
    recorded_at_utc TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT chk_gw_box1_no_provider_state_keys CHECK (
        detailed_trace_json::text !~* '"(thread_?id|openai_?thread_?id|claude_?session_?id|provider_?thread_?id|previous_?response_?id|managed_?agent_?id|assistant_?id|provider_?session_?id|server_?compaction)"[[:space:]]*:'
    )
);

CREATE INDEX IF NOT EXISTS idx_gw_box1_trace_entity
    ON gateway.box1_enclave_trace (entity_id, workflow_id, recorded_at_utc DESC);

DROP TRIGGER IF EXISTS trg_gw_box1_trace_immutable ON gateway.box1_enclave_trace;
CREATE TRIGGER trg_gw_box1_trace_immutable
    BEFORE UPDATE OR DELETE ON gateway.box1_enclave_trace
    FOR EACH ROW EXECUTE FUNCTION public.fn_forbid_mutation();

CREATE TABLE IF NOT EXISTS gateway.box1_triage_grant (
    grant_id UUID PRIMARY KEY,
    entity_id TEXT NOT NULL,
    grantee_engineer_id TEXT NOT NULL,
    granted_by_customer_seat_id TEXT NOT NULL CHECK (
        btrim(granted_by_customer_seat_id) <> ''
        AND granted_by_customer_seat_id !~* '^(AI_|AGENT_)'
    ),
    purpose_code TEXT NOT NULL,
    customer_approval_act_id UUID NOT NULL REFERENCES t3.sealed_act(act_id),
    granted_at_utc TIMESTAMPTZ NOT NULL,
    expires_at_utc TIMESTAMPTZ NOT NULL,
    revoked_at_utc TIMESTAMPTZ,
    revoked_by_seat_id TEXT,
    CONSTRAINT chk_gw_triage_grant_timebound CHECK (
        expires_at_utc > granted_at_utc
        AND expires_at_utc <= granted_at_utc + INTERVAL '24 hours'
    ),
    CONSTRAINT chk_gw_triage_revoke_pair CHECK (
        (revoked_at_utc IS NULL AND revoked_by_seat_id IS NULL)
        OR (
            revoked_at_utc IS NOT NULL
            AND revoked_by_seat_id IS NOT NULL
            AND btrim(revoked_by_seat_id) <> ''
            AND revoked_by_seat_id !~* '^(AI_|AGENT_)'
        )
    )
);

CREATE INDEX IF NOT EXISTS idx_gw_triage_grant_active
    ON gateway.box1_triage_grant (entity_id, grantee_engineer_id, expires_at_utc DESC)
    WHERE revoked_at_utc IS NULL;

CREATE OR REPLACE FUNCTION gateway.fn_triage_grant_revoke_only() RETURNS trigger AS $$
BEGIN
    IF TG_OP = 'DELETE' THEN
        RAISE EXCEPTION 'ERR_APPEND_ONLY_IMMUTABLE: DELETE on box1_triage_grant is forbidden';
    END IF;
    IF OLD.revoked_at_utc IS NOT NULL OR NEW.revoked_at_utc IS NULL THEN
        RAISE EXCEPTION 'ERR_TRIAGE_GRANT_IMMUTABLE: only one-way revocation is permitted';
    END IF;
    IF (to_jsonb(OLD) - 'revoked_at_utc' - 'revoked_by_seat_id')
        IS DISTINCT FROM (to_jsonb(NEW) - 'revoked_at_utc' - 'revoked_by_seat_id') THEN
        RAISE EXCEPTION 'ERR_TRIAGE_GRANT_IMMUTABLE: grant scope and expiry cannot be altered';
    END IF;
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS trg_gw_triage_grant_revoke_only ON gateway.box1_triage_grant;
CREATE TRIGGER trg_gw_triage_grant_revoke_only
    BEFORE UPDATE OR DELETE ON gateway.box1_triage_grant
    FOR EACH ROW EXECUTE FUNCTION gateway.fn_triage_grant_revoke_only();

CREATE TABLE IF NOT EXISTS gateway.box1_triage_access_audit (
    audit_id UUID PRIMARY KEY,
    entity_id TEXT NOT NULL,
    grant_id UUID REFERENCES gateway.box1_triage_grant(grant_id),
    accessor_id TEXT NOT NULL,
    target_trace_id UUID,
    outcome TEXT NOT NULL CHECK (outcome IN ('GRANTED', 'DENIED')),
    reason_code TEXT NOT NULL,
    accessed_at_utc TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_gw_triage_audit_entity
    ON gateway.box1_triage_access_audit (entity_id, accessed_at_utc DESC);

DROP TRIGGER IF EXISTS trg_gw_triage_audit_immutable ON gateway.box1_triage_access_audit;
CREATE TRIGGER trg_gw_triage_audit_immutable
    BEFORE UPDATE OR DELETE ON gateway.box1_triage_access_audit
    FOR EACH ROW EXECUTE FUNCTION public.fn_forbid_mutation();

CREATE TABLE IF NOT EXISTS gateway.box2_store3_export_log (
    export_id UUID PRIMARY KEY,
    entity_id TEXT NOT NULL,
    tenant_opaque_hash TEXT NOT NULL CHECK (tenant_opaque_hash ~ '^tnt_[a-f0-9]{16,32}$'),
    destination_host TEXT NOT NULL,
    schema_version TEXT NOT NULL CHECK (schema_version IN ('Store3NumbersOnlyV1', 'OutboundTelemetryEnvelopeV1')),
    event_kind TEXT NOT NULL,
    payload_json JSONB NOT NULL,
    payload_sha256 TEXT NOT NULL,
    http_status INTEGER NOT NULL,
    exported_at_utc TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT chk_gw_box2_no_us_logging_saas CHECK (
        destination_host !~* '(langchain|langsmith|langfuse|helicone|braintrust|wandb|datadog|newrelic|nr-data|sentry|honeycomb|logtail|papertrail|splunk|sumologic|mixpanel|segment|amplitude|posthog)'
    )
);

CREATE INDEX IF NOT EXISTS idx_gw_box2_export_entity
    ON gateway.box2_store3_export_log (entity_id, exported_at_utc DESC);

DROP TRIGGER IF EXISTS trg_gw_box2_export_immutable ON gateway.box2_store3_export_log;
CREATE TRIGGER trg_gw_box2_export_immutable
    BEFORE UPDATE OR DELETE ON gateway.box2_store3_export_log
    FOR EACH ROW EXECUTE FUNCTION public.fn_forbid_mutation();

-- ============================================================================
-- 5. CS-013 Room-2 Air-Lock Crossing & WR-05 In-House Monitoring / Auto-Freeze
-- ============================================================================

CREATE TABLE IF NOT EXISTS gateway.room2_airlock_crossing (
    crossing_id UUID PRIMARY KEY,
    entity_id TEXT NOT NULL,
    mcp_server_id TEXT NOT NULL,
    mcp_pinned_version TEXT NOT NULL,
    mcp_manifest_sha256 TEXT NOT NULL CHECK (mcp_manifest_sha256 ~ '^sha256:[0-9a-f]{64}$'),
    tool_name TEXT NOT NULL,
    origin_taint TEXT NOT NULL CHECK (origin_taint = 'EXTERNAL_UNTRUSTED'),
    lifecycle_state TEXT NOT NULL CHECK (lifecycle_state = 'STAGED_UNVERIFIED'),
    verified BOOLEAN NOT NULL CHECK (verified = FALSE),
    sanitized_content_sha256 TEXT NOT NULL,
    stripped_keys_count INTEGER NOT NULL DEFAULT 0 CHECK (stripped_keys_count >= 0),
    crossed_at_utc TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_gw_airlock_entity
    ON gateway.room2_airlock_crossing (entity_id, crossed_at_utc DESC);

DROP TRIGGER IF EXISTS trg_gw_airlock_immutable ON gateway.room2_airlock_crossing;
CREATE TRIGGER trg_gw_airlock_immutable
    BEFORE UPDATE OR DELETE ON gateway.room2_airlock_crossing
    FOR EACH ROW EXECUTE FUNCTION public.fn_forbid_mutation();

CREATE TABLE IF NOT EXISTS gateway.security_alert_log (
    alert_id UUID PRIMARY KEY,
    entity_id TEXT NOT NULL,
    alert_kind TEXT NOT NULL CHECK (
        alert_kind IN (
            'PHANTOM_REASONING_CANARY',
            'RUNAWAY_HOURLY_WON_ALERT',
            'CIRCUIT_BREAKER_TRIPPED',
            'ROOM1_MCP_BLOCKED',
            'CN_MODEL_ATTEMPT',
            'US_LOGGING_SAAS_BLOCKED',
            'BOX1_TRIAGE_DENIED',
            'TAINTED_RISK_REDACTED',
            'SYMLINK_ESCAPE_BLOCKED',
            'STATEFUL_API_BLOCKED',
            'MODEL_RECALLED_BLOCKED',
            'AUTO_FREEZE_TRIGGERED'
        )
    ),
    severity TEXT NOT NULL CHECK (severity IN ('INFO', 'WARN', 'HIGH', 'CRITICAL')),
    workflow_id TEXT,
    error_code TEXT NOT NULL,
    metadata_json JSONB NOT NULL DEFAULT '{}'::jsonb,
    recorded_at_utc TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_gw_alert_entity
    ON gateway.security_alert_log (entity_id, alert_kind, recorded_at_utc DESC);

DROP TRIGGER IF EXISTS trg_gw_alert_immutable ON gateway.security_alert_log;
CREATE TRIGGER trg_gw_alert_immutable
    BEFORE UPDATE OR DELETE ON gateway.security_alert_log
    FOR EACH ROW EXECUTE FUNCTION public.fn_forbid_mutation();

CREATE TABLE IF NOT EXISTS gateway.enclave_freeze_state (
    entity_id TEXT PRIMARY KEY,
    frozen BOOLEAN NOT NULL DEFAULT FALSE,
    freeze_reason_code TEXT,
    frozen_by_actor TEXT,
    frozen_at_utc TIMESTAMPTZ,
    updated_at_utc TIMESTAMPTZ NOT NULL DEFAULT now()
);

DROP TRIGGER IF EXISTS trg_gw_freeze_no_delete ON gateway.enclave_freeze_state;
CREATE TRIGGER trg_gw_freeze_no_delete
    BEFORE DELETE ON gateway.enclave_freeze_state
    FOR EACH ROW EXECUTE FUNCTION gateway.fn_forbid_delete();
