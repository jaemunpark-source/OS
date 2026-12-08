-- Physical Database Isolation Wall for Stage-2 Dark Packs (PostgreSQL 18)
-- Strictly additive & idempotent: ZERO mutations to core-layer0 schema_v52.sql or live module schemas.
--
-- Security Architecture:
--   1. `l0_dark_readonly`: least-privilege read-only role with SELECT ONLY on versioned views `dark_ro.v1_*`.
--      ZERO access to `pii_vault.*`, `t3.*`; ZERO write/TEMP/function privileges on `public.*`, `l1_acct.*`,
--      `approval_desk.*`, `core_memory.*`, `brain.*`, `gateway.*`, `onboarding.*`, `audit_ro.*`.
--   2. `dark_packs` schema: isolated non-authoritative ephemeral draft outputs written ONLY by
--      `l0_dark_ephemeral_writer` (NEVER written by `l0_core_writer`; `l0_dark_ephemeral_writer` has ZERO
--      privileges on core or live module schemas).

SET lock_timeout = '2s';
SET statement_timeout = '30s';

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'l0_dark_readonly') THEN
        CREATE ROLE l0_dark_readonly
            LOGIN
            NOSUPERUSER
            NOCREATEDB
            NOCREATEROLE
            NOINHERIT
            NOREPLICATION
            NOBYPASSRLS;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'l0_dark_ephemeral_writer') THEN
        CREATE ROLE l0_dark_ephemeral_writer
            LOGIN
            NOSUPERUSER
            NOCREATEDB
            NOCREATEROLE
            NOINHERIT
            NOREPLICATION
            NOBYPASSRLS;
    END IF;
END
$$;

-- Idempotently re-assert least-privilege role flags even if roles pre-existed.
ALTER ROLE l0_dark_readonly
    WITH LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS;
ALTER ROLE l0_dark_readonly SET default_transaction_read_only = on;

ALTER ROLE l0_dark_ephemeral_writer
    WITH LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS;

CREATE SCHEMA IF NOT EXISTS dark_ro;
CREATE SCHEMA IF NOT EXISTS dark_packs;

-- ============================================================================
-- VERSIONED ZERO-PII READ-ONLY VIEWS (dark_ro.v1_*)
-- Executed with security_barrier = true so HR/Class-0 PII exclusion predicates
-- evaluate BEFORE any caller-supplied filter expressions.
-- ============================================================================

CREATE OR REPLACE VIEW dark_ro.v1_entity_contracts
WITH (security_barrier = true) AS
SELECT
    rh.entity_id,
    rh.record_id AS contract_record_id,
    rh.head_event_id,
    rh.head_attributed_period AS attributed_period,
    rh.record_type,
    rh.version_no,
    rh.status,
    rh.compartment_id,
    rh.payload_json ->> 'contract_code' AS contract_code,
    rh.payload_json ->> 'counterparty_party_id' AS counterparty_party_id,
    COALESCE(e.governing_contract_signed_on, e.occurred_on) AS signed_on,
    e.effective_from_on,
    e.effective_to_on,
    CASE
        WHEN e.effective_from_on IS NOT NULL AND e.effective_to_on IS NOT NULL
            THEN ((e.effective_to_on - e.effective_from_on) + 1)::INTEGER
        ELSE NULL
    END AS contract_duration_days,
    NULLIF(rh.payload_json ->> 'supply_amount_minor', '')::BIGINT AS supply_amount_minor,
    NULLIF(rh.payload_json ->> 'vat_included_amount_minor', '')::BIGINT AS vat_included_amount_minor,
    COALESCE(NULLIF(rh.payload_json ->> 'currency_code', ''), 'KRW') AS currency_code,
    COALESCE(NULLIF(rh.payload_json ->> 'unit_scale', '')::SMALLINT, 0::SMALLINT) AS unit_scale,
    COALESCE(rh.payload_json -> 'linkage_clause', '{}'::jsonb) AS linkage_clause_json,
    rh.content_sha256,
    rh.updated_at_seq
FROM public.record_head rh
JOIN public.event e
  ON e.entity_id = rh.entity_id
 AND e.attributed_period = rh.head_attributed_period
 AND e.event_id = rh.head_event_id
WHERE rh.status <> 'REVOKED'
  AND (rh.record_type LIKE '%.supply_contract' OR rh.record_type = 'contract.supply')
  AND lower(e.chain_id) NOT LIKE 'hr_%'
  AND lower(e.chain_id) NOT LIKE 'class0_hr%'
  AND rh.compartment_id NOT IN ('HR_CLASS0_PII', 'CLASS0_HR_PII', 'HR_CONFIDENTIAL', 'HR_PAYROLL')
  AND e.compartment_id NOT IN ('HR_CLASS0_PII', 'CLASS0_HR_PII', 'HR_CONFIDENTIAL', 'HR_PAYROLL')
  AND NOT (rh.effective_fence_tags && ARRAY['CLASS0_HR_PII', 'HR_CLASS0_PII', 'PII_RESTRICTED'])
  AND NOT (e.security_fence_tags && ARRAY['CLASS0_HR_PII', 'HR_CLASS0_PII', 'PII_RESTRICTED'])
  AND NOT (COALESCE(rh.derived_wall_set, ARRAY[]::TEXT[]) && ARRAY['HR_CLASS0_PII', 'CLASS0_HR_PII', 'HR_CONFIDENTIAL', 'HR_PAYROLL', 'PII_RESTRICTED'])
  AND NOT (COALESCE(e.derived_wall_set, ARRAY[]::TEXT[]) && ARRAY['HR_CLASS0_PII', 'CLASS0_HR_PII', 'HR_CONFIDENTIAL', 'HR_PAYROLL', 'PII_RESTRICTED']);

-- Excludes pii_contact_tokens and bank_master_ref (zero Class-0 PII or banking keys exposed).
CREATE OR REPLACE VIEW dark_ro.v1_counterparties
WITH (security_barrier = true) AS
SELECT
    cp.entity_id,
    cp.party_id,
    cp.canonical_name,
    cp.alias_names,
    cp.party_roles,
    cp.external_reg_ids_json ->> 'biz_reg_no' AS biz_reg_no,
    cp.external_reg_ids_json ->> 'corp_reg_no' AS corp_reg_no,
    cp.external_reg_ids_json ->> 'dart_corp_code' AS dart_corp_code,
    cp.attributes_json ->> 'counterparty_tier' AS counterparty_tier,
    COALESCE(NULLIF(cp.attributes_json ->> 'is_sme', '')::BOOLEAN, FALSE) AS is_sme,
    cp.valid_from_seq
FROM public.t1_counterparty cp
WHERE cp.valid_to_seq IS NULL;

CREATE OR REPLACE VIEW dark_ro.v1_delivery_lines
WITH (security_barrier = true) AS
SELECT
    l.entity_id,
    l.leg_id,
    l.event_id,
    l.attributed_period,
    l.occurred_on,
    l.book_id,
    e.record_type,
    e.record_id,
    l.party_id,
    l.order_or_project_id,
    l.item_id,
    l.lot_id,
    l.resource_class,
    l.account_or_bin_id,
    l.stock_status,
    l.unit_code,
    l.unit_scale,
    l.functional_currency,
    l.txn_amount,
    l.functional_amount,
    l.recorded_seq
FROM public.ledger_leg l
JOIN public.event e
  ON e.entity_id = l.entity_id
 AND e.attributed_period = l.attributed_period
 AND e.event_id = l.event_id
WHERE lower(e.chain_id) NOT LIKE 'hr_%'
  AND lower(e.chain_id) NOT LIKE 'class0_hr%'
  AND l.compartment_id NOT IN ('HR_CLASS0_PII', 'CLASS0_HR_PII', 'HR_CONFIDENTIAL', 'HR_PAYROLL')
  AND e.compartment_id NOT IN ('HR_CLASS0_PII', 'CLASS0_HR_PII', 'HR_CONFIDENTIAL', 'HR_PAYROLL')
  AND NOT (e.security_fence_tags && ARRAY['CLASS0_HR_PII', 'HR_CLASS0_PII', 'PII_RESTRICTED'])
  AND NOT (COALESCE(e.derived_wall_set, ARRAY[]::TEXT[]) && ARRAY['HR_CLASS0_PII', 'CLASS0_HR_PII', 'HR_CONFIDENTIAL', 'HR_PAYROLL', 'PII_RESTRICTED']);

-- ============================================================================
-- ISOLATED NON-AUTHORITATIVE EPHEMERAL OUTPUT SCHEMA (dark_packs.*)
-- Never written by l0_core_writer; zero foreign keys into core tables.
-- Zero floats (100% BIGINT / INTEGER / SMALLINT / TEXT / DATE / JSONB).
-- ============================================================================

CREATE TABLE IF NOT EXISTS dark_packs.price_linkage_draft_packet (
    draft_packet_id UUID PRIMARY KEY,
    entity_id TEXT NOT NULL,
    contract_code TEXT NOT NULL,
    counterparty_party_id TEXT NOT NULL,
    law_statute_id TEXT NOT NULL,
    law_version TEXT NOT NULL,
    as_of_date DATE NOT NULL,
    law_effective_from_date DATE NOT NULL,
    law_effective_through_date DATE NOT NULL,
    eligible BOOLEAN NOT NULL,
    ineligibility_reason TEXT,
    trigger_direction TEXT NOT NULL CHECK (trigger_direction IN ('UPWARD_ADJUSTMENT', 'DOWNWARD_ADJUSTMENT', 'NO_TRIGGER_WITHIN_BAND', 'NOT_ELIGIBLE')),
    delivered_qty_minor BIGINT NOT NULL CHECK (delivered_qty_minor >= 0),
    base_unit_price_minor BIGINT NOT NULL CHECK (base_unit_price_minor >= 0),
    adjusted_unit_price_minor BIGINT NOT NULL CHECK (adjusted_unit_price_minor >= 0),
    unit_delta_minor BIGINT NOT NULL,
    total_adjustment_minor BIGINT NOT NULL,
    currency_code TEXT NOT NULL DEFAULT 'KRW',
    draft_only BOOLEAN NOT NULL DEFAULT TRUE CHECK (draft_only = TRUE),
    auto_send_allowed BOOLEAN NOT NULL DEFAULT FALSE CHECK (auto_send_allowed = FALSE),
    authoritative_ledger_write BOOLEAN NOT NULL DEFAULT FALSE CHECK (authoritative_ledger_write = FALSE),
    packet_payload_json JSONB NOT NULL,
    packet_sha256 TEXT NOT NULL,
    created_at_utc TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT chk_pl_law_window CHECK (as_of_date BETWEEN law_effective_from_date AND law_effective_through_date),
    CONSTRAINT chk_pl_unit_conservation CHECK (adjusted_unit_price_minor = base_unit_price_minor + unit_delta_minor)
);
CREATE INDEX IF NOT EXISTS idx_dark_pl_entity_date
    ON dark_packs.price_linkage_draft_packet (entity_id, as_of_date DESC, contract_code);

CREATE TABLE IF NOT EXISTS dark_packs.distress_radar_factual_alert (
    alert_id UUID PRIMARY KEY,
    entity_id TEXT NOT NULL,
    counterparty_party_id TEXT NOT NULL,
    biz_reg_no TEXT,
    dart_corp_code TEXT,
    law_statute_id TEXT NOT NULL,
    law_version TEXT NOT NULL,
    as_of_date DATE NOT NULL,
    law_effective_from_date DATE NOT NULL,
    law_effective_through_date DATE NOT NULL,
    max_rcept_dt DATE,
    single_tenant_enclave_only BOOLEAN NOT NULL DEFAULT TRUE CHECK (single_tenant_enclave_only = TRUE),
    raw_factual_flags_only BOOLEAN NOT NULL DEFAULT TRUE CHECK (raw_factual_flags_only = TRUE),
    factual_flags_json JSONB NOT NULL,
    evidence_sources_json JSONB NOT NULL,
    alert_sha256 TEXT NOT NULL,
    created_at_utc TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT chk_dr_law_window CHECK (as_of_date BETWEEN law_effective_from_date AND law_effective_through_date),
    CONSTRAINT chk_dr_pit_no_future_lookahead CHECK (max_rcept_dt IS NULL OR max_rcept_dt <= as_of_date),
    -- Recursive Credit Information Act §§2, 6 fence covering keys (snake_case, camelCase, hyphenated, Korean),
    -- string values (including factual_summary_ko), and strict factual metric_name allowlisting.
    CONSTRAINT chk_dr_credit_info_act_no_scores CHECK (
        NOT jsonb_path_exists(
            factual_flags_json,
            '$.** ? (@.type() == "object") .keyvalue() ? (@.key like_regex "(credit[_[:space:]-]?(score|rating|grade)|default[_[:space:]-]?probability|probability[_[:space:]-]?of[_[:space:]-]?default|pd[_[:space:]-]?bps|risk[_[:space:]-]?(score|grade|rating)|composite[_[:space:]-]?score|pooled[_[:space:]-]?score|cross[_[:space:]-]?tenant|bureau[_[:space:]-]?score|신용점수|신용등급|신용평점|부도확률|(^|[_[:space:]-])(grade|rating)($|[_[:space:]-]))" flag "i")'
        )
        AND NOT jsonb_path_exists(
            factual_flags_json,
            '$.** ? (@.type() == "string" && @ like_regex "(credit[_[:space:]-]?(score|rating|grade)|default[_[:space:]-]?probability|probability[_[:space:]-]?of[_[:space:]-]?default|pd[_[:space:]-]?bps|risk[_[:space:]-]?(score|grade|rating)|composite[_[:space:]-]?score|pooled[_[:space:]-]?score|cross[_[:space:]-]?tenant|bureau[_[:space:]-]?score|신용점수|신용등급|신용평점|부도확률)" flag "i")'
        )
        AND NOT jsonb_path_exists(
            factual_flags_json,
            '$.** ? (@.type() == "object") .keyvalue() ? ((@.key == "metric_name" || @.key == "metricName") && (@.value.type() != "string" || !(@.value like_regex "^(consecutive_operating_loss_years|capital_impairment_pct_bps|audit_opinion_going_concern|scourt_board_gubun|nts_status_code_num)$")))'
        )
        AND NOT jsonb_path_exists(
            factual_flags_json,
            '$.** ? (@.type() == "object") .keyvalue() ? ((@.key == "factual_summary_ko" || @.key == "factualSummaryKo") && @.value.type() == "string" && @.value like_regex "(^|[_[:space:]-])(grade|rating)($|[_[:space:]-])" flag "i")'
        )
    )
);
CREATE INDEX IF NOT EXISTS idx_dark_dr_entity_date
    ON dark_packs.distress_radar_factual_alert (entity_id, as_of_date DESC, counterparty_party_id);

-- ============================================================================
-- PHYSICAL PRIVILEGE WALLS (STRICT LEAST-PRIVILEGE + ANTI-DOS LOCKDOWN)
-- ============================================================================

-- Strip PUBLIC defaults across core schemas & functions (matching core-layer0/cpa-verifier lockdown)
-- so NOINHERIT dark roles cannot inherit PUBLIC schema/function execution on `public.*`.
REVOKE ALL ON SCHEMA public, t3, pii_vault, dark_ro, dark_packs FROM PUBLIC;
REVOKE ALL ON ALL TABLES IN SCHEMA public, t3, pii_vault, dark_ro, dark_packs FROM PUBLIC;
REVOKE ALL ON ALL SEQUENCES IN SCHEMA public, t3, pii_vault, dark_ro, dark_packs FROM PUBLIC;
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA public, t3, pii_vault, dark_ro, dark_packs FROM PUBLIC;

REVOKE ALL ON SCHEMA public, t3, pii_vault, dark_ro, dark_packs FROM l0_dark_readonly;
REVOKE ALL ON ALL TABLES IN SCHEMA public, t3, pii_vault, dark_ro, dark_packs FROM l0_dark_readonly;
REVOKE ALL ON ALL SEQUENCES IN SCHEMA public, t3, pii_vault, dark_ro, dark_packs FROM l0_dark_readonly;
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA public, t3, pii_vault, dark_ro, dark_packs FROM l0_dark_readonly;

REVOKE ALL ON SCHEMA public, t3, pii_vault, dark_ro, dark_packs FROM l0_dark_ephemeral_writer;
REVOKE ALL ON ALL TABLES IN SCHEMA public, t3, pii_vault, dark_ro, dark_packs FROM l0_dark_ephemeral_writer;
REVOKE ALL ON ALL SEQUENCES IN SCHEMA public, t3, pii_vault, dark_ro, dark_packs FROM l0_dark_ephemeral_writer;
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA public, t3, pii_vault, dark_ro, dark_packs FROM l0_dark_ephemeral_writer;

-- l0_dark_readonly: SELECT ONLY on dark_ro.v1_* views.
GRANT USAGE ON SCHEMA dark_ro TO l0_dark_readonly;
REVOKE CREATE ON SCHEMA dark_ro FROM l0_dark_readonly;
GRANT SELECT ON dark_ro.v1_entity_contracts, dark_ro.v1_counterparties, dark_ro.v1_delivery_lines TO l0_dark_readonly;

-- l0_dark_ephemeral_writer: SELECT/INSERT ONLY on isolated dark_packs.* tables (zero core access).
GRANT USAGE ON SCHEMA dark_packs TO l0_dark_ephemeral_writer;
REVOKE CREATE ON SCHEMA dark_packs FROM l0_dark_ephemeral_writer;
GRANT SELECT, INSERT ON dark_packs.price_linkage_draft_packet, dark_packs.distress_radar_factual_alert TO l0_dark_ephemeral_writer;

DO $$
DECLARE
    v_db TEXT := current_database();
    v_schema TEXT;
    v_role TEXT;
    v_fn RECORD;
BEGIN
    -- Preserve explicit core-layer0 grants for l0_core_writer and l0_pack_reader after revoking PUBLIC on public.
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'l0_core_writer') THEN
        GRANT USAGE ON SCHEMA public, t3, pii_vault TO l0_core_writer;
        IF to_regprocedure('public.fn_period_partitions_provisioned(text)') IS NOT NULL THEN
            GRANT EXECUTE ON FUNCTION public.fn_period_partitions_provisioned(TEXT) TO l0_core_writer;
        END IF;
        IF to_regprocedure('public.fn_forbid_mutation()') IS NOT NULL THEN
            GRANT EXECUTE ON FUNCTION public.fn_forbid_mutation() TO l0_core_writer;
        END IF;
        IF to_regprocedure('public.fn_t1_temporal_guard()') IS NOT NULL THEN
            GRANT EXECUTE ON FUNCTION public.fn_t1_temporal_guard() TO l0_core_writer;
        END IF;
    END IF;
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'l0_pack_reader') THEN
        GRANT USAGE ON SCHEMA public TO l0_pack_reader;
    END IF;

    -- Strip all access for PUBLIC and both dark roles on all live module schemas if installed.
    FOR v_schema IN
        SELECT nspname FROM pg_namespace
        WHERE nspname IN ('l1_acct', 'approval_desk', 'core_memory', 'brain', 'gateway', 'onboarding', 'audit_ro')
    LOOP
        EXECUTE format('REVOKE ALL ON SCHEMA %I FROM PUBLIC, l0_dark_readonly, l0_dark_ephemeral_writer', v_schema);
        EXECUTE format('REVOKE ALL ON ALL TABLES IN SCHEMA %I FROM PUBLIC, l0_dark_readonly, l0_dark_ephemeral_writer', v_schema);
        EXECUTE format('REVOKE ALL ON ALL SEQUENCES IN SCHEMA %I FROM PUBLIC, l0_dark_readonly, l0_dark_ephemeral_writer', v_schema);
        EXECUTE format('REVOKE ALL ON ALL FUNCTIONS IN SCHEMA %I FROM PUBLIC, l0_dark_readonly, l0_dark_ephemeral_writer', v_schema);
    END LOOP;

    -- Ensure core/live roles NEVER write (or access) isolated dark_packs / dark_ro schemas.
    FOR v_role IN
        SELECT rolname FROM pg_roles
        WHERE rolname IN ('l0_core_writer', 'l0_pack_reader', 'l0_auditor_readonly')
    LOOP
        EXECUTE format('REVOKE ALL ON SCHEMA dark_packs, dark_ro FROM %I', v_role);
        EXECUTE format('REVOKE ALL ON ALL TABLES IN SCHEMA dark_packs, dark_ro FROM %I', v_role);
        EXECUTE format('REVOKE ALL ON ALL SEQUENCES IN SCHEMA dark_packs, dark_ro FROM %I', v_role);
    END LOOP;

    -- Block TEMP table/function creation for PUBLIC and dark roles (preserving core roles if present).
    EXECUTE format('REVOKE TEMP ON DATABASE %I FROM PUBLIC', v_db);
    EXECUTE format('REVOKE TEMP ON DATABASE %I FROM l0_dark_readonly, l0_dark_ephemeral_writer', v_db);
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'l0_core_writer') THEN
        EXECUTE format('GRANT TEMP ON DATABASE %I TO l0_core_writer', v_db);
    END IF;
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'l0_pack_reader') THEN
        EXECUTE format('GRANT TEMP ON DATABASE %I TO l0_pack_reader', v_db);
    END IF;

    -- Block advisory-lock DoS from PUBLIC and dark roles while preserving l0_core_writer xact locks.
    FOR v_fn IN
        SELECT p.oid::regprocedure AS sig
        FROM pg_proc p
        JOIN pg_namespace n ON n.oid = p.pronamespace
        WHERE n.nspname = 'pg_catalog'
          AND p.proname LIKE 'pg_%advisory_%lock%'
    LOOP
        EXECUTE format('REVOKE EXECUTE ON FUNCTION %s FROM PUBLIC', v_fn.sig);
        EXECUTE format('REVOKE EXECUTE ON FUNCTION %s FROM l0_dark_readonly, l0_dark_ephemeral_writer', v_fn.sig);
        IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'l0_core_writer') THEN
            EXECUTE format('GRANT EXECUTE ON FUNCTION %s TO l0_core_writer', v_fn.sig);
        END IF;
    END LOOP;
END
$$;
