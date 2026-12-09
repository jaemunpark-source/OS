-- Wave-2 Additive SQL Migration for :approval-desk (kr.ai.os.approval)
-- Strictly additive inside dedicated schema `approval_desk`; zero mutations to :core-layer0 schema_v52.sql.
-- Implements Spec 4C v1 (C1-C5, 5A-5D routing, 5 card patterns, r2d unwind, C2 KST digests),
-- A-04 21-module 15/6 autonomy ladder & auto-fallback, WR-01 accounting B-07 hard block & closed-month lock,
-- F-12 / CS-053 anti-surveillance object logs, Commercial Act Art. 398 board recusal/quorum,
-- FB-1.3 rolling 24h-30d splitting ledger, T1 WebAuthn/OIDC/SAML/Recovery Quorum, and 5 M4 CFO SQL views.

CREATE SCHEMA IF NOT EXISTS approval_desk;

-- ============================================================================
-- 1. C4 Lane 5B Rollout Gate (OFF Weeks 1-4 until exact undo replay + CFO 5D sign-off)
-- ============================================================================

CREATE TABLE IF NOT EXISTS approval_desk.lane_5b_rollout_gate (
    row_id UUID PRIMARY KEY,
    entity_id TEXT NOT NULL,
    module_id TEXT NOT NULL,
    rollout_week SMALLINT NOT NULL CHECK (rollout_week >= 1),
    exact_undo_replay_passed BOOLEAN NOT NULL DEFAULT FALSE,
    replay_certificate_sha256 TEXT,
    cfo_unlock_act_id UUID REFERENCES t3.sealed_act(act_id),
    lane_5b_enabled BOOLEAN NOT NULL DEFAULT FALSE,
    valid_from_seq BIGINT NOT NULL,
    valid_to_seq BIGINT,
    CONSTRAINT chk_c4_lane5b_requires_wk5_replay_cfo CHECK (
        lane_5b_enabled = FALSE
        OR (
            rollout_week >= 5
            AND exact_undo_replay_passed = TRUE
            AND replay_certificate_sha256 IS NOT NULL
            AND btrim(replay_certificate_sha256) <> ''
            AND cfo_unlock_act_id IS NOT NULL
        )
    )
);
CREATE UNIQUE INDEX IF NOT EXISTS uq_lane5b_gate_open
    ON approval_desk.lane_5b_rollout_gate (entity_id, module_id)
    WHERE valid_to_seq IS NULL;
DROP TRIGGER IF EXISTS trg_lane5b_gate_temporal ON approval_desk.lane_5b_rollout_gate;
CREATE TRIGGER trg_lane5b_gate_temporal
    BEFORE UPDATE OR DELETE ON approval_desk.lane_5b_rollout_gate
    FOR EACH ROW EXECUTE FUNCTION public.fn_t1_temporal_guard();

-- ============================================================================
-- 2. C2 KST Digest Preferences & Aggregate Card-Load Counters (0 Person IDs)
-- ============================================================================

CREATE TABLE IF NOT EXISTS approval_desk.seat_digest_preference (
    entity_id TEXT NOT NULL,
    seat_id TEXT NOT NULL,
    digest_hours_kst SMALLINT[] NOT NULL DEFAULT ARRAY[9, 15]::SMALLINT[],
    batch_ui_chunk_size SMALLINT NOT NULL DEFAULT 15 CHECK (batch_ui_chunk_size BETWEEN 5 AND 25),
    max_unverified_per_digest SMALLINT NOT NULL DEFAULT 3 CHECK (max_unverified_per_digest BETWEEN 0 AND 10),
    updated_at_utc TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (entity_id, seat_id),
    CONSTRAINT chk_digest_hours_valid CHECK (
        cardinality(digest_hours_kst) >= 1
        AND digest_hours_kst <@ ARRAY[0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23]::SMALLINT[]
    )
);

-- Aggregate-only daily card-load and ignored-card counts (Spec 4C §5.2, CS-053: ZERO person_token_id or seat_id).
CREATE TABLE IF NOT EXISTS approval_desk.aggregate_card_load_daily (
    entity_id TEXT NOT NULL,
    date_kst DATE NOT NULL,
    module_id TEXT NOT NULL,
    urgency_tier TEXT NOT NULL CHECK (urgency_tier IN ('STATUTORY_DEADLINE', 'CASH_BLOCKING', 'ROUTINE')),
    card_type TEXT NOT NULL CHECK (card_type IN (
        'CARD_1_STANDARD', 'CARD_2_BATCH', 'CARD_3_PLAN_FIRST',
        'CARD_4_OPTIONS_FIRST', 'CARD_5U_UNWIND', 'CARD_5O_SPOT_OVERRIDE', 'CARD_5T_TRUTH_CONFLICT'
    )),
    cards_created INTEGER NOT NULL DEFAULT 0 CHECK (cards_created >= 0),
    cards_cleared INTEGER NOT NULL DEFAULT 0 CHECK (cards_cleared >= 0),
    ignored_card_count INTEGER NOT NULL DEFAULT 0 CHECK (ignored_card_count >= 0),
    batched_item_count INTEGER NOT NULL DEFAULT 0 CHECK (batched_item_count >= 0),
    batch_signature_count INTEGER NOT NULL DEFAULT 0 CHECK (batch_signature_count >= 0),
    updated_at_utc TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (entity_id, date_kst, module_id, urgency_tier, card_type)
);

-- ============================================================================
-- 3. Card Type 3 (Plan-First sys.execution_plan) & Card Type 5T (Truth Conflict)
-- ============================================================================

CREATE TABLE IF NOT EXISTS approval_desk.execution_plan (
    plan_id UUID PRIMARY KEY,
    entity_id TEXT NOT NULL,
    staged_proposal_id UUID REFERENCES public.staged_proposal(proposal_id),
    committed_event_id UUID,
    plan_tier TEXT NOT NULL CHECK (plan_tier IN ('TIER_A_STANDALONE_5D', 'TIER_A_MANDATE_CHILD', 'TIER_B_DEPT_FRAMING')),
    plan_title_ko TEXT NOT NULL CHECK (char_length(btrim(plan_title_ko)) BETWEEN 1 AND 200),
    parent_mandate_id TEXT,
    aggregate_cap_minor BIGINT NOT NULL CHECK (aggregate_cap_minor > 0),
    currency_code TEXT NOT NULL DEFAULT 'KRW',
    minor_unit_scale SMALLINT NOT NULL DEFAULT 0 CHECK (minor_unit_scale BETWEEN 0 AND 18),
    consumed_minor BIGINT NOT NULL DEFAULT 0 CHECK (consumed_minor >= 0 AND consumed_minor <= aggregate_cap_minor),
    allowed_steps_json JSONB NOT NULL,
    interrupt_triggers TEXT[] NOT NULL DEFAULT '{}',
    valid_from_utc TIMESTAMPTZ NOT NULL,
    valid_to_utc TIMESTAMPTZ NOT NULL,
    replay_verified BOOLEAN NOT NULL DEFAULT FALSE,
    status TEXT NOT NULL CHECK (status IN ('PENDING_APPROVAL', 'ACTIVE_COMMITTED', 'HALTED_INTERRUPT', 'EXHAUSTED', 'REJECTED', 'EXPIRED')),
    approval_act_id UUID REFERENCES t3.sealed_act(act_id),
    created_at_utc TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at_utc TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT chk_plan_window_order CHECK (valid_to_utc > valid_from_utc),
    CONSTRAINT chk_plan_tier_a_child_parent CHECK (
        plan_tier <> 'TIER_A_MANDATE_CHILD' OR (parent_mandate_id IS NOT NULL AND btrim(parent_mandate_id) <> '')
    ),
    CONSTRAINT chk_plan_tier_a_standalone_replay CHECK (
        plan_tier <> 'TIER_A_STANDALONE_5D' OR status <> 'ACTIVE_COMMITTED' OR replay_verified = TRUE
    ),
    CONSTRAINT chk_plan_tier_b_no_parent_mandate CHECK (
        plan_tier <> 'TIER_B_DEPT_FRAMING' OR parent_mandate_id IS NULL
    ),
    CONSTRAINT chk_plan_committed_requires_act CHECK (
        status <> 'ACTIVE_COMMITTED' OR (approval_act_id IS NOT NULL AND committed_event_id IS NOT NULL)
    )
);
CREATE INDEX IF NOT EXISTS idx_exec_plan_entity_status
    ON approval_desk.execution_plan (entity_id, status, valid_to_utc);
CREATE INDEX IF NOT EXISTS idx_exec_plan_parent_mandate
    ON approval_desk.execution_plan (entity_id, parent_mandate_id)
    WHERE parent_mandate_id IS NOT NULL AND status = 'ACTIVE_COMMITTED';

CREATE OR REPLACE FUNCTION approval_desk.fn_guard_execution_plan() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    IF NEW.staged_proposal_id IS NOT NULL THEN
        IF NOT EXISTS (
            SELECT 1 FROM public.staged_proposal sp
            WHERE sp.proposal_id = NEW.staged_proposal_id
              AND sp.entity_id = NEW.entity_id
        ) THEN
            RAISE EXCEPTION 'ERR_EXEC_PLAN_CROSS_TENANT_PROPOSAL: staged_proposal_id does not belong to entity_id %', NEW.entity_id
                USING ERRCODE = '23503';
        END IF;
    END IF;
    IF NEW.approval_act_id IS NOT NULL THEN
        IF NOT EXISTS (
            SELECT 1 FROM t3.sealed_act sa
            WHERE sa.act_id = NEW.approval_act_id
              AND sa.entity_id = NEW.entity_id
        ) THEN
            RAISE EXCEPTION 'ERR_EXEC_PLAN_CROSS_TENANT_ACT: approval_act_id does not belong to entity_id %', NEW.entity_id
                USING ERRCODE = '23503';
        END IF;
    END IF;
    IF TG_OP = 'UPDATE' THEN
        IF OLD.status IN ('HALTED_INTERRUPT', 'EXHAUSTED', 'REJECTED', 'EXPIRED') THEN
            RAISE EXCEPTION 'ERR_EXEC_PLAN_TERMINAL_IMMUTABLE: cannot mutate execution_plan in terminal state %', OLD.status
                USING ERRCODE = '22000';
        END IF;
        IF NEW.plan_id IS DISTINCT FROM OLD.plan_id
           OR NEW.entity_id IS DISTINCT FROM OLD.entity_id
           OR NEW.staged_proposal_id IS DISTINCT FROM OLD.staged_proposal_id
           OR NEW.plan_tier IS DISTINCT FROM OLD.plan_tier
           OR NEW.plan_title_ko IS DISTINCT FROM OLD.plan_title_ko
           OR NEW.parent_mandate_id IS DISTINCT FROM OLD.parent_mandate_id
           OR NEW.aggregate_cap_minor IS DISTINCT FROM OLD.aggregate_cap_minor
           OR NEW.currency_code IS DISTINCT FROM OLD.currency_code
           OR NEW.minor_unit_scale IS DISTINCT FROM OLD.minor_unit_scale
           OR NEW.allowed_steps_json IS DISTINCT FROM OLD.allowed_steps_json
           OR NEW.interrupt_triggers IS DISTINCT FROM OLD.interrupt_triggers
           OR NEW.valid_from_utc IS DISTINCT FROM OLD.valid_from_utc
           OR NEW.valid_to_utc IS DISTINCT FROM OLD.valid_to_utc
           OR NEW.created_at_utc IS DISTINCT FROM OLD.created_at_utc THEN
            RAISE EXCEPTION 'ERR_EXEC_PLAN_IMMUTABLE_FIELDS: cannot mutate immutable execution_plan header fields'
                USING ERRCODE = '22000';
        END IF;
        IF NEW.consumed_minor < OLD.consumed_minor THEN
            RAISE EXCEPTION 'ERR_EXEC_PLAN_CONSUMED_MONOTONIC: consumed_minor cannot decrease'
                USING ERRCODE = '22000';
        END IF;
        IF OLD.approval_act_id IS NOT NULL AND NEW.approval_act_id IS DISTINCT FROM OLD.approval_act_id THEN
            RAISE EXCEPTION 'ERR_EXEC_PLAN_ACT_IMMUTABLE: approval_act_id is immutable once bound'
                USING ERRCODE = '22000';
        END IF;
        IF OLD.committed_event_id IS NOT NULL AND NEW.committed_event_id IS DISTINCT FROM OLD.committed_event_id THEN
            RAISE EXCEPTION 'ERR_EXEC_PLAN_EVENT_IMMUTABLE: committed_event_id is immutable once bound'
                USING ERRCODE = '22000';
        END IF;
        IF OLD.status = 'ACTIVE_COMMITTED' AND NEW.status = 'PENDING_APPROVAL' THEN
            RAISE EXCEPTION 'ERR_EXEC_PLAN_STATE_REGRESSION: cannot revert ACTIVE_COMMITTED to PENDING_APPROVAL'
                USING ERRCODE = '22000';
        END IF;
    END IF;
    RETURN NEW;
END;
$$;
DROP TRIGGER IF EXISTS trg_exec_plan_guard ON approval_desk.execution_plan;
CREATE TRIGGER trg_exec_plan_guard
    BEFORE INSERT OR UPDATE ON approval_desk.execution_plan
    FOR EACH ROW EXECUTE FUNCTION approval_desk.fn_guard_execution_plan();
DROP TRIGGER IF EXISTS trg_exec_plan_no_delete ON approval_desk.execution_plan;
CREATE TRIGGER trg_exec_plan_no_delete
    BEFORE DELETE ON approval_desk.execution_plan
    FOR EACH ROW EXECUTE FUNCTION public.fn_forbid_mutation();

-- B-02: Duplicate memory tables consolidated strictly into :memory-engine (`core_memory.card_5t_dispute`, `core_memory.b3b_playbook_card`).
-- Safe migration assertion: never drop a legacy table that still holds unmigrated rows.
DO $$
DECLARE
    v_legacy_tbl TEXT;
    v_row_cnt BIGINT;
BEGIN
    FOREACH v_legacy_tbl IN ARRAY ARRAY['truth_conflict_log', 'team_precedent_card'] LOOP
        IF to_regclass(format('approval_desk.%I', v_legacy_tbl)) IS NOT NULL THEN
            EXECUTE format('SELECT COUNT(*) FROM approval_desk.%I', v_legacy_tbl) INTO v_row_cnt;
            IF v_row_cnt > 0 THEN
                RAISE EXCEPTION 'ERR_LEGACY_TABLE_NOT_MIGRATED: approval_desk.% contains % unmigrated row(s); migrate into :memory-engine before drop',
                    v_legacy_tbl, v_row_cnt USING ERRCODE = '22000';
            END IF;
            EXECUTE format('DROP TABLE approval_desk.%I', v_legacy_tbl);
        END IF;
    END LOOP;
END
$$;

-- ============================================================================
-- 4. B-04 Shadow-Year Policy, Lane 5A Dry-Run Log, BT-03 Diff Reviews, B-05 Caps & M-07 COA Catalog
-- ============================================================================

CREATE TABLE IF NOT EXISTS approval_desk.entity_shadow_policy (
    entity_id TEXT PRIMARY KEY,
    shadow_year_5a_simulate BOOLEAN NOT NULL DEFAULT TRUE,
    bt03_diff_review_enabled BOOLEAN NOT NULL DEFAULT TRUE,
    application_frozen BOOLEAN NOT NULL DEFAULT FALSE,
    freeze_reason_code TEXT,
    freeze_generation BIGINT NOT NULL DEFAULT 0 CHECK (freeze_generation >= 0),
    disabled_branches TEXT[] NOT NULL DEFAULT ARRAY[
        'fixed_assets_ledger_and_depreciation_20xx_8180',
        'multi_entity_rollup_consolidation',
        'employee_wage_payroll_hr03',
        'multi_stage_plant_standard_costing_tx03b',
        'live_popbill_etax_issuance_keys'
    ]::TEXT[],
    coa_pack_id TEXT,
    updated_at_utc TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT chk_shadow_policy_mandatory_disabled_branches CHECK (
        disabled_branches @> ARRAY[
            'fixed_assets_ledger_and_depreciation_20xx_8180',
            'multi_entity_rollup_consolidation',
            'employee_wage_payroll_hr03',
            'multi_stage_plant_standard_costing_tx03b',
            'live_popbill_etax_issuance_keys'
        ]::TEXT[]
    )
);
ALTER TABLE approval_desk.entity_shadow_policy
    ADD COLUMN IF NOT EXISTS coa_pack_id TEXT;
ALTER TABLE approval_desk.entity_shadow_policy
    ADD COLUMN IF NOT EXISTS freeze_generation BIGINT NOT NULL DEFAULT 0;
-- G2-B02(a)+(c): Reconcile pre-#30 entity_shadow_policy rows BEFORE enforcing freeze triggers & mandatory disabled_branches CHECK!
DROP TRIGGER IF EXISTS trg_shadow_policy_guard ON approval_desk.entity_shadow_policy;
UPDATE approval_desk.entity_shadow_policy
   SET freeze_generation = 1
 WHERE application_frozen = TRUE
   AND freeze_generation = 0;
UPDATE approval_desk.entity_shadow_policy
   SET disabled_branches = (
       SELECT ARRAY(
           SELECT DISTINCT b
             FROM unnest(
                 COALESCE(approval_desk.entity_shadow_policy.disabled_branches, ARRAY[]::TEXT[]) || ARRAY[
                     'fixed_assets_ledger_and_depreciation_20xx_8180',
                     'multi_entity_rollup_consolidation',
                     'employee_wage_payroll_hr03',
                     'multi_stage_plant_standard_costing_tx03b',
                     'live_popbill_etax_issuance_keys'
                 ]::TEXT[]
             ) AS b
            ORDER BY b
       )
   )
 WHERE NOT (
     disabled_branches @> ARRAY[
         'fixed_assets_ledger_and_depreciation_20xx_8180',
         'multi_entity_rollup_consolidation',
         'employee_wage_payroll_hr03',
         'multi_stage_plant_standard_costing_tx03b',
         'live_popbill_etax_issuance_keys'
     ]::TEXT[]
 );
DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE conname = 'chk_shadow_policy_mandatory_disabled_branches'
          AND conrelid = 'approval_desk.entity_shadow_policy'::regclass
    ) THEN
        ALTER TABLE approval_desk.entity_shadow_policy
            ADD CONSTRAINT chk_shadow_policy_mandatory_disabled_branches CHECK (
                disabled_branches @> ARRAY[
                    'fixed_assets_ledger_and_depreciation_20xx_8180',
                    'multi_entity_rollup_consolidation',
                    'employee_wage_payroll_hr03',
                    'multi_stage_plant_standard_costing_tx03b',
                    'live_popbill_etax_issuance_keys'
                ]::TEXT[]
            );
    END IF;
END
$$;
CREATE OR REPLACE FUNCTION approval_desk.fn_guard_entity_shadow_policy() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    IF NEW.coa_pack_id IS NOT NULL AND btrim(NEW.coa_pack_id) <> '' THEN
        IF NOT EXISTS (
            SELECT 1 FROM approval_desk.pack_coa_classification p
            WHERE p.pack_id = btrim(NEW.coa_pack_id)
        ) THEN
            RAISE EXCEPTION 'ERR_SHADOW_POLICY_UNKNOWN_COA_PACK: coa_pack_id % not registered in pack_coa_classification', NEW.coa_pack_id
                USING ERRCODE = '23503';
        END IF;
    END IF;
    IF NEW.freeze_generation < 0 THEN
        RAISE EXCEPTION 'ERR_FREEZE_GENERATION_NEGATIVE: freeze_generation must be >= 0'
            USING ERRCODE = '22000';
    END IF;
    IF TG_OP = 'UPDATE' THEN
        IF NEW.freeze_generation < OLD.freeze_generation THEN
            RAISE EXCEPTION 'ERR_FREEZE_GENERATION_MONOTONIC: freeze_generation cannot decrease'
                USING ERRCODE = '22000';
        END IF;
        IF NEW.application_frozen = TRUE
           AND (OLD.application_frozen = FALSE OR NEW.freeze_reason_code IS DISTINCT FROM OLD.freeze_reason_code)
           AND NEW.freeze_generation <= OLD.freeze_generation THEN
            RAISE EXCEPTION 'ERR_FREEZE_GENERATION_MUST_INCREMENT: activating or changing freeze must increment freeze_generation'
                USING ERRCODE = '22000';
        END IF;
    ELSIF TG_OP = 'INSERT' THEN
        IF NEW.application_frozen = TRUE AND NEW.freeze_generation < 1 THEN
            RAISE EXCEPTION 'ERR_FREEZE_GENERATION_MUST_INCREMENT: initial frozen policy requires freeze_generation >= 1'
                USING ERRCODE = '22000';
        END IF;
    END IF;
    RETURN NEW;
END;
$$;
DROP TRIGGER IF EXISTS trg_shadow_policy_guard ON approval_desk.entity_shadow_policy;
CREATE TRIGGER trg_shadow_policy_guard
    BEFORE INSERT OR UPDATE ON approval_desk.entity_shadow_policy
    FOR EACH ROW EXECUTE FUNCTION approval_desk.fn_guard_entity_shadow_policy();
DROP TRIGGER IF EXISTS trg_shadow_policy_no_delete ON approval_desk.entity_shadow_policy;
CREATE TRIGGER trg_shadow_policy_no_delete
    BEFORE DELETE ON approval_desk.entity_shadow_policy
    FOR EACH ROW EXECUTE FUNCTION public.fn_forbid_mutation();

CREATE TABLE IF NOT EXISTS approval_desk.lane_5a_simulation_log (
    sim_id UUID PRIMARY KEY,
    entity_id TEXT NOT NULL,
    module_id TEXT NOT NULL,
    record_type TEXT NOT NULL,
    counterparty_id TEXT,
    amount_minor BIGINT NOT NULL CHECK (amount_minor >= 0),
    currency_code TEXT NOT NULL DEFAULT 'KRW',
    matched_mandate_id TEXT,
    taint_origin TEXT NOT NULL CHECK (taint_origin IN ('INTERNAL_TRUSTED', 'EXTERNAL_ORACLE_VERIFIED', 'EXTERNAL_UNTRUSTED')),
    would_commit_5a BOOLEAN NOT NULL DEFAULT TRUE,
    reason_code TEXT NOT NULL,
    simulated_at_utc TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_lane5a_sim_entity
    ON approval_desk.lane_5a_simulation_log (entity_id, simulated_at_utc DESC);
DROP TRIGGER IF EXISTS trg_lane5a_sim_immutable ON approval_desk.lane_5a_simulation_log;
CREATE TRIGGER trg_lane5a_sim_immutable
    BEFORE UPDATE OR DELETE ON approval_desk.lane_5a_simulation_log
    FOR EACH ROW EXECUTE FUNCTION public.fn_forbid_mutation();

CREATE TABLE IF NOT EXISTS approval_desk.bt03_diff_review_log (
    review_id UUID PRIMARY KEY,
    entity_id TEXT NOT NULL,
    attributed_period TEXT NOT NULL,
    review_kind TEXT NOT NULL CHECK (review_kind IN ('ERP_DIFF_REVIEW', 'SYNTHETIC_SAMPLE_REVIEW', 'CLOSE_DIFF_REVIEW')),
    erp_reference_id TEXT NOT NULL,
    diff_won_minor BIGINT NOT NULL,
    exception_code TEXT,
    reviewer_seat_id TEXT NOT NULL,
    authority_act_id UUID NOT NULL REFERENCES t3.sealed_act(act_id),
    reviewed_at_utc TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_bt03_diff_entity_period
    ON approval_desk.bt03_diff_review_log (entity_id, attributed_period, reviewed_at_utc DESC);
DROP TRIGGER IF EXISTS trg_bt03_diff_immutable ON approval_desk.bt03_diff_review_log;
CREATE TRIGGER trg_bt03_diff_immutable
    BEFORE UPDATE OR DELETE ON approval_desk.bt03_diff_review_log
    FOR EACH ROW EXECUTE FUNCTION public.fn_forbid_mutation();

CREATE TABLE IF NOT EXISTS approval_desk.entity_splitting_cap_policy (
    policy_id UUID PRIMARY KEY,
    entity_id TEXT NOT NULL,
    counterparty_id TEXT NOT NULL,
    contract_id TEXT NOT NULL,
    rolling_24h_cap_minor BIGINT NOT NULL CHECK (rolling_24h_cap_minor > 0),
    rolling_30d_cap_minor BIGINT NOT NULL CHECK (rolling_30d_cap_minor >= rolling_24h_cap_minor),
    updated_at_utc TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (entity_id, counterparty_id, contract_id)
);

CREATE TABLE IF NOT EXISTS approval_desk.pack_coa_classification (
    pack_id TEXT NOT NULL,
    account_pattern TEXT NOT NULL,
    match_mode TEXT NOT NULL CHECK (match_mode IN ('EXACT', 'PREFIX')),
    account_class TEXT NOT NULL CHECK (account_class IN (
        'REVENUE', 'COGS', 'OPEX_SGA', 'NON_OPERATING_INCOME', 'NON_OPERATING_EXPENSE', 'CASH', 'BALANCE_SHEET'
    )),
    PRIMARY KEY (pack_id, account_pattern, match_mode)
);

INSERT INTO approval_desk.pack_coa_classification (pack_id, account_pattern, match_mode, account_class) VALUES
    ('kr_kgaap_default', 'REV_', 'PREFIX', 'REVENUE'),
    ('kr_kgaap_default', '401', 'PREFIX', 'REVENUE'),
    ('kr_kgaap_default', '402', 'PREFIX', 'REVENUE'),
    ('kr_kgaap_default', '404', 'PREFIX', 'REVENUE'),
    ('kr_kgaap_default', '410', 'PREFIX', 'REVENUE'),
    ('kr_kgaap_default', '420', 'PREFIX', 'REVENUE'),
    ('kr_kgaap_default', 'COGS_', 'PREFIX', 'COGS'),
    ('kr_kgaap_default', '501', 'PREFIX', 'COGS'),
    ('kr_kgaap_default', '510', 'PREFIX', 'COGS'),
    ('kr_kgaap_default', '520', 'PREFIX', 'COGS'),
    ('kr_kgaap_default', 'EXP_', 'PREFIX', 'OPEX_SGA'),
    ('kr_kgaap_default', '81', 'PREFIX', 'OPEX_SGA'),
    ('kr_kgaap_default', '82', 'PREFIX', 'OPEX_SGA'),
    ('kr_kgaap_default', '83', 'PREFIX', 'OPEX_SGA'),
    ('kr_kgaap_default', '84', 'PREFIX', 'OPEX_SGA'),
    ('kr_kgaap_default', '6', 'PREFIX', 'NON_OPERATING_EXPENSE'),
    ('kr_kgaap_default', '7', 'PREFIX', 'NON_OPERATING_EXPENSE'),
    ('kr_kgaap_default', '90', 'PREFIX', 'NON_OPERATING_INCOME'),
    ('kr_kgaap_default', '91', 'PREFIX', 'NON_OPERATING_EXPENSE'),
    ('kr_kgaap_default', '92', 'PREFIX', 'NON_OPERATING_EXPENSE'),
    ('kr_kgaap_default', '93', 'PREFIX', 'NON_OPERATING_EXPENSE'),
    ('kr_kgaap_default', '94', 'PREFIX', 'NON_OPERATING_EXPENSE'),
    ('kr_kgaap_default', '95', 'PREFIX', 'NON_OPERATING_EXPENSE'),
    ('kr_kgaap_default', '96', 'PREFIX', 'NON_OPERATING_EXPENSE'),
    ('kr_kgaap_default', '97', 'PREFIX', 'NON_OPERATING_EXPENSE'),
    ('kr_kgaap_default', '98', 'PREFIX', 'NON_OPERATING_EXPENSE'),
    ('kr_kgaap_default', '99', 'PREFIX', 'NON_OPERATING_EXPENSE'),
    ('kr_kgaap_default', 'CASH_', 'PREFIX', 'CASH'),
    ('kr_kgaap_default', '101', 'PREFIX', 'CASH'),
    ('kr_kgaap_default', '102', 'PREFIX', 'CASH'),
    ('kr_kgaap_default', '103', 'PREFIX', 'CASH')
ON CONFLICT (pack_id, account_pattern, match_mode) DO NOTHING;

CREATE TABLE IF NOT EXISTS approval_desk.entity_coa_classification (
    entity_id TEXT NOT NULL,
    account_code TEXT NOT NULL,
    pack_id TEXT NOT NULL DEFAULT 'kr_kgaap_default',
    account_class TEXT NOT NULL CHECK (account_class IN (
        'REVENUE', 'COGS', 'OPEX_SGA', 'NON_OPERATING_INCOME', 'NON_OPERATING_EXPENSE', 'CASH', 'BALANCE_SHEET'
    )),
    updated_at_utc TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (entity_id, account_code)
);


-- ============================================================================
-- 5. A-04 21-Module 15/6 Autonomy Catalog, Settled Outcomes, Blind Checks & Fallbacks
-- ============================================================================

CREATE TABLE IF NOT EXISTS approval_desk.a04_module_catalog (
    module_id TEXT PRIMARY KEY,
    bucket_class TEXT NOT NULL CHECK (bucket_class IN (
        'BUCKET1_PERMANENT_READ', 'BUCKET2_PERMANENT_DRAFT', 'BUCKET3_OUTCOME_GATED_CRUTCH'
    )),
    pack_id TEXT NOT NULL,
    default_owner_seat_id TEXT NOT NULL,
    oracle_class TEXT NOT NULL DEFAULT 'EXPERT_SAMPLED' CHECK (oracle_class = 'EXPERT_SAMPLED'),
    max_eval_rung TEXT NOT NULL CHECK (max_eval_rung IN ('RUNG_1_READ', 'RUNG_2_DRAFT')),
    autonomy_policy_class TEXT NOT NULL CHECK (autonomy_policy_class IN ('LAW_PHYSICS_PERMANENT', 'OUTCOME_GATED_CRUTCH')),
    min_settled_outcomes INTEGER CHECK (min_settled_outcomes IS NULL OR min_settled_outcomes >= 200),
    min_window_days SMALLINT CHECK (min_window_days IS NULL OR min_window_days >= 60),
    min_distinct_diversity SMALLINT CHECK (min_distinct_diversity IS NULL OR min_distinct_diversity >= 5),
    requires_pre_dispatch_cutoff BOOLEAN NOT NULL DEFAULT FALSE,
    eligible_action_specs TEXT[] NOT NULL DEFAULT '{}',
    statute_or_physics_reason TEXT NOT NULL,
    CONSTRAINT chk_a04_cat_bucket_alignment CHECK (
        (bucket_class = 'BUCKET1_PERMANENT_READ' AND max_eval_rung = 'RUNG_1_READ' AND autonomy_policy_class = 'LAW_PHYSICS_PERMANENT' AND cardinality(eligible_action_specs) = 0)
        OR (bucket_class = 'BUCKET2_PERMANENT_DRAFT' AND max_eval_rung = 'RUNG_2_DRAFT' AND autonomy_policy_class = 'LAW_PHYSICS_PERMANENT' AND cardinality(eligible_action_specs) = 0)
        OR (bucket_class = 'BUCKET3_OUTCOME_GATED_CRUTCH' AND max_eval_rung = 'RUNG_2_DRAFT' AND autonomy_policy_class = 'OUTCOME_GATED_CRUTCH' AND cardinality(eligible_action_specs) >= 1 AND min_settled_outcomes IS NOT NULL AND min_window_days IS NOT NULL AND min_distinct_diversity IS NOT NULL)
    )
);

-- Seed exact 21/21 MECE EXPERT_SAMPLED modules (5 Read + 10 Permanent Draft + 6 Outcome-Gated Crutches)
INSERT INTO approval_desk.a04_module_catalog (
    module_id, bucket_class, pack_id, default_owner_seat_id, max_eval_rung, autonomy_policy_class,
    min_settled_outcomes, min_window_days, min_distinct_diversity, requires_pre_dispatch_cutoff,
    eligible_action_specs, statute_or_physics_reason
) VALUES
    -- Bucket 1: 5 Permanently RUNG_1_READ Briefings
    ('FN-07', 'BUCKET1_PERMANENT_READ', 'stat_finance.v1', 'SEAT_CFO', 'RUNG_1_READ', 'LAW_PHYSICS_PERMANENT', NULL, NULL, NULL, FALSE, '{}', '13-week rolling cash forecast & covenant watch (NSA read-only)'),
    ('EX-01', 'BUCKET1_PERMANENT_READ', 'exec_workbench.v1', 'SEAT_CFO', 'RUNG_1_READ', 'LAW_PHYSICS_PERMANENT', NULL, NULL, NULL, FALSE, '{}', 'Monthly CEO management report & owner scoreboard (F-05 pure measurement)'),
    ('EX-02', 'BUCKET1_PERMANENT_READ', 'exec_workbench.v1', 'SEAT_COS_LEAD', 'RUNG_1_READ', 'LAW_PHYSICS_PERMANENT', NULL, NULL, NULL, FALSE, '{}', 'Executive directives & Friday weekly report compiler (read-only NSA)'),
    ('EX-03', 'BUCKET1_PERMANENT_READ', 'exec_workbench.v1', 'SEAT_COS_LEAD', 'RUNG_1_READ', 'LAW_PHYSICS_PERMANENT', NULL, NULL, NULL, FALSE, '{}', '07:30 pre-meeting dossier & 24/7 counterparty risk watch (read-only)'),
    ('EX-04', 'BUCKET1_PERMANENT_READ', 'exec_workbench.v1', 'SEAT_FPA_LEAD', 'RUNG_1_READ', 'LAW_PHYSICS_PERMANENT', NULL, NULL, NULL, FALSE, '{}', 'ERP x external-world ad-hoc briefing studio (read-only)'),
    -- Bucket 2: 10 Permanently RUNG_2_DRAFT Law/Physics Locked
    ('SL-01', 'BUCKET2_PERMANENT_DRAFT', 'commercial.v1', 'SEAT_SALES_LEAD', 'RUNG_2_DRAFT', 'LAW_PHYSICS_PERMANENT', NULL, NULL, NULL, FALSE, '{}', 'Civil Act Art. 527 binding external offer & customer credit commitment'),
    ('SL-05', 'BUCKET2_PERMANENT_DRAFT', 'commercial.v1', 'SEAT_VP_SALES', 'RUNG_2_DRAFT', 'LAW_PHYSICS_PERMANENT', NULL, NULL, NULL, FALSE, '{}', 'Irreversible OEM price-down concessions & VAT enuri vs rebate boundary'),
    ('PR-04', 'BUCKET2_PERMANENT_DRAFT', 'commercial.v1', 'SEAT_PROC_LEAD', 'RUNG_2_DRAFT', 'LAW_PHYSICS_PERMANENT', NULL, NULL, NULL, FALSE, '{}', 'External vendor claims, debit memos & price-linkage renegotiations'),
    ('RD-01', 'BUCKET2_PERMANENT_DRAFT', 'rd_eco.v1', 'SEAT_RD_LEAD', 'RUNG_2_DRAFT', 'LAW_PHYSICS_PERMANENT', NULL, NULL, NULL, FALSE, '{}', 'Authoritative ECO/BOM spec change, CLASS3_CORE_TECH & Subcontract Art. 3'),
    ('SL-07', 'BUCKET2_PERMANENT_DRAFT', 'commercial.v1', 'SEAT_PROPOSAL_LEAD', 'RUNG_2_DRAFT', 'LAW_PHYSICS_PERMANENT', NULL, NULL, NULL, FALSE, '{}', 'Legally binding public procurement tenders & formal B2B RFPs'),
    ('LG-01', 'BUCKET2_PERMANENT_DRAFT', 'legal_ehs.v1', 'SEAT_LEGAL_LEAD', 'RUNG_2_DRAFT', 'LAW_PHYSICS_PERMANENT', NULL, NULL, NULL, FALSE, '{}', 'Binding contracts, NDAs, surety bonds & corporate seal custody ban'),
    ('LG-04', 'BUCKET2_PERMANENT_DRAFT', 'legal_ehs.v1', 'SEAT_SAFETY_MGR', 'RUNG_2_DRAFT', 'LAW_PHYSICS_PERMANENT', NULL, NULL, NULL, FALSE, '{}', 'Serious Accidents Punishment Act Art. 4 statutory CEO criminal liability'),
    ('LG-06', 'BUCKET2_PERMANENT_DRAFT', 'legal_ehs.v1', 'SEAT_LEGAL_LEAD', 'RUNG_2_DRAFT', 'LAW_PHYSICS_PERMANENT', NULL, NULL, NULL, FALSE, '{}', 'Commercial Act 2-week court commercial registry & patent filings'),
    ('LG-07', 'BUCKET2_PERMANENT_DRAFT', 'legal_ehs.v1', 'SEAT_IR_LEAD', 'RUNG_2_DRAFT', 'LAW_PHYSICS_PERMANENT', NULL, NULL, NULL, FALSE, '{}', 'Capital Markets Act DART/KIND statutory disclosures & board packs'),
    ('CN-01', 'BUCKET2_PERMANENT_DRAFT', 'vert.epc_const.v1', 'SEAT_SITE_PM', 'RUNG_2_DRAFT', 'LAW_PHYSICS_PERMANENT', NULL, NULL, NULL, FALSE, '{}', 'EPC binding change orders, K-IFRS 1115 POC revenue & Subcontract Art. 13'),
    -- Bucket 3: 6 Outcome-Gated Crutch Modules (C3: >=200 standard / >=300 high-volume RT-02 & SV-01 over >=60d)
    ('CRM-01', 'BUCKET3_OUTCOME_GATED_CRUTCH', 'crm.v1', 'SEAT_SALES_LEAD', 'RUNG_2_DRAFT', 'OUTCOME_GATED_CRUTCH', 200, 60, 10, FALSE, ARRAY['crm01.internal_pipeline_stage', 'crm01.renewal_followup_schedule'], 'Internal pipeline progression & renewal scheduling inside caps'),
    ('TX-04', 'BUCKET3_OUTCOME_GATED_CRUTCH', 'stat_finance.v1', 'SEAT_FPA_LEAD', 'RUNG_2_DRAFT', 'OUTCOME_GATED_CRUTCH', 200, 60, 10, FALSE, ARRAY['tx04.within_budget_clearance', 'tx04.intra_dept_budget_realloc'], 'Routine within-budget pre-PO clearance inside CFO-signed caps'),
    ('SV-01', 'BUCKET3_OUTCOME_GATED_CRUTCH', 'service_rma.v1', 'SEAT_SERVICE_LEAD', 'RUNG_2_DRAFT', 'OUTCOME_GATED_CRUTCH', 300, 60, 10, TRUE, ARRAY['sv01.in_warranty_rma_stage', 'sv01.routine_ticket_triage'], 'In-warranty replacement/RMA staging with mandatory pre-dispatch cutoff'),
    ('MF-01', 'BUCKET3_OUTCOME_GATED_CRUTCH', 'vert.plant_qa.v1', 'SEAT_PROD_PLAN_LEAD', 'RUNG_2_DRAFT', 'OUTCOME_GATED_CRUTCH', 200, 60, 10, FALSE, ARRAY['mf01.internal_wo_resequence'], 'Internal production schedule re-sequencing within capacity & 52h shift bounds'),
    ('MF-03', 'BUCKET3_OUTCOME_GATED_CRUTCH', 'vert.plant_qa.v1', 'SEAT_QA_LEAD', 'RUNG_2_DRAFT', 'OUTCOME_GATED_CRUTCH', 200, 60, 10, FALSE, ARRAY['mf03.internal_lot_quarantine', 'mf03.internal_ncr_route'], 'Internal AVAILABLE->QUARANTINED lot containment & NCR routing pre-shipment'),
    ('RT-02', 'BUCKET3_OUTCOME_GATED_CRUTCH', 'vert.retail_md.v1', 'SEAT_MD_LEAD', 'RUNG_2_DRAFT', 'OUTCOME_GATED_CRUTCH', 300, 60, 5, TRUE, ARRAY['rt02.within_par_store_replenish'], 'Within-par store POS replenishment with mandatory pre-dispatch DC cutoff')
ON CONFLICT (module_id) DO NOTHING;

CREATE TABLE IF NOT EXISTS approval_desk.crutch_settled_outcome (
    outcome_id UUID PRIMARY KEY,
    entity_id TEXT NOT NULL,
    module_id TEXT NOT NULL REFERENCES approval_desk.a04_module_catalog(module_id),
    action_spec TEXT NOT NULL,
    event_id UUID NOT NULL,
    diversity_key TEXT NOT NULL, -- counterparty_id, sku_id, or store_id
    exposure_minor BIGINT NOT NULL CHECK (exposure_minor > 0), -- excludes 0-won trivial no-op pings
    currency_code TEXT NOT NULL DEFAULT 'KRW',
    settled_on DATE NOT NULL,
    had_reversal BOOLEAN NOT NULL DEFAULT FALSE,
    reversal_won_minor BIGINT NOT NULL DEFAULT 0 CHECK (reversal_won_minor >= 0),
    is_statutory_or_safety_breach BOOLEAN NOT NULL DEFAULT FALSE,
    is_material_reversal BOOLEAN NOT NULL DEFAULT FALSE,
    recorded_at_utc TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT uq_crutch_settled_outcome_event UNIQUE (entity_id, module_id, action_spec, event_id),
    CONSTRAINT chk_crutch_rev_consistency CHECK (
        (had_reversal = FALSE AND reversal_won_minor = 0 AND is_material_reversal = FALSE AND is_statutory_or_safety_breach = FALSE)
        OR (had_reversal = TRUE)
    )
);
-- Idempotent upgrade path for pre-existing tables created before Defect #5 hardening.
ALTER TABLE approval_desk.crutch_settled_outcome
    ALTER COLUMN event_id SET NOT NULL;
CREATE UNIQUE INDEX IF NOT EXISTS uq_crutch_settled_outcome_event_idx
    ON approval_desk.crutch_settled_outcome (entity_id, module_id, action_spec, event_id);
CREATE INDEX IF NOT EXISTS idx_crutch_outcome_lookup
    ON approval_desk.crutch_settled_outcome (entity_id, module_id, action_spec, settled_on DESC);
DROP TRIGGER IF EXISTS trg_crutch_outcome_immutable ON approval_desk.crutch_settled_outcome;
CREATE TRIGGER trg_crutch_outcome_immutable
    BEFORE UPDATE OR DELETE ON approval_desk.crutch_settled_outcome
    FOR EACH ROW EXECUTE FUNCTION public.fn_forbid_mutation();

-- G2-M10 + G3-B03: Append-only post-settlement reversal observation table supporting monotonic escalations
-- (minor reversal -> material reversal or statutory/safety breach) windowed by observed_at_utc in KST.
CREATE TABLE IF NOT EXISTS approval_desk.crutch_outcome_reversal_obs (
    obs_id UUID PRIMARY KEY,
    entity_id TEXT NOT NULL,
    module_id TEXT NOT NULL,
    action_spec TEXT NOT NULL,
    settled_event_ref UUID NOT NULL,
    reversal_won_minor BIGINT NOT NULL CHECK (reversal_won_minor >= 0),
    is_statutory_or_safety_breach BOOLEAN NOT NULL DEFAULT FALSE,
    is_material_reversal BOOLEAN NOT NULL DEFAULT FALSE,
    observed_at_utc TIMESTAMPTZ NOT NULL DEFAULT now()
);
-- G3-B03: Drop legacy single-row UNIQUE constraint so append-only escalations can be recorded on upgraded Round-2 DBs.
DO $$
DECLARE
    v_conname TEXT;
BEGIN
    FOR v_conname IN
        SELECT conname
          FROM pg_constraint
         WHERE contype = 'u'
           AND conrelid = 'approval_desk.crutch_outcome_reversal_obs'::regclass
    LOOP
        EXECUTE format('ALTER TABLE approval_desk.crutch_outcome_reversal_obs DROP CONSTRAINT IF EXISTS %I', v_conname);
    END LOOP;
END
$$;
CREATE INDEX IF NOT EXISTS idx_crutch_rev_obs_lookup
    ON approval_desk.crutch_outcome_reversal_obs (entity_id, module_id, action_spec, settled_event_ref);
CREATE INDEX IF NOT EXISTS idx_crutch_rev_obs_observed
    ON approval_desk.crutch_outcome_reversal_obs (entity_id, module_id, action_spec, observed_at_utc DESC);
CREATE OR REPLACE FUNCTION approval_desk.fn_guard_crutch_reversal_obs() RETURNS trigger
LANGUAGE plpgsql AS $$
DECLARE
    v_base RECORD;
    v_prev RECORD;
BEGIN
    SELECT o.had_reversal, o.reversal_won_minor, o.is_statutory_or_safety_breach, o.is_material_reversal
      INTO v_base
      FROM approval_desk.crutch_settled_outcome o
     WHERE o.entity_id = NEW.entity_id
       AND o.module_id = NEW.module_id
       AND o.action_spec = NEW.action_spec
       AND o.event_id = NEW.settled_event_ref
     LIMIT 1;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'ERR_A04_REVERSAL_OBS_ORPHAN: no settled outcome for (%, %, %, %)', NEW.entity_id, NEW.module_id, NEW.action_spec, NEW.settled_event_ref
            USING ERRCODE = '23503';
    END IF;
    SELECT COUNT(*) AS cnt,
           COALESCE(MAX(r.reversal_won_minor), 0) AS max_won,
           COALESCE(BOOL_OR(r.is_statutory_or_safety_breach), FALSE) AS any_breach,
           COALESCE(BOOL_OR(r.is_material_reversal), FALSE) AS any_mat
      INTO v_prev
      FROM approval_desk.crutch_outcome_reversal_obs r
     WHERE r.entity_id = NEW.entity_id
       AND r.module_id = NEW.module_id
       AND r.action_spec = NEW.action_spec
       AND r.settled_event_ref = NEW.settled_event_ref;
    -- G3-B03: Enforce monotonic severity on append-only escalation rows (never downgrade reversal amount or erase breach).
    IF v_base.had_reversal OR v_prev.cnt > 0 THEN
        IF NEW.reversal_won_minor < GREATEST(v_base.reversal_won_minor, v_prev.max_won)
           OR ((v_base.is_statutory_or_safety_breach OR v_prev.any_breach) AND NOT NEW.is_statutory_or_safety_breach)
           OR ((v_base.is_material_reversal OR v_prev.any_mat) AND NOT NEW.is_material_reversal) THEN
            RAISE EXCEPTION 'ERR_A04_OUTCOME_CONFLICT: cannot downgrade existing reversal/breach on event %', NEW.settled_event_ref
                USING ERRCODE = '22000';
        END IF;
    END IF;
    RETURN NEW;
END;
$$;
DROP TRIGGER IF EXISTS trg_crutch_rev_obs_guard ON approval_desk.crutch_outcome_reversal_obs;
CREATE TRIGGER trg_crutch_rev_obs_guard
    BEFORE INSERT ON approval_desk.crutch_outcome_reversal_obs
    FOR EACH ROW EXECUTE FUNCTION approval_desk.fn_guard_crutch_reversal_obs();
DROP TRIGGER IF EXISTS trg_crutch_rev_obs_immutable ON approval_desk.crutch_outcome_reversal_obs;
CREATE TRIGGER trg_crutch_rev_obs_immutable
    BEFORE UPDATE OR DELETE ON approval_desk.crutch_outcome_reversal_obs
    FOR EACH ROW EXECUTE FUNCTION public.fn_forbid_mutation();

CREATE TABLE IF NOT EXISTS approval_desk.crutch_blind_check (
    check_id UUID PRIMARY KEY,
    entity_id TEXT NOT NULL,
    module_id TEXT NOT NULL REFERENCES approval_desk.a04_module_catalog(module_id),
    action_spec TEXT NOT NULL,
    check_kind TEXT NOT NULL CHECK (check_kind IN ('QUARTERLY_N15_EXPERT_DRIFT', 'MONTHLY_C08_VETERAN_SPOT')),
    sample_size INTEGER NOT NULL CHECK (sample_size >= 1),
    defect_count INTEGER NOT NULL DEFAULT 0 CHECK (defect_count >= 0 AND defect_count <= sample_size),
    trap_suite_size INTEGER NOT NULL DEFAULT 50 CHECK (trap_suite_size >= 0),
    trap_suite_passed BOOLEAN NOT NULL DEFAULT TRUE,
    passed BOOLEAN NOT NULL,
    checked_at_utc TIMESTAMPTZ NOT NULL,
    reviewer_seat_id TEXT NOT NULL CHECK (reviewer_seat_id !~* '^(AI_|AGENT_)'),
    authority_act_id UUID REFERENCES t3.sealed_act(act_id)
);
CREATE INDEX IF NOT EXISTS idx_crutch_blind_lookup
    ON approval_desk.crutch_blind_check (entity_id, module_id, action_spec, check_kind, checked_at_utc DESC);
DROP TRIGGER IF EXISTS trg_crutch_blind_immutable ON approval_desk.crutch_blind_check;
CREATE TRIGGER trg_crutch_blind_immutable
    BEFORE UPDATE OR DELETE ON approval_desk.crutch_blind_check
    FOR EACH ROW EXECUTE FUNCTION public.fn_forbid_mutation();

CREATE TABLE IF NOT EXISTS approval_desk.a04_fallback_log (
    fallback_id UUID PRIMARY KEY,
    entity_id TEXT NOT NULL,
    module_id TEXT NOT NULL REFERENCES approval_desk.a04_module_catalog(module_id),
    action_spec TEXT NOT NULL,
    trigger_reason TEXT NOT NULL CHECK (trigger_reason IN (
        'MATERIAL_REVERSAL_1M_OR_BREACH',
        'CUMULATIVE_30D_3M_BREACH',
        'REVERSAL_RATE_GT_1PCT',
        'BLIND_CHECK_FAILED_OR_LAPSED',
        'UNREPLAYED_UPGRADE'
    )),
    reversals_30d_count INTEGER NOT NULL DEFAULT 0,
    reversals_30d_won_minor BIGINT NOT NULL DEFAULT 0,
    total_30d_count INTEGER NOT NULL DEFAULT 0,
    notified_seat_ids TEXT[] NOT NULL DEFAULT '{}',
    fallback_act_id UUID NOT NULL REFERENCES t3.sealed_act(act_id),
    triggered_at_utc TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_a04_fallback_entity
    ON approval_desk.a04_fallback_log (entity_id, module_id, triggered_at_utc DESC);
DROP TRIGGER IF EXISTS trg_a04_fallback_immutable ON approval_desk.a04_fallback_log;
CREATE TRIGGER trg_a04_fallback_immutable
    BEFORE UPDATE OR DELETE ON approval_desk.a04_fallback_log
    FOR EACH ROW EXECUTE FUNCTION public.fn_forbid_mutation();

-- Authoritative sealed replay & pre-dispatch cutoff certificates for A-04 C3 graduation (CG4-AD-B14, G2-M10).
CREATE TABLE IF NOT EXISTS approval_desk.a04_replay_certificate (
    cert_id UUID PRIMARY KEY,
    entity_id TEXT NOT NULL,
    module_id TEXT NOT NULL,
    action_spec TEXT NOT NULL,
    cert_kind TEXT NOT NULL CHECK (cert_kind IN ('R2D_UNDO_REPLAY', 'TWELVE_MONTH_REPLAY', 'PRE_DISPATCH_CUTOFF')),
    certificate_sha256 TEXT NOT NULL CHECK (certificate_sha256 ~ '^sha256:[0-9a-f]{64}$'),
    mandate_id TEXT,
    mandate_valid_from_seq BIGINT,
    pack_id TEXT,
    certified_by_seat_id TEXT NOT NULL CHECK (certified_by_seat_id !~* '^(AI_|AGENT_)'),
    sealed_cert_ref UUID NOT NULL,
    certified_at_utc TIMESTAMPTZ NOT NULL DEFAULT now()
);
ALTER TABLE approval_desk.a04_replay_certificate
    ADD COLUMN IF NOT EXISTS mandate_valid_from_seq BIGINT;
ALTER TABLE approval_desk.a04_replay_certificate
    ADD COLUMN IF NOT EXISTS pack_id TEXT;
CREATE INDEX IF NOT EXISTS idx_a04_replay_cert_lookup
    ON approval_desk.a04_replay_certificate (entity_id, module_id, action_spec, cert_kind, certified_at_utc DESC);
CREATE OR REPLACE FUNCTION approval_desk.fn_guard_a04_replay_cert() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM approval_desk.a04_module_catalog c WHERE c.module_id = NEW.module_id)
       AND NOT EXISTS (
           SELECT 1 FROM public.entitlement_module e
           WHERE e.entity_id = NEW.entity_id
             AND e.module_id = NEW.module_id
             AND e.valid_to_seq IS NULL
       ) THEN
        RAISE EXCEPTION 'ERR_A04_CERT_UNKNOWN_MODULE: module_id % not in a04_module_catalog or active entitlement_module', NEW.module_id
            USING ERRCODE = '23503';
    END IF;
    IF NOT EXISTS (
        SELECT 1 FROM t3.sealed_act sa
        WHERE sa.act_id = NEW.sealed_cert_ref
          AND sa.entity_id = NEW.entity_id
    ) THEN
        RAISE EXCEPTION 'ERR_A04_CERT_CROSS_TENANT_ACT: sealed_cert_ref does not belong to entity_id %', NEW.entity_id
            USING ERRCODE = '23503';
    END IF;
    RETURN NEW;
END;
$$;
DROP TRIGGER IF EXISTS trg_a04_replay_cert_guard ON approval_desk.a04_replay_certificate;
CREATE TRIGGER trg_a04_replay_cert_guard
    BEFORE INSERT ON approval_desk.a04_replay_certificate
    FOR EACH ROW EXECUTE FUNCTION approval_desk.fn_guard_a04_replay_cert();
DROP TRIGGER IF EXISTS trg_a04_replay_cert_immutable ON approval_desk.a04_replay_certificate;
CREATE TRIGGER trg_a04_replay_cert_immutable
    BEFORE UPDATE OR DELETE ON approval_desk.a04_replay_certificate
    FOR EACH ROW EXECUTE FUNCTION public.fn_forbid_mutation();

-- ============================================================================
-- 6. F-12 / CS-053 Object-Level Intervention Log (ZERO Person IDs / Surveillance)
-- ============================================================================

CREATE TABLE IF NOT EXISTS approval_desk.object_intervention_log (
    log_id UUID PRIMARY KEY,
    entity_id TEXT NOT NULL,
    module_id TEXT NOT NULL,
    record_type TEXT NOT NULL,
    event_id UUID NOT NULL,
    attributed_period TEXT NOT NULL CHECK (attributed_period ~ '^[0-9]{4}-(0[1-9]|1[0-2])(-ADJ[1-9][0-9]?)?$'),
    intervention_tag TEXT NOT NULL CHECK (intervention_tag IN ('STANDARD', 'HUMAN_EDITED_DRAFT', 'REVERSAL', 'SPOT_OVERRIDE')),
    rationale_code TEXT,
    won_delta_minor BIGINT NOT NULL DEFAULT 0,
    currency_code TEXT NOT NULL DEFAULT 'KRW',
    high_risk_acks_verified TEXT[] NOT NULL DEFAULT '{}',
    authority_act_id UUID NOT NULL REFERENCES t3.sealed_act(act_id),
    recorded_at_utc TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_obj_interv_m4
    ON approval_desk.object_intervention_log (entity_id, module_id, record_type, intervention_tag);
-- G2-B02(c) + G3-M11(f): Reconcile any pre-#30 duplicate object_intervention_log rows before creating idempotency unique index,
-- preserving the union of distinct high_risk_acks_verified onto the surviving row.
DROP TRIGGER IF EXISTS trg_obj_interv_immutable ON approval_desk.object_intervention_log;
WITH ranked AS (
    SELECT log_id, entity_id, event_id, intervention_tag, authority_act_id, high_risk_acks_verified,
           ROW_NUMBER() OVER (
               PARTITION BY entity_id, event_id, intervention_tag, authority_act_id
               ORDER BY recorded_at_utc ASC, log_id ASC
           ) AS rn
      FROM approval_desk.object_intervention_log
),
merged_acks AS (
    SELECT entity_id, event_id, intervention_tag, authority_act_id,
           ARRAY(
               SELECT DISTINCT ack
                 FROM unnest(
                     ARRAY(
                         SELECT unnest(r2.high_risk_acks_verified)
                           FROM ranked r2
                          WHERE r2.entity_id = r1.entity_id
                            AND r2.event_id = r1.event_id
                            AND r2.intervention_tag = r1.intervention_tag
                            AND r2.authority_act_id = r1.authority_act_id
                     )
                 ) AS ack
                ORDER BY ack
           ) AS all_acks
      FROM ranked r1
     WHERE r1.rn = 1
       AND EXISTS (
           SELECT 1 FROM ranked r3
            WHERE r3.entity_id = r1.entity_id
              AND r3.event_id = r1.event_id
              AND r3.intervention_tag = r1.intervention_tag
              AND r3.authority_act_id = r1.authority_act_id
              AND r3.rn > 1
       )
)
UPDATE approval_desk.object_intervention_log a
   SET high_risk_acks_verified = m.all_acks
  FROM ranked r
  JOIN merged_acks m
    ON m.entity_id = r.entity_id
   AND m.event_id = r.event_id
   AND m.intervention_tag = r.intervention_tag
   AND m.authority_act_id = r.authority_act_id
 WHERE a.log_id = r.log_id
   AND r.rn = 1;
DELETE FROM approval_desk.object_intervention_log a
 USING (
     SELECT log_id,
            ROW_NUMBER() OVER (
                PARTITION BY entity_id, event_id, intervention_tag, authority_act_id
                ORDER BY recorded_at_utc ASC, log_id ASC
            ) AS rn
       FROM approval_desk.object_intervention_log
 ) d
 WHERE a.log_id = d.log_id
   AND d.rn > 1;
CREATE UNIQUE INDEX IF NOT EXISTS uq_obj_interv_idempotency
    ON approval_desk.object_intervention_log (entity_id, event_id, intervention_tag, authority_act_id);
CREATE TRIGGER trg_obj_interv_immutable
    BEFORE UPDATE OR DELETE ON approval_desk.object_intervention_log
    FOR EACH ROW EXECUTE FUNCTION public.fn_forbid_mutation();

-- ============================================================================
-- 7. Commercial Act Art. 398 Related-Party Registry & Board Recusal/Quorum
-- ============================================================================

CREATE TABLE IF NOT EXISTS approval_desk.related_party_registry (
    row_id UUID PRIMARY KEY,
    entity_id TEXT NOT NULL,
    counterparty_id TEXT NOT NULL,
    interested_seat_id TEXT NOT NULL CHECK (interested_seat_id !~* '^(AI_|AGENT_)'),
    interested_person_token_id TEXT NOT NULL CHECK (interested_person_token_id !~* '^(AI_|AGENT_)'),
    interested_principal_key_id TEXT NOT NULL CHECK (interested_principal_key_id !~* '^(AI_|AGENT_)'),
    relationship_kind TEXT NOT NULL CHECK (relationship_kind IN ('DIRECTOR_SELF', 'DIRECTOR_SPOUSE_OR_KIN', 'CONTROLLED_CORP', 'MAJOR_SHAREHOLDER')),
    valid_from_seq BIGINT NOT NULL,
    valid_to_seq BIGINT
);
CREATE INDEX IF NOT EXISTS idx_rp398_lookup
    ON approval_desk.related_party_registry (entity_id, counterparty_id)
    WHERE valid_to_seq IS NULL;
DROP TRIGGER IF EXISTS trg_rp398_temporal ON approval_desk.related_party_registry;
CREATE TRIGGER trg_rp398_temporal
    BEFORE UPDATE OR DELETE ON approval_desk.related_party_registry
    FOR EACH ROW EXECUTE FUNCTION public.fn_t1_temporal_guard();

CREATE TABLE IF NOT EXISTS approval_desk.board_398_resolution (
    resolution_id UUID PRIMARY KEY,
    entity_id TEXT NOT NULL,
    proposal_id UUID NOT NULL REFERENCES public.staged_proposal(proposal_id),
    proposal_content_sha256 TEXT NOT NULL DEFAULT '',
    counterparty_id TEXT NOT NULL,
    exposure_minor BIGINT NOT NULL CHECK (exposure_minor > 0),
    currency_code TEXT NOT NULL DEFAULT 'KRW',
    total_board_directors SMALLINT NOT NULL CHECK (total_board_directors >= 3),
    recused_person_tokens TEXT[] NOT NULL DEFAULT '{}',
    recused_principal_keys TEXT[] NOT NULL DEFAULT '{}',
    approving_person_tokens TEXT[] NOT NULL DEFAULT '{}',
    approving_principal_keys TEXT[] NOT NULL DEFAULT '{}',
    status TEXT NOT NULL DEFAULT 'PENDING_BOARD_QUORUM' CHECK (status IN ('PENDING_BOARD_QUORUM', 'APPROVED_QUORUM_MET', 'REJECTED')),
    final_act_id UUID REFERENCES t3.sealed_act(act_id),
    created_at_utc TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at_utc TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (entity_id, resolution_id),
    -- Interested director can NEVER appear in approving arrays (Commercial Act Art. 398 recusal).
    CONSTRAINT chk_398_disinterested_approvers CHECK (
        NOT (approving_person_tokens && recused_person_tokens)
        AND NOT (approving_principal_keys && recused_principal_keys)
    ),
    -- 2/3 of total board directors (exact BIGINT arithmetic: approvals * 3 >= total * 2).
    CONSTRAINT chk_398_two_thirds_quorum CHECK (
        status <> 'APPROVED_QUORUM_MET'
        OR (
            cardinality(approving_person_tokens)::BIGINT * 3 >= total_board_directors::BIGINT * 2
            AND cardinality(approving_principal_keys)::BIGINT * 3 >= total_board_directors::BIGINT * 2
            AND final_act_id IS NOT NULL
        )
    )
);
ALTER TABLE approval_desk.board_398_resolution
    ADD COLUMN IF NOT EXISTS proposal_content_sha256 TEXT NOT NULL DEFAULT '';
CREATE UNIQUE INDEX IF NOT EXISTS uq_board398_res_entity_id
    ON approval_desk.board_398_resolution (entity_id, resolution_id);
DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE contype = 'u'
          AND conrelid = 'approval_desk.board_398_resolution'::regclass
          AND pg_get_constraintdef(oid) = 'UNIQUE (entity_id, resolution_id)'
    ) THEN
        ALTER TABLE approval_desk.board_398_resolution
            ADD CONSTRAINT uq_board398_entity_resolution UNIQUE (entity_id, resolution_id);
    END IF;
END
$$;
CREATE INDEX IF NOT EXISTS idx_board398_entity_status
    ON approval_desk.board_398_resolution (entity_id, status, created_at_utc DESC);

CREATE TABLE IF NOT EXISTS approval_desk.board_398_vote (
    vote_id UUID PRIMARY KEY,
    entity_id TEXT NOT NULL,
    resolution_id UUID NOT NULL,
    voter_seat_id TEXT NOT NULL CHECK (voter_seat_id !~* '^(AI_|AGENT_)'),
    voter_person_token_id TEXT NOT NULL CHECK (voter_person_token_id !~* '^(AI_|AGENT_)'),
    voter_principal_key_id TEXT NOT NULL CHECK (voter_principal_key_id !~* '^(AI_|AGENT_)'),
    credential_id TEXT NOT NULL,
    wysiwys_sha256 TEXT NOT NULL,
    sealed_vote_ref UUID NOT NULL,
    voted_at_utc TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (entity_id, resolution_id, voter_seat_id),
    UNIQUE (entity_id, resolution_id, voter_person_token_id),
    UNIQUE (entity_id, resolution_id, voter_principal_key_id)
);
DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE conname = 'fk_board398_vote_resolution_tenant'
          AND conrelid = 'approval_desk.board_398_vote'::regclass
    ) THEN
        ALTER TABLE approval_desk.board_398_vote
            ADD CONSTRAINT fk_board398_vote_resolution_tenant
            FOREIGN KEY (entity_id, resolution_id)
            REFERENCES approval_desk.board_398_resolution (entity_id, resolution_id);
    END IF;
END
$$;
CREATE INDEX IF NOT EXISTS idx_board398_vote_res
    ON approval_desk.board_398_vote (entity_id, resolution_id, voted_at_utc ASC);

CREATE OR REPLACE FUNCTION approval_desk.fn_guard_board398_vote() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM approval_desk.board_398_resolution r
        WHERE r.resolution_id = NEW.resolution_id
          AND r.entity_id = NEW.entity_id
          AND r.status = 'PENDING_BOARD_QUORUM'
    ) THEN
        RAISE EXCEPTION 'ERR_BOARD_398_VOTE_INVALID_RESOLUTION: resolution % is missing, cross-tenant, or not PENDING_BOARD_QUORUM', NEW.resolution_id
            USING ERRCODE = '23503';
    END IF;
    IF NOT EXISTS (
        SELECT 1 FROM t3.sealed_act sa
        WHERE sa.act_id = NEW.sealed_vote_ref
          AND sa.entity_id = NEW.entity_id
    ) THEN
        RAISE EXCEPTION 'ERR_BOARD_398_VOTE_CROSS_TENANT_ACT: sealed_vote_ref does not belong to entity_id %', NEW.entity_id
            USING ERRCODE = '23503';
    END IF;
    RETURN NEW;
END;
$$;
DROP TRIGGER IF EXISTS trg_board398_vote_guard ON approval_desk.board_398_vote;
CREATE TRIGGER trg_board398_vote_guard
    BEFORE INSERT ON approval_desk.board_398_vote
    FOR EACH ROW EXECUTE FUNCTION approval_desk.fn_guard_board398_vote();
DROP TRIGGER IF EXISTS trg_board398_vote_immutable ON approval_desk.board_398_vote;
CREATE TRIGGER trg_board398_vote_immutable
    BEFORE UPDATE OR DELETE ON approval_desk.board_398_vote
    FOR EACH ROW EXECUTE FUNCTION public.fn_forbid_mutation();

CREATE OR REPLACE FUNCTION approval_desk.fn_guard_board398_resolution() RETURNS trigger
LANGUAGE plpgsql AS $$
DECLARE
    v_distinct_persons INTEGER;
    v_distinct_keys INTEGER;
    v_backed_votes INTEGER;
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM public.staged_proposal sp
        WHERE sp.proposal_id = NEW.proposal_id
          AND sp.entity_id = NEW.entity_id
    ) THEN
        RAISE EXCEPTION 'ERR_BOARD_398_CROSS_TENANT_PROPOSAL: proposal_id does not belong to entity_id %', NEW.entity_id
            USING ERRCODE = '23503';
    END IF;
    IF NEW.final_act_id IS NOT NULL THEN
        IF NOT EXISTS (
            SELECT 1 FROM t3.sealed_act sa
            WHERE sa.act_id = NEW.final_act_id
              AND sa.entity_id = NEW.entity_id
        ) THEN
            RAISE EXCEPTION 'ERR_BOARD_398_CROSS_TENANT_ACT: final_act_id does not belong to entity_id %', NEW.entity_id
                USING ERRCODE = '23503';
        END IF;
    END IF;
    SELECT COUNT(DISTINCT p)::INTEGER INTO v_distinct_persons FROM unnest(NEW.approving_person_tokens) p;
    SELECT COUNT(DISTINCT k)::INTEGER INTO v_distinct_keys FROM unnest(NEW.approving_principal_keys) k;
    IF v_distinct_persons <> cardinality(NEW.approving_person_tokens)
       OR v_distinct_keys <> cardinality(NEW.approving_principal_keys)
       OR cardinality(NEW.approving_person_tokens) <> cardinality(NEW.approving_principal_keys) THEN
        RAISE EXCEPTION 'ERR_BOARD_398_DUPLICATE_APPROVERS: approving_person_tokens and approving_principal_keys must contain distinct aligned entries'
            USING ERRCODE = '22000';
    END IF;
    IF cardinality(NEW.approving_person_tokens) > 0 THEN
        SELECT COUNT(*)::INTEGER INTO v_backed_votes
        FROM approval_desk.board_398_vote v
        WHERE v.entity_id = NEW.entity_id
          AND v.resolution_id = NEW.resolution_id
          AND v.voter_person_token_id = ANY(NEW.approving_person_tokens)
          AND v.voter_principal_key_id = ANY(NEW.approving_principal_keys);
        IF v_backed_votes < cardinality(NEW.approving_person_tokens) THEN
            RAISE EXCEPTION 'ERR_BOARD_398_UNBACKED_APPROVERS: every approving director must be backed by an immutable board_398_vote row'
                USING ERRCODE = '22000';
        END IF;
    END IF;
    IF TG_OP = 'UPDATE' THEN
        IF OLD.status IN ('APPROVED_QUORUM_MET', 'REJECTED') THEN
            RAISE EXCEPTION 'ERR_BOARD_398_TERMINAL_IMMUTABLE: finalized board_398_resolution (%) cannot be modified', OLD.status
                USING ERRCODE = '22000';
        END IF;
        IF NEW.resolution_id IS DISTINCT FROM OLD.resolution_id
           OR NEW.entity_id IS DISTINCT FROM OLD.entity_id
           OR NEW.proposal_id IS DISTINCT FROM OLD.proposal_id
           OR NEW.proposal_content_sha256 IS DISTINCT FROM OLD.proposal_content_sha256
           OR NEW.counterparty_id IS DISTINCT FROM OLD.counterparty_id
           OR NEW.exposure_minor IS DISTINCT FROM OLD.exposure_minor
           OR NEW.currency_code IS DISTINCT FROM OLD.currency_code
           OR NEW.total_board_directors IS DISTINCT FROM OLD.total_board_directors
           OR NEW.created_at_utc IS DISTINCT FROM OLD.created_at_utc THEN
            RAISE EXCEPTION 'ERR_BOARD_398_HEADER_IMMUTABLE: board_398_resolution header fields cannot be modified'
                USING ERRCODE = '22000';
        END IF;
    END IF;
    RETURN NEW;
END;
$$;
DROP TRIGGER IF EXISTS trg_board398_guard ON approval_desk.board_398_resolution;
CREATE TRIGGER trg_board398_guard
    BEFORE INSERT OR UPDATE ON approval_desk.board_398_resolution
    FOR EACH ROW EXECUTE FUNCTION approval_desk.fn_guard_board398_resolution();
DROP TRIGGER IF EXISTS trg_board398_no_delete ON approval_desk.board_398_resolution;
CREATE TRIGGER trg_board398_no_delete
    BEFORE DELETE ON approval_desk.board_398_resolution
    FOR EACH ROW EXECUTE FUNCTION public.fn_forbid_mutation();

-- ============================================================================
-- 8. FB-1.3 Rolling 24h-30d (Counterparty, Contract) Splitting Guard Ledger
-- ============================================================================

CREATE TABLE IF NOT EXISTS approval_desk.splitting_spend_ledger (
    spend_id UUID PRIMARY KEY,
    entity_id TEXT NOT NULL,
    counterparty_id TEXT NOT NULL,
    contract_id TEXT NOT NULL,
    record_type TEXT NOT NULL,
    functional_krw_minor BIGINT NOT NULL CHECK (functional_krw_minor > 0),
    recorded_at_utc TIMESTAMPTZ NOT NULL,
    event_id UUID,
    staged_proposal_id UUID,
    authority_act_id UUID NOT NULL REFERENCES t3.sealed_act(act_id)
);
CREATE INDEX IF NOT EXISTS idx_split_spend_rolling
    ON approval_desk.splitting_spend_ledger (entity_id, counterparty_id, contract_id, recorded_at_utc DESC);
DROP TRIGGER IF EXISTS trg_split_spend_immutable ON approval_desk.splitting_spend_ledger;
CREATE TRIGGER trg_split_spend_immutable
    BEFORE UPDATE OR DELETE ON approval_desk.splitting_spend_ledger
    FOR EACH ROW EXECUTE FUNCTION public.fn_forbid_mutation();

-- ============================================================================
-- 9. T1 Identity & Auth (FB-1.5): WebAuthn P-256 Passkeys, OIDC/SAML & Recovery Quorum
-- ============================================================================

CREATE TABLE IF NOT EXISTS approval_desk.t1_webauthn_passkey (
    entity_id TEXT NOT NULL,
    credential_id TEXT NOT NULL,
    person_token_id TEXT NOT NULL CHECK (person_token_id !~* '^(AI_|AGENT_)'),
    principal_key_id TEXT NOT NULL CHECK (principal_key_id !~* '^(AI_|AGENT_)'),
    rp_id TEXT NOT NULL,
    public_key_spki_b64 TEXT NOT NULL,
    key_alg TEXT NOT NULL DEFAULT 'ES256_P256' CHECK (key_alg IN ('ES256_P256', 'ML_DSA_65_HYBRID')),
    sign_count BIGINT NOT NULL DEFAULT 0 CHECK (sign_count >= 0),
    status TEXT NOT NULL DEFAULT 'ACTIVE' CHECK (status IN ('ACTIVE', 'REVOKED')),
    registered_at_utc TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at_utc TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (entity_id, credential_id)
);
CREATE INDEX IF NOT EXISTS idx_webauthn_person
    ON approval_desk.t1_webauthn_passkey (entity_id, person_token_id, status);
-- G2-B02(c) + G2-B03 + G3-B01 + G3-B02 + G3-m05:
-- Drop any prior uq_webauthn_active_pubkey BEFORE canonicalizing public_key_spki_b64 (closes Round-1->Round-2 23505 crash),
-- validate strict Base64 padding regex, deduplicate tenant-wide on (entity_id, public_key_spki_b64), and create tenant-wide unique index!
DROP TRIGGER IF EXISTS trg_webauthn_passkey_guard ON approval_desk.t1_webauthn_passkey;
DROP INDEX IF EXISTS approval_desk.uq_webauthn_active_pubkey;
DO $$
DECLARE
    r RECORD;
    v_clean TEXT;
    v_padded TEXT;
    v_canon TEXT;
BEGIN
    FOR r IN
        SELECT entity_id, credential_id, public_key_spki_b64
          FROM approval_desk.t1_webauthn_passkey
    LOOP
        v_clean := regexp_replace(COALESCE(r.public_key_spki_b64, ''), '\s+', '', 'g');
        IF (v_clean ~ '^[A-Za-z0-9+/]+$' AND (length(v_clean) % 4) IN (0, 2, 3))
           OR (length(v_clean) % 4 = 0 AND v_clean ~ '^[A-Za-z0-9+/]+={1,2}$') THEN
            BEGIN
                v_padded := v_clean || repeat('=', (4 - (length(v_clean) % 4)) % 4);
                v_canon := replace(encode(decode(v_padded, 'base64'), 'base64'), E'\n', '');
            EXCEPTION WHEN data_exception THEN
                CONTINUE;
            END;
            IF v_canon IS DISTINCT FROM r.public_key_spki_b64 THEN
                UPDATE approval_desk.t1_webauthn_passkey
                   SET public_key_spki_b64 = v_canon
                 WHERE entity_id = r.entity_id
                   AND credential_id = r.credential_id;
            END IF;
        END IF;
    END LOOP;
    UPDATE approval_desk.t1_webauthn_passkey p
       SET status = 'REVOKED',
           updated_at_utc = now()
      FROM (
          SELECT entity_id, credential_id,
                 ROW_NUMBER() OVER (
                     PARTITION BY entity_id, public_key_spki_b64
                     ORDER BY sign_count DESC, registered_at_utc DESC, credential_id DESC
                 ) AS rn
            FROM approval_desk.t1_webauthn_passkey
           WHERE status = 'ACTIVE'
      ) dup
     WHERE p.entity_id = dup.entity_id
       AND p.credential_id = dup.credential_id
       AND dup.rn > 1;
END
$$;
-- PR30-B11 + G2-B03 + G3-B02: Tenant-wide uniqueness on active canonical SPKI public keys so one physical P-256 key
-- can NEVER split sign_count OR authenticate two distinct principals/signers in quorum/dual-sign flows.
CREATE UNIQUE INDEX IF NOT EXISTS uq_webauthn_active_pubkey
    ON approval_desk.t1_webauthn_passkey (entity_id, public_key_spki_b64)
    WHERE status = 'ACTIVE';
CREATE OR REPLACE FUNCTION approval_desk.fn_guard_webauthn_passkey() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    IF OLD.status = 'REVOKED' THEN
        RAISE EXCEPTION 'ERR_WEBAUTHN_PASSKEY_REVOKED_IMMUTABLE: revoked passkey cannot be reactivated or mutated'
            USING ERRCODE = '22000';
    END IF;
    IF NEW.entity_id IS DISTINCT FROM OLD.entity_id
       OR NEW.credential_id IS DISTINCT FROM OLD.credential_id
       OR NEW.person_token_id IS DISTINCT FROM OLD.person_token_id
       OR NEW.principal_key_id IS DISTINCT FROM OLD.principal_key_id
       OR NEW.rp_id IS DISTINCT FROM OLD.rp_id
       OR NEW.public_key_spki_b64 IS DISTINCT FROM OLD.public_key_spki_b64
       OR NEW.key_alg IS DISTINCT FROM OLD.key_alg
       OR NEW.registered_at_utc IS DISTINCT FROM OLD.registered_at_utc THEN
        RAISE EXCEPTION 'ERR_WEBAUTHN_PASSKEY_FIELDS_IMMUTABLE: passkey identity and public key material are immutable'
            USING ERRCODE = '22000';
    END IF;
    IF NEW.sign_count < OLD.sign_count THEN
        RAISE EXCEPTION 'ERR_WEBAUTHN_SIGN_COUNT_ROLLBACK: sign_count must be strictly monotonic'
            USING ERRCODE = '22000';
    END IF;
    IF OLD.status = 'ACTIVE' AND NEW.status = 'ACTIVE' AND NEW.sign_count <= OLD.sign_count THEN
        RAISE EXCEPTION 'ERR_WEBAUTHN_SIGN_COUNT_NOT_ADVANCED: active passkey update must advance sign_count'
            USING ERRCODE = '22000';
    END IF;
    RETURN NEW;
END;
$$;
DROP TRIGGER IF EXISTS trg_webauthn_passkey_guard ON approval_desk.t1_webauthn_passkey;
CREATE TRIGGER trg_webauthn_passkey_guard
    BEFORE UPDATE ON approval_desk.t1_webauthn_passkey
    FOR EACH ROW EXECUTE FUNCTION approval_desk.fn_guard_webauthn_passkey();
DROP TRIGGER IF EXISTS trg_webauthn_passkey_no_delete ON approval_desk.t1_webauthn_passkey;
CREATE TRIGGER trg_webauthn_passkey_no_delete
    BEFORE DELETE ON approval_desk.t1_webauthn_passkey
    FOR EACH ROW EXECUTE FUNCTION public.fn_forbid_mutation();

-- Single-use target-bound challenges for WebAuthn passkey self-enrollment proof-of-possession (CG4-AD-B02).
CREATE TABLE IF NOT EXISTS approval_desk.webauthn_enrollment_challenge (
    challenge_id UUID PRIMARY KEY,
    entity_id TEXT NOT NULL,
    person_token_id TEXT NOT NULL CHECK (person_token_id !~* '^(AI_|AGENT_)'),
    principal_key_id TEXT NOT NULL CHECK (principal_key_id !~* '^(AI_|AGENT_)'),
    rp_id TEXT NOT NULL,
    challenge_b64 TEXT NOT NULL CHECK (char_length(btrim(challenge_b64)) >= 20),
    expires_at_utc TIMESTAMPTZ NOT NULL,
    consumed_at_utc TIMESTAMPTZ,
    created_at_utc TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_webauthn_enroll_chal_lookup
    ON approval_desk.webauthn_enrollment_challenge (entity_id, person_token_id, principal_key_id, expires_at_utc DESC);
CREATE OR REPLACE FUNCTION approval_desk.fn_guard_webauthn_enroll_challenge() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    IF OLD.consumed_at_utc IS NOT NULL THEN
        RAISE EXCEPTION 'ERR_WEBAUTHN_ENROLL_CHALLENGE_CONSUMED: enrollment challenge already consumed'
            USING ERRCODE = '22000';
    END IF;
    IF NEW.entity_id IS DISTINCT FROM OLD.entity_id
       OR NEW.person_token_id IS DISTINCT FROM OLD.person_token_id
       OR NEW.principal_key_id IS DISTINCT FROM OLD.principal_key_id
       OR NEW.rp_id IS DISTINCT FROM OLD.rp_id
       OR NEW.challenge_b64 IS DISTINCT FROM OLD.challenge_b64
       OR NEW.expires_at_utc IS DISTINCT FROM OLD.expires_at_utc
       OR NEW.created_at_utc IS DISTINCT FROM OLD.created_at_utc
       OR NEW.consumed_at_utc IS NULL THEN
        RAISE EXCEPTION 'ERR_WEBAUTHN_ENROLL_CHALLENGE_IMMUTABLE: only consumed_at_utc NULL->timestamp transition is allowed'
            USING ERRCODE = '22000';
    END IF;
    RETURN NEW;
END;
$$;
DROP TRIGGER IF EXISTS trg_webauthn_enroll_chal_guard ON approval_desk.webauthn_enrollment_challenge;
CREATE TRIGGER trg_webauthn_enroll_chal_guard
    BEFORE UPDATE ON approval_desk.webauthn_enrollment_challenge
    FOR EACH ROW EXECUTE FUNCTION approval_desk.fn_guard_webauthn_enroll_challenge();
DROP TRIGGER IF EXISTS trg_webauthn_enroll_chal_no_delete ON approval_desk.webauthn_enrollment_challenge;
CREATE TRIGGER trg_webauthn_enroll_chal_no_delete
    BEFORE DELETE ON approval_desk.webauthn_enrollment_challenge
    FOR EACH ROW EXECUTE FUNCTION public.fn_forbid_mutation();

CREATE TABLE IF NOT EXISTS approval_desk.entity_sso_config (
    entity_id TEXT PRIMARY KEY,
    oidc_issuer TEXT NOT NULL,
    oidc_audience TEXT NOT NULL,
    oidc_jwks_pubkey_spki_b64 TEXT NOT NULL,
    require_tls13 BOOLEAN NOT NULL DEFAULT TRUE CHECK (require_tls13 = TRUE),
    max_auth_header_bytes INTEGER NOT NULL DEFAULT 8192 CHECK (max_auth_header_bytes BETWEEN 4096 AND 8192),
    saml_bridge_opt_in BOOLEAN NOT NULL DEFAULT FALSE,
    saml_idp_entity_id TEXT,
    saml_sp_audience TEXT,
    saml_idp_pubkey_spki_b64 TEXT,
    updated_at_utc TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT chk_saml_opt_in_fields CHECK (
        saml_bridge_opt_in = FALSE
        OR (
            saml_idp_entity_id IS NOT NULL AND btrim(saml_idp_entity_id) <> ''
            AND saml_sp_audience IS NOT NULL AND btrim(saml_sp_audience) <> ''
            AND saml_idp_pubkey_spki_b64 IS NOT NULL AND btrim(saml_idp_pubkey_spki_b64) <> ''
        )
    )
);

CREATE TABLE IF NOT EXISTS approval_desk.sso_assertion_replay_guard (
    entity_id TEXT NOT NULL,
    protocol TEXT NOT NULL CHECK (protocol IN ('OIDC_NONCE', 'SAML_ASSERTION_ID')),
    assertion_id TEXT NOT NULL,
    expires_at_utc TIMESTAMPTZ NOT NULL,
    consumed_at_utc TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (entity_id, protocol, assertion_id)
);
DROP TRIGGER IF EXISTS trg_sso_replay_immutable ON approval_desk.sso_assertion_replay_guard;
CREATE TRIGGER trg_sso_replay_immutable
    BEFORE UPDATE OR DELETE ON approval_desk.sso_assertion_replay_guard
    FOR EACH ROW EXECUTE FUNCTION public.fn_forbid_mutation();

CREATE TABLE IF NOT EXISTS approval_desk.recovery_quorum_request (
    request_id UUID PRIMARY KEY,
    entity_id TEXT NOT NULL,
    quorum_id TEXT NOT NULL,
    target_seat_id TEXT NOT NULL CHECK (target_seat_id !~* '^(AI_|AGENT_)'),
    recovery_action TEXT NOT NULL CHECK (recovery_action IN ('CREDENTIAL_RESET', 'EMERGENCY_SEAT_HANDOVER', 'APPLICATION_FREEZE_LIFT')),
    reason_code TEXT NOT NULL,
    min_approvals SMALLINT NOT NULL CHECK (min_approvals >= 2),
    timelock_hours INTEGER NOT NULL CHECK (timelock_hours >= 24),
    state TEXT NOT NULL CHECK (state IN ('PENDING_VOTES', 'TIMELOCK_ACTIVE', 'EXECUTED', 'CANCELLED')),
    quorum_reached_at_utc TIMESTAMPTZ,
    executable_after_utc TIMESTAMPTZ,
    initiated_by_seat_id TEXT NOT NULL CHECK (initiated_by_seat_id !~* '^(AI_|AGENT_)'),
    new_holder_person_token_id TEXT CHECK (new_holder_person_token_id IS NULL OR new_holder_person_token_id !~* '^(AI_|AGENT_)'),
    new_holder_principal_key_id TEXT CHECK (new_holder_principal_key_id IS NULL OR new_holder_principal_key_id !~* '^(AI_|AGENT_)'),
    quorum_valid_from_seq BIGINT NOT NULL DEFAULT 0,
    quorum_roster_sha256 TEXT NOT NULL DEFAULT '',
    target_freeze_generation BIGINT,
    handover_effective_from_utc TIMESTAMPTZ,
    target_passkey_spki_sha256 TEXT,
    target_person_token_id TEXT,
    target_principal_key_id TEXT,
    passkey_enrolled_at_utc TIMESTAMPTZ,
    executed_act_id UUID REFERENCES t3.sealed_act(act_id),
    cancelled_act_id UUID REFERENCES t3.sealed_act(act_id),
    created_at_utc TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at_utc TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (entity_id, request_id),
    CONSTRAINT chk_rec_timelock_bounds CHECK (
        state NOT IN ('TIMELOCK_ACTIVE', 'EXECUTED')
        OR (
            quorum_reached_at_utc IS NOT NULL
            AND executable_after_utc IS NOT NULL
            AND executable_after_utc >= quorum_reached_at_utc + make_interval(hours => timelock_hours)
        )
    ),
    CONSTRAINT chk_rec_executed_act CHECK (
        state <> 'EXECUTED' OR executed_act_id IS NOT NULL
    ),
    CONSTRAINT chk_rec_handover_target_bound CHECK (
        (
            recovery_action = 'EMERGENCY_SEAT_HANDOVER'
            AND new_holder_person_token_id IS NOT NULL AND btrim(new_holder_person_token_id) <> ''
            AND new_holder_principal_key_id IS NOT NULL AND btrim(new_holder_principal_key_id) <> ''
        )
        OR (
            recovery_action <> 'EMERGENCY_SEAT_HANDOVER'
            AND new_holder_person_token_id IS NULL
            AND new_holder_principal_key_id IS NULL
        )
    )
);
ALTER TABLE approval_desk.recovery_quorum_request
    ADD COLUMN IF NOT EXISTS new_holder_person_token_id TEXT;
ALTER TABLE approval_desk.recovery_quorum_request
    ADD COLUMN IF NOT EXISTS new_holder_principal_key_id TEXT;
ALTER TABLE approval_desk.recovery_quorum_request
    ADD COLUMN IF NOT EXISTS quorum_valid_from_seq BIGINT NOT NULL DEFAULT 0;
ALTER TABLE approval_desk.recovery_quorum_request
    ADD COLUMN IF NOT EXISTS quorum_roster_sha256 TEXT NOT NULL DEFAULT '';
ALTER TABLE approval_desk.recovery_quorum_request
    ADD COLUMN IF NOT EXISTS target_freeze_generation BIGINT;
ALTER TABLE approval_desk.recovery_quorum_request
    ADD COLUMN IF NOT EXISTS handover_effective_from_utc TIMESTAMPTZ;
ALTER TABLE approval_desk.recovery_quorum_request
    ADD COLUMN IF NOT EXISTS target_passkey_spki_sha256 TEXT;
ALTER TABLE approval_desk.recovery_quorum_request
    ADD COLUMN IF NOT EXISTS target_person_token_id TEXT;
ALTER TABLE approval_desk.recovery_quorum_request
    ADD COLUMN IF NOT EXISTS target_principal_key_id TEXT;
ALTER TABLE approval_desk.recovery_quorum_request
    ADD COLUMN IF NOT EXISTS passkey_enrolled_at_utc TIMESTAMPTZ;
CREATE UNIQUE INDEX IF NOT EXISTS uq_rec_req_entity_id
    ON approval_desk.recovery_quorum_request (entity_id, request_id);
DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE conname = 'chk_rec_handover_target_bound'
          AND conrelid = 'approval_desk.recovery_quorum_request'::regclass
    ) THEN
        ALTER TABLE approval_desk.recovery_quorum_request
            ADD CONSTRAINT chk_rec_handover_target_bound CHECK (
                (
                    recovery_action = 'EMERGENCY_SEAT_HANDOVER'
                    AND new_holder_person_token_id IS NOT NULL AND btrim(new_holder_person_token_id) <> ''
                    AND new_holder_principal_key_id IS NOT NULL AND btrim(new_holder_principal_key_id) <> ''
                )
                OR (
                    recovery_action <> 'EMERGENCY_SEAT_HANDOVER'
                    AND new_holder_person_token_id IS NULL
                    AND new_holder_principal_key_id IS NULL
                )
            );
    END IF;
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE contype = 'u'
          AND conrelid = 'approval_desk.recovery_quorum_request'::regclass
          AND pg_get_constraintdef(oid) = 'UNIQUE (entity_id, request_id)'
    ) THEN
        ALTER TABLE approval_desk.recovery_quorum_request
            ADD CONSTRAINT uq_rec_req_entity_request UNIQUE (entity_id, request_id);
    END IF;
END
$$;
CREATE OR REPLACE FUNCTION approval_desk.fn_forbid_recovery_target_mutation() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    IF NEW.executed_act_id IS NOT NULL THEN
        IF NOT EXISTS (
            SELECT 1 FROM t3.sealed_act sa
            WHERE sa.act_id = NEW.executed_act_id
              AND sa.entity_id = NEW.entity_id
        ) THEN
            RAISE EXCEPTION 'ERR_RECOVERY_CROSS_TENANT_ACT: executed_act_id does not belong to entity_id %', NEW.entity_id
                USING ERRCODE = '23503';
        END IF;
    END IF;
    IF NEW.cancelled_act_id IS NOT NULL THEN
        IF NOT EXISTS (
            SELECT 1 FROM t3.sealed_act sa
            WHERE sa.act_id = NEW.cancelled_act_id
              AND sa.entity_id = NEW.entity_id
        ) THEN
            RAISE EXCEPTION 'ERR_RECOVERY_CROSS_TENANT_ACT: cancelled_act_id does not belong to entity_id %', NEW.entity_id
                USING ERRCODE = '23503';
        END IF;
    END IF;
    IF TG_OP = 'UPDATE' THEN
        -- PR30-B11: Executed recovery requests permit ONLY a single one-time passkey_enrolled_at_utc NULL->timestamp stamp
        -- with all other header/state/act columns unchanged; any other mutation on EXECUTED or CANCELLED is forbidden.
        IF OLD.state = 'EXECUTED' THEN
            IF OLD.passkey_enrolled_at_utc IS NULL
               AND NEW.passkey_enrolled_at_utc IS NOT NULL
               AND NEW.request_id IS NOT DISTINCT FROM OLD.request_id
               AND NEW.entity_id IS NOT DISTINCT FROM OLD.entity_id
               AND NEW.quorum_id IS NOT DISTINCT FROM OLD.quorum_id
               AND NEW.target_seat_id IS NOT DISTINCT FROM OLD.target_seat_id
               AND NEW.recovery_action IS NOT DISTINCT FROM OLD.recovery_action
               AND NEW.reason_code IS NOT DISTINCT FROM OLD.reason_code
               AND NEW.min_approvals IS NOT DISTINCT FROM OLD.min_approvals
               AND NEW.timelock_hours IS NOT DISTINCT FROM OLD.timelock_hours
               AND NEW.state IS NOT DISTINCT FROM OLD.state
               AND NEW.quorum_reached_at_utc IS NOT DISTINCT FROM OLD.quorum_reached_at_utc
               AND NEW.executable_after_utc IS NOT DISTINCT FROM OLD.executable_after_utc
               AND NEW.initiated_by_seat_id IS NOT DISTINCT FROM OLD.initiated_by_seat_id
               AND NEW.new_holder_person_token_id IS NOT DISTINCT FROM OLD.new_holder_person_token_id
               AND NEW.new_holder_principal_key_id IS NOT DISTINCT FROM OLD.new_holder_principal_key_id
               AND NEW.quorum_valid_from_seq IS NOT DISTINCT FROM OLD.quorum_valid_from_seq
               AND NEW.quorum_roster_sha256 IS NOT DISTINCT FROM OLD.quorum_roster_sha256
               AND NEW.target_freeze_generation IS NOT DISTINCT FROM OLD.target_freeze_generation
               AND NEW.handover_effective_from_utc IS NOT DISTINCT FROM OLD.handover_effective_from_utc
               AND NEW.target_passkey_spki_sha256 IS NOT DISTINCT FROM OLD.target_passkey_spki_sha256
               AND NEW.target_person_token_id IS NOT DISTINCT FROM OLD.target_person_token_id
               AND NEW.target_principal_key_id IS NOT DISTINCT FROM OLD.target_principal_key_id
               AND NEW.executed_act_id IS NOT DISTINCT FROM OLD.executed_act_id
               AND NEW.cancelled_act_id IS NOT DISTINCT FROM OLD.cancelled_act_id
               AND NEW.created_at_utc IS NOT DISTINCT FROM OLD.created_at_utc THEN
                RETURN NEW;
            END IF;
            RAISE EXCEPTION 'ERR_RECOVERY_TERMINAL_IMMUTABLE: recovery request in terminal state % cannot be modified', OLD.state
                USING ERRCODE = '22000';
        END IF;
        IF OLD.state = 'CANCELLED' THEN
            RAISE EXCEPTION 'ERR_RECOVERY_TERMINAL_IMMUTABLE: recovery request in terminal state % cannot be modified', OLD.state
                USING ERRCODE = '22000';
        END IF;
        IF NEW.request_id IS DISTINCT FROM OLD.request_id
           OR NEW.entity_id IS DISTINCT FROM OLD.entity_id
           OR NEW.quorum_id IS DISTINCT FROM OLD.quorum_id
           OR NEW.target_seat_id IS DISTINCT FROM OLD.target_seat_id
           OR NEW.recovery_action IS DISTINCT FROM OLD.recovery_action
           OR NEW.reason_code IS DISTINCT FROM OLD.reason_code
           OR NEW.min_approvals IS DISTINCT FROM OLD.min_approvals
           OR NEW.timelock_hours IS DISTINCT FROM OLD.timelock_hours
           OR NEW.initiated_by_seat_id IS DISTINCT FROM OLD.initiated_by_seat_id
           OR NEW.new_holder_person_token_id IS DISTINCT FROM OLD.new_holder_person_token_id
           OR NEW.new_holder_principal_key_id IS DISTINCT FROM OLD.new_holder_principal_key_id
           OR NEW.quorum_valid_from_seq IS DISTINCT FROM OLD.quorum_valid_from_seq
           OR NEW.quorum_roster_sha256 IS DISTINCT FROM OLD.quorum_roster_sha256
           OR NEW.target_freeze_generation IS DISTINCT FROM OLD.target_freeze_generation
           OR NEW.handover_effective_from_utc IS DISTINCT FROM OLD.handover_effective_from_utc
           OR NEW.target_passkey_spki_sha256 IS DISTINCT FROM OLD.target_passkey_spki_sha256
           OR NEW.target_person_token_id IS DISTINCT FROM OLD.target_person_token_id
           OR NEW.target_principal_key_id IS DISTINCT FROM OLD.target_principal_key_id
           OR NEW.passkey_enrolled_at_utc IS DISTINCT FROM OLD.passkey_enrolled_at_utc
           OR NEW.created_at_utc IS DISTINCT FROM OLD.created_at_utc THEN
            RAISE EXCEPTION 'ERR_RECOVERY_TARGET_IMMUTABLE: recovery quorum header/policy fields are immutable once opened'
                USING ERRCODE = '22000';
        END IF;
        IF OLD.quorum_reached_at_utc IS NOT NULL AND NEW.quorum_reached_at_utc IS DISTINCT FROM OLD.quorum_reached_at_utc THEN
            RAISE EXCEPTION 'ERR_RECOVERY_TIMELOCK_IMMUTABLE: quorum_reached_at_utc cannot be modified once set'
                USING ERRCODE = '22000';
        END IF;
        IF OLD.executable_after_utc IS NOT NULL AND NEW.executable_after_utc IS DISTINCT FROM OLD.executable_after_utc THEN
            RAISE EXCEPTION 'ERR_RECOVERY_TIMELOCK_IMMUTABLE: executable_after_utc cannot be modified once set'
                USING ERRCODE = '22000';
        END IF;
        IF OLD.state = 'PENDING_VOTES' AND NEW.state NOT IN ('PENDING_VOTES', 'TIMELOCK_ACTIVE', 'CANCELLED') THEN
            RAISE EXCEPTION 'ERR_RECOVERY_INVALID_TRANSITION: PENDING_VOTES cannot transition directly to %', NEW.state
                USING ERRCODE = '22000';
        END IF;
        IF OLD.state = 'TIMELOCK_ACTIVE' AND NEW.state NOT IN ('TIMELOCK_ACTIVE', 'EXECUTED', 'CANCELLED') THEN
            RAISE EXCEPTION 'ERR_RECOVERY_INVALID_TRANSITION: TIMELOCK_ACTIVE cannot transition to %', NEW.state
                USING ERRCODE = '22000';
        END IF;
    END IF;
    RETURN NEW;
END;
$$;
DROP TRIGGER IF EXISTS trg_rec_req_target_immutable ON approval_desk.recovery_quorum_request;
CREATE TRIGGER trg_rec_req_target_immutable
    BEFORE INSERT OR UPDATE ON approval_desk.recovery_quorum_request
    FOR EACH ROW EXECUTE FUNCTION approval_desk.fn_forbid_recovery_target_mutation();
DROP TRIGGER IF EXISTS trg_rec_req_no_delete ON approval_desk.recovery_quorum_request;
CREATE TRIGGER trg_rec_req_no_delete
    BEFORE DELETE ON approval_desk.recovery_quorum_request
    FOR EACH ROW EXECUTE FUNCTION public.fn_forbid_mutation();
CREATE INDEX IF NOT EXISTS idx_rec_req_entity_state
    ON approval_desk.recovery_quorum_request (entity_id, state, created_at_utc DESC);

CREATE TABLE IF NOT EXISTS approval_desk.recovery_quorum_vote (
    vote_id UUID PRIMARY KEY,
    request_id UUID NOT NULL,
    entity_id TEXT NOT NULL,
    voter_seat_id TEXT NOT NULL CHECK (voter_seat_id !~* '^(AI_|AGENT_)'),
    voter_person_token_id TEXT NOT NULL CHECK (voter_person_token_id !~* '^(AI_|AGENT_)'),
    voter_principal_key_id TEXT NOT NULL CHECK (voter_principal_key_id !~* '^(AI_|AGENT_)'),
    credential_id TEXT NOT NULL,
    wysiwys_sha256 TEXT NOT NULL,
    vote_act_id UUID NOT NULL REFERENCES t3.sealed_act(act_id),
    voted_at_utc TIMESTAMPTZ NOT NULL DEFAULT now(),
    FOREIGN KEY (entity_id, request_id) REFERENCES approval_desk.recovery_quorum_request(entity_id, request_id),
    UNIQUE (request_id, voter_seat_id),
    UNIQUE (request_id, voter_person_token_id),
    UNIQUE (request_id, voter_principal_key_id)
);
-- G2-B02(b) + G3-B01: Ensure upgraded pre-#30 installs enforce composite tenant-bound FK on recovery_quorum_vote
-- using NOT VALID first so hostile legacy cross-tenant rows never abort migration while all new writes fail 23503!
DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE contype = 'f'
          AND conrelid = 'approval_desk.recovery_quorum_vote'::regclass
          AND pg_get_constraintdef(oid) LIKE '%FOREIGN KEY (entity_id, request_id)%'
    ) THEN
        ALTER TABLE approval_desk.recovery_quorum_vote
            ADD CONSTRAINT fk_rec_vote_request_tenant
            FOREIGN KEY (entity_id, request_id)
            REFERENCES approval_desk.recovery_quorum_request (entity_id, request_id)
            NOT VALID;
    END IF;
    IF EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE conname = 'fk_rec_vote_request_tenant'
          AND conrelid = 'approval_desk.recovery_quorum_vote'::regclass
          AND NOT convalidated
    ) AND NOT EXISTS (
        SELECT 1 FROM approval_desk.recovery_quorum_vote v
        LEFT JOIN approval_desk.recovery_quorum_request r
          ON r.entity_id = v.entity_id AND r.request_id = v.request_id
        WHERE r.request_id IS NULL
    ) THEN
        ALTER TABLE approval_desk.recovery_quorum_vote
            VALIDATE CONSTRAINT fk_rec_vote_request_tenant;
    END IF;
END
$$;
CREATE OR REPLACE FUNCTION approval_desk.fn_guard_recovery_vote_tenant() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM t3.sealed_act sa
        WHERE sa.act_id = NEW.vote_act_id
          AND sa.entity_id = NEW.entity_id
    ) THEN
        RAISE EXCEPTION 'ERR_RECOVERY_VOTE_CROSS_TENANT_ACT: vote_act_id does not belong to entity_id %', NEW.entity_id
            USING ERRCODE = '23503';
    END IF;
    RETURN NEW;
END;
$$;
DROP TRIGGER IF EXISTS trg_rec_vote_tenant_act ON approval_desk.recovery_quorum_vote;
CREATE TRIGGER trg_rec_vote_tenant_act
    BEFORE INSERT ON approval_desk.recovery_quorum_vote
    FOR EACH ROW EXECUTE FUNCTION approval_desk.fn_guard_recovery_vote_tenant();
DROP TRIGGER IF EXISTS trg_rec_vote_immutable ON approval_desk.recovery_quorum_vote;
CREATE TRIGGER trg_rec_vote_immutable
    BEFORE UPDATE OR DELETE ON approval_desk.recovery_quorum_vote
    FOR EACH ROW EXECUTE FUNCTION public.fn_forbid_mutation();

-- ============================================================================
-- 10. r2d Unwind & VAT Amendment Audit Record
-- ============================================================================

CREATE TABLE IF NOT EXISTS approval_desk.r2d_unwind_packet (
    unwind_id UUID PRIMARY KEY,
    entity_id TEXT NOT NULL,
    root_event_id UUID NOT NULL,
    target_posting_period TEXT NOT NULL CHECK (target_posting_period ~ '^[0-9]{4}-(0[1-9]|1[0-2])(-ADJ[1-9][0-9]?)?$'),
    affected_event_ids UUID[] NOT NULL DEFAULT '{}',
    second_order_event_ids UUID[] NOT NULL DEFAULT '{}',
    held_proposal_ids UUID[] NOT NULL DEFAULT '{}',
    held_outbox_ids UUID[] NOT NULL DEFAULT '{}',
    dispatched_outbox_ids UUID[] NOT NULL DEFAULT '{}',
    revoked_precedent_card_ids TEXT[] NOT NULL DEFAULT '{}',
    cash_boundary_crossed BOOLEAN NOT NULL DEFAULT FALSE,
    vat_amendment_ground TEXT,
    requires_tax_accountant_packet BOOLEAN NOT NULL DEFAULT FALSE,
    urgency_tier TEXT NOT NULL CHECK (urgency_tier IN ('STATUTORY_DEADLINE', 'CASH_BLOCKING', 'ROUTINE')),
    card_mode TEXT NOT NULL CHECK (card_mode IN ('STANDARD_REVERSAL', 'POST_CMS_RECOVERY_5D')),
    reversal_event_ids UUID[] NOT NULL DEFAULT '{}',
    compensated_event_ids UUID[] NOT NULL DEFAULT '{}',
    authority_act_id UUID REFERENCES t3.sealed_act(act_id),
    created_at_utc TIMESTAMPTZ NOT NULL DEFAULT now()
);
ALTER TABLE approval_desk.r2d_unwind_packet
    ADD COLUMN IF NOT EXISTS compensated_event_ids UUID[] NOT NULL DEFAULT '{}';
DROP TRIGGER IF EXISTS trg_r2d_unwind_immutable ON approval_desk.r2d_unwind_packet;
UPDATE approval_desk.r2d_unwind_packet
   SET compensated_event_ids = affected_event_ids || second_order_event_ids
 WHERE card_mode = 'STANDARD_REVERSAL'
   AND cardinality(compensated_event_ids) = 0;
CREATE INDEX IF NOT EXISTS idx_r2d_unwind_entity
    ON approval_desk.r2d_unwind_packet (entity_id, created_at_utc DESC);
CREATE TRIGGER trg_r2d_unwind_immutable
    BEFORE UPDATE OR DELETE ON approval_desk.r2d_unwind_packet
    FOR EACH ROW EXECUTE FUNCTION public.fn_forbid_mutation();

-- Compensating noncash allocation link tracker (prevents double-negation across later endpoint unwinds; CG4-AD-B12).
CREATE TABLE IF NOT EXISTS approval_desk.r2d_reversed_noncash_alloc (
    entity_id TEXT NOT NULL,
    source_alloc_key UUID NOT NULL,
    unwind_ref UUID NOT NULL,
    comp_alloc_key UUID,
    recorded_at_utc TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (entity_id, source_alloc_key)
);
CREATE OR REPLACE FUNCTION approval_desk.fn_guard_r2d_child_unwind_ref() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM approval_desk.r2d_unwind_packet p
        WHERE p.unwind_id = NEW.unwind_ref
          AND p.entity_id = NEW.entity_id
    ) THEN
        RAISE EXCEPTION 'ERR_R2D_CHILD_CROSS_TENANT_UNWIND: unwind_ref does not belong to entity_id %', NEW.entity_id
            USING ERRCODE = '23503';
    END IF;
    RETURN NEW;
END;
$$;
DROP TRIGGER IF EXISTS trg_r2d_rev_alloc_guard ON approval_desk.r2d_reversed_noncash_alloc;
CREATE TRIGGER trg_r2d_rev_alloc_guard
    BEFORE INSERT ON approval_desk.r2d_reversed_noncash_alloc
    FOR EACH ROW EXECUTE FUNCTION approval_desk.fn_guard_r2d_child_unwind_ref();
DROP TRIGGER IF EXISTS trg_r2d_rev_alloc_immutable ON approval_desk.r2d_reversed_noncash_alloc;
CREATE TRIGGER trg_r2d_rev_alloc_immutable
    BEFORE UPDATE OR DELETE ON approval_desk.r2d_reversed_noncash_alloc
    FOR EACH ROW EXECUTE FUNCTION public.fn_forbid_mutation();

-- Durable treasury/bank recall alert queue for post-CMS cash-crossed unwinds (Major #6, G2-M08(a)).
CREATE TABLE IF NOT EXISTS approval_desk.r2d_bank_recall_alert (
    alert_id UUID PRIMARY KEY,
    entity_id TEXT NOT NULL,
    unwind_ref UUID,
    root_ref UUID NOT NULL,
    dispatched_refs UUID[] NOT NULL DEFAULT '{}',
    urgency_tier TEXT NOT NULL CHECK (urgency_tier IN ('STATUTORY_DEADLINE', 'CASH_BLOCKING', 'ROUTINE')),
    -- PR30-M05: Append-only recall alert record (immutable once raised; acknowledgements belong to separate T3 acts).
    alert_status TEXT NOT NULL DEFAULT 'PENDING_TREASURY_ACTION' CHECK (alert_status IN ('PENDING_TREASURY_ACTION')),
    created_at_utc TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (entity_id, root_ref)
);
ALTER TABLE approval_desk.r2d_bank_recall_alert
    ALTER COLUMN unwind_ref DROP NOT NULL;
DROP TRIGGER IF EXISTS trg_r2d_bank_recall_immutable ON approval_desk.r2d_bank_recall_alert;
-- G3-M11(f): Preserve union of dispatched_refs (and non-null unwind_ref) before deduplicating legacy recall alerts.
WITH ranked AS (
    SELECT alert_id, entity_id, root_ref, unwind_ref, dispatched_refs,
           ROW_NUMBER() OVER (
               PARTITION BY entity_id, root_ref
               ORDER BY (unwind_ref IS NOT NULL) DESC, created_at_utc ASC, alert_id ASC
           ) AS rn
      FROM approval_desk.r2d_bank_recall_alert
),
merged_refs AS (
    SELECT entity_id, root_ref,
           ARRAY(
               SELECT DISTINCT ref_id
                 FROM unnest(
                     ARRAY(
                         SELECT unnest(r2.dispatched_refs)
                           FROM ranked r2
                          WHERE r2.entity_id = r1.entity_id
                            AND r2.root_ref = r1.root_ref
                     )
                 ) AS ref_id
                ORDER BY ref_id
           ) AS all_refs
      FROM ranked r1
     WHERE r1.rn = 1
       AND EXISTS (
           SELECT 1 FROM ranked r3
            WHERE r3.entity_id = r1.entity_id
              AND r3.root_ref = r1.root_ref
              AND r3.rn > 1
       )
)
UPDATE approval_desk.r2d_bank_recall_alert a
   SET dispatched_refs = m.all_refs
  FROM ranked r
  JOIN merged_refs m
    ON m.entity_id = r.entity_id
   AND m.root_ref = r.root_ref
 WHERE a.alert_id = r.alert_id
   AND r.rn = 1;
DELETE FROM approval_desk.r2d_bank_recall_alert a
 USING (
     SELECT alert_id,
            ROW_NUMBER() OVER (
                PARTITION BY entity_id, root_ref
                ORDER BY (unwind_ref IS NOT NULL) DESC, created_at_utc ASC, alert_id ASC
            ) AS rn
       FROM approval_desk.r2d_bank_recall_alert
 ) d
 WHERE a.alert_id = d.alert_id
   AND d.rn > 1;
CREATE UNIQUE INDEX IF NOT EXISTS uq_r2d_bank_recall_entity_root
    ON approval_desk.r2d_bank_recall_alert (entity_id, root_ref);
CREATE INDEX IF NOT EXISTS idx_r2d_bank_recall_entity
    ON approval_desk.r2d_bank_recall_alert (entity_id, created_at_utc DESC);
CREATE OR REPLACE FUNCTION approval_desk.fn_guard_r2d_bank_recall_alert() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    IF NEW.unwind_ref IS NOT NULL THEN
        IF NOT EXISTS (
            SELECT 1 FROM approval_desk.r2d_unwind_packet p
            WHERE p.unwind_id = NEW.unwind_ref
              AND p.entity_id = NEW.entity_id
        ) THEN
            RAISE EXCEPTION 'ERR_R2D_CHILD_CROSS_TENANT_UNWIND: unwind_ref does not belong to entity_id %', NEW.entity_id
                USING ERRCODE = '23503';
        END IF;
    END IF;
    IF NOT EXISTS (
        SELECT 1 FROM public.event e
        WHERE e.event_id = NEW.root_ref
          AND e.entity_id = NEW.entity_id
    ) THEN
        RAISE EXCEPTION 'ERR_R2D_RECALL_UNKNOWN_ROOT_EVENT: root_ref does not belong to entity_id %', NEW.entity_id
            USING ERRCODE = '23503';
    END IF;
    RETURN NEW;
END;
$$;
DROP TRIGGER IF EXISTS trg_r2d_bank_recall_guard ON approval_desk.r2d_bank_recall_alert;
CREATE TRIGGER trg_r2d_bank_recall_guard
    BEFORE INSERT ON approval_desk.r2d_bank_recall_alert
    FOR EACH ROW EXECUTE FUNCTION approval_desk.fn_guard_r2d_bank_recall_alert();
CREATE TRIGGER trg_r2d_bank_recall_immutable
    BEFORE UPDATE OR DELETE ON approval_desk.r2d_bank_recall_alert
    FOR EACH ROW EXECUTE FUNCTION public.fn_forbid_mutation();

-- Idempotency deduplication registry for aggregate ignored-card counters (CG4-AD-B13).
CREATE TABLE IF NOT EXISTS approval_desk.ignored_card_dedup_key (
    entity_id TEXT NOT NULL,
    dedup_key TEXT NOT NULL CHECK (char_length(btrim(dedup_key)) BETWEEN 1 AND 200),
    date_kst DATE NOT NULL,
    module_id TEXT NOT NULL,
    urgency_tier TEXT NOT NULL CHECK (urgency_tier IN ('STATUTORY_DEADLINE', 'CASH_BLOCKING', 'ROUTINE')),
    card_type TEXT NOT NULL CHECK (card_type IN (
        'CARD_1_STANDARD', 'CARD_2_BATCH', 'CARD_3_PLAN_FIRST',
        'CARD_4_OPTIONS_FIRST', 'CARD_5U_UNWIND', 'CARD_5O_SPOT_OVERRIDE', 'CARD_5T_TRUTH_CONFLICT'
    )),
    ignored_delta INTEGER NOT NULL CHECK (ignored_delta >= 0),
    created_delta INTEGER NOT NULL DEFAULT 0 CHECK (created_delta >= 0),
    recorded_at_utc TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (entity_id, dedup_key)
);
-- G3-m04: Add created_delta cleanly on upgraded DBs (backfilling ignored_delta on legacy rows once when column is added).
DROP TRIGGER IF EXISTS trg_ignored_dedup_immutable ON approval_desk.ignored_card_dedup_key;
DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM information_schema.columns
        WHERE table_schema = 'approval_desk'
          AND table_name = 'ignored_card_dedup_key'
          AND column_name = 'created_delta'
    ) THEN
        ALTER TABLE approval_desk.ignored_card_dedup_key
            ADD COLUMN created_delta INTEGER NOT NULL DEFAULT 0 CHECK (created_delta >= 0);
        UPDATE approval_desk.ignored_card_dedup_key
           SET created_delta = ignored_delta;
    END IF;
END
$$;
CREATE TRIGGER trg_ignored_dedup_immutable
    BEFORE UPDATE OR DELETE ON approval_desk.ignored_card_dedup_key
    FOR EACH ROW EXECUTE FUNCTION public.fn_forbid_mutation();

-- ============================================================================
-- 11. M4 Read-Only CFO Scoreboard (5 Fixed SQL Views — ZERO LLM Digits, ZERO Person IDs)
-- ============================================================================

-- CG4-AD-B09 + G2-M03: DB-side verified CFO read-grant ledger + SECURITY DEFINER verifier.
-- Direct queries from shared l0_pack_reader without a live verified CFO token + active seat holding return strictly 0 rows.
CREATE TABLE IF NOT EXISTS approval_desk.m4_cfo_read_grant (
    grant_id UUID PRIMARY KEY,
    entity_id TEXT NOT NULL,
    token_sha256 TEXT NOT NULL UNIQUE,
    cfo_seat_id TEXT NOT NULL,
    person_token_id TEXT,
    agent_id TEXT,
    verified_as_of_utc TIMESTAMPTZ NOT NULL,
    expires_at_utc TIMESTAMPTZ NOT NULL,
    created_at_utc TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    CONSTRAINT chk_m4_cfo_grant_actor CHECK (person_token_id IS NOT NULL OR agent_id IS NOT NULL)
);
-- G3-B01: Add chk_m4_cfo_grant_actor NOT VALID first so Round-1 actorless legacy grants never abort upgrade,
-- while all new writes fail 23514 immediately; validate when table has zero actorless legacy rows.
DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE conname = 'chk_m4_cfo_grant_actor'
          AND conrelid = 'approval_desk.m4_cfo_read_grant'::regclass
    ) THEN
        ALTER TABLE approval_desk.m4_cfo_read_grant
            ADD CONSTRAINT chk_m4_cfo_grant_actor
            CHECK (person_token_id IS NOT NULL OR agent_id IS NOT NULL)
            NOT VALID;
    END IF;
    IF EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE conname = 'chk_m4_cfo_grant_actor'
          AND conrelid = 'approval_desk.m4_cfo_read_grant'::regclass
          AND NOT convalidated
    ) AND NOT EXISTS (
        SELECT 1 FROM approval_desk.m4_cfo_read_grant
        WHERE person_token_id IS NULL AND agent_id IS NULL
    ) THEN
        ALTER TABLE approval_desk.m4_cfo_read_grant
            VALIDATE CONSTRAINT chk_m4_cfo_grant_actor;
    END IF;
END
$$;
DROP TRIGGER IF EXISTS trg_m4_cfo_read_grant_immutable ON approval_desk.m4_cfo_read_grant;
CREATE TRIGGER trg_m4_cfo_read_grant_immutable
    BEFORE UPDATE OR DELETE ON approval_desk.m4_cfo_read_grant
    FOR EACH ROW EXECUTE FUNCTION public.fn_forbid_mutation();

CREATE OR REPLACE FUNCTION approval_desk.fn_m4_verified_cfo_entity() RETURNS TEXT
LANGUAGE plpgsql STABLE SECURITY DEFINER
SET search_path = pg_catalog, public, approval_desk AS $$
DECLARE
    v_ent TEXT := NULLIF(current_setting('app.current_entity_id', TRUE), '');
    v_tok TEXT := NULLIF(current_setting('app.m4_cfo_read_token', TRUE), '');
    v_hash TEXT;
    v_grant RECORD;
    v_seat_ok BOOLEAN := FALSE;
BEGIN
    IF v_ent IS NULL OR v_tok IS NULL THEN
        RETURN NULL;
    END IF;
    v_hash := encode(sha256(convert_to(v_tok, 'UTF8')), 'hex');
    SELECT g.cfo_seat_id, g.person_token_id, g.agent_id, g.verified_as_of_utc
      INTO v_grant
      FROM approval_desk.m4_cfo_read_grant g
     WHERE g.entity_id = v_ent
       AND g.token_sha256 = v_hash
       AND g.expires_at_utc >= clock_timestamp()
     LIMIT 1;
    IF NOT FOUND THEN
        RETURN NULL;
    END IF;
    SELECT EXISTS (
        SELECT 1
          FROM public.t1_org_seat s
          JOIN public.t1_seat_holding h
            ON h.entity_id = s.entity_id
           AND h.seat_id = s.seat_id
           AND h.valid_to_seq IS NULL
           AND h.effective_from_utc <= clock_timestamp()
           AND (h.valid_to_utc IS NULL OR h.valid_to_utc >= clock_timestamp())
          JOIN public.t1_person_credential c
            ON c.entity_id = h.entity_id
           AND c.person_token_id = h.person_token_id
           AND c.principal_key_id = h.principal_key_id
           AND c.valid_to_seq IS NULL
           AND c.status = 'ACTIVE'
         WHERE s.entity_id = v_ent
           AND s.seat_id = v_grant.cfo_seat_id
           AND s.valid_to_seq IS NULL
           AND s.status = 'ACTIVE'
           AND (v_grant.person_token_id IS NOT NULL OR v_grant.agent_id IS NOT NULL)
           AND (
               s.seat_id = 'SEAT_CFO'
               OR UPPER(s.seat_code) = 'CFO'
               OR EXISTS (
                   SELECT 1 FROM unnest(s.role_tags) rt
                   WHERE UPPER(rt) IN ('CFO', 'CROSS_DEPT_CFO_READ')
               )
           )
           AND (v_grant.person_token_id IS NULL OR h.person_token_id = v_grant.person_token_id)
           AND (
               v_grant.agent_id IS NULL
               OR EXISTS (
                   SELECT 1
                     FROM public.t1_agent_identity a
                    WHERE a.entity_id = v_ent
                      AND a.agent_id = v_grant.agent_id
                      AND a.sponsor_seat_id = s.seat_id
                      AND a.valid_to_seq IS NULL
                      AND a.status = 'ACTIVE'
               )
           )
    ) INTO v_seat_ok;
    IF NOT v_seat_ok THEN
        RETURN NULL;
    END IF;
    RETURN v_ent;
END;
$$;

-- View 1 (M-07): Realized margin and cash timeline driven by parameterized entity/pack COA account_class
-- (6xx/7xx/9xx non-operating accounts are explicitly classified NON_OPERATING_* and never miscategorized as COGS).
-- G3-M11(e): Drop prior view first and widen realized_margin_bps to NUMERIC(38,0) to prevent BIGINT overflow (22003).
DROP VIEW IF EXISTS approval_desk.v_m4_realized_margin_cash_timeline;
CREATE OR REPLACE VIEW approval_desk.v_m4_realized_margin_cash_timeline
WITH (security_barrier = true) AS
WITH active_pack_legs AS (
    SELECT
        l.entity_id,
        l.book_id,
        l.attributed_period,
        l.account_or_bin_id,
        l.functional_currency,
        l.functional_amount,
        l.is_cash_leg,
        COALESCE(
            CASE
                WHEN NULLIF(btrim(esp.coa_pack_id), '') IS NOT NULL
                 AND EXISTS (SELECT 1 FROM approval_desk.pack_coa_classification pc0 WHERE pc0.pack_id = btrim(esp.coa_pack_id))
                THEN btrim(esp.coa_pack_id)
                ELSE NULL
            END,
            (
                SELECT pin.pack_id
                FROM public.t1_entity_pack_pin pin
                WHERE pin.entity_id = l.entity_id
                  AND pin.entity_id = approval_desk.fn_m4_verified_cfo_entity()
                  AND pin.valid_to_seq IS NULL
                  AND pin.status = 'ACTIVE'
                  AND EXISTS (
                      SELECT 1 FROM approval_desk.pack_coa_classification pc2 WHERE pc2.pack_id = pin.pack_id
                  )
                ORDER BY pin.valid_from_seq DESC
                LIMIT 1
            ),
            'kr_kgaap_default'
        ) AS active_pack_id
    FROM public.ledger_leg l
    LEFT JOIN approval_desk.entity_shadow_policy esp
      ON esp.entity_id = l.entity_id
     AND esp.entity_id = approval_desk.fn_m4_verified_cfo_entity()
    WHERE l.resource_class = 'CURRENCY'
      AND l.entity_id = approval_desk.fn_m4_verified_cfo_entity()
),
classified_legs AS (
    SELECT
        rl.entity_id,
        rl.book_id,
        rl.attributed_period,
        rl.functional_currency,
        rl.functional_amount,
        rl.is_cash_leg,
        COALESCE(ec.account_class, pc.account_class, 'UNCLASSIFIED') AS account_class
    FROM active_pack_legs rl
    LEFT JOIN approval_desk.entity_coa_classification ec
      ON ec.entity_id = rl.entity_id
     AND ec.entity_id = approval_desk.fn_m4_verified_cfo_entity()
     AND ec.account_code = rl.account_or_bin_id
     AND ec.pack_id = rl.active_pack_id
    LEFT JOIN LATERAL (
        SELECT p.account_class
        FROM approval_desk.pack_coa_classification p
        WHERE p.pack_id = rl.active_pack_id
          AND (
              (p.match_mode = 'EXACT' AND rl.account_or_bin_id = p.account_pattern)
              OR (p.match_mode = 'PREFIX' AND left(rl.account_or_bin_id, char_length(p.account_pattern)) = p.account_pattern)
          )
        ORDER BY CASE p.match_mode WHEN 'EXACT' THEN 0 ELSE 1 END ASC, char_length(p.account_pattern) DESC
        LIMIT 1
    ) pc ON ec.account_class IS NULL
),
monthly AS (
    SELECT
        entity_id,
        book_id,
        attributed_period,
        functional_currency,
        COALESCE(SUM(CASE WHEN account_class = 'REVENUE' THEN -(functional_amount::NUMERIC) ELSE 0 END), 0)::BIGINT AS realized_revenue_minor,
        COALESCE(SUM(CASE WHEN account_class IN ('COGS', 'OPEX_SGA') THEN functional_amount::NUMERIC ELSE 0 END), 0)::BIGINT AS realized_cost_minor,
        COALESCE(SUM(CASE WHEN is_cash_leg = TRUE OR account_class = 'CASH' THEN functional_amount::NUMERIC ELSE 0 END), 0)::BIGINT AS net_cash_delta_minor
    FROM classified_legs
    GROUP BY entity_id, book_id, attributed_period, functional_currency
)
SELECT
    entity_id,
    book_id,
    attributed_period,
    functional_currency,
    realized_revenue_minor,
    realized_cost_minor,
    (realized_revenue_minor::NUMERIC - realized_cost_minor::NUMERIC)::BIGINT AS realized_margin_minor,
    CASE
        WHEN realized_revenue_minor > 0
            THEN DIV((realized_revenue_minor::NUMERIC - realized_cost_minor::NUMERIC) * 10000, realized_revenue_minor::NUMERIC)::NUMERIC(38, 0)
        ELSE 0::NUMERIC(38, 0)
    END AS realized_margin_bps,
    net_cash_delta_minor,
    SUM(net_cash_delta_minor::NUMERIC) OVER (
        PARTITION BY entity_id, book_id, functional_currency
        ORDER BY attributed_period ASC
        ROWS BETWEEN UNBOUNDED PRECEDING AND CURRENT ROW
    )::BIGINT AS cumulative_cash_minor
FROM monthly;

-- View 2: Pending pumeui queue + aggregate ignored-card counts (exact 1:1 grain, 0 person IDs)
-- G2-B01: Drop prior view definition first so upgrades widening column types (INTEGER -> BIGINT) succeed cleanly.
DROP VIEW IF EXISTS approval_desk.v_m4_pending_pumeui_and_ignored_queue;
CREATE OR REPLACE VIEW approval_desk.v_m4_pending_pumeui_and_ignored_queue
WITH (security_barrier = true) AS
WITH pending AS (
    SELECT
        entity_id,
        COALESCE(module_id, 'UNASSIGNED') AS module_id,
        urgency_tier,
        CASE
            WHEN COUNT(DISTINCT ui_lane_label) = 1 THEN MIN(ui_lane_label)
            ELSE 'MIXED'
        END AS ui_lane_label,
        COUNT(*)::INTEGER AS pending_count,
        COALESCE(SUM(exposure_minor), 0)::BIGINT AS pending_exposure_minor,
        MIN(created_at_utc) AS oldest_pending_utc
    FROM public.staged_proposal
    WHERE status = 'PENDING_APPROVAL'
      AND entity_id = approval_desk.fn_m4_verified_cfo_entity()
    GROUP BY entity_id, COALESCE(module_id, 'UNASSIGNED'), urgency_tier
),
ignored AS (
    SELECT
        entity_id,
        module_id,
        urgency_tier,
        COALESCE(SUM(ignored_card_count::BIGINT), 0)::BIGINT AS aggregate_ignored_cards,
        COALESCE(SUM(cards_created::BIGINT), 0)::BIGINT AS total_cards_created,
        COALESCE(SUM(cards_cleared::BIGINT), 0)::BIGINT AS total_cards_cleared
    FROM approval_desk.aggregate_card_load_daily
    WHERE entity_id = approval_desk.fn_m4_verified_cfo_entity()
    GROUP BY entity_id, module_id, urgency_tier
)
SELECT
    COALESCE(p.entity_id, i.entity_id) AS entity_id,
    COALESCE(p.module_id, i.module_id) AS module_id,
    COALESCE(p.urgency_tier, i.urgency_tier) AS urgency_tier,
    COALESCE(p.ui_lane_label, '5C') AS ui_lane_label,
    COALESCE(p.pending_count, 0)::INTEGER AS pending_count,
    COALESCE(p.pending_exposure_minor, 0)::BIGINT AS pending_exposure_minor,
    p.oldest_pending_utc,
    COALESCE(i.aggregate_ignored_cards, 0)::BIGINT AS aggregate_ignored_cards,
    COALESCE(i.total_cards_created, 0)::BIGINT AS total_cards_created,
    COALESCE(i.total_cards_cleared, 0)::BIGINT AS total_cards_cleared
FROM pending p
FULL OUTER JOIN ignored i
  ON p.entity_id = i.entity_id
 AND p.module_id = i.module_id
 AND p.urgency_tier = i.urgency_tier
WHERE COALESCE(p.entity_id, i.entity_id) = approval_desk.fn_m4_verified_cfo_entity();

-- View 3: Object-level reversal and edit rates (strictly module/record_type level; 0 person IDs)
-- PR30-M01 + PR30-M05 + G2-B01: Drop prior view first for safe BIGINT -> NUMERIC(38,0) upgrade; COUNT(DISTINCT event_id) denominator.
DROP VIEW IF EXISTS approval_desk.v_m4_object_reversal_edit_rates;
CREATE OR REPLACE VIEW approval_desk.v_m4_object_reversal_edit_rates
WITH (security_barrier = true) AS
SELECT
    entity_id,
    module_id,
    record_type,
    COUNT(DISTINCT event_id)::INTEGER AS total_objects,
    COUNT(DISTINCT event_id) FILTER (WHERE intervention_tag = 'HUMAN_EDITED_DRAFT')::INTEGER AS human_edited_count,
    COUNT(DISTINCT event_id) FILTER (WHERE intervention_tag = 'REVERSAL')::INTEGER AS reversal_count,
    COUNT(DISTINCT event_id) FILTER (WHERE intervention_tag = 'SPOT_OVERRIDE')::INTEGER AS spot_override_count,
    CASE
        WHEN COUNT(DISTINCT event_id) > 0
            THEN DIV((COUNT(DISTINCT event_id) FILTER (WHERE intervention_tag = 'HUMAN_EDITED_DRAFT'))::NUMERIC * 10000, COUNT(DISTINCT event_id)::NUMERIC)::BIGINT
        ELSE 0::BIGINT
    END AS edit_rate_bps,
    CASE
        WHEN COUNT(DISTINCT event_id) > 0
            THEN DIV((COUNT(DISTINCT event_id) FILTER (WHERE intervention_tag = 'REVERSAL'))::NUMERIC * 10000, COUNT(DISTINCT event_id)::NUMERIC)::BIGINT
        ELSE 0::BIGINT
    END AS reversal_rate_bps,
    COALESCE(SUM(CASE WHEN intervention_tag = 'REVERSAL' THEN ABS(won_delta_minor::NUMERIC) ELSE 0 END), 0)::NUMERIC(38, 0) AS total_reversed_won_minor
FROM approval_desk.object_intervention_log
WHERE entity_id = approval_desk.fn_m4_verified_cfo_entity()
GROUP BY entity_id, module_id, record_type;

-- View 4: Commercial Act Art. 398 related-party pending board queue
-- G2-B01 + G2-M07: Drop prior view first and align denominator + valid votes with live active board roster & active director holdings!
DROP VIEW IF EXISTS approval_desk.v_m4_comm398_pending_queue;
CREATE OR REPLACE VIEW approval_desk.v_m4_comm398_pending_queue
WITH (security_barrier = true) AS
WITH live_board AS (
    SELECT
        s.entity_id,
        COUNT(DISTINCT s.seat_id)::INTEGER AS active_board_directors
    FROM public.t1_org_seat s
    WHERE s.entity_id = approval_desk.fn_m4_verified_cfo_entity()
      AND s.valid_to_seq IS NULL
      AND s.status = 'ACTIVE'
      AND (
          s.seat_id IN ('SEAT_CFO', 'SEAT_CEO', 'SEAT_DIR_IND')
          OR UPPER(s.seat_code) IN ('CFO', 'CEO', 'DIR_IND', 'DIRECTOR')
          OR EXISTS (SELECT 1 FROM unnest(s.role_tags) rt WHERE UPPER(rt) = 'BOARD_DIRECTOR')
      )
    GROUP BY s.entity_id
),
live_votes AS (
    SELECT
        r0.entity_id,
        r0.resolution_id,
        COUNT(DISTINCT v.voter_person_token_id)::INTEGER AS live_valid_approvals
    FROM approval_desk.board_398_resolution r0
    JOIN approval_desk.board_398_vote v
      ON v.entity_id = r0.entity_id
     AND v.resolution_id = r0.resolution_id
    JOIN public.t1_org_seat s
      ON s.entity_id = v.entity_id
     AND s.seat_id = v.voter_seat_id
     AND s.valid_to_seq IS NULL
     AND s.status = 'ACTIVE'
     AND (
         s.seat_id IN ('SEAT_CFO', 'SEAT_CEO', 'SEAT_DIR_IND')
         OR UPPER(s.seat_code) IN ('CFO', 'CEO', 'DIR_IND', 'DIRECTOR')
         OR EXISTS (SELECT 1 FROM unnest(s.role_tags) rt WHERE UPPER(rt) = 'BOARD_DIRECTOR')
     )
    JOIN public.t1_seat_holding h
      ON h.entity_id = v.entity_id
     AND h.seat_id = v.voter_seat_id
     AND h.person_token_id = v.voter_person_token_id
     AND h.principal_key_id = v.voter_principal_key_id
     AND h.valid_to_seq IS NULL
     AND h.effective_from_utc <= clock_timestamp()
     AND (h.valid_to_utc IS NULL OR h.valid_to_utc >= clock_timestamp())
    JOIN public.t1_person_credential c
      ON c.entity_id = h.entity_id
     AND c.person_token_id = h.person_token_id
     AND c.principal_key_id = h.principal_key_id
     AND c.valid_to_seq IS NULL
     AND c.status = 'ACTIVE'
    WHERE r0.entity_id = approval_desk.fn_m4_verified_cfo_entity()
      AND NOT (v.voter_person_token_id = ANY(r0.recused_person_tokens))
      AND NOT (v.voter_principal_key_id = ANY(r0.recused_principal_keys))
      AND NOT EXISTS (
          SELECT 1 FROM approval_desk.related_party_registry rp
          WHERE rp.entity_id = r0.entity_id
            AND rp.counterparty_id = r0.counterparty_id
            AND rp.valid_to_seq IS NULL
            AND (
                rp.interested_seat_id = v.voter_seat_id
                OR rp.interested_person_token_id = v.voter_person_token_id
                OR rp.interested_principal_key_id = v.voter_principal_key_id
            )
      )
    GROUP BY r0.entity_id, r0.resolution_id
)
SELECT
    r.resolution_id,
    r.entity_id,
    r.proposal_id,
    r.counterparty_id,
    r.exposure_minor,
    r.currency_code,
    GREATEST(r.total_board_directors, COALESCE(lb.active_board_directors, r.total_board_directors))::INTEGER AS total_board_directors,
    ((GREATEST(r.total_board_directors, COALESCE(lb.active_board_directors, r.total_board_directors))::BIGINT * 2 + 2) / 3)::INTEGER AS required_two_thirds_votes,
    COALESCE(lv.live_valid_approvals, 0)::INTEGER AS valid_disinterested_approvals,
    cardinality(r.recused_person_tokens)::INTEGER AS recused_director_count,
    (COALESCE(lv.live_valid_approvals, 0)::BIGINT * 3 >= GREATEST(r.total_board_directors, COALESCE(lb.active_board_directors, r.total_board_directors))::BIGINT * 2) AS quorum_met,
    r.status,
    r.created_at_utc,
    sp.urgency_tier,
    sp.status AS proposal_status
FROM approval_desk.board_398_resolution r
JOIN public.staged_proposal sp
  ON sp.proposal_id = r.proposal_id
 AND sp.entity_id = r.entity_id
LEFT JOIN live_board lb
  ON lb.entity_id = r.entity_id
LEFT JOIN live_votes lv
  ON lv.entity_id = r.entity_id
 AND lv.resolution_id = r.resolution_id
WHERE r.status = 'PENDING_BOARD_QUORUM'
  AND r.entity_id = approval_desk.fn_m4_verified_cfo_entity()
  AND sp.entity_id = approval_desk.fn_m4_verified_cfo_entity();

-- View 5: A-04 module rung status & exact rolling 30d KST outcome health
-- G2-B01 + G2-M10 + G2-M11(e) + G3-B03: Drop prior view first; widen reversals_30d_won_minor to NUMERIC(38,0);
-- decouple 30d settlement denominator (settled_on) from 30d reversal observations (observed_at_utc in KST) with per-event MAX escalation!
DROP VIEW IF EXISTS approval_desk.v_m4_a04_module_rung_status;
CREATE OR REPLACE VIEW approval_desk.v_m4_a04_module_rung_status
WITH (security_barrier = true) AS
WITH latest_ent AS (
    SELECT DISTINCT ON (entity_id, module_id)
        entity_id,
        module_id,
        pack_id,
        owner_seat_id,
        activation_state,
        oracle_class,
        eval_rung,
        autonomy_policy_class,
        graduated_action_specs,
        eval_passed
    FROM public.entitlement_module
    WHERE valid_to_seq IS NULL
      AND entity_id = approval_desk.fn_m4_verified_cfo_entity()
    ORDER BY entity_id, module_id, valid_from_seq DESC
),
settled_30d AS (
    SELECT
        o.entity_id,
        o.module_id,
        COUNT(*)::INTEGER AS settled_30d_count
    FROM approval_desk.crutch_settled_outcome o
    WHERE o.entity_id = approval_desk.fn_m4_verified_cfo_entity()
      AND o.settled_on BETWEEN ((now() AT TIME ZONE 'Asia/Seoul')::date - 29)
                           AND (now() AT TIME ZONE 'Asia/Seoul')::date
    GROUP BY o.entity_id, o.module_id
),
obs_per_event_30d AS (
    SELECT
        r.entity_id,
        r.module_id,
        r.action_spec,
        r.settled_event_ref,
        MAX(r.reversal_won_minor) AS max_obs_won
    FROM approval_desk.crutch_outcome_reversal_obs r
    WHERE r.entity_id = approval_desk.fn_m4_verified_cfo_entity()
      AND (r.observed_at_utc AT TIME ZONE 'Asia/Seoul')::date BETWEEN ((now() AT TIME ZONE 'Asia/Seoul')::date - 29)
                                                                 AND (now() AT TIME ZONE 'Asia/Seoul')::date
    GROUP BY r.entity_id, r.module_id, r.action_spec, r.settled_event_ref
),
reversals_30d AS (
    SELECT
        o.entity_id,
        o.module_id,
        COUNT(*)::INTEGER AS reversals_30d_count,
        COALESCE(
            SUM(
                GREATEST(
                    CASE WHEN o.had_reversal = TRUE AND o.settled_on BETWEEN ((now() AT TIME ZONE 'Asia/Seoul')::date - 29) AND (now() AT TIME ZONE 'Asia/Seoul')::date
                         THEN o.reversal_won_minor::NUMERIC ELSE 0::NUMERIC END,
                    COALESCE(obs.max_obs_won::NUMERIC, 0::NUMERIC)
                )
            ),
            0::NUMERIC
        )::NUMERIC(38, 0) AS reversals_30d_won_minor
    FROM approval_desk.crutch_settled_outcome o
    LEFT JOIN obs_per_event_30d obs
      ON obs.entity_id = o.entity_id
     AND obs.module_id = o.module_id
     AND obs.action_spec = o.action_spec
     AND obs.settled_event_ref = o.event_id
    WHERE o.entity_id = approval_desk.fn_m4_verified_cfo_entity()
      AND (
          (o.had_reversal = TRUE AND o.settled_on BETWEEN ((now() AT TIME ZONE 'Asia/Seoul')::date - 29) AND (now() AT TIME ZONE 'Asia/Seoul')::date)
          OR obs.settled_event_ref IS NOT NULL
      )
    GROUP BY o.entity_id, o.module_id
),
latest_fb AS (
    SELECT
        entity_id,
        module_id,
        MAX(triggered_at_utc) AS latest_fallback_at_utc,
        COUNT(*)::INTEGER AS total_fallback_count
    FROM approval_desk.a04_fallback_log
    WHERE entity_id = approval_desk.fn_m4_verified_cfo_entity()
    GROUP BY entity_id, module_id
)
SELECT
    e.entity_id,
    e.module_id,
    COALESCE(c.bucket_class, 'CORE_NON_EXPERT') AS bucket_class,
    e.oracle_class,
    e.eval_rung,
    e.autonomy_policy_class,
    e.activation_state,
    e.eval_passed,
    e.graduated_action_specs,
    cardinality(e.graduated_action_specs)::INTEGER AS graduated_action_count,
    COALESCE(s.settled_30d_count, 0)::INTEGER AS settled_30d_count,
    COALESCE(rv.reversals_30d_count, 0)::INTEGER AS reversals_30d_count,
    COALESCE(rv.reversals_30d_won_minor, 0::NUMERIC)::NUMERIC(38, 0) AS reversals_30d_won_minor,
    f.latest_fallback_at_utc,
    COALESCE(f.total_fallback_count, 0)::INTEGER AS total_fallback_count
FROM latest_ent e
LEFT JOIN approval_desk.a04_module_catalog c ON c.module_id = e.module_id
LEFT JOIN settled_30d s ON s.entity_id = e.entity_id AND s.module_id = e.module_id
LEFT JOIN reversals_30d rv ON rv.entity_id = e.entity_id AND rv.module_id = e.module_id
LEFT JOIN latest_fb f ON f.entity_id = e.entity_id AND f.module_id = e.module_id;

-- ============================================================================
-- 12. B-03 Mandatory ENABLE + FORCE ROW LEVEL SECURITY Across All approval_desk Tables
-- ============================================================================

DO $$
DECLARE
    v_tbl TEXT;
BEGIN
    FOREACH v_tbl IN ARRAY ARRAY[
        'lane_5b_rollout_gate',
        'seat_digest_preference',
        'aggregate_card_load_daily',
        'execution_plan',
        'entity_shadow_policy',
        'lane_5a_simulation_log',
        'bt03_diff_review_log',
        'entity_splitting_cap_policy',
        'entity_coa_classification',
        'crutch_blind_check',
        'a04_fallback_log',
        'object_intervention_log',
        'related_party_registry',
        'board_398_resolution',
        'splitting_spend_ledger',
        't1_webauthn_passkey',
        'entity_sso_config',
        'sso_assertion_replay_guard',
        'recovery_quorum_request',
        'recovery_quorum_vote',
        'r2d_unwind_packet',
        'board_398_vote',
        'webauthn_enrollment_challenge',
        'r2d_reversed_noncash_alloc',
        'r2d_bank_recall_alert',
        'ignored_card_dedup_key',
        'a04_replay_certificate',
        'm4_cfo_read_grant',
        'crutch_outcome_reversal_obs'
    ] LOOP
        EXECUTE format('ALTER TABLE approval_desk.%I ENABLE ROW LEVEL SECURITY', v_tbl);
        EXECUTE format('ALTER TABLE approval_desk.%I FORCE ROW LEVEL SECURITY', v_tbl);
        EXECUTE format('DROP POLICY IF EXISTS pol_%s_tenant_iso ON approval_desk.%I', v_tbl, v_tbl);
        EXECUTE format(
            'CREATE POLICY pol_%s_tenant_iso ON approval_desk.%I FOR ALL ' ||
            'USING (entity_id = NULLIF(current_setting(''app.current_entity_id'', true), '''')) ' ||
            'WITH CHECK (entity_id = NULLIF(current_setting(''app.current_entity_id'', true), ''''))',
            v_tbl,
            v_tbl
        );
    END LOOP;

    -- crutch_settled_outcome: strict fail-closed ENABLE + FORCE RLS (0 rows when app.current_entity_id is unset).
    ALTER TABLE approval_desk.crutch_settled_outcome ENABLE ROW LEVEL SECURITY;
    ALTER TABLE approval_desk.crutch_settled_outcome FORCE ROW LEVEL SECURITY;
    DROP POLICY IF EXISTS pol_crutch_settled_outcome_select ON approval_desk.crutch_settled_outcome;
    CREATE POLICY pol_crutch_settled_outcome_select ON approval_desk.crutch_settled_outcome
        FOR SELECT
        USING (entity_id = NULLIF(current_setting('app.current_entity_id', true), ''));
    DROP POLICY IF EXISTS pol_crutch_settled_outcome_insert ON approval_desk.crutch_settled_outcome;
    CREATE POLICY pol_crutch_settled_outcome_insert ON approval_desk.crutch_settled_outcome
        FOR INSERT
        WITH CHECK (entity_id = NULLIF(current_setting('app.current_entity_id', true), ''));
    DROP POLICY IF EXISTS pol_crutch_settled_outcome_update ON approval_desk.crutch_settled_outcome;
    CREATE POLICY pol_crutch_settled_outcome_update ON approval_desk.crutch_settled_outcome
        FOR UPDATE
        USING (entity_id = NULLIF(current_setting('app.current_entity_id', true), ''))
        WITH CHECK (entity_id = NULLIF(current_setting('app.current_entity_id', true), ''));
    DROP POLICY IF EXISTS pol_crutch_settled_outcome_delete ON approval_desk.crutch_settled_outcome;
    CREATE POLICY pol_crutch_settled_outcome_delete ON approval_desk.crutch_settled_outcome
        FOR DELETE
        USING (entity_id = NULLIF(current_setting('app.current_entity_id', true), ''));

    -- Static non-tenant catalogs (read-only metadata tables without entity_id; seedable only by l0_core_writer).
    FOREACH v_tbl IN ARRAY ARRAY['a04_module_catalog', 'pack_coa_classification'] LOOP
        EXECUTE format('ALTER TABLE approval_desk.%I ENABLE ROW LEVEL SECURITY', v_tbl);
        EXECUTE format('ALTER TABLE approval_desk.%I FORCE ROW LEVEL SECURITY', v_tbl);
        EXECUTE format('DROP POLICY IF EXISTS pol_%s_catalog_read ON approval_desk.%I', v_tbl, v_tbl);
        EXECUTE format('CREATE POLICY pol_%s_catalog_read ON approval_desk.%I FOR SELECT USING (TRUE)', v_tbl, v_tbl);
        EXECUTE format('DROP POLICY IF EXISTS pol_%s_catalog_seed ON approval_desk.%I', v_tbl, v_tbl);
        EXECUTE format('CREATE POLICY pol_%s_catalog_seed ON approval_desk.%I FOR INSERT WITH CHECK (current_user = ''l0_core_writer'')', v_tbl, v_tbl);
    END LOOP;
END
$$;

