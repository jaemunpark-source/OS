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

-- B-02: Duplicate memory tables consolidated strictly into :memory-engine (`core_memory.card_5t_dispute`, `core_memory.b3b_playbook_card`).
DROP TABLE IF EXISTS approval_desk.truth_conflict_log;
DROP TABLE IF EXISTS approval_desk.team_precedent_card;

-- ============================================================================
-- 4. B-04 Shadow-Year Policy, Lane 5A Dry-Run Log, BT-03 Diff Reviews, B-05 Caps & M-07 COA Catalog
-- ============================================================================

CREATE TABLE IF NOT EXISTS approval_desk.entity_shadow_policy (
    entity_id TEXT PRIMARY KEY,
    shadow_year_5a_simulate BOOLEAN NOT NULL DEFAULT TRUE,
    bt03_diff_review_enabled BOOLEAN NOT NULL DEFAULT TRUE,
    application_frozen BOOLEAN NOT NULL DEFAULT FALSE,
    freeze_reason_code TEXT,
    disabled_branches TEXT[] NOT NULL DEFAULT ARRAY[
        'fixed_assets_ledger_and_depreciation_20xx_8180',
        'multi_entity_rollup_consolidation',
        'employee_wage_payroll_hr03',
        'multi_stage_plant_standard_costing_tx03b',
        'live_popbill_etax_issuance_keys'
    ]::TEXT[],
    coa_pack_id TEXT,
    updated_at_utc TIMESTAMPTZ NOT NULL DEFAULT now()
);
ALTER TABLE approval_desk.entity_shadow_policy
    ADD COLUMN IF NOT EXISTS coa_pack_id TEXT;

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
DROP TRIGGER IF EXISTS trg_obj_interv_immutable ON approval_desk.object_intervention_log;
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
    -- Interested director can NEVER appear in approving arrays (Commercial Act Art. 398 recusal).
    CONSTRAINT chk_398_disinterested_approvers CHECK (
        NOT (approving_person_tokens && recused_person_tokens)
        AND NOT (approving_principal_keys && recused_principal_keys)
    ),
    -- 2/3 of total board directors (exact integer arithmetic: approvals * 3 >= total * 2).
    CONSTRAINT chk_398_two_thirds_quorum CHECK (
        status <> 'APPROVED_QUORUM_MET'
        OR (
            cardinality(approving_person_tokens) * 3 >= total_board_directors * 2
            AND cardinality(approving_principal_keys) * 3 >= total_board_directors * 2
            AND final_act_id IS NOT NULL
        )
    )
);
CREATE INDEX IF NOT EXISTS idx_board398_entity_status
    ON approval_desk.board_398_resolution (entity_id, status, created_at_utc DESC);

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
    executed_act_id UUID REFERENCES t3.sealed_act(act_id),
    cancelled_act_id UUID REFERENCES t3.sealed_act(act_id),
    created_at_utc TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at_utc TIMESTAMPTZ NOT NULL DEFAULT now(),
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
END
$$;
CREATE OR REPLACE FUNCTION approval_desk.fn_forbid_recovery_target_mutation() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    IF NEW.entity_id IS DISTINCT FROM OLD.entity_id
       OR NEW.quorum_id IS DISTINCT FROM OLD.quorum_id
       OR NEW.target_seat_id IS DISTINCT FROM OLD.target_seat_id
       OR NEW.recovery_action IS DISTINCT FROM OLD.recovery_action
       OR NEW.new_holder_person_token_id IS DISTINCT FROM OLD.new_holder_person_token_id
       OR NEW.new_holder_principal_key_id IS DISTINCT FROM OLD.new_holder_principal_key_id THEN
        RAISE EXCEPTION 'ERR_RECOVERY_TARGET_IMMUTABLE: recovery quorum target fields are immutable once opened'
            USING ERRCODE = '22000';
    END IF;
    RETURN NEW;
END;
$$;
DROP TRIGGER IF EXISTS trg_rec_req_target_immutable ON approval_desk.recovery_quorum_request;
CREATE TRIGGER trg_rec_req_target_immutable
    BEFORE UPDATE ON approval_desk.recovery_quorum_request
    FOR EACH ROW EXECUTE FUNCTION approval_desk.fn_forbid_recovery_target_mutation();
CREATE INDEX IF NOT EXISTS idx_rec_req_entity_state
    ON approval_desk.recovery_quorum_request (entity_id, state, created_at_utc DESC);

CREATE TABLE IF NOT EXISTS approval_desk.recovery_quorum_vote (
    vote_id UUID PRIMARY KEY,
    request_id UUID NOT NULL REFERENCES approval_desk.recovery_quorum_request(request_id),
    entity_id TEXT NOT NULL,
    voter_seat_id TEXT NOT NULL CHECK (voter_seat_id !~* '^(AI_|AGENT_)'),
    voter_person_token_id TEXT NOT NULL CHECK (voter_person_token_id !~* '^(AI_|AGENT_)'),
    voter_principal_key_id TEXT NOT NULL CHECK (voter_principal_key_id !~* '^(AI_|AGENT_)'),
    credential_id TEXT NOT NULL,
    wysiwys_sha256 TEXT NOT NULL,
    vote_act_id UUID NOT NULL REFERENCES t3.sealed_act(act_id),
    voted_at_utc TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (request_id, voter_seat_id),
    UNIQUE (request_id, voter_person_token_id),
    UNIQUE (request_id, voter_principal_key_id)
);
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
    authority_act_id UUID REFERENCES t3.sealed_act(act_id),
    created_at_utc TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_r2d_unwind_entity
    ON approval_desk.r2d_unwind_packet (entity_id, created_at_utc DESC);
DROP TRIGGER IF EXISTS trg_r2d_unwind_immutable ON approval_desk.r2d_unwind_packet;
CREATE TRIGGER trg_r2d_unwind_immutable
    BEFORE UPDATE OR DELETE ON approval_desk.r2d_unwind_packet
    FOR EACH ROW EXECUTE FUNCTION public.fn_forbid_mutation();

-- ============================================================================
-- 11. M4 Read-Only CFO Scoreboard (5 Fixed SQL Views — ZERO LLM Digits, ZERO Person IDs)
-- ============================================================================

-- View 1 (M-07): Realized margin and cash timeline driven by parameterized entity/pack COA account_class
-- (6xx/7xx/9xx non-operating accounts are explicitly classified NON_OPERATING_* and never miscategorized as COGS).
CREATE OR REPLACE VIEW approval_desk.v_m4_realized_margin_cash_timeline
WITH (security_barrier = true) AS
WITH classified_legs AS (
    SELECT
        l.entity_id,
        l.book_id,
        l.attributed_period,
        l.functional_currency,
        l.functional_amount,
        l.is_cash_leg,
        COALESCE(ec.account_class, pc.account_class, 'UNCLASSIFIED') AS account_class
    FROM public.ledger_leg l
    LEFT JOIN approval_desk.entity_coa_classification ec
      ON ec.entity_id = l.entity_id
     AND ec.entity_id = NULLIF(current_setting('app.current_entity_id', true), '')
     AND ec.account_code = l.account_or_bin_id
    LEFT JOIN approval_desk.entity_shadow_policy esp
      ON esp.entity_id = l.entity_id
     AND esp.entity_id = NULLIF(current_setting('app.current_entity_id', true), '')
    LEFT JOIN LATERAL (
        SELECT p.account_class
        FROM approval_desk.pack_coa_classification p
        WHERE p.pack_id = COALESCE(
            NULLIF(btrim(esp.coa_pack_id), ''),
            (
                SELECT pin.pack_id
                FROM public.t1_entity_pack_pin pin
                WHERE pin.entity_id = l.entity_id
                  AND pin.entity_id = NULLIF(current_setting('app.current_entity_id', true), '')
                  AND pin.valid_to_seq IS NULL
                  AND pin.status = 'ACTIVE'
                  AND EXISTS (
                      SELECT 1 FROM approval_desk.pack_coa_classification pc2 WHERE pc2.pack_id = pin.pack_id
                  )
                ORDER BY pin.valid_from_seq DESC
                LIMIT 1
            ),
            'kr_kgaap_default'
        )
          AND (
              (p.match_mode = 'EXACT' AND l.account_or_bin_id = p.account_pattern)
              OR (p.match_mode = 'PREFIX' AND left(l.account_or_bin_id, char_length(p.account_pattern)) = p.account_pattern)
          )
        ORDER BY CASE p.match_mode WHEN 'EXACT' THEN 0 ELSE 1 END ASC, char_length(p.account_pattern) DESC
        LIMIT 1
    ) pc ON ec.account_class IS NULL
    WHERE l.resource_class = 'CURRENCY'
      AND l.entity_id = NULLIF(current_setting('app.current_entity_id', true), '')
),
monthly AS (
    SELECT
        entity_id,
        book_id,
        attributed_period,
        functional_currency,
        COALESCE(SUM(CASE WHEN account_class = 'REVENUE' THEN -functional_amount ELSE 0 END), 0)::BIGINT AS realized_revenue_minor,
        COALESCE(SUM(CASE WHEN account_class IN ('COGS', 'OPEX_SGA') THEN functional_amount ELSE 0 END), 0)::BIGINT AS realized_cost_minor,
        COALESCE(SUM(CASE WHEN is_cash_leg = TRUE OR account_class = 'CASH' THEN functional_amount ELSE 0 END), 0)::BIGINT AS net_cash_delta_minor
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
    (realized_revenue_minor - realized_cost_minor)::BIGINT AS realized_margin_minor,
    CASE
        WHEN realized_revenue_minor > 0
            THEN TRUNC(((realized_revenue_minor - realized_cost_minor)::NUMERIC * 10000) / realized_revenue_minor)::BIGINT
        ELSE 0::BIGINT
    END AS realized_margin_bps,
    net_cash_delta_minor,
    SUM(net_cash_delta_minor) OVER (
        PARTITION BY entity_id, book_id, functional_currency
        ORDER BY attributed_period ASC
        ROWS BETWEEN UNBOUNDED PRECEDING AND CURRENT ROW
    )::BIGINT AS cumulative_cash_minor
FROM monthly;

-- View 2: Pending pumeui queue + aggregate ignored-card counts (exact 1:1 grain, 0 person IDs)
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
      AND entity_id = NULLIF(current_setting('app.current_entity_id', true), '')
    GROUP BY entity_id, COALESCE(module_id, 'UNASSIGNED'), urgency_tier
),
ignored AS (
    SELECT
        entity_id,
        module_id,
        urgency_tier,
        COALESCE(SUM(ignored_card_count), 0)::INTEGER AS aggregate_ignored_cards,
        COALESCE(SUM(cards_created), 0)::INTEGER AS total_cards_created,
        COALESCE(SUM(cards_cleared), 0)::INTEGER AS total_cards_cleared
    FROM approval_desk.aggregate_card_load_daily
    WHERE entity_id = NULLIF(current_setting('app.current_entity_id', true), '')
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
    COALESCE(i.aggregate_ignored_cards, 0)::INTEGER AS aggregate_ignored_cards,
    COALESCE(i.total_cards_created, 0)::INTEGER AS total_cards_created,
    COALESCE(i.total_cards_cleared, 0)::INTEGER AS total_cards_cleared
FROM pending p
FULL OUTER JOIN ignored i
  ON p.entity_id = i.entity_id
 AND p.module_id = i.module_id
 AND p.urgency_tier = i.urgency_tier
WHERE COALESCE(p.entity_id, i.entity_id) = NULLIF(current_setting('app.current_entity_id', true), '');

-- View 3: Object-level reversal and edit rates (strictly module/record_type level; 0 person IDs)
CREATE OR REPLACE VIEW approval_desk.v_m4_object_reversal_edit_rates
WITH (security_barrier = true) AS
SELECT
    entity_id,
    module_id,
    record_type,
    COUNT(*)::INTEGER AS total_objects,
    COUNT(*) FILTER (WHERE intervention_tag = 'HUMAN_EDITED_DRAFT')::INTEGER AS human_edited_count,
    COUNT(*) FILTER (WHERE intervention_tag = 'REVERSAL')::INTEGER AS reversal_count,
    COUNT(*) FILTER (WHERE intervention_tag = 'SPOT_OVERRIDE')::INTEGER AS spot_override_count,
    CASE
        WHEN COUNT(*) > 0
            THEN TRUNC(((COUNT(*) FILTER (WHERE intervention_tag = 'HUMAN_EDITED_DRAFT'))::NUMERIC * 10000) / COUNT(*))::BIGINT
        ELSE 0::BIGINT
    END AS edit_rate_bps,
    CASE
        WHEN COUNT(*) > 0
            THEN TRUNC(((COUNT(*) FILTER (WHERE intervention_tag = 'REVERSAL'))::NUMERIC * 10000) / COUNT(*))::BIGINT
        ELSE 0::BIGINT
    END AS reversal_rate_bps,
    COALESCE(SUM(CASE WHEN intervention_tag = 'REVERSAL' THEN ABS(won_delta_minor) ELSE 0 END), 0)::BIGINT AS total_reversed_won_minor
FROM approval_desk.object_intervention_log
WHERE entity_id = NULLIF(current_setting('app.current_entity_id', true), '')
GROUP BY entity_id, module_id, record_type;

-- View 4: Commercial Act Art. 398 related-party pending board queue
CREATE OR REPLACE VIEW approval_desk.v_m4_comm398_pending_queue
WITH (security_barrier = true) AS
SELECT
    r.resolution_id,
    r.entity_id,
    r.proposal_id,
    r.counterparty_id,
    r.exposure_minor,
    r.currency_code,
    r.total_board_directors,
    ((r.total_board_directors * 2 + 2) / 3)::INTEGER AS required_two_thirds_votes,
    cardinality(r.approving_person_tokens)::INTEGER AS valid_disinterested_approvals,
    cardinality(r.recused_person_tokens)::INTEGER AS recused_director_count,
    (cardinality(r.approving_person_tokens) * 3 >= r.total_board_directors * 2) AS quorum_met,
    r.status,
    r.created_at_utc,
    sp.urgency_tier,
    sp.status AS proposal_status
FROM approval_desk.board_398_resolution r
JOIN public.staged_proposal sp
  ON sp.proposal_id = r.proposal_id
 AND sp.entity_id = r.entity_id
WHERE r.status = 'PENDING_BOARD_QUORUM'
  AND r.entity_id = NULLIF(current_setting('app.current_entity_id', true), '')
  AND sp.entity_id = NULLIF(current_setting('app.current_entity_id', true), '');

-- View 5: A-04 module rung status & exact rolling 30d KST outcome health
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
      AND entity_id = NULLIF(current_setting('app.current_entity_id', true), '')
    ORDER BY entity_id, module_id, valid_from_seq DESC
),
outcomes_30d AS (
    SELECT
        entity_id,
        module_id,
        COUNT(*)::INTEGER AS settled_30d_count,
        COUNT(*) FILTER (WHERE had_reversal = TRUE)::INTEGER AS reversals_30d_count,
        COALESCE(SUM(reversal_won_minor), 0)::BIGINT AS reversals_30d_won_minor
    FROM approval_desk.crutch_settled_outcome
    WHERE entity_id = NULLIF(current_setting('app.current_entity_id', true), '')
      AND settled_on BETWEEN ((now() AT TIME ZONE 'Asia/Seoul')::date - 29)
                         AND (now() AT TIME ZONE 'Asia/Seoul')::date
    GROUP BY entity_id, module_id
),
latest_fb AS (
    SELECT
        entity_id,
        module_id,
        MAX(triggered_at_utc) AS latest_fallback_at_utc,
        COUNT(*)::INTEGER AS total_fallback_count
    FROM approval_desk.a04_fallback_log
    WHERE entity_id = NULLIF(current_setting('app.current_entity_id', true), '')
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
    COALESCE(o.settled_30d_count, 0)::INTEGER AS settled_30d_count,
    COALESCE(o.reversals_30d_count, 0)::INTEGER AS reversals_30d_count,
    COALESCE(o.reversals_30d_won_minor, 0)::BIGINT AS reversals_30d_won_minor,
    f.latest_fallback_at_utc,
    COALESCE(f.total_fallback_count, 0)::INTEGER AS total_fallback_count
FROM latest_ent e
LEFT JOIN approval_desk.a04_module_catalog c ON c.module_id = e.module_id
LEFT JOIN outcomes_30d o ON o.entity_id = e.entity_id AND o.module_id = e.module_id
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
        'r2d_unwind_packet'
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

