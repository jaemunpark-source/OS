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

CREATE TABLE IF NOT EXISTS approval_desk.truth_conflict_log (
    conflict_id UUID PRIMARY KEY,
    entity_id TEXT NOT NULL,
    compartment_id TEXT NOT NULL,
    contract_id TEXT NOT NULL,
    party_id TEXT NOT NULL,
    source_event_id UUID,
    claim_channel TEXT NOT NULL CHECK (claim_channel IN (
        'MANUAL_FORM', 'ESIGN_BILATERAL', 'CHAT_FORWARD', 'EMAIL_FORWARD',
        'VOICE_NOTE', 'DOC_UPLOAD', 'PORTAL_UPLOAD'
    )),
    origin_taint TEXT NOT NULL CHECK (origin_taint IN ('INTERNAL_TRUSTED', 'EXTERNAL_ORACLE_VERIFIED', 'EXTERNAL_UNTRUSTED')),
    signed_amount_minor BIGINT NOT NULL,
    claimed_amount_minor BIGINT NOT NULL,
    won_gap_minor BIGINT NOT NULL,
    currency_code TEXT NOT NULL DEFAULT 'KRW',
    minor_unit_scale SMALLINT NOT NULL DEFAULT 0 CHECK (minor_unit_scale BETWEEN 0 AND 18),
    claim_summary_ko TEXT NOT NULL CHECK (char_length(claim_summary_ko) <= 220),
    disposition TEXT NOT NULL CHECK (disposition IN (
        'HONOR_AS_SIGNED_AMENDMENT', 'DISPUTE_HOLD_SETTLEMENT', 'REJECT_UNSUPPORTED_CLAIM'
    )),
    rationale_code TEXT NOT NULL,
    signed_amendment_act_id UUID REFERENCES t3.sealed_act(act_id),
    authority_act_id UUID NOT NULL REFERENCES t3.sealed_act(act_id),
    recorded_at_utc TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT chk_tc_gap_exact CHECK (won_gap_minor = claimed_amount_minor - signed_amount_minor),
    CONSTRAINT chk_tc_honor_requires_signed CHECK (
        disposition <> 'HONOR_AS_SIGNED_AMENDMENT' OR signed_amendment_act_id IS NOT NULL
    ),
    CONSTRAINT chk_tc_untrusted_no_direct_honor CHECK (
        origin_taint <> 'EXTERNAL_UNTRUSTED' OR disposition <> 'HONOR_AS_SIGNED_AMENDMENT'
    ),
    CONSTRAINT chk_5t_channel_taint_binding CHECK (
        (claim_channel = 'MANUAL_FORM' AND origin_taint = 'INTERNAL_TRUSTED')
        OR (claim_channel = 'ESIGN_BILATERAL' AND origin_taint = 'EXTERNAL_ORACLE_VERIFIED')
        OR (claim_channel IN ('CHAT_FORWARD', 'EMAIL_FORWARD', 'VOICE_NOTE', 'DOC_UPLOAD', 'PORTAL_UPLOAD') AND origin_taint = 'EXTERNAL_UNTRUSTED')
    )
);
CREATE INDEX IF NOT EXISTS idx_tc_entity_party
    ON approval_desk.truth_conflict_log (entity_id, party_id, recorded_at_utc DESC);
DROP TRIGGER IF EXISTS trg_tc_immutable ON approval_desk.truth_conflict_log;
CREATE TRIGGER trg_tc_immutable
    BEFORE UPDATE OR DELETE ON approval_desk.truth_conflict_log
    FOR EACH ROW EXECUTE FUNCTION public.fn_forbid_mutation();

-- ============================================================================
-- 4. WR-01 + B-07 Fenced Team Precedents (HARD-BLOCKED on ALL accounting workflows)
-- ============================================================================

CREATE TABLE IF NOT EXISTS approval_desk.team_precedent_card (
    row_id UUID PRIMARY KEY,
    card_id TEXT NOT NULL,
    entity_id TEXT NOT NULL,
    workflow_category TEXT NOT NULL CHECK (workflow_category IN (
        'NON_STATUTORY_TEAM_OPS', 'ACCOUNTING_WORKFLOW', 'TAX_STATUTORY_WORKFLOW', 'AUTHORITY_CAP_POLICY'
    )),
    module_id TEXT NOT NULL,
    tier TEXT NOT NULL CHECK (tier IN ('TIER_A_STATUTORY_SAFETY', 'TIER_B_RATIFIED_PRECEDENT')),
    lifecycle_state TEXT NOT NULL CHECK (lifecycle_state IN ('STAGED_UNVERIFIED', 'ACTIVE_RATIFIED', 'EXPIRED', 'REVOKED')),
    ratification_channel TEXT NOT NULL DEFAULT 'FORMAL_POLICY_APPROVAL'
        CHECK (ratification_channel IN ('FORMAL_POLICY_APPROVAL', 'APPROVAL_CARD_ONETAP')),
    precedent_domain TEXT NOT NULL DEFAULT 'GENERAL'
        CHECK (precedent_domain IN ('GENERAL', 'TEAM_OPERATING_PREFERENCE', 'STATUTORY_POLICY', 'AUTHORITY_MATRIX')),
    compartment_ids TEXT[] NOT NULL,
    scope_filter_json JSONB NOT NULL DEFAULT '{}'::jsonb,
    contract_bound TEXT NOT NULL DEFAULT 'NONE' CHECK (contract_bound IN ('MSA_ACTIVE', 'NONE')),
    valid_from_kst DATE NOT NULL,
    valid_to_kst DATE,
    taint_verified_clean BOOLEAN NOT NULL DEFAULT FALSE,
    structured_diff_field TEXT,
    structured_diff_value TEXT,
    prose_rule_ko TEXT NOT NULL CHECK (char_length(prose_rule_ko) <= 220),
    write_gate_lane TEXT NOT NULL CHECK (write_gate_lane IN ('COMMIT_5A', 'COMMIT_5B', 'STAGE_5C_DEPT', 'STAGE_5D_CFO_2FA', 'BLOCK')),
    created_by_seat_id TEXT,
    source_approval_act_id UUID REFERENCES t3.sealed_act(act_id),
    source_event_id UUID,
    revoked_by_act_id UUID REFERENCES t3.sealed_act(act_id),
    created_at_utc TIMESTAMPTZ NOT NULL DEFAULT now(),
    valid_from_seq BIGINT NOT NULL,
    valid_to_seq BIGINT,
    -- WR-01 + B-07: One-tap precedent saving is HARD-BLOCKED on ALL accounting/tax/statutory/authority workflows
    -- and allowed strictly on clean non-statutory F-03 Tier-1 team preferences with <=180d bounded TTL.
    CONSTRAINT chk_wr01_b07_onetap_fences CHECK (
        ratification_channel <> 'APPROVAL_CARD_ONETAP'
        OR (
            workflow_category = 'NON_STATUTORY_TEAM_OPS'
            AND upper(module_id) NOT LIKE 'FN-%'
            AND upper(module_id) NOT LIKE 'TX-%'
            AND upper(module_id) NOT LIKE 'GL-%'
            AND upper(module_id) NOT LIKE 'AP-%'
            AND upper(module_id) NOT LIKE 'AR-%'
            AND upper(module_id) NOT LIKE 'VAT-%'
            AND upper(module_id) NOT LIKE 'ACCT-%'
            AND upper(module_id) NOT LIKE 'LG-%'
            AND upper(module_id) NOT LIKE 'CN-%'
            AND upper(module_id) NOT LIKE 'HR-%'
            AND tier = 'TIER_B_RATIFIED_PRECEDENT'
            AND precedent_domain = 'TEAM_OPERATING_PREFERENCE'
            AND contract_bound = 'NONE'
            AND taint_verified_clean = TRUE
            AND cardinality(compartment_ids) = 1
            AND lower(btrim(compartment_ids[1])) <> 'firm_public'
            AND created_by_seat_id IS NOT NULL
            AND btrim(created_by_seat_id) <> ''
            AND created_by_seat_id !~* '^(AI_|AGENT_)'
            AND source_approval_act_id IS NOT NULL
            AND valid_to_kst IS NOT NULL
            AND valid_to_kst >= valid_from_kst
            AND valid_to_kst <= (valid_from_kst + 180)
            AND write_gate_lane NOT IN ('COMMIT_5A', 'COMMIT_5B')
            AND structured_diff_field IN ('freight_carrier_id', 'routing_seat_id', 'memo_template_code', 'ops_tag_code')
            AND structured_diff_value IS NOT NULL
            AND structured_diff_value ~ '^[A-Za-z0-9_:-]{2,64}$'
            AND jsonb_typeof(scope_filter_json) = 'object'
            AND scope_filter_json <> '{}'::jsonb
            AND (scope_filter_json - ARRAY['party_id', 'item_id', 'sku_group', 'compartment_id']) = '{}'::jsonb
            AND (NOT (scope_filter_json ? 'party_id')       OR (jsonb_typeof(scope_filter_json -> 'party_id') = 'string'       AND lower(btrim(scope_filter_json ->> 'party_id'))       NOT IN ('', '*', '%', 'all', 'entity_wide', 'firm_public')))
            AND (NOT (scope_filter_json ? 'item_id')        OR (jsonb_typeof(scope_filter_json -> 'item_id') = 'string'        AND lower(btrim(scope_filter_json ->> 'item_id'))        NOT IN ('', '*', '%', 'all', 'entity_wide', 'firm_public')))
            AND (NOT (scope_filter_json ? 'sku_group')      OR (jsonb_typeof(scope_filter_json -> 'sku_group') = 'string'      AND lower(btrim(scope_filter_json ->> 'sku_group'))      NOT IN ('', '*', '%', 'all', 'entity_wide', 'firm_public')))
            AND (NOT (scope_filter_json ? 'compartment_id') OR (jsonb_typeof(scope_filter_json -> 'compartment_id') = 'string' AND lower(btrim(scope_filter_json ->> 'compartment_id')) NOT IN ('', '*', '%', 'all', 'entity_wide', 'firm_public')))
        )
    )
);
CREATE UNIQUE INDEX IF NOT EXISTS uq_team_prec_open
    ON approval_desk.team_precedent_card (entity_id, card_id)
    WHERE valid_to_seq IS NULL;
CREATE INDEX IF NOT EXISTS idx_team_prec_digest
    ON approval_desk.team_precedent_card (entity_id, ratification_channel, created_at_utc DESC)
    WHERE valid_to_seq IS NULL;
DROP TRIGGER IF EXISTS trg_team_prec_temporal ON approval_desk.team_precedent_card;
CREATE TRIGGER trg_team_prec_temporal
    BEFORE UPDATE OR DELETE ON approval_desk.team_precedent_card
    FOR EACH ROW EXECUTE FUNCTION public.fn_t1_temporal_guard();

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
    )
);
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

-- View 1: Realized margin and cash timeline (pure integer minor units from canonical ledger_leg)
CREATE OR REPLACE VIEW approval_desk.v_m4_realized_margin_cash_timeline AS
WITH monthly AS (
    SELECT
        entity_id,
        book_id,
        attributed_period,
        functional_currency,
        COALESCE(SUM(CASE
            WHEN account_or_bin_id LIKE 'REV%' OR account_or_bin_id LIKE '4%' THEN -functional_amount
            ELSE 0
        END), 0)::BIGINT AS realized_revenue_minor,
        COALESCE(SUM(CASE
            WHEN account_or_bin_id LIKE 'COGS%' OR account_or_bin_id LIKE 'EXP%'
              OR account_or_bin_id LIKE '5%' OR account_or_bin_id LIKE '8%' THEN functional_amount
            ELSE 0
        END), 0)::BIGINT AS realized_cost_minor,
        COALESCE(SUM(CASE
            WHEN is_cash_leg = TRUE OR account_or_bin_id LIKE 'CASH%'
              OR account_or_bin_id LIKE '101%' OR account_or_bin_id LIKE '103%' THEN functional_amount
            ELSE 0
        END), 0)::BIGINT AS net_cash_delta_minor
    FROM public.ledger_leg
    WHERE resource_class = 'CURRENCY'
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
CREATE OR REPLACE VIEW approval_desk.v_m4_pending_pumeui_and_ignored_queue AS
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
 AND p.urgency_tier = i.urgency_tier;

-- View 3: Object-level reversal and edit rates (strictly module/record_type level; 0 person IDs)
CREATE OR REPLACE VIEW approval_desk.v_m4_object_reversal_edit_rates AS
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
GROUP BY entity_id, module_id, record_type;

-- View 4: Commercial Act Art. 398 related-party pending board queue
CREATE OR REPLACE VIEW approval_desk.v_m4_comm398_pending_queue AS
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
JOIN public.staged_proposal sp ON sp.proposal_id = r.proposal_id
WHERE r.status = 'PENDING_BOARD_QUORUM';

-- View 5: A-04 module rung status & exact rolling 30d KST outcome health
CREATE OR REPLACE VIEW approval_desk.v_m4_a04_module_rung_status AS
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
    WHERE settled_on BETWEEN ((now() AT TIME ZONE 'Asia/Seoul')::date - 29)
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
