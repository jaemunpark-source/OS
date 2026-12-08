-- Wave-1 Additive Migration for :memory-engine (Spec 4B v2.1 + 6 Dec Canon Sync #3 Deltas)
-- Physical Custody Split (D0 LOCKED):
--   1. `core_memory` schema (Band 1 / Layer 0): 100% durable customer operating memory
--      (b3b_playbook_card, b3b_glossary, card_5t_dispute, memory_source_record).
--      ZERO foreign keys point from Band 1 into Band 2 (`brain.*`).
--   2. `brain` schema (Band 2 persistent vendor Model System — rebuildable projections only):
--      100% derived search & embedding projections (brain.memory_docs, brain.memory_embeddings).
--      Survives `DROP SCHEMA brain CASCADE; rebuildFromCore()`.
-- Retrieval: PostgreSQL 18 native `pg_bigm` (`gin_bigm_ops`) Korean bigram index + exact-code GIN arrays
-- and `pgvector` (`public.vector`) partial expression HNSW cosine indexes with `(doc_id, model_id)` composite PK.

CREATE EXTENSION IF NOT EXISTS pg_trgm SCHEMA public;
CREATE EXTENSION IF NOT EXISTS vector SCHEMA public;
CREATE EXTENSION IF NOT EXISTS pg_bigm SCHEMA public;

CREATE SCHEMA IF NOT EXISTS core_memory;
CREATE SCHEMA IF NOT EXISTS brain;

-- ============================================================================
-- BAND 1: DURABLE CUSTOMER OPERATING MEMORY (`core_memory` schema)
-- ============================================================================

CREATE TABLE IF NOT EXISTS core_memory.b3b_playbook_card (
    row_id                 UUID PRIMARY KEY,
    card_id                TEXT NOT NULL,
    entity_id              TEXT NOT NULL,
    rule_code              TEXT NOT NULL,
    title_ko               TEXT NOT NULL,
    tier                   TEXT NOT NULL CHECK (tier IN ('TIER_A_STATUTORY_SAFETY', 'TIER_B_RATIFIED_PRECEDENT')),
    lifecycle_state        TEXT NOT NULL CHECK (lifecycle_state IN ('STAGED_UNVERIFIED', 'ACTIVE_RATIFIED', 'EXPIRED', 'REVOKED')),
    ratification_channel   TEXT NOT NULL DEFAULT 'FORMAL_POLICY_APPROVAL'
                           CHECK (ratification_channel IN ('FORMAL_POLICY_APPROVAL', 'APPROVAL_CARD_ONETAP')),
    precedent_domain       TEXT NOT NULL DEFAULT 'GENERAL'
                           CHECK (precedent_domain IN ('GENERAL', 'TEAM_OPERATING_PREFERENCE', 'STATUTORY_POLICY', 'AUTHORITY_MATRIX')),
    compartment_ids        TEXT[] NOT NULL,
    workflow_types         TEXT[] NOT NULL DEFAULT '{}',
    conflict_domain_tags   TEXT[] NOT NULL DEFAULT '{}',
    scope_filter_json      JSONB NOT NULL DEFAULT '{}'::jsonb,
    contract_bound         TEXT NOT NULL DEFAULT 'NONE' CHECK (contract_bound IN ('MSA_ACTIVE', 'NONE')),
    valid_from_kst         DATE NOT NULL,
    valid_to_kst           DATE,
    regime_tag             TEXT,
    review_by_date         DATE,
    retires_terms          TEXT[] NOT NULL DEFAULT '{}',
    taint_verified_clean   BOOLEAN NOT NULL DEFAULT FALSE,
    structured_predicate   JSONB,
    prose_rule_ko          TEXT NOT NULL CHECK (char_length(prose_rule_ko) <= 220),
    write_gate_lane        TEXT NOT NULL CHECK (write_gate_lane IN ('COMMIT_5A', 'COMMIT_5B', 'STAGE_5C_DEPT', 'STAGE_5D_CFO_2FA', 'BLOCK')),
    created_by_seat_id     TEXT,
    source_approval_act_id UUID REFERENCES t3.sealed_act(act_id),
    source_event_id        UUID,
    revoked_by_act_id      UUID REFERENCES t3.sealed_act(act_id),
    valid_from_seq         BIGINT NOT NULL,
    valid_to_seq           BIGINT,

    CONSTRAINT chk_b3b_no_ai_seat CHECK (
        created_by_seat_id IS NULL OR created_by_seat_id !~* '^(AI_|AGENT_)'
    ),
    CONSTRAINT chk_b3b_regime_non_statutory CHECK (
        tier <> 'TIER_A_STATUTORY_SAFETY' OR regime_tag IS NULL
    ),
    CONSTRAINT chk_b3b_review_by_order CHECK (
        review_by_date IS NULL OR review_by_date >= valid_from_kst
    ),
    CONSTRAINT chk_b3b_valid_to_order CHECK (
        valid_to_kst IS NULL OR valid_to_kst >= valid_from_kst
    ),
    CONSTRAINT chk_b07_onetap_fences CHECK (
        ratification_channel <> 'APPROVAL_CARD_ONETAP'
        OR (
            tier = 'TIER_B_RATIFIED_PRECEDENT'
            AND precedent_domain = 'TEAM_OPERATING_PREFERENCE'
            AND contract_bound = 'NONE'
            AND taint_verified_clean = TRUE
            AND cardinality(compartment_ids) = 1
            AND upper(btrim(compartment_ids[1])) NOT IN (
                'FIRM_PUBLIC', 'FINANCE', 'ACCOUNTING', 'ACCT', 'TAX', 'VAT', 'TREASURY',
                'CASH', 'CLOSE', 'PAYROLL', 'COGS', 'FX', 'GL', 'AP', 'AR', 'WHT',
                'AUDIT', 'STATUTORY', 'LEGAL', 'GOV', 'PRIVACY', 'PLANT'
            )
            AND btrim(compartment_ids[1]) !~* '^(HR|FIN|ACCT|TAX|AUDIT)_'
            AND cardinality(workflow_types) >= 1
            AND workflow_types <@ ARRAY[
                'SALES_ORDER', 'SALES_QUOTE', 'CRM_TIMELINE', 'CRM_FOLLOWUP',
                'FREIGHT_DISPATCH', 'FREIGHT_ROUTING', 'LOGISTICS_DISPATCH',
                'DELIVERY_SCHEDULE_CHECK', 'SHIPPING_CARRIER_PREF',
                'TICKET_TRIAGE', 'TICKET_ROUTING', 'TEAM_PREF_ROUTING',
                'TEAM_PREF_MEMO', 'OPS_DISPATCH_PREF'
            ]::TEXT[]
            AND NOT (array_to_string(workflow_types, '|') ~* '(^|[|])(TX[-_]|FN[-_]|SL[-_]|GL|AP|AR|VAT|CASH|CLOSE|TAX|PAYROLL|COGS|FX|WHT|ACCOUNT|JOURNAL|LEDGER|ETAX|SUBCONTRACT|HR[-_]03|STATUTORY|AUDIT|PLANT)')
            AND created_by_seat_id IS NOT NULL
            AND btrim(created_by_seat_id) <> ''
            AND created_by_seat_id !~* '^(AI_|AGENT_)'
            AND source_approval_act_id IS NOT NULL
            AND valid_to_kst IS NOT NULL
            AND valid_to_kst >= valid_from_kst
            AND valid_to_kst <= (valid_from_kst + 180)
            AND write_gate_lane NOT IN ('COMMIT_5A', 'COMMIT_5B')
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

CREATE UNIQUE INDEX IF NOT EXISTS uq_b3b_card_open
    ON core_memory.b3b_playbook_card (entity_id, card_id)
    WHERE valid_to_seq IS NULL;
CREATE INDEX IF NOT EXISTS idx_b3b_card_active
    ON core_memory.b3b_playbook_card (entity_id, tier, lifecycle_state, valid_from_seq DESC)
    WHERE valid_to_seq IS NULL;
CREATE INDEX IF NOT EXISTS idx_b3b_card_regime
    ON core_memory.b3b_playbook_card (entity_id, regime_tag, review_by_date)
    WHERE valid_to_seq IS NULL AND regime_tag IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_b3b_card_retires_gin
    ON core_memory.b3b_playbook_card USING gin (retires_terms);
CREATE INDEX IF NOT EXISTS idx_b3b_card_conflict_gin
    ON core_memory.b3b_playbook_card USING gin (conflict_domain_tags);
CREATE INDEX IF NOT EXISTS idx_b3b_card_source_event
    ON core_memory.b3b_playbook_card (entity_id, source_event_id)
    WHERE source_event_id IS NOT NULL;

DROP TRIGGER IF EXISTS trg_b3b_card_temporal ON core_memory.b3b_playbook_card;
CREATE TRIGGER trg_b3b_card_temporal
    BEFORE UPDATE OR DELETE ON core_memory.b3b_playbook_card
    FOR EACH ROW EXECUTE FUNCTION public.fn_t1_temporal_guard();

CREATE TABLE IF NOT EXISTS core_memory.b3b_glossary (
    row_id                 UUID PRIMARY KEY,
    entity_id              TEXT NOT NULL,
    term_id                TEXT NOT NULL,
    alias_ko               TEXT NOT NULL CHECK (char_length(btrim(alias_ko)) >= 2),
    canonical_term_ko      TEXT NOT NULL CHECK (char_length(btrim(canonical_term_ko)) >= 1),
    canonical_code         TEXT,
    compartment_ids        TEXT[] NOT NULL DEFAULT ARRAY['FIRM_PUBLIC'],
    lifecycle_state        TEXT NOT NULL CHECK (lifecycle_state IN ('ACTIVE', 'REVOKED')),
    source_approval_act_id UUID REFERENCES t3.sealed_act(act_id),
    valid_from_seq         BIGINT NOT NULL,
    valid_to_seq           BIGINT
);

CREATE UNIQUE INDEX IF NOT EXISTS uq_b3b_glossary_open
    ON core_memory.b3b_glossary (entity_id, term_id)
    WHERE valid_to_seq IS NULL;
CREATE INDEX IF NOT EXISTS idx_b3b_glossary_alias
    ON core_memory.b3b_glossary (entity_id, alias_ko)
    WHERE valid_to_seq IS NULL AND lifecycle_state = 'ACTIVE';

DROP TRIGGER IF EXISTS trg_b3b_glossary_temporal ON core_memory.b3b_glossary;
CREATE TRIGGER trg_b3b_glossary_temporal
    BEFORE UPDATE OR DELETE ON core_memory.b3b_glossary
    FOR EACH ROW EXECUTE FUNCTION public.fn_t1_temporal_guard();

CREATE TABLE IF NOT EXISTS core_memory.card_5t_dispute (
    dispute_id              UUID PRIMARY KEY,
    entity_id               TEXT NOT NULL,
    compartment_id          TEXT NOT NULL,
    contract_id             TEXT NOT NULL,
    party_id                TEXT NOT NULL,
    source_event_id         UUID,
    claim_channel           TEXT NOT NULL CHECK (claim_channel IN (
                                'CHAT_FORWARD', 'EMAIL_FORWARD', 'VOICE_NOTE',
                                'DOC_UPLOAD', 'PORTAL_UPLOAD', 'MANUAL_FORM', 'ESIGN_BILATERAL'
                            )),
    origin_taint            TEXT NOT NULL CHECK (origin_taint IN ('INTERNAL_TRUSTED', 'EXTERNAL_ORACLE_VERIFIED', 'EXTERNAL_UNTRUSTED')),
    signed_amount_minor     BIGINT NOT NULL,
    claimed_amount_minor    BIGINT NOT NULL,
    won_gap_minor           BIGINT NOT NULL,
    unit_code               TEXT NOT NULL DEFAULT 'KRW',
    unit_scale              SMALLINT NOT NULL DEFAULT 0 CHECK (unit_scale BETWEEN 0 AND 18),
    claim_summary_ko        TEXT NOT NULL CHECK (char_length(claim_summary_ko) <= 220),
    disposition             TEXT NOT NULL CHECK (disposition IN (
                                'REJECT_UNSUPPORTED_CLAIM',
                                'DISPUTE_HOLD_SETTLEMENT',
                                'HONOR_AS_SIGNED_AMENDMENT'
                            )),
    rationale_code          TEXT,
    is_spot_override        BOOLEAN NOT NULL DEFAULT FALSE,
    signed_amendment_act_id UUID REFERENCES t3.sealed_act(act_id),
    authority_act_id        UUID REFERENCES t3.sealed_act(act_id),
    recorded_at_utc         TIMESTAMPTZ NOT NULL DEFAULT now(),

    CONSTRAINT chk_5t_channel_taint_binding CHECK (
        (claim_channel = 'MANUAL_FORM' AND origin_taint = 'INTERNAL_TRUSTED')
        OR (claim_channel = 'ESIGN_BILATERAL' AND origin_taint = 'EXTERNAL_ORACLE_VERIFIED')
        OR (claim_channel IN ('CHAT_FORWARD', 'EMAIL_FORWARD', 'VOICE_NOTE', 'DOC_UPLOAD', 'PORTAL_UPLOAD') AND origin_taint = 'EXTERNAL_UNTRUSTED')
    ),
    CONSTRAINT chk_5t_won_gap_exact CHECK (won_gap_minor = claimed_amount_minor - signed_amount_minor),
    CONSTRAINT chk_5t_honor_requires_signed_act CHECK (
        disposition <> 'HONOR_AS_SIGNED_AMENDMENT' OR signed_amendment_act_id IS NOT NULL
    ),
    CONSTRAINT chk_5t_untrusted_no_honor CHECK (
        origin_taint <> 'EXTERNAL_UNTRUSTED' OR (disposition <> 'HONOR_AS_SIGNED_AMENDMENT' AND is_spot_override = FALSE)
    )
);

CREATE INDEX IF NOT EXISTS idx_card5t_entity_contract
    ON core_memory.card_5t_dispute (entity_id, contract_id, recorded_at_utc DESC);
CREATE INDEX IF NOT EXISTS idx_card5t_entity_party
    ON core_memory.card_5t_dispute (entity_id, party_id, recorded_at_utc DESC);

DROP TRIGGER IF EXISTS trg_card5t_immutable ON core_memory.card_5t_dispute;
CREATE TRIGGER trg_card5t_immutable
    BEFORE UPDATE OR DELETE ON core_memory.card_5t_dispute
    FOR EACH ROW EXECUTE FUNCTION public.fn_forbid_mutation();

CREATE TABLE IF NOT EXISTS core_memory.memory_source_record (
    row_id              UUID PRIMARY KEY,
    record_id           UUID NOT NULL,
    entity_id           TEXT NOT NULL,
    source_kind         TEXT NOT NULL CHECK (source_kind IN (
                            'CONTRACT_CLAUSE', 'THREAD_MSG', 'EVENT_NOTE',
                            'QUOTE_MEMO', 'QC_REPORT', 'REVERSAL_NOTICE'
                        )),
    source_event_id     UUID,
    cited_event_ids     UUID[] NOT NULL DEFAULT '{}',
    parent_record_id    UUID,
    origin_taint        TEXT NOT NULL DEFAULT 'EXTERNAL_UNTRUSTED'
                        CHECK (origin_taint IN ('INTERNAL_TRUSTED', 'EXTERNAL_ORACLE_VERIFIED', 'EXTERNAL_UNTRUSTED')),
    contract_id         TEXT,
    party_id            TEXT,
    thread_id           TEXT,
    compartment_id      TEXT NOT NULL,
    derived_wall_set    TEXT[] NOT NULL DEFAULT '{}',
    ai_discoverable     BOOLEAN NOT NULL DEFAULT TRUE,
    security_fence_tags TEXT[] NOT NULL DEFAULT '{}',
    doc_status          TEXT NOT NULL CHECK (doc_status IN ('ACTIVE', 'CANDIDATE_HEAD', 'SUPERSEDED_DRAFT', 'EXPIRED', 'REVOKED')),
    authority_rank      SMALLINT NOT NULL DEFAULT 2,
    occurred_at_utc     TIMESTAMPTZ NOT NULL,
    valid_to_kst        DATE,
    pii_vault_refs      TEXT[] NOT NULL DEFAULT '{}',
    field_key_refs      TEXT[] NOT NULL DEFAULT '{}',
    blob_key_refs       TEXT[] NOT NULL DEFAULT '{}',
    body_text           TEXT NOT NULL,
    metadata_json       JSONB NOT NULL DEFAULT '{}'::jsonb,
    valid_from_seq      BIGINT NOT NULL,
    valid_to_seq        BIGINT,

    CONSTRAINT chk_mem_src_reversal_notice_non_echo CHECK (
        source_kind <> 'REVERSAL_NOTICE'
        OR body_text ~ '^REVERSAL_NOTICE reversal_event_id=[0-9a-f-]+ reversed_event_id=[0-9a-f-]+ reason_code=[A-Z0-9_:-]{2,64} revoked_doc_ids=\[[0-9a-f,-]*\]$'
    )
);

CREATE UNIQUE INDEX IF NOT EXISTS uq_mem_src_open
    ON core_memory.memory_source_record (entity_id, record_id)
    WHERE valid_to_seq IS NULL;
CREATE INDEX IF NOT EXISTS idx_mem_src_entity_open
    ON core_memory.memory_source_record (entity_id, source_kind, doc_status)
    WHERE valid_to_seq IS NULL;
CREATE INDEX IF NOT EXISTS idx_mem_src_source_event
    ON core_memory.memory_source_record (entity_id, source_event_id)
    WHERE source_event_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_mem_src_cited_gin
    ON core_memory.memory_source_record USING gin (cited_event_ids);
CREATE INDEX IF NOT EXISTS idx_mem_src_pii_gin
    ON core_memory.memory_source_record USING gin (pii_vault_refs);
CREATE INDEX IF NOT EXISTS idx_mem_src_fkey_gin
    ON core_memory.memory_source_record USING gin (field_key_refs);
CREATE INDEX IF NOT EXISTS idx_mem_src_bkey_gin
    ON core_memory.memory_source_record USING gin (blob_key_refs);

DROP TRIGGER IF EXISTS trg_mem_src_temporal ON core_memory.memory_source_record;
CREATE TRIGGER trg_mem_src_temporal
    BEFORE UPDATE OR DELETE ON core_memory.memory_source_record
    FOR EACH ROW EXECUTE FUNCTION public.fn_t1_temporal_guard();

-- ============================================================================
-- BAND 2: PERSISTENT MODEL SYSTEM REBUILDABLE PROJECTIONS (`brain` schema)
-- ============================================================================

CREATE TABLE IF NOT EXISTS brain.memory_docs (
    doc_id              UUID PRIMARY KEY,
    entity_id           TEXT NOT NULL,
    source_kind         TEXT NOT NULL CHECK (source_kind IN (
                            'CONTRACT_CLAUSE', 'PLAYBOOK_CARD', 'THREAD_MSG',
                            'EVENT_NOTE', 'QUOTE_MEMO', 'QC_REPORT', 'REVERSAL_NOTICE'
                        )),
    source_record_id    UUID,
    source_card_id      TEXT,
    source_event_id     UUID,
    cited_event_ids     UUID[] NOT NULL DEFAULT '{}',
    parent_doc_id       UUID REFERENCES brain.memory_docs(doc_id) ON DELETE SET NULL,
    origin_taint        TEXT NOT NULL DEFAULT 'EXTERNAL_UNTRUSTED'
                        CHECK (origin_taint IN ('INTERNAL_TRUSTED', 'EXTERNAL_ORACLE_VERIFIED', 'EXTERNAL_UNTRUSTED')),
    contract_id         TEXT,
    party_id            TEXT,
    thread_id           TEXT,
    compartment_id      TEXT NOT NULL,
    derived_wall_set    TEXT[] NOT NULL DEFAULT '{}',
    ai_discoverable     BOOLEAN NOT NULL DEFAULT TRUE,
    security_fence_tags TEXT[] NOT NULL DEFAULT '{}',
    doc_status          TEXT NOT NULL CHECK (doc_status IN ('ACTIVE', 'CANDIDATE_HEAD', 'SUPERSEDED_DRAFT', 'EXPIRED', 'REVOKED')),
    authority_rank      SMALLINT NOT NULL DEFAULT 2,
    occurred_at_kst     TIMESTAMPTZ NOT NULL,
    valid_to_kst        DATE,
    pii_vault_refs      TEXT[] NOT NULL DEFAULT '{}',
    field_key_refs      TEXT[] NOT NULL DEFAULT '{}',
    blob_key_refs       TEXT[] NOT NULL DEFAULT '{}',
    exact_codes         TEXT[] NOT NULL DEFAULT '{}',
    search_text         TEXT NOT NULL,
    metadata_json       JSONB NOT NULL DEFAULT '{}'::jsonb,

    CONSTRAINT chk_brain_reversal_notice_non_echo CHECK (
        source_kind <> 'REVERSAL_NOTICE'
        OR search_text ~ '^REVERSAL_NOTICE reversal_event_id=[0-9a-f-]+ reversed_event_id=[0-9a-f-]+ reason_code=[A-Z0-9_:-]{2,64} revoked_doc_ids=\[[0-9a-f,-]*\]$'
    )
);

DROP INDEX IF EXISTS brain.idx_brain_docs_trgm;
CREATE INDEX IF NOT EXISTS idx_brain_docs_bigm
    ON brain.memory_docs USING gin (search_text public.gin_bigm_ops);
CREATE INDEX IF NOT EXISTS idx_brain_docs_exact_codes
    ON brain.memory_docs USING gin (exact_codes);
CREATE INDEX IF NOT EXISTS idx_brain_docs_wall
    ON brain.memory_docs (entity_id, compartment_id, ai_discoverable)
    WHERE doc_status <> 'REVOKED';
CREATE INDEX IF NOT EXISTS idx_brain_docs_derived_gin
    ON brain.memory_docs USING gin (derived_wall_set);
CREATE INDEX IF NOT EXISTS idx_brain_docs_fences_gin
    ON brain.memory_docs USING gin (security_fence_tags);
CREATE INDEX IF NOT EXISTS idx_brain_docs_pii
    ON brain.memory_docs USING gin (pii_vault_refs);
CREATE INDEX IF NOT EXISTS idx_brain_docs_fkey
    ON brain.memory_docs USING gin (field_key_refs);
CREATE INDEX IF NOT EXISTS idx_brain_docs_bkey
    ON brain.memory_docs USING gin (blob_key_refs);
CREATE INDEX IF NOT EXISTS idx_brain_docs_contract
    ON brain.memory_docs (entity_id, contract_id, source_kind, doc_status)
    WHERE contract_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_brain_docs_party
    ON brain.memory_docs (entity_id, party_id, source_kind, doc_status)
    WHERE party_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_brain_docs_source_event
    ON brain.memory_docs (entity_id, source_event_id)
    WHERE source_event_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_brain_docs_cited_events
    ON brain.memory_docs USING gin (cited_event_ids);
CREATE INDEX IF NOT EXISTS idx_brain_docs_parent
    ON brain.memory_docs (parent_doc_id)
    WHERE parent_doc_id IS NOT NULL;

CREATE TABLE IF NOT EXISTS brain.memory_embeddings (
    doc_id         UUID NOT NULL REFERENCES brain.memory_docs(doc_id) ON DELETE CASCADE,
    model_id       TEXT NOT NULL,
    entity_id      TEXT NOT NULL,
    embedding_dim  INTEGER NOT NULL CHECK (embedding_dim > 0 AND embedding_dim <= 2000),
    embedding      public.vector NOT NULL,
    created_at_utc TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (doc_id, model_id),
    CONSTRAINT chk_brain_emb_dim_match CHECK (public.vector_dims(embedding) = embedding_dim)
);

-- Idempotent forward migration for existing DBs upgrading from array-backed embeddings to pgvector.
DO $$
DECLARE
    v_udt TEXT;
    v_con RECORD;
BEGIN
    SELECT a.atttypid::regtype::text
      INTO v_udt
      FROM pg_attribute a
      JOIN pg_class c ON c.oid = a.attrelid
      JOIN pg_namespace n ON n.oid = c.relnamespace
     WHERE n.nspname = 'brain'
       AND c.relname = 'memory_embeddings'
       AND a.attname = 'embedding'
       AND NOT a.attisdropped;

    IF v_udt IS NULL THEN
        EXECUTE 'DROP TABLE brain.memory_embeddings CASCADE';
        EXECUTE $ddl$
            CREATE TABLE brain.memory_embeddings (
                doc_id         UUID NOT NULL REFERENCES brain.memory_docs(doc_id) ON DELETE CASCADE,
                model_id       TEXT NOT NULL,
                entity_id      TEXT NOT NULL,
                embedding_dim  INTEGER NOT NULL CHECK (embedding_dim > 0 AND embedding_dim <= 2000),
                embedding      public.vector NOT NULL,
                created_at_utc TIMESTAMPTZ NOT NULL DEFAULT now(),
                PRIMARY KEY (doc_id, model_id),
                CONSTRAINT chk_brain_emb_dim_match CHECK (public.vector_dims(embedding) = embedding_dim)
            )
        $ddl$;
    ELSIF v_udt <> 'vector' AND v_udt <> 'public.vector' THEN
        FOR v_con IN
            SELECT conname
              FROM pg_constraint
             WHERE conrelid = 'brain.memory_embeddings'::regclass
               AND contype = 'c'
               AND pg_get_constraintdef(oid) ILIKE '%cardinality%'
        LOOP
            EXECUTE format('ALTER TABLE brain.memory_embeddings DROP CONSTRAINT IF EXISTS %I', v_con.conname);
        END LOOP;
        EXECUTE 'ALTER TABLE brain.memory_embeddings ALTER COLUMN embedding TYPE public.vector USING (embedding::public.vector)';
        IF NOT EXISTS (
            SELECT 1 FROM pg_constraint
             WHERE conrelid = 'brain.memory_embeddings'::regclass
               AND conname = 'chk_brain_emb_dim_match'
        ) THEN
            EXECUTE 'ALTER TABLE brain.memory_embeddings ADD CONSTRAINT chk_brain_emb_dim_match CHECK (public.vector_dims(embedding) = embedding_dim)';
        END IF;
    END IF;
END
$$;

CREATE INDEX IF NOT EXISTS idx_brain_emb_entity_model
    ON brain.memory_embeddings (entity_id, model_id);

-- Partial expression HNSW cosine indexes supporting D9-04 multi-model composite PK across standard dimensions.
CREATE INDEX IF NOT EXISTS idx_brain_emb_hnsw_32
    ON brain.memory_embeddings
    USING hnsw ((embedding::public.vector(32)) public.vector_cosine_ops)
    WITH (m = 16, ef_construction = 64)
    WHERE embedding_dim = 32;
CREATE INDEX IF NOT EXISTS idx_brain_emb_hnsw_64
    ON brain.memory_embeddings
    USING hnsw ((embedding::public.vector(64)) public.vector_cosine_ops)
    WITH (m = 16, ef_construction = 64)
    WHERE embedding_dim = 64;
CREATE INDEX IF NOT EXISTS idx_brain_emb_hnsw_256
    ON brain.memory_embeddings
    USING hnsw ((embedding::public.vector(256)) public.vector_cosine_ops)
    WITH (m = 16, ef_construction = 64)
    WHERE embedding_dim = 256;
CREATE INDEX IF NOT EXISTS idx_brain_emb_hnsw_512
    ON brain.memory_embeddings
    USING hnsw ((embedding::public.vector(512)) public.vector_cosine_ops)
    WITH (m = 16, ef_construction = 64)
    WHERE embedding_dim = 512;
CREATE INDEX IF NOT EXISTS idx_brain_emb_hnsw_768
    ON brain.memory_embeddings
    USING hnsw ((embedding::public.vector(768)) public.vector_cosine_ops)
    WITH (m = 16, ef_construction = 64)
    WHERE embedding_dim = 768;
CREATE INDEX IF NOT EXISTS idx_brain_emb_hnsw_1024
    ON brain.memory_embeddings
    USING hnsw ((embedding::public.vector(1024)) public.vector_cosine_ops)
    WITH (m = 16, ef_construction = 64)
    WHERE embedding_dim = 1024;
CREATE INDEX IF NOT EXISTS idx_brain_emb_hnsw_1536
    ON brain.memory_embeddings
    USING hnsw ((embedding::public.vector(1536)) public.vector_cosine_ops)
    WITH (m = 16, ef_construction = 64)
    WHERE embedding_dim = 1536;
