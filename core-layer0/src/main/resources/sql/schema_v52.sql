-- Spec 4A v5.2 Canonical 41-Table Core DDL (PostgreSQL 18)
-- Exact 41 base tables (2 t3 + 6 pii_vault + 33 public):
--   t3 (2): entity_chain_head, sealed_act
--   pii_vault (6): person_pii, key_ownership, dek, legal_hold, deletion_certificate, read_access_log
--   public committed log (5): event, ledger_leg, lot_genealogy, leg_settlement_alloc, record_link
--   public evidence (1): evidence_object
--   public supporting ops (6): t1_book, period, staged_proposal, outbound_dispatch_outbox, quota_policy, quota_ledger_entry
--   public derived (6): record_head, balance_current, balance_period, record_unique_lock, quota_counter, mirror_sync_watermark
--   public temporal T1 (10): t1_legal_entity, t1_counterparty, t1_item, t1_org_seat, t1_person_credential,
--                            t1_seat_holding, t1_delegation, t1_agent_identity, t1_entity_pack_pin, t1_recovery_quorum
--   public policy/entitlement/checkpoint (5): b3a_policy_rule, b3a_authority_matrix, b3a_blanket_mandate,
--                                             entitlement_module, workflow_checkpoint

CREATE SCHEMA IF NOT EXISTS t3;
CREATE SCHEMA IF NOT EXISTS pii_vault;

CREATE OR REPLACE FUNCTION fn_forbid_mutation() RETURNS trigger AS $$
BEGIN
    RAISE EXCEPTION 'ERR_APPEND_ONLY_IMMUTABLE: % on % is forbidden', TG_OP, TG_TABLE_NAME;
END;
$$ LANGUAGE plpgsql;

CREATE OR REPLACE FUNCTION fn_t1_temporal_guard() RETURNS trigger AS $$
BEGIN
    IF TG_OP = 'DELETE' THEN
        RAISE EXCEPTION 'ERR_T1_NO_DELETE: DELETE on % forbidden', TG_TABLE_NAME;
    END IF;
    IF OLD.valid_to_seq IS NOT NULL OR NEW.valid_to_seq IS NULL OR NEW.valid_to_seq < OLD.valid_from_seq THEN
        RAISE EXCEPTION 'ERR_T1_INVALID_CLOSE: invalid valid_to_seq on %', TG_TABLE_NAME;
    END IF;
    IF (to_jsonb(OLD) - 'valid_to_seq') IS DISTINCT FROM (to_jsonb(NEW) - 'valid_to_seq') THEN
        RAISE EXCEPTION 'ERR_T1_MUTATION_FORBIDDEN: only valid_to_seq may change on %', TG_TABLE_NAME;
    END IF;
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

-- ============================================================================
-- T3 SCHEMA (2 base tables)
-- ============================================================================

CREATE TABLE IF NOT EXISTS t3.entity_chain_head (
    entity_id TEXT NOT NULL,
    chain_id TEXT NOT NULL DEFAULT 'default',
    timeline_epoch BIGINT NOT NULL DEFAULT 1,
    policy_epoch BIGINT NOT NULL DEFAULT 1,
    last_recorded_seq BIGINT NOT NULL DEFAULT 0,
    last_t3_seq BIGINT NOT NULL DEFAULT 0,
    last_recorded_at TIMESTAMPTZ NOT NULL DEFAULT '1970-01-01T00:00:00Z',
    last_entry_sha256 TEXT NOT NULL DEFAULT 'sha256:0000000000000000000000000000000000000000000000000000000000000000',
    key_state_smt_root_sha256 TEXT NOT NULL DEFAULT 'sha256:0000000000000000000000000000000000000000000000000000000000000000',
    fork_halted BOOLEAN NOT NULL DEFAULT FALSE,
    PRIMARY KEY (entity_id, chain_id)
);

CREATE TABLE IF NOT EXISTS t3.sealed_act (
    act_id UUID PRIMARY KEY,
    core_schema_version SMALLINT NOT NULL DEFAULT 5,
    entity_id TEXT NOT NULL,
    chain_id TEXT NOT NULL DEFAULT 'default',
    bundle_id UUID NOT NULL,
    bundle_sha256 TEXT NOT NULL,
    timeline_epoch BIGINT NOT NULL DEFAULT 1,
    t3_seq BIGINT NOT NULL,
    recorded_seq BIGINT,
    act_kind TEXT NOT NULL,
    outcome TEXT NOT NULL,
    ui_lane_label TEXT NOT NULL DEFAULT 'DIRECT',
    committed_ids TEXT[] NOT NULL DEFAULT '{}',
    staged_proposal_id UUID,
    signature_scope TEXT CHECK (signature_scope IS NULL OR signature_scope IN ('SINGLE_ITEM','BOUNDED_BATCH','STANDING_RULE')),
    authority_basis TEXT,
    signer_saw_text TEXT,
    signer_saw_sha256 TEXT,
    high_risk_acks_json JSONB NOT NULL DEFAULT '{}'::jsonb,
    parent_batch_act_id UUID REFERENCES t3.sealed_act(act_id),
    act_metadata_json JSONB NOT NULL DEFAULT '{}'::jsonb,
    sd_field_digests_json JSONB NOT NULL DEFAULT '{}'::jsonb,
    notary_signatures_json JSONB NOT NULL DEFAULT '{}'::jsonb,
    actor_ref_json JSONB NOT NULL,
    principal_key_id TEXT,
    model_origin TEXT NOT NULL,
    model_snapshot_id TEXT NOT NULL DEFAULT 'NONE',
    prompt_template_sha256 TEXT,
    network_state TEXT NOT NULL,
    sig_alg TEXT NOT NULL DEFAULT 'SHA256_CHAIN_V2_HARDENED',
    key_epoch INTEGER NOT NULL DEFAULT 1,
    act_payload_sha256 TEXT NOT NULL,
    b1_row_hashes_json JSONB NOT NULL DEFAULT '[]'::jsonb,
    prev_entry_sha256 TEXT NOT NULL,
    entry_sha256 TEXT NOT NULL,
    recorded_at_utc TIMESTAMPTZ NOT NULL,
    shipped_external BOOLEAN NOT NULL DEFAULT FALSE,
    UNIQUE (entity_id, chain_id, t3_seq),
    UNIQUE (entity_id, bundle_id),
    CHECK (signer_saw_text IS NULL OR signer_saw_sha256 IS NOT NULL),
    CONSTRAINT chk_t3_batch_root_wysiwys CHECK (
        act_kind <> 'SIGN:BATCH_ROOT' OR (signer_saw_text IS NOT NULL AND signer_saw_sha256 IS NOT NULL)
    ),
    CONSTRAINT chk_t3_single_item_wysiwys CHECK (
        signature_scope <> 'SINGLE_ITEM' OR (signer_saw_text IS NOT NULL AND signer_saw_sha256 IS NOT NULL)
    ),
    CONSTRAINT chk_t3_batch_child_parent CHECK (
        signature_scope <> 'BOUNDED_BATCH' OR act_kind = 'SIGN:BATCH_ROOT'
        OR (parent_batch_act_id IS NOT NULL AND signer_saw_sha256 IS NOT NULL)
    ),
    CONSTRAINT chk_t3_no_ai_approver CHECK (
        NOT (act_kind LIKE 'SIGN:%' OR signature_scope IS NOT NULL)
        OR (
            COALESCE(actor_ref_json ->> 'actor_kind', '') = 'HUMAN'
            AND COALESCE(actor_ref_json ->> 'actor_id', '') !~* '^(AI_|AGENT_)'
            AND COALESCE(actor_ref_json ->> 'person_token_id', '') !~* '^(AI_|AGENT_)'
            AND COALESCE(actor_ref_json ->> 'seat_id', '') !~* '^(AI_|AGENT_)'
            AND COALESCE(actor_ref_json ->> 'org_seat_id', '') !~* '^(AI_|AGENT_)'
        )
    )
);
CREATE INDEX IF NOT EXISTS idx_t3_entity_seq ON t3.sealed_act (entity_id, chain_id, recorded_seq) WHERE recorded_seq IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_t3_act_kind ON t3.sealed_act (entity_id, act_kind, t3_seq);
CREATE INDEX IF NOT EXISTS idx_t3_batch_parent ON t3.sealed_act (parent_batch_act_id) WHERE parent_batch_act_id IS NOT NULL;
DROP TRIGGER IF EXISTS trg_t3_immutable ON t3.sealed_act;
CREATE TRIGGER trg_t3_immutable BEFORE UPDATE OR DELETE ON t3.sealed_act FOR EACH ROW EXECUTE FUNCTION fn_forbid_mutation();

-- ============================================================================
-- PII_VAULT SCHEMA (6 base tables; read_access_head permanently removed)
-- ============================================================================

CREATE TABLE IF NOT EXISTS pii_vault.person_pii (
    pii_token_id TEXT PRIMARY KEY,
    entity_id TEXT NOT NULL,
    subject_kind TEXT NOT NULL,
    full_name TEXT NOT NULL,
    gov_id_number TEXT,
    email TEXT,
    phone TEXT,
    personal_bank_acct TEXT,
    vault_state TEXT NOT NULL DEFAULT 'ACTIVE' CHECK (vault_state IN ('ACTIVE', 'SEPARATED_STORAGE')),
    retention_until DATE,
    transfer_basis TEXT,
    transfer_notice_ref UUID,
    created_at_utc TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (entity_id, pii_token_id)
);
CREATE INDEX IF NOT EXISTS idx_pii_entity ON pii_vault.person_pii (entity_id, vault_state);

CREATE TABLE IF NOT EXISTS pii_vault.key_ownership (
    entity_id TEXT NOT NULL,
    key_token_id TEXT NOT NULL,
    key_kind TEXT NOT NULL CHECK (key_kind IN ('BLOB_KEY', 'FIELD_KEY')),
    created_at_utc TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (entity_id, key_token_id)
);
DROP TRIGGER IF EXISTS trg_kown_immutable ON pii_vault.key_ownership;
CREATE TRIGGER trg_kown_immutable BEFORE UPDATE OR DELETE ON pii_vault.key_ownership FOR EACH ROW EXECUTE FUNCTION fn_forbid_mutation();

CREATE TABLE IF NOT EXISTS pii_vault.dek (
    key_token_id TEXT PRIMARY KEY,
    entity_id TEXT NOT NULL,
    key_kind TEXT NOT NULL CHECK (key_kind IN ('BLOB_KEY', 'FIELD_KEY')),
    target_id UUID,
    slot_name TEXT,
    key_material_b64 TEXT NOT NULL,
    kek_id TEXT NOT NULL DEFAULT 'kms:local-aes256-v1',
    wrap_alg TEXT NOT NULL DEFAULT 'AES-256-GCM',
    backup_wrap_epoch_id TEXT NOT NULL DEFAULT 'epoch_wrap_1',
    wrapped_by_epoch_key_b64 TEXT,
    vault_state TEXT NOT NULL DEFAULT 'ACTIVE' CHECK (vault_state IN ('ACTIVE', 'SEPARATED_STORAGE')),
    created_at_utc TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (entity_id, key_token_id),
    FOREIGN KEY (entity_id, key_token_id) REFERENCES pii_vault.key_ownership (entity_id, key_token_id),
    CHECK (key_kind <> 'FIELD_KEY' OR (target_id IS NOT NULL AND slot_name IS NOT NULL)),
    CHECK (key_kind <> 'BLOB_KEY' OR slot_name IS NULL)
);
CREATE INDEX IF NOT EXISTS idx_dek_field_lookup ON pii_vault.dek (entity_id, target_id, slot_name) WHERE key_kind = 'FIELD_KEY';
CREATE INDEX IF NOT EXISTS idx_dek_entity_kind ON pii_vault.dek (entity_id, key_kind);

CREATE TABLE IF NOT EXISTS pii_vault.legal_hold (
    hold_id UUID PRIMARY KEY,
    entity_id TEXT NOT NULL,
    target_kind TEXT NOT NULL CHECK (target_kind IN ('ENTITY', 'EVENT', 'EVIDENCE', 'PERSON_PII')),
    target_id TEXT NOT NULL,
    reason_code TEXT NOT NULL,
    active BOOLEAN NOT NULL DEFAULT TRUE,
    created_at_utc TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_lhold_active ON pii_vault.legal_hold (entity_id, target_kind, target_id) WHERE active = TRUE;

CREATE TABLE IF NOT EXISTS pii_vault.deletion_certificate (
    cert_id UUID PRIMARY KEY,
    entity_id TEXT NOT NULL,
    target_kind TEXT NOT NULL CHECK (target_kind IN ('PERSON_PII', 'BLOB_KEY', 'FIELD_KEY')),
    token_id TEXT NOT NULL,
    deleted_at_utc TIMESTAMPTZ NOT NULL DEFAULT now(),
    legal_basis TEXT NOT NULL,
    deleted_by_actor TEXT NOT NULL,
    smt_proof_json JSONB,
    authority_act_id UUID REFERENCES t3.sealed_act(act_id)
);
DROP TRIGGER IF EXISTS trg_dcert_immutable ON pii_vault.deletion_certificate;
CREATE TRIGGER trg_dcert_immutable BEFORE UPDATE OR DELETE ON pii_vault.deletion_certificate FOR EACH ROW EXECUTE FUNCTION fn_forbid_mutation();

CREATE TABLE IF NOT EXISTS pii_vault.read_access_log (
    log_id UUID PRIMARY KEY,
    entity_id TEXT NOT NULL,
    sealed_hour_bucket TEXT NOT NULL CHECK (sealed_hour_bucket ~ '^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}$'),
    actor_ref_json JSONB NOT NULL,
    principal_key_id TEXT,
    target_kind TEXT NOT NULL CHECK (target_kind IN ('PERSON_PII','FIELD_ENVELOPE','EVIDENCE_BLOB','HR_RECORD','CRM_CONTACT')),
    target_ids TEXT[] NOT NULL DEFAULT '{}',
    pii_vault_refs TEXT[] NOT NULL DEFAULT '{}',
    access_action TEXT NOT NULL CHECK (access_action IN ('VIEW','DOWNLOAD','EXPORT','DECRYPT')),
    reason_code TEXT,
    session_or_ip TEXT NOT NULL DEFAULT 'local',
    accessed_at_utc TIMESTAMPTZ NOT NULL DEFAULT now(),
    entry_sha256 TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_ralog_entity_hour ON pii_vault.read_access_log (entity_id, sealed_hour_bucket, accessed_at_utc ASC, log_id ASC);
CREATE INDEX IF NOT EXISTS idx_ralog_entity_ts ON pii_vault.read_access_log (entity_id, accessed_at_utc DESC);
DROP TRIGGER IF EXISTS trg_ralog_immutable ON pii_vault.read_access_log;
CREATE TRIGGER trg_ralog_immutable BEFORE UPDATE OR DELETE ON pii_vault.read_access_log FOR EACH ROW EXECUTE FUNCTION fn_forbid_mutation();

-- ============================================================================
-- PUBLIC SCHEMA — COMMITTED LOG, STOCK, SETTLEMENT & LINKS (5 base tables)
-- ============================================================================

CREATE TABLE IF NOT EXISTS event (
    event_id UUID NOT NULL,
    core_schema_version SMALLINT NOT NULL DEFAULT 5,
    entity_id TEXT NOT NULL,
    chain_id TEXT NOT NULL DEFAULT 'default',
    recorded_seq BIGINT NOT NULL,
    recorded_at TIMESTAMPTZ NOT NULL,
    occurred_on DATE NOT NULL,
    governing_contract_signed_on DATE,
    attributed_period TEXT NOT NULL CHECK (attributed_period ~ '^[0-9]{4}-(0[1-9]|1[0-2])(-ADJ[1-9][0-9]?)?$'),
    book_id TEXT NOT NULL DEFAULT 'STATUTORY',
    pack_id TEXT NOT NULL,
    pack_semver TEXT NOT NULL DEFAULT '1.0.0',
    payload_schema_version SMALLINT NOT NULL DEFAULT 1,
    record_type TEXT NOT NULL,
    record_id UUID NOT NULL,
    version_no INTEGER NOT NULL CHECK (version_no >= 1),
    status TEXT NOT NULL,
    authority_mode TEXT NOT NULL DEFAULT 'NATIVE' CHECK (authority_mode IN ('MIRRORED', 'NATIVE')),
    compartment_id TEXT NOT NULL,
    derived_wall_set TEXT[] NOT NULL DEFAULT '{}',
    security_fence_tags TEXT[] NOT NULL DEFAULT '{}',
    parent_event_id UUID,
    causal_root_event_id UUID,
    causal_hop_depth SMALLINT NOT NULL DEFAULT 0,
    target_ref UUID,
    promoted_from_draft_id UUID,
    cross_entity_corr_id UUID,
    counterparty_entity_id TEXT,
    successor_of_entity_id TEXT,
    successor_of_record_id UUID,
    effective_from_on DATE,
    effective_to_on DATE,
    pinned_read_seq BIGINT,
    violation_flags TEXT[] NOT NULL DEFAULT '{}',
    declined_options_json JSONB NOT NULL DEFAULT '[]'::jsonb CHECK (jsonb_typeof(declined_options_json) = 'array'),
    outcome_watch_json JSONB,
    intervention_tag TEXT NOT NULL DEFAULT 'STANDARD',
    context_provenance_json JSONB,
    evidence_anchors_json JSONB NOT NULL DEFAULT '[]'::jsonb CHECK (jsonb_typeof(evidence_anchors_json) = 'array'),
    payload_json JSONB NOT NULL,
    text_envelopes_json JSONB NOT NULL DEFAULT '{}'::jsonb,
    content_sha256 TEXT NOT NULL,
    zk_leaf_sha256 BYTEA NOT NULL CHECK (octet_length(zk_leaf_sha256) = 32),
    actor_ref JSONB NOT NULL,
    taint_envelope JSONB NOT NULL,
    evidence_refs UUID[] NOT NULL DEFAULT '{}',
    prior_authority_act_ids UUID[] NOT NULL DEFAULT '{}',
    matched_mandate_ids TEXT[] NOT NULL DEFAULT '{}',
    extracted_facts_json JSONB NOT NULL DEFAULT '{}'::jsonb,
    authority_act_id UUID NOT NULL REFERENCES t3.sealed_act(act_id),
    PRIMARY KEY (entity_id, attributed_period, event_id),
    UNIQUE (entity_id, attributed_period, record_type, record_id, version_no)
) PARTITION BY LIST (attributed_period);
CREATE INDEX IF NOT EXISTS idx_ev_seq ON event (entity_id, chain_id, recorded_seq);
CREATE INDEX IF NOT EXISTS idx_ev_occ ON event (entity_id, occurred_on, record_type);
CREATE INDEX IF NOT EXISTS idx_ev_attr ON event (entity_id, book_id, attributed_period, record_type);
CREATE INDEX IF NOT EXISTS idx_ev_target ON event (entity_id, target_ref) WHERE target_ref IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_ev_parent ON event (entity_id, parent_event_id) WHERE parent_event_id IS NOT NULL;
DROP TRIGGER IF EXISTS trg_ev_immutable ON event;
CREATE TRIGGER trg_ev_immutable BEFORE UPDATE OR DELETE ON event FOR EACH ROW EXECUTE FUNCTION fn_forbid_mutation();

CREATE TABLE IF NOT EXISTS ledger_leg (
    leg_id UUID NOT NULL,
    core_schema_version SMALLINT NOT NULL DEFAULT 5,
    entity_id TEXT NOT NULL,
    recorded_seq BIGINT NOT NULL,
    occurred_on DATE NOT NULL,
    attributed_period TEXT NOT NULL CHECK (attributed_period ~ '^[0-9]{4}-(0[1-9]|1[0-2])(-ADJ[1-9][0-9]?)?$'),
    book_id TEXT NOT NULL DEFAULT 'STATUTORY',
    event_id UUID NOT NULL,
    compartment_id TEXT NOT NULL,
    resource_class TEXT NOT NULL CHECK (resource_class IN ('CURRENCY', 'INVENTORY_LOT')),
    item_id TEXT NOT NULL DEFAULT '',
    lot_id TEXT NOT NULL DEFAULT '',
    account_or_bin_id TEXT NOT NULL,
    stock_status TEXT NOT NULL CHECK (stock_status IN ('AVAILABLE','RESERVED','QUARANTINED','IN_TRANSIT','CONSUMED','SCRAPPED','N_A')),
    unit_code TEXT NOT NULL,
    unit_scale SMALLINT NOT NULL DEFAULT 0 CHECK (unit_scale BETWEEN 0 AND 18),
    functional_currency TEXT NOT NULL DEFAULT 'KRW',
    txn_amount BIGINT NOT NULL,
    functional_amount BIGINT NOT NULL,
    party_id TEXT,
    order_or_project_id TEXT,
    org_unit_id TEXT,
    cost_center_id TEXT,
    cross_entity_corr_id UUID,
    counterparty_entity_id TEXT,
    allow_negative_bin BOOLEAN NOT NULL DEFAULT FALSE,
    is_external_custody BOOLEAN NOT NULL DEFAULT FALSE,
    is_cash_leg BOOLEAN NOT NULL DEFAULT FALSE,
    anchor_ref_idx SMALLINT CHECK (anchor_ref_idx IS NULL OR anchor_ref_idx >= 0),
    zk_leaf_sha256 BYTEA NOT NULL CHECK (octet_length(zk_leaf_sha256) = 32),
    authority_act_id UUID NOT NULL REFERENCES t3.sealed_act(act_id),
    PRIMARY KEY (entity_id, attributed_period, leg_id),
    FOREIGN KEY (entity_id, attributed_period, event_id) REFERENCES event (entity_id, attributed_period, event_id),
    CHECK (resource_class <> 'INVENTORY_LOT' OR book_id = 'PHYSICAL')
) PARTITION BY LIST (attributed_period);
CREATE INDEX IF NOT EXISTS idx_leg_tb ON ledger_leg (entity_id, book_id, resource_class, attributed_period, functional_currency, account_or_bin_id, unit_code, unit_scale) INCLUDE (functional_amount, txn_amount);
CREATE INDEX IF NOT EXISTS idx_leg_asof ON ledger_leg (entity_id, book_id, resource_class, recorded_seq, occurred_on, account_or_bin_id) INCLUDE (functional_amount, party_id);
CREATE INDEX IF NOT EXISTS idx_leg_lot ON ledger_leg (entity_id, item_id, lot_id, unit_code, unit_scale, occurred_on) WHERE resource_class = 'INVENTORY_LOT';
CREATE INDEX IF NOT EXISTS idx_leg_event ON ledger_leg (entity_id, event_id);
DROP TRIGGER IF EXISTS trg_leg_immutable ON ledger_leg;
CREATE TRIGGER trg_leg_immutable BEFORE UPDATE OR DELETE ON ledger_leg FOR EACH ROW EXECUTE FUNCTION fn_forbid_mutation();

CREATE TABLE IF NOT EXISTS lot_genealogy (
    edge_id UUID NOT NULL,
    core_schema_version SMALLINT NOT NULL DEFAULT 5,
    entity_id TEXT NOT NULL,
    recorded_seq BIGINT NOT NULL,
    occurred_on DATE NOT NULL,
    attributed_period TEXT NOT NULL CHECK (attributed_period ~ '^[0-9]{4}-(0[1-9]|1[0-2])(-ADJ[1-9][0-9]?)?$'),
    event_id UUID NOT NULL,
    source_entity_id TEXT,
    source_event_id UUID,
    consumed_item_id TEXT NOT NULL,
    consumed_lot_id TEXT NOT NULL,
    consumed_unit_code TEXT NOT NULL DEFAULT 'EA',
    consumed_unit_scale SMALLINT NOT NULL DEFAULT 0,
    produced_item_id TEXT NOT NULL,
    produced_lot_id TEXT NOT NULL,
    produced_unit_code TEXT NOT NULL DEFAULT 'EA',
    produced_unit_scale SMALLINT NOT NULL DEFAULT 0,
    consumed_qty BIGINT NOT NULL,
    produced_qty BIGINT NOT NULL,
    qty_ratio JSONB,
    is_reversal BOOLEAN NOT NULL DEFAULT FALSE,
    reversal_of_edge_id UUID,
    anchor_ref_idx SMALLINT CHECK (anchor_ref_idx IS NULL OR anchor_ref_idx >= 0),
    spec_or_recipe_event_id UUID,
    import_declaration_ref TEXT,
    export_declaration_ref TEXT,
    PRIMARY KEY (entity_id, attributed_period, edge_id),
    FOREIGN KEY (entity_id, attributed_period, event_id) REFERENCES event (entity_id, attributed_period, event_id),
    CHECK (reversal_of_edge_id IS NULL OR is_reversal = TRUE)
) PARTITION BY LIST (attributed_period);
CREATE INDEX IF NOT EXISTS idx_gen_prod ON lot_genealogy (entity_id, produced_item_id, produced_lot_id);
CREATE INDEX IF NOT EXISTS idx_gen_cons ON lot_genealogy (entity_id, consumed_item_id, consumed_lot_id);
DROP TRIGGER IF EXISTS trg_gen_immutable ON lot_genealogy;
CREATE TRIGGER trg_gen_immutable BEFORE UPDATE OR DELETE ON lot_genealogy FOR EACH ROW EXECUTE FUNCTION fn_forbid_mutation();

CREATE TABLE IF NOT EXISTS leg_settlement_alloc (
    alloc_id UUID PRIMARY KEY,
    entity_id TEXT NOT NULL,
    recorded_seq BIGINT NOT NULL,
    occurred_on DATE NOT NULL,
    attributed_period TEXT NOT NULL,
    event_id UUID NOT NULL,
    settling_leg_period TEXT NOT NULL,
    settling_leg_id UUID NOT NULL,
    settled_leg_period TEXT NOT NULL,
    settled_leg_id UUID NOT NULL,
    unit_code TEXT NOT NULL,
    unit_scale SMALLINT NOT NULL DEFAULT 0,
    functional_currency TEXT NOT NULL DEFAULT 'KRW',
    allocated_txn_amount BIGINT NOT NULL,
    allocated_functional_amount BIGINT NOT NULL,
    realized_fx_gain_loss_minor BIGINT NOT NULL DEFAULT 0,
    is_cash_settlement BOOLEAN NOT NULL DEFAULT FALSE,
    is_reversal BOOLEAN NOT NULL DEFAULT FALSE,
    authority_act_id UUID NOT NULL REFERENCES t3.sealed_act(act_id),
    FOREIGN KEY (entity_id, attributed_period, event_id) REFERENCES event (entity_id, attributed_period, event_id),
    FOREIGN KEY (entity_id, settling_leg_period, settling_leg_id) REFERENCES ledger_leg (entity_id, attributed_period, leg_id),
    FOREIGN KEY (entity_id, settled_leg_period, settled_leg_id) REFERENCES ledger_leg (entity_id, attributed_period, leg_id)
);
CREATE INDEX IF NOT EXISTS idx_alloc_settled ON leg_settlement_alloc (entity_id, settled_leg_period, settled_leg_id);
CREATE INDEX IF NOT EXISTS idx_alloc_settling ON leg_settlement_alloc (entity_id, settling_leg_period, settling_leg_id);
DROP TRIGGER IF EXISTS trg_alloc_immutable ON leg_settlement_alloc;
CREATE TRIGGER trg_alloc_immutable BEFORE UPDATE OR DELETE ON leg_settlement_alloc FOR EACH ROW EXECUTE FUNCTION fn_forbid_mutation();

CREATE TABLE IF NOT EXISTS record_link (
    link_id UUID PRIMARY KEY,
    entity_id TEXT NOT NULL,
    recorded_seq BIGINT NOT NULL,
    occurred_on DATE NOT NULL,
    attributed_period TEXT NOT NULL,
    event_id UUID NOT NULL,
    from_record_type TEXT NOT NULL,
    from_record_id UUID NOT NULL,
    to_record_type TEXT NOT NULL,
    to_record_id UUID NOT NULL,
    link_kind TEXT NOT NULL,
    allocated_qty_minor BIGINT,
    unit_code TEXT,
    unit_scale SMALLINT,
    is_reversal BOOLEAN NOT NULL DEFAULT FALSE,
    reversal_of_link_id UUID REFERENCES record_link(link_id),
    compartment_id TEXT NOT NULL,
    authority_act_id UUID NOT NULL REFERENCES t3.sealed_act(act_id),
    FOREIGN KEY (entity_id, attributed_period, event_id) REFERENCES event (entity_id, attributed_period, event_id),
    CHECK (reversal_of_link_id IS NULL OR is_reversal = TRUE)
);
CREATE INDEX IF NOT EXISTS idx_rlink_from ON record_link (entity_id, from_record_type, from_record_id);
CREATE INDEX IF NOT EXISTS idx_rlink_to ON record_link (entity_id, to_record_type, to_record_id);
DROP TRIGGER IF EXISTS trg_rlink_immutable ON record_link;
CREATE TRIGGER trg_rlink_immutable BEFORE UPDATE OR DELETE ON record_link FOR EACH ROW EXECUTE FUNCTION fn_forbid_mutation();

-- ============================================================================
-- PUBLIC SCHEMA — EVIDENCE (1 base table; compiled 17-channel DB CHECKs)
-- ============================================================================

CREATE TABLE IF NOT EXISTS evidence_object (
    evidence_id UUID PRIMARY KEY,
    core_schema_version SMALLINT NOT NULL DEFAULT 5,
    entity_id TEXT NOT NULL,
    recorded_seq BIGINT NOT NULL,
    compartment_id TEXT NOT NULL,
    linked_event_id UUID,
    source_channel TEXT NOT NULL,
    plaintext_sha256 TEXT NOT NULL,
    ciphertext_sha256 TEXT NOT NULL,
    storage_uri TEXT NOT NULL,
    object_handle_ref TEXT,
    origin_taint TEXT NOT NULL CHECK (origin_taint IN ('INTERNAL_TRUSTED', 'EXTERNAL_ORACLE_VERIFIED', 'EXTERNAL_UNTRUSTED')),
    security_fence_tags TEXT[] NOT NULL DEFAULT '{}',
    paper_original_retained BOOLEAN NOT NULL DEFAULT TRUE,
    retention_class TEXT NOT NULL DEFAULT 'STANDARD_5Y',
    encryption_key_token_id TEXT NOT NULL,
    redacted_derivative_of_evidence_id UUID REFERENCES evidence_object(evidence_id),
    bank_settled_at_utc TIMESTAMPTZ,
    attestation_json JSONB,
    s17_proof_json JSONB,
    pii_vault_refs TEXT[] NOT NULL DEFAULT '{}',
    authority_act_id UUID NOT NULL REFERENCES t3.sealed_act(act_id),
    document_link_uri TEXT,
    retention_until_on DATE,
    FOREIGN KEY (entity_id, encryption_key_token_id) REFERENCES pii_vault.key_ownership (entity_id, key_token_id),
    CONSTRAINT chk_evidence_channel_allowlist CHECK (
        source_channel IN (
            'MANUAL_FORM','ERP_REPLAY',
            'BANK_FEED','TAX_FEED','INTER_ENTITY_ATTEST','MESSENGER_ATTEST','ESIGN_BILATERAL','OFFICIAL_NUMERIC_ORACLE_API',
            'DOC_UPLOAD','PDF_UPLOAD','CAD_OBJECT','CHAT_FORWARD','EMAIL_FORWARD','VOICE_NOTE','PORTAL_UPLOAD','PUBLIC_WEB_CRAWL_FEED','EXTERNAL_SYSTEM_SNAPSHOT_READ'
        )
    ),
    CONSTRAINT chk_evidence_channel_taint_binding CHECK (
        (source_channel IN ('MANUAL_FORM','ERP_REPLAY') AND origin_taint = 'INTERNAL_TRUSTED')
        OR (source_channel IN ('BANK_FEED','TAX_FEED','INTER_ENTITY_ATTEST','MESSENGER_ATTEST','ESIGN_BILATERAL','OFFICIAL_NUMERIC_ORACLE_API') AND origin_taint = 'EXTERNAL_ORACLE_VERIFIED')
        OR (source_channel IN ('DOC_UPLOAD','PDF_UPLOAD','CAD_OBJECT','CHAT_FORWARD','EMAIL_FORWARD','VOICE_NOTE','PORTAL_UPLOAD','PUBLIC_WEB_CRAWL_FEED','EXTERNAL_SYSTEM_SNAPSHOT_READ') AND origin_taint = 'EXTERNAL_UNTRUSTED')
    )
);
ALTER TABLE evidence_object ADD COLUMN IF NOT EXISTS document_link_uri TEXT;
ALTER TABLE evidence_object ADD COLUMN IF NOT EXISTS retention_until_on DATE;
CREATE INDEX IF NOT EXISTS idx_eobj_seq ON evidence_object (entity_id, recorded_seq);
CREATE INDEX IF NOT EXISTS idx_eobj_linked_ev ON evidence_object (entity_id, linked_event_id) WHERE linked_event_id IS NOT NULL;
DROP TRIGGER IF EXISTS trg_eobj_immutable ON evidence_object;
CREATE TRIGGER trg_eobj_immutable BEFORE UPDATE OR DELETE ON evidence_object FOR EACH ROW EXECUTE FUNCTION fn_forbid_mutation();

-- ============================================================================
-- PUBLIC SCHEMA — SUPPORTING OPERATIONAL, APPROVAL, DISPATCH & QUOTA (6)
-- ============================================================================

CREATE TABLE IF NOT EXISTS t1_book (
    row_id UUID PRIMARY KEY,
    entity_id TEXT NOT NULL,
    book_id TEXT NOT NULL,
    book_kind TEXT NOT NULL CHECK (book_kind IN ('STATUTORY','IFRS','TAX','MGMT','PHYSICAL')),
    base_book_id TEXT,
    currency_code TEXT NOT NULL DEFAULT 'KRW',
    valid_from_seq BIGINT NOT NULL,
    valid_to_seq BIGINT
);
DROP TRIGGER IF EXISTS trg_t1_book ON t1_book;
CREATE TRIGGER trg_t1_book BEFORE UPDATE OR DELETE ON t1_book FOR EACH ROW EXECUTE FUNCTION fn_t1_temporal_guard();

CREATE TABLE IF NOT EXISTS period (
    row_id UUID PRIMARY KEY,
    entity_id TEXT NOT NULL,
    book_id TEXT NOT NULL DEFAULT 'STATUTORY',
    period_id TEXT NOT NULL CHECK (period_id ~ '^[0-9]{4}-(0[1-9]|1[0-2])(-ADJ[1-9][0-9]?)?$'),
    start_on DATE NOT NULL,
    end_on DATE NOT NULL,
    state TEXT NOT NULL CHECK (state IN ('OPEN', 'CLOSING', 'CLOSED_CORRECTION_WINDOW', 'FILED_LOCKED')),
    correction_window_json JSONB,
    filings_json JSONB NOT NULL DEFAULT '[]'::jsonb,
    legs_merkle_root_sha256 TEXT,
    acts_merkle_root_sha256 TEXT,
    ers_archive_root_sha256 TEXT,
    closed_at_seq BIGINT,
    valid_from_seq BIGINT NOT NULL,
    valid_to_seq BIGINT
);
CREATE INDEX IF NOT EXISTS idx_period_lookup ON period (entity_id, book_id, period_id, valid_from_seq DESC);
DROP TRIGGER IF EXISTS trg_period_temporal ON period;
CREATE TRIGGER trg_period_temporal BEFORE UPDATE OR DELETE ON period FOR EACH ROW EXECUTE FUNCTION fn_t1_temporal_guard();

CREATE TABLE IF NOT EXISTS staged_proposal (
    proposal_id UUID PRIMARY KEY,
    entity_id TEXT NOT NULL,
    chain_id TEXT NOT NULL DEFAULT 'default',
    base_recorded_seq BIGINT NOT NULL DEFAULT 0,
    branch_parent_proposal_ids UUID[] NOT NULL DEFAULT '{}',
    primary_pack_id TEXT NOT NULL DEFAULT 'sys.core',
    record_type TEXT NOT NULL DEFAULT '',
    record_id UUID,
    expected_version INTEGER,
    expected_head_event_id UUID,
    proposer_actor_ref JSONB NOT NULL,
    proposer_person_token_id TEXT,
    proposer_principal_key_id TEXT,
    supersedes_proposal_id UUID REFERENCES staged_proposal(proposal_id),
    linked_event_id UUID,
    expected_record_type TEXT,
    expected_record_id UUID,
    referenced_head_keys TEXT[] NOT NULL DEFAULT '{}',
    bundle_payload_json JSONB NOT NULL,
    proposal_content_sha256 TEXT NOT NULL,
    taint_envelope_json JSONB NOT NULL DEFAULT '{"origin":"INTERNAL_TRUSTED","verified":true,"fence_tags":[],"overlay_ids":[]}'::jsonb,
    approval_plan_json JSONB NOT NULL,
    signatures_cast_json JSONB NOT NULL DEFAULT '[]'::jsonb,
    ui_lane_label TEXT NOT NULL DEFAULT '5C',
    urgency_tier TEXT NOT NULL DEFAULT 'ROUTINE' CHECK (urgency_tier IN ('STATUTORY_DEADLINE','CASH_BLOCKING','ROUTINE')),
    deadline_utc TIMESTAMPTZ,
    batch_group_key TEXT,
    module_id TEXT,
    exposure_minor BIGINT NOT NULL DEFAULT 0,
    currency_code TEXT NOT NULL DEFAULT 'KRW',
    requires_2fa BOOLEAN NOT NULL DEFAULT FALSE,
    is_binding_external_contract BOOLEAN NOT NULL DEFAULT FALSE,
    is_spot_override BOOLEAN NOT NULL DEFAULT FALSE,
    is_unwind_card BOOLEAN NOT NULL DEFAULT FALSE,
    is_sys_op BOOLEAN NOT NULL DEFAULT FALSE,
    has_c05_conflict BOOLEAN NOT NULL DEFAULT FALSE,
    violation_flags TEXT[] NOT NULL DEFAULT '{}',
    required_high_risk_acks TEXT[] NOT NULL DEFAULT '{}',
    status TEXT NOT NULL CHECK (status IN ('PENDING_APPROVAL','HELD','HELD_BY_UNWIND','APPROVED_COMMITTED','REJECTED','SUPERSEDED_INVALIDATED')),
    hold_hours INTEGER NOT NULL DEFAULT 0,
    hold_expires_at_utc TIMESTAMPTZ,
    hold_allows_statutory_dual_exempt BOOLEAN NOT NULL DEFAULT FALSE,
    created_at_utc TIMESTAMPTZ NOT NULL,
    updated_at_utc TIMESTAMPTZ NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_staged_entity_status ON staged_proposal (entity_id, status, urgency_tier);
CREATE INDEX IF NOT EXISTS idx_staged_ref_keys ON staged_proposal USING GIN (referenced_head_keys);
CREATE INDEX IF NOT EXISTS idx_staged_linked_ev ON staged_proposal (entity_id, linked_event_id) WHERE linked_event_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_staged_p0_p1_hot
    ON staged_proposal (
        entity_id,
        (CASE urgency_tier WHEN 'STATUTORY_DEADLINE' THEN 0 WHEN 'CASH_BLOCKING' THEN 1 ELSE 2 END),
        deadline_utc ASC NULLS LAST,
        created_at_utc ASC
    )
    WHERE status = 'PENDING_APPROVAL' AND urgency_tier IN ('STATUTORY_DEADLINE', 'CASH_BLOCKING');

CREATE TABLE IF NOT EXISTS outbound_dispatch_outbox (
    outbox_id UUID PRIMARY KEY,
    entity_id TEXT NOT NULL,
    export_batch_key TEXT NOT NULL,
    target_channel TEXT NOT NULL,
    linked_event_id UUID,
    amount_minor BIGINT NOT NULL DEFAULT 0,
    currency_code TEXT NOT NULL DEFAULT 'KRW',
    counterparty_id TEXT,
    payload_sha256 TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'QUEUED' CHECK (status IN ('QUEUED','HOLD_UNWIND','DISPATCHING','DISPATCHED','SENT','CANCELLED','FAILED','HALTED')),
    claimed_by TEXT,
    claim_lease_expires_at_utc TIMESTAMPTZ,
    dispatch_attempts SMALLINT NOT NULL DEFAULT 0,
    vendor_receipt_json JSONB,
    dispatched_at_utc TIMESTAMPTZ,
    created_at_utc TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at_utc TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (entity_id, export_batch_key)
);
CREATE INDEX IF NOT EXISTS idx_outbox_claimable ON outbound_dispatch_outbox (entity_id, status, claim_lease_expires_at_utc)
    WHERE status IN ('QUEUED', 'DISPATCHING');
CREATE INDEX IF NOT EXISTS idx_outbox_linked_ev ON outbound_dispatch_outbox (entity_id, linked_event_id) WHERE linked_event_id IS NOT NULL;

CREATE TABLE IF NOT EXISTS quota_policy (
    row_id UUID PRIMARY KEY,
    entity_id TEXT NOT NULL,
    counter_namespace TEXT NOT NULL,
    scope_key TEXT NOT NULL,
    window_kind TEXT NOT NULL CHECK (window_kind IN ('CALENDAR_MONTH','FISCAL_YEAR','SLIDING_24H','SLIDING_7D','SLIDING_30D','ANNIVERSARY','LIFETIME')),
    limit_minor BIGINT NOT NULL,
    unit_code TEXT NOT NULL,
    unit_scale SMALLINT NOT NULL DEFAULT 0,
    allow_negative_floor_minor BIGINT NOT NULL DEFAULT 0,
    breach_action TEXT NOT NULL DEFAULT 'STAGE' CHECK (breach_action IN ('BLOCK','STAGE','WARN')),
    parent_scope_key TEXT,
    valid_to_utc TIMESTAMPTZ,
    valid_from_seq BIGINT NOT NULL,
    valid_to_seq BIGINT
);
CREATE INDEX IF NOT EXISTS idx_qpol_lookup ON quota_policy (entity_id, counter_namespace, scope_key, valid_from_seq DESC);
DROP TRIGGER IF EXISTS trg_qpol_temporal ON quota_policy;
CREATE TRIGGER trg_qpol_temporal BEFORE UPDATE OR DELETE ON quota_policy FOR EACH ROW EXECUTE FUNCTION fn_t1_temporal_guard();

CREATE TABLE IF NOT EXISTS quota_ledger_entry (
    q_entry_id UUID PRIMARY KEY,
    entity_id TEXT NOT NULL,
    counter_namespace TEXT NOT NULL,
    scope_key TEXT NOT NULL,
    unit_code TEXT NOT NULL,
    unit_scale SMALLINT NOT NULL DEFAULT 0,
    delta_minor BIGINT NOT NULL,
    entry_kind TEXT NOT NULL CHECK (entry_kind IN ('CONSUME','RESERVE','RELEASE','ADJUST')),
    recorded_at TIMESTAMPTZ NOT NULL,
    recorded_seq BIGINT NOT NULL,
    authority_act_id UUID NOT NULL REFERENCES t3.sealed_act(act_id)
);
CREATE INDEX IF NOT EXISTS idx_qle_sliding ON quota_ledger_entry (entity_id, counter_namespace, scope_key, recorded_at DESC);
DROP TRIGGER IF EXISTS trg_qle_immutable ON quota_ledger_entry;
CREATE TRIGGER trg_qle_immutable BEFORE UPDATE OR DELETE ON quota_ledger_entry FOR EACH ROW EXECUTE FUNCTION fn_forbid_mutation();

-- ============================================================================
-- PUBLIC SCHEMA — REBUILDABLE DERIVED TABLES (6 base tables, fillfactor=70)
-- ============================================================================

CREATE TABLE IF NOT EXISTS record_head (
    entity_id TEXT NOT NULL,
    record_type TEXT NOT NULL,
    record_id UUID NOT NULL,
    head_event_id UUID NOT NULL,
    head_attributed_period TEXT NOT NULL,
    version_no INTEGER NOT NULL,
    status TEXT NOT NULL,
    compartment_id TEXT NOT NULL,
    derived_wall_set TEXT[] NOT NULL DEFAULT '{}',
    effective_fence_tags TEXT[] NOT NULL DEFAULT '{}',
    content_sha256 TEXT NOT NULL,
    payload_json JSONB NOT NULL,
    redacted_slots TEXT[] NOT NULL DEFAULT '{}',
    updated_at_seq BIGINT NOT NULL,
    PRIMARY KEY (entity_id, record_type, record_id)
) WITH (fillfactor = 70);
CREATE INDEX IF NOT EXISTS idx_rhead_wall ON record_head (entity_id, compartment_id) WHERE status <> 'REVOKED';

CREATE TABLE IF NOT EXISTS balance_current (
    entity_id TEXT NOT NULL,
    book_id TEXT NOT NULL DEFAULT 'STATUTORY',
    resource_class TEXT NOT NULL CHECK (resource_class IN ('CURRENCY', 'INVENTORY_LOT')),
    item_id TEXT NOT NULL DEFAULT '',
    lot_id TEXT NOT NULL DEFAULT '',
    account_or_bin_id TEXT NOT NULL,
    stock_status TEXT NOT NULL,
    unit_code TEXT NOT NULL,
    unit_scale SMALLINT NOT NULL DEFAULT 0,
    functional_currency TEXT NOT NULL DEFAULT 'KRW',
    txn_balance BIGINT NOT NULL DEFAULT 0,
    functional_balance BIGINT NOT NULL DEFAULT 0,
    allow_negative_bin BOOLEAN NOT NULL DEFAULT FALSE,
    updated_at_seq BIGINT NOT NULL,
    PRIMARY KEY (entity_id, book_id, resource_class, item_id, lot_id, account_or_bin_id, stock_status, unit_code, unit_scale, functional_currency),
    CHECK (resource_class <> 'INVENTORY_LOT' OR allow_negative_bin OR txn_balance >= 0)
) WITH (fillfactor = 70);

CREATE TABLE IF NOT EXISTS balance_period (
    entity_id TEXT NOT NULL,
    book_id TEXT NOT NULL DEFAULT 'STATUTORY',
    period_id TEXT NOT NULL,
    resource_class TEXT NOT NULL,
    account_or_bin_id TEXT NOT NULL,
    unit_code TEXT NOT NULL,
    unit_scale SMALLINT NOT NULL DEFAULT 0,
    functional_currency TEXT NOT NULL DEFAULT 'KRW',
    txn_balance BIGINT NOT NULL DEFAULT 0,
    functional_balance BIGINT NOT NULL DEFAULT 0,
    updated_at_seq BIGINT NOT NULL,
    PRIMARY KEY (entity_id, book_id, period_id, resource_class, account_or_bin_id, unit_code, unit_scale, functional_currency)
) WITH (fillfactor = 70);

CREATE TABLE IF NOT EXISTS record_unique_lock (
    entity_id TEXT NOT NULL,
    lock_namespace TEXT NOT NULL,
    lock_key TEXT NOT NULL,
    holder_record_type TEXT NOT NULL,
    holder_record_id UUID NOT NULL,
    updated_at_seq BIGINT NOT NULL,
    PRIMARY KEY (entity_id, lock_namespace, lock_key)
) WITH (fillfactor = 70);

CREATE TABLE IF NOT EXISTS quota_counter (
    entity_id TEXT NOT NULL,
    counter_namespace TEXT NOT NULL,
    scope_key TEXT NOT NULL,
    window_bucket TEXT NOT NULL,
    unit_code TEXT NOT NULL,
    unit_scale SMALLINT NOT NULL DEFAULT 0,
    committed_minor BIGINT NOT NULL DEFAULT 0,
    reserved_minor BIGINT NOT NULL DEFAULT 0,
    tx_count INTEGER NOT NULL DEFAULT 0,
    updated_at_seq BIGINT NOT NULL,
    PRIMARY KEY (entity_id, counter_namespace, scope_key, window_bucket, unit_code, unit_scale)
) WITH (fillfactor = 70);

CREATE TABLE IF NOT EXISTS mirror_sync_watermark (
    entity_id TEXT NOT NULL,
    subledger_domain TEXT NOT NULL,
    synced_through_ts TIMESTAMPTZ NOT NULL,
    max_staleness_seconds INTEGER NOT NULL DEFAULT 7200,
    PRIMARY KEY (entity_id, subledger_domain)
);

-- ============================================================================
-- PUBLIC SCHEMA — TEMPORAL T1 IDENTITY, CREDENTIALS, ORG GRAPH & RECOVERY (10)
-- ============================================================================

CREATE TABLE IF NOT EXISTS t1_legal_entity (
    row_id UUID PRIMARY KEY,
    entity_id TEXT NOT NULL,
    jurisdiction_code TEXT NOT NULL DEFAULT 'KR',
    functional_currency TEXT NOT NULL DEFAULT 'KRW',
    functional_minor_unit_scale SMALLINT NOT NULL DEFAULT 0,
    external_reg_ids_json JSONB NOT NULL DEFAULT '{}'::jsonb,
    iana_timezone TEXT NOT NULL DEFAULT 'Asia/Seoul',
    fiscal_year_end_mmdd TEXT NOT NULL DEFAULT '12-31',
    subledger_modes_json JSONB NOT NULL DEFAULT '{"gl":"BESIDE_ERP_OVERLAY","inventory":"BESIDE_ERP_OVERLAY","costing":"BESIDE_ERP_OVERLAY","payroll":"BESIDE_ERP_OVERLAY"}'::jsonb,
    required_packs TEXT[] NOT NULL DEFAULT '{}',
    attributes_json JSONB NOT NULL DEFAULT '{}'::jsonb,
    valid_from_seq BIGINT NOT NULL,
    valid_to_seq BIGINT
);
CREATE INDEX IF NOT EXISTS idx_t1_le ON t1_legal_entity (entity_id, valid_from_seq DESC);
DROP TRIGGER IF EXISTS trg_t1_le ON t1_legal_entity;
CREATE TRIGGER trg_t1_le BEFORE UPDATE OR DELETE ON t1_legal_entity FOR EACH ROW EXECUTE FUNCTION fn_t1_temporal_guard();

CREATE TABLE IF NOT EXISTS t1_counterparty (
    row_id UUID PRIMARY KEY,
    party_id TEXT NOT NULL,
    entity_id TEXT NOT NULL,
    external_reg_ids_json JSONB NOT NULL DEFAULT '{}'::jsonb,
    canonical_name TEXT NOT NULL,
    alias_names TEXT[] NOT NULL DEFAULT '{}',
    party_roles TEXT[] NOT NULL DEFAULT '{}',
    bank_master_ref TEXT,
    attributes_json JSONB NOT NULL DEFAULT '{}'::jsonb,
    pii_contact_tokens TEXT[] NOT NULL DEFAULT '{}',
    valid_from_seq BIGINT NOT NULL,
    valid_to_seq BIGINT
);
CREATE INDEX IF NOT EXISTS idx_t1_cp ON t1_counterparty (entity_id, party_id, valid_from_seq DESC);
DROP TRIGGER IF EXISTS trg_t1_cp ON t1_counterparty;
CREATE TRIGGER trg_t1_cp BEFORE UPDATE OR DELETE ON t1_counterparty FOR EACH ROW EXECUTE FUNCTION fn_t1_temporal_guard();

CREATE TABLE IF NOT EXISTS t1_item (
    row_id UUID PRIMARY KEY,
    item_id TEXT NOT NULL,
    entity_id TEXT NOT NULL,
    sku_code TEXT NOT NULL,
    alias_skus TEXT[] NOT NULL DEFAULT '{}',
    unit_of_measure TEXT NOT NULL DEFAULT 'EA',
    unit_scale SMALLINT NOT NULL DEFAULT 0,
    default_fence_tags TEXT[] NOT NULL DEFAULT '{}',
    attributes_json JSONB NOT NULL DEFAULT '{}'::jsonb,
    valid_from_seq BIGINT NOT NULL,
    valid_to_seq BIGINT
);
CREATE INDEX IF NOT EXISTS idx_t1_item ON t1_item (entity_id, item_id, valid_from_seq DESC);
DROP TRIGGER IF EXISTS trg_t1_item ON t1_item;
CREATE TRIGGER trg_t1_item BEFORE UPDATE OR DELETE ON t1_item FOR EACH ROW EXECUTE FUNCTION fn_t1_temporal_guard();

CREATE TABLE IF NOT EXISTS t1_org_seat (
    row_id UUID PRIMARY KEY,
    seat_id TEXT NOT NULL,
    entity_id TEXT NOT NULL,
    seat_code TEXT NOT NULL,
    seat_kind TEXT NOT NULL CHECK (seat_kind IN ('INDIVIDUAL_SEAT', 'BODY_COMMITTEE')),
    parent_edges_json JSONB NOT NULL DEFAULT '[]'::jsonb,
    compartment_ids TEXT[] NOT NULL DEFAULT '{}',
    role_tags TEXT[] NOT NULL DEFAULT '{}',
    quorum_fn_id TEXT,
    external_privilege_tags TEXT[] NOT NULL DEFAULT '{}',
    status TEXT NOT NULL CHECK (status IN ('ACTIVE', 'ABOLISHED')),
    valid_from_seq BIGINT NOT NULL,
    valid_to_seq BIGINT,
    CONSTRAINT chk_seat_no_ai_prefix CHECK (seat_id !~* '^(AI_|AGENT_)')
);
CREATE INDEX IF NOT EXISTS idx_t1_seat ON t1_org_seat (entity_id, seat_id, valid_from_seq DESC);
DROP TRIGGER IF EXISTS trg_t1_seat ON t1_org_seat;
CREATE TRIGGER trg_t1_seat BEFORE UPDATE OR DELETE ON t1_org_seat FOR EACH ROW EXECUTE FUNCTION fn_t1_temporal_guard();

CREATE TABLE IF NOT EXISTS t1_person_credential (
    row_id UUID PRIMARY KEY,
    entity_id TEXT NOT NULL,
    person_token_id TEXT NOT NULL,
    principal_key_id TEXT NOT NULL,
    hw_key_id TEXT NOT NULL,
    key_alg TEXT NOT NULL DEFAULT 'ML_DSA_65_HYBRID_HMAC',
    status TEXT NOT NULL DEFAULT 'ACTIVE' CHECK (status IN ('ACTIVE', 'REVOKED')),
    valid_from_seq BIGINT NOT NULL,
    valid_to_seq BIGINT,
    CONSTRAINT chk_cred_no_ai_approver CHECK (
        person_token_id !~* '^(AI_|AGENT_)' AND principal_key_id !~* '^(AI_|AGENT_)'
    )
);
CREATE INDEX IF NOT EXISTS idx_t1_cred ON t1_person_credential (entity_id, person_token_id, valid_from_seq DESC);
DROP TRIGGER IF EXISTS trg_t1_cred ON t1_person_credential;
CREATE TRIGGER trg_t1_cred BEFORE UPDATE OR DELETE ON t1_person_credential FOR EACH ROW EXECUTE FUNCTION fn_t1_temporal_guard();

CREATE TABLE IF NOT EXISTS t1_seat_holding (
    row_id UUID PRIMARY KEY,
    holding_id TEXT NOT NULL,
    entity_id TEXT NOT NULL,
    seat_id TEXT NOT NULL,
    person_token_id TEXT NOT NULL,
    principal_key_id TEXT NOT NULL,
    holding_type TEXT NOT NULL DEFAULT 'PRIMARY',
    effective_from_utc TIMESTAMPTZ NOT NULL DEFAULT '1970-01-01T00:00:00Z',
    valid_to_utc TIMESTAMPTZ,
    valid_from_seq BIGINT NOT NULL,
    valid_to_seq BIGINT,
    CONSTRAINT chk_holding_no_ai_approver CHECK (
        person_token_id !~* '^(AI_|AGENT_)'
        AND principal_key_id !~* '^(AI_|AGENT_)'
        AND seat_id !~* '^(AI_|AGENT_)'
    )
);
CREATE INDEX IF NOT EXISTS idx_t1_hold ON t1_seat_holding (entity_id, seat_id, valid_from_seq DESC);
DROP TRIGGER IF EXISTS trg_t1_hold ON t1_seat_holding;
CREATE TRIGGER trg_t1_hold BEFORE UPDATE OR DELETE ON t1_seat_holding FOR EACH ROW EXECUTE FUNCTION fn_t1_temporal_guard();

CREATE TABLE IF NOT EXISTS t1_delegation (
    row_id UUID PRIMARY KEY,
    delegation_id TEXT NOT NULL,
    entity_id TEXT NOT NULL,
    from_seat_id TEXT NOT NULL,
    to_seat_id TEXT NOT NULL,
    granted_by_person TEXT NOT NULL,
    allowed_scopes_json JSONB NOT NULL,
    is_financial BOOLEAN NOT NULL DEFAULT TRUE,
    max_amount_minor BIGINT NOT NULL,
    currency_code TEXT NOT NULL DEFAULT 'KRW',
    minor_unit_scale SMALLINT NOT NULL DEFAULT 0,
    valid_from_utc TIMESTAMPTZ NOT NULL,
    valid_to_utc TIMESTAMPTZ NOT NULL,
    valid_from_seq BIGINT NOT NULL,
    valid_to_seq BIGINT,
    CONSTRAINT chk_del_no_ai_approver CHECK (
        granted_by_person !~* '^(AI_|AGENT_)'
        AND from_seat_id !~* '^(AI_|AGENT_)'
        AND to_seat_id !~* '^(AI_|AGENT_)'
    )
);
CREATE INDEX IF NOT EXISTS idx_t1_del ON t1_delegation (entity_id, from_seat_id, to_seat_id, valid_from_seq DESC);
DROP TRIGGER IF EXISTS trg_t1_del ON t1_delegation;
CREATE TRIGGER trg_t1_del BEFORE UPDATE OR DELETE ON t1_delegation FOR EACH ROW EXECUTE FUNCTION fn_t1_temporal_guard();

CREATE TABLE IF NOT EXISTS t1_agent_identity (
    row_id UUID PRIMARY KEY,
    agent_id TEXT NOT NULL,
    entity_id TEXT NOT NULL,
    module_id TEXT NOT NULL,
    sponsor_seat_id TEXT NOT NULL,
    agent_origin_class TEXT NOT NULL DEFAULT 'INTERNAL_FIRST_PARTY'
        CHECK (agent_origin_class IN ('INTERNAL_FIRST_PARTY', 'INTERNAL_CUSTOMER_THIRD_PARTY', 'EXTERNAL_COUNTERPARTY_DMZ')),
    capability_policy_json JSONB NOT NULL DEFAULT '{}'::jsonb,
    max_auto_commit BOOLEAN NOT NULL DEFAULT FALSE,
    status TEXT NOT NULL CHECK (status IN ('ACTIVE', 'SUSPENDED_SEAT_CHANGE', 'REVOKED')),
    valid_from_seq BIGINT NOT NULL,
    valid_to_seq BIGINT
);
CREATE INDEX IF NOT EXISTS idx_t1_agent ON t1_agent_identity (entity_id, agent_id, valid_from_seq DESC);
DROP TRIGGER IF EXISTS trg_t1_agent ON t1_agent_identity;
CREATE TRIGGER trg_t1_agent BEFORE UPDATE OR DELETE ON t1_agent_identity FOR EACH ROW EXECUTE FUNCTION fn_t1_temporal_guard();

CREATE TABLE IF NOT EXISTS t1_entity_pack_pin (
    row_id UUID PRIMARY KEY,
    entity_id TEXT NOT NULL,
    pack_id TEXT NOT NULL,
    pack_semver TEXT NOT NULL,
    manifest_sha256 TEXT NOT NULL,
    ir_ast_json JSONB,
    smt_proof_receipt_json JSONB,
    source_artifact_evidence_id UUID,
    status TEXT NOT NULL DEFAULT 'ACTIVE' CHECK (status IN ('ACTIVE','ARCHIVED')),
    valid_from_seq BIGINT NOT NULL,
    valid_to_seq BIGINT
);
DROP TRIGGER IF EXISTS trg_t1_ppin ON t1_entity_pack_pin;
CREATE TRIGGER trg_t1_ppin BEFORE UPDATE OR DELETE ON t1_entity_pack_pin FOR EACH ROW EXECUTE FUNCTION fn_t1_temporal_guard();

CREATE TABLE IF NOT EXISTS t1_recovery_quorum (
    row_id UUID PRIMARY KEY,
    entity_id TEXT NOT NULL,
    quorum_id TEXT NOT NULL,
    recovery_seat_ids TEXT[] NOT NULL CHECK (cardinality(recovery_seat_ids) >= 3),
    min_approvals SMALLINT NOT NULL DEFAULT 2 CHECK (min_approvals >= 2),
    timelock_hours INTEGER NOT NULL DEFAULT 24 CHECK (timelock_hours >= 24),
    status TEXT NOT NULL DEFAULT 'ACTIVE' CHECK (status IN ('ACTIVE', 'SUPERSEDED', 'REVOKED')),
    valid_from_seq BIGINT NOT NULL,
    valid_to_seq BIGINT,
    CHECK (min_approvals <= cardinality(recovery_seat_ids))
);
CREATE INDEX IF NOT EXISTS idx_t1_recq ON t1_recovery_quorum (entity_id, quorum_id, valid_from_seq DESC);
DROP TRIGGER IF EXISTS trg_t1_recq ON t1_recovery_quorum;
CREATE TRIGGER trg_t1_recq BEFORE UPDATE OR DELETE ON t1_recovery_quorum FOR EACH ROW EXECUTE FUNCTION fn_t1_temporal_guard();

-- ============================================================================
-- PUBLIC SCHEMA — POLICY, ENTITLEMENT & SANDBOX CHECKPOINT (5 base tables)
-- ============================================================================

CREATE TABLE IF NOT EXISTS b3a_policy_rule (
    row_id UUID PRIMARY KEY,
    rule_id TEXT NOT NULL,
    entity_id TEXT NOT NULL,
    tier TEXT NOT NULL CHECK (tier IN ('TIER_1_LAW','TIER_2_SECURITY_FENCE','TIER_3_CEO_CROSS_PACK','TIER_4_DIVISION')),
    law_or_crutch_tag TEXT NOT NULL DEFAULT 'CRUTCH' CHECK (law_or_crutch_tag IN ('LAW','CRUTCH')),
    hardness TEXT NOT NULL DEFAULT 'POLICY_HARD' CHECK (hardness IN ('STATUTORY_HARD','POLICY_HARD','SOFT_GOAL')),
    lifecycle_state TEXT NOT NULL CHECK (lifecycle_state IN ('PROPOSED','SHADOW_EVAL','STAGED_UNVERIFIED','ACTIVE','SUPERSEDED','REVOKED','EXPIRED')),
    ratification_channel TEXT NOT NULL DEFAULT 'FORMAL_POLICY_APPROVAL'
        CHECK (ratification_channel IN ('FORMAL_POLICY_APPROVAL','APPROVAL_CARD_ONETAP')),
    precedent_domain TEXT NOT NULL DEFAULT 'GENERAL'
        CHECK (precedent_domain IN ('GENERAL','TEAM_OPERATING_PREFERENCE','STATUTORY_POLICY','AUTHORITY_MATRIX')),
    contract_bound TEXT NOT NULL DEFAULT 'NONE' CHECK (contract_bound IN ('MSA_ACTIVE','NONE')),
    taint_verified_clean BOOLEAN NOT NULL DEFAULT FALSE,
    created_by_seat_id TEXT,
    source_approval_act_id UUID REFERENCES t3.sealed_act(act_id),
    source_event_id UUID,
    revoked_by_act_id UUID REFERENCES t3.sealed_act(act_id),
    compartment_ids TEXT[] NOT NULL DEFAULT '{}',
    scope_filter_json JSONB NOT NULL DEFAULT '{}'::jsonb,
    write_gate_lane TEXT NOT NULL DEFAULT 'STAGE_5C_DEPT'
        CHECK (write_gate_lane IN ('COMMIT_5A','COMMIT_5B','STAGE_5C_DEPT','STAGE_5D_EXEC_2FA','BLOCK')),
    effective_occurred_from DATE,
    effective_occurred_to DATE,
    statutory_citation_ref TEXT,
    overrides_rule_ids TEXT[] NOT NULL DEFAULT '{}',
    ir_ast_json JSONB,
    smt_proof_receipt_json JSONB,
    source_artifact_evidence_id UUID,
    predicate_json JSONB NOT NULL,
    effect_json JSONB NOT NULL,
    phase_rank INTEGER NOT NULL DEFAULT 10,
    valid_from_seq BIGINT NOT NULL,
    valid_to_seq BIGINT,
    CONSTRAINT chk_b07_onetap_fences CHECK (
        ratification_channel <> 'APPROVAL_CARD_ONETAP'
        OR (
            tier = 'TIER_4_DIVISION'
            AND precedent_domain = 'TEAM_OPERATING_PREFERENCE'
            AND contract_bound = 'NONE'
            AND taint_verified_clean = TRUE
            AND created_by_seat_id IS NOT NULL
            AND btrim(created_by_seat_id) <> ''
            AND created_by_seat_id !~* '^(AI_|AGENT_)'
            AND source_approval_act_id IS NOT NULL
            AND effective_occurred_from IS NOT NULL
            AND effective_occurred_to IS NOT NULL
            AND effective_occurred_to >= effective_occurred_from
            AND effective_occurred_to <= (effective_occurred_from + 180)
            AND write_gate_lane NOT IN ('COMMIT_5A', 'COMMIT_5B')
            AND jsonb_typeof(scope_filter_json) = 'object'
            AND scope_filter_json <> '{}'::jsonb
            AND (scope_filter_json - ARRAY['party_id', 'item_id', 'sku_group', 'compartment_id']) = '{}'::jsonb
            AND (NOT (scope_filter_json ? 'party_id')       OR (jsonb_typeof(scope_filter_json -> 'party_id') = 'string'       AND lower(btrim(scope_filter_json ->> 'party_id'))       NOT IN ('', '*', '%', 'all', 'entity_wide')))
            AND (NOT (scope_filter_json ? 'item_id')        OR (jsonb_typeof(scope_filter_json -> 'item_id') = 'string'        AND lower(btrim(scope_filter_json ->> 'item_id'))        NOT IN ('', '*', '%', 'all', 'entity_wide')))
            AND (NOT (scope_filter_json ? 'sku_group')      OR (jsonb_typeof(scope_filter_json -> 'sku_group') = 'string'      AND lower(btrim(scope_filter_json ->> 'sku_group'))      NOT IN ('', '*', '%', 'all', 'entity_wide')))
            AND (NOT (scope_filter_json ? 'compartment_id') OR (jsonb_typeof(scope_filter_json -> 'compartment_id') = 'string' AND lower(btrim(scope_filter_json ->> 'compartment_id')) NOT IN ('', '*', '%', 'all', 'entity_wide')))
        )
    )
);
CREATE INDEX IF NOT EXISTS idx_b3a_rule ON b3a_policy_rule (entity_id, lifecycle_state, valid_from_seq DESC);
CREATE INDEX IF NOT EXISTS idx_b3a_source_ev ON b3a_policy_rule (entity_id, source_event_id) WHERE source_event_id IS NOT NULL;
DROP TRIGGER IF EXISTS trg_b3a_rule ON b3a_policy_rule;
CREATE TRIGGER trg_b3a_rule BEFORE UPDATE OR DELETE ON b3a_policy_rule FOR EACH ROW EXECUTE FUNCTION fn_t1_temporal_guard();

CREATE TABLE IF NOT EXISTS b3a_authority_matrix (
    row_id UUID PRIMARY KEY,
    entity_id TEXT NOT NULL,
    seat_id TEXT NOT NULL,
    org_unit_id TEXT,
    pack_id TEXT NOT NULL,
    record_type TEXT NOT NULL,
    transition_edge TEXT,
    max_amount_minor BIGINT NOT NULL,
    max_24h_amount_minor BIGINT NOT NULL DEFAULT 9223372036854775807,
    currency_code TEXT NOT NULL DEFAULT 'KRW',
    minor_unit_scale SMALLINT NOT NULL DEFAULT 0,
    valid_from_seq BIGINT NOT NULL,
    valid_to_seq BIGINT,
    CONSTRAINT chk_am_no_ai_approver CHECK (seat_id !~* '^(AI_|AGENT_)')
);
CREATE INDEX IF NOT EXISTS idx_b3a_am ON b3a_authority_matrix (entity_id, seat_id, pack_id, record_type, valid_from_seq DESC);
DROP TRIGGER IF EXISTS trg_b3a_am ON b3a_authority_matrix;
CREATE TRIGGER trg_b3a_am BEFORE UPDATE OR DELETE ON b3a_authority_matrix FOR EACH ROW EXECUTE FUNCTION fn_t1_temporal_guard();

CREATE TABLE IF NOT EXISTS b3a_blanket_mandate (
    row_id UUID PRIMARY KEY,
    mandate_id TEXT NOT NULL,
    parent_mandate_id TEXT,
    entity_id TEXT NOT NULL,
    pack_id TEXT NOT NULL,
    module_id TEXT NOT NULL,
    record_type TEXT NOT NULL,
    cash_direction TEXT NOT NULL,
    approved_party_ids TEXT[] NOT NULL,
    approved_item_ids TEXT[],
    price_tolerance_bps INTEGER NOT NULL DEFAULT 0,
    per_tx_cap_minor BIGINT NOT NULL,
    rolling_cap_minor BIGINT NOT NULL,
    currency_code TEXT NOT NULL DEFAULT 'KRW',
    minor_unit_scale SMALLINT NOT NULL DEFAULT 0,
    window_kind TEXT NOT NULL DEFAULT 'SLIDING_30D',
    valid_to_utc TIMESTAMPTZ,
    valid_from_seq BIGINT NOT NULL,
    valid_to_seq BIGINT
);
CREATE INDEX IF NOT EXISTS idx_b3a_bm ON b3a_blanket_mandate (entity_id, pack_id, record_type, valid_from_seq DESC);
DROP TRIGGER IF EXISTS trg_b3a_bm ON b3a_blanket_mandate;
CREATE TRIGGER trg_b3a_bm BEFORE UPDATE OR DELETE ON b3a_blanket_mandate FOR EACH ROW EXECUTE FUNCTION fn_t1_temporal_guard();

CREATE TABLE IF NOT EXISTS entitlement_module (
    row_id UUID PRIMARY KEY,
    entity_id TEXT NOT NULL,
    module_id TEXT NOT NULL,
    pack_id TEXT NOT NULL,
    subledger_domain TEXT NOT NULL DEFAULT 'non_ledger',
    owner_seat_id TEXT NOT NULL,
    activation_state TEXT NOT NULL CHECK (activation_state IN ('OFF','SHADOW','LIVE','FROZEN_KILL_SWITCH')),
    oracle_class TEXT NOT NULL DEFAULT 'INTERNAL_STATE' CHECK (oracle_class IN ('EXTERNAL_ORACLE','INTERNAL_STATE','EXPERT_SAMPLED')),
    eval_rung TEXT NOT NULL DEFAULT 'RUNG_2_DRAFT' CHECK (eval_rung IN ('RUNG_1_READ','RUNG_2_DRAFT','RUNG_3_AUTO_STATUTORY')),
    autonomy_policy_class TEXT NOT NULL DEFAULT 'LAW_PHYSICS_PERMANENT'
        CHECK (autonomy_policy_class IN ('ORACLE_ELIGIBLE','LAW_PHYSICS_PERMANENT','OUTCOME_GATED_CRUTCH')),
    graduated_action_specs TEXT[] NOT NULL DEFAULT '{}',
    graduation_evidence_json JSONB,
    eval_passed BOOLEAN NOT NULL DEFAULT FALSE,
    ledger_mode_compatibility TEXT NOT NULL DEFAULT 'BESIDE_ERP_DRAFT_OK'
        CHECK (ledger_mode_compatibility IN ('BESIDE_ERP_READ_ONLY','BESIDE_ERP_DRAFT_OK','FULL_GL_ONLY')),
    valid_from_seq BIGINT NOT NULL,
    valid_to_seq BIGINT,
    CONSTRAINT chk_a04_entitlement_fences CHECK (
        (oracle_class <> 'EXPERT_SAMPLED' OR autonomy_policy_class IN ('LAW_PHYSICS_PERMANENT', 'OUTCOME_GATED_CRUTCH'))
        AND (oracle_class <> 'EXPERT_SAMPLED' OR eval_rung IN ('RUNG_1_READ', 'RUNG_2_DRAFT'))
        AND (autonomy_policy_class <> 'LAW_PHYSICS_PERMANENT' OR (cardinality(graduated_action_specs) = 0 AND eval_rung IN ('RUNG_1_READ', 'RUNG_2_DRAFT')))
        AND (cardinality(graduated_action_specs) = 0 OR (autonomy_policy_class = 'OUTCOME_GATED_CRUTCH' AND graduation_evidence_json IS NOT NULL))
    )
);
CREATE INDEX IF NOT EXISTS idx_ent_mod ON entitlement_module (entity_id, module_id, valid_from_seq DESC);
DROP TRIGGER IF EXISTS trg_ent_mod ON entitlement_module;
CREATE TRIGGER trg_ent_mod BEFORE UPDATE OR DELETE ON entitlement_module FOR EACH ROW EXECUTE FUNCTION fn_t1_temporal_guard();

CREATE TABLE IF NOT EXISTS workflow_checkpoint (
    workflow_id TEXT NOT NULL,
    step_id TEXT NOT NULL,
    entity_id TEXT NOT NULL,
    pinned_read_seq BIGINT,
    output_json JSONB NOT NULL,
    watermark_json JSONB NOT NULL,
    wake_subscriptions_json JSONB NOT NULL DEFAULT '[]'::jsonb CHECK (jsonb_typeof(wake_subscriptions_json) = 'array'),
    created_at_utc TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (workflow_id, step_id),
    CONSTRAINT chk_wf_no_provider_thread_id CHECK (
        NOT (output_json ?| ARRAY['thread_id','openai_thread_id','claude_session_id','provider_thread_id'])
    )
);
CREATE INDEX IF NOT EXISTS idx_wf_chk_entity ON workflow_checkpoint (entity_id, pinned_read_seq);

-- Read-only projection view for l0_pack_reader (relkind = 'v', not a base table)
CREATE OR REPLACE VIEW v_pack_compartment_records AS
SELECT
    entity_id,
    record_type,
    record_id,
    head_event_id,
    head_attributed_period,
    version_no,
    status,
    compartment_id,
    derived_wall_set,
    effective_fence_tags,
    content_sha256,
    updated_at_seq
FROM record_head
WHERE status <> 'REVOKED';

-- Out-of-band Partition Pre-Provisioner (NEVER invoked on commit hot path)
CREATE OR REPLACE FUNCTION fn_ensure_period_partitions(p_period TEXT) RETURNS VOID LANGUAGE plpgsql AS $$
DECLARE
    v_sfx TEXT := regexp_replace(p_period, '[^A-Za-z0-9]', '_', 'g');
BEGIN
    IF p_period !~ '^[0-9]{4}-(0[1-9]|1[0-2])(-ADJ[1-9][0-9]?)?$' THEN
        RAISE EXCEPTION 'ERR_INVALID_ATTRIBUTED_PERIOD: %', p_period;
    END IF;
    PERFORM set_config('lock_timeout', '2s', true);
    EXECUTE format('CREATE TABLE IF NOT EXISTS event_p_%s PARTITION OF event FOR VALUES IN (%L)', v_sfx, p_period);
    EXECUTE format('CREATE TABLE IF NOT EXISTS ledger_leg_p_%s PARTITION OF ledger_leg FOR VALUES IN (%L)', v_sfx, p_period);
    EXECUTE format('CREATE TABLE IF NOT EXISTS lot_genealogy_p_%s PARTITION OF lot_genealogy FOR VALUES IN (%L)', v_sfx, p_period);
END;
$$;

-- Lock-free partition existence probe (AccessShareLock on pg_class only; zero DDL)
CREATE OR REPLACE FUNCTION fn_period_partitions_provisioned(p_period TEXT) RETURNS BOOLEAN LANGUAGE sql STABLE AS $$
    SELECT (
        to_regclass(format('public.event_p_%s', regexp_replace(p_period, '[^A-Za-z0-9]', '_', 'g'))) IS NOT NULL
        AND to_regclass(format('public.ledger_leg_p_%s', regexp_replace(p_period, '[^A-Za-z0-9]', '_', 'g'))) IS NOT NULL
        AND to_regclass(format('public.lot_genealogy_p_%s', regexp_replace(p_period, '[^A-Za-z0-9]', '_', 'g'))) IS NOT NULL
    );
$$;

-- Zero-PII Logical WAL Publication (excludes text_envelopes_json, payload_json free text, actor_ref & all pii_vault.*)
DROP PUBLICATION IF EXISTS b1_causal_stream;
CREATE PUBLICATION b1_causal_stream FOR TABLE
    event (
        event_id, core_schema_version, entity_id, chain_id, recorded_seq, recorded_at,
        occurred_on, governing_contract_signed_on, attributed_period, book_id, pack_id,
        record_type, record_id, version_no, status, compartment_id, parent_event_id,
        causal_root_event_id, causal_hop_depth, target_ref, intervention_tag,
        pinned_read_seq, zk_leaf_sha256, content_sha256, authority_act_id
    ),
    ledger_leg (
        leg_id, entity_id, recorded_seq, occurred_on, attributed_period, book_id,
        event_id, compartment_id, resource_class, item_id, lot_id, account_or_bin_id,
        stock_status, unit_code, unit_scale, functional_currency, txn_amount,
        functional_amount, party_id, order_or_project_id, org_unit_id, cost_center_id,
        is_cash_leg, anchor_ref_idx, zk_leaf_sha256, authority_act_id
    ),
    lot_genealogy (
        edge_id, entity_id, recorded_seq, occurred_on, attributed_period, event_id,
        consumed_item_id, consumed_lot_id, consumed_unit_code, consumed_unit_scale,
        produced_item_id, produced_lot_id, produced_unit_code, produced_unit_scale,
        consumed_qty, produced_qty, is_reversal, reversal_of_edge_id, anchor_ref_idx
    ),
    leg_settlement_alloc (
        alloc_id, entity_id, recorded_seq, occurred_on, attributed_period, event_id,
        settling_leg_period, settling_leg_id, settled_leg_period, settled_leg_id,
        unit_code, unit_scale, functional_currency, allocated_txn_amount,
        allocated_functional_amount, realized_fx_gain_loss_minor, is_cash_settlement,
        is_reversal, authority_act_id
    ),
    record_link (
        link_id, entity_id, recorded_seq, occurred_on, attributed_period, event_id,
        from_record_type, from_record_id, to_record_type, to_record_id, link_kind,
        allocated_qty_minor, unit_code, unit_scale, is_reversal, reversal_of_link_id,
        compartment_id, authority_act_id
    )
WITH (publish_via_partition_root = true);
