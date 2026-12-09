-- Wave-1 Additive Migration for :cpa-verifier (외감법 §21 Read-Only Auditor Isolation)
-- Strictly additive: ZERO mutations to core-layer0 schema_v52.sql or its 41 base tables.
-- Creates isolated `audit_ro` schema with security_barrier zero-PII views and least-privilege `l0_auditor_readonly` role.

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'l0_auditor_readonly') THEN
        CREATE ROLE l0_auditor_readonly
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

ALTER ROLE l0_auditor_readonly SET default_transaction_read_only = on;

CREATE SCHEMA IF NOT EXISTS audit_ro;

-- ============================================================================
-- TRUSTED DB-BOUNDARY AUDITOR ENTITY AUTHORIZATION TABLE & CONTEXT SETTER
-- Enforces per-principal entity grants at the PostgreSQL boundary so ordinary
-- SQL `SET app.current_entity_id = '<other_entity>'` can NEVER authorize reads
-- for an ungranted legal entity.
-- ============================================================================

CREATE TABLE IF NOT EXISTS audit_ro.auditor_entity_grant (
    role_name TEXT NOT NULL,
    entity_id TEXT NOT NULL,
    active BOOLEAN NOT NULL DEFAULT TRUE,
    granted_at_utc TIMESTAMPTZ NOT NULL DEFAULT now(),
    revoked_at_utc TIMESTAMPTZ,
    PRIMARY KEY (role_name, entity_id)
);

ALTER TABLE audit_ro.auditor_entity_grant ENABLE ROW LEVEL SECURITY;
ALTER TABLE audit_ro.auditor_entity_grant FORCE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS pol_auditor_entity_grant_self_select ON audit_ro.auditor_entity_grant;
CREATE POLICY pol_auditor_entity_grant_self_select ON audit_ro.auditor_entity_grant
    FOR SELECT
    USING (role_name = current_user AND role_name = session_user);

CREATE OR REPLACE FUNCTION audit_ro.fn_set_auditor_entity_context(p_entity_id TEXT)
RETURNS TEXT
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, audit_ro
AS $$
DECLARE
    v_caller TEXT := session_user;
    v_eid TEXT := NULLIF(p_entity_id, '');
BEGIN
    IF v_eid IS NULL THEN
        PERFORM pg_catalog.set_config('app.current_entity_id', '', true);
        RETURN '';
    END IF;

    IF NOT EXISTS (
        SELECT 1
        FROM audit_ro.auditor_entity_grant g
        WHERE g.role_name = v_caller
          AND g.entity_id = v_eid
          AND g.active = TRUE
    ) THEN
        RAISE EXCEPTION 'ERR_AUDITOR_ENTITY_NOT_GRANTED: role % is not authorized for entity %', v_caller, v_eid
            USING ERRCODE = '42501';
    END IF;

    PERFORM pg_catalog.set_config('app.current_entity_id', v_eid, true);
    RETURN v_eid;
END;
$$;

-- ============================================================================
-- SECURITY-BARRIER ZERO-PII STATUTORY AUDIT VIEWS (relkind = 'v')
-- All views run with view-owner privileges and security_barrier = true so
-- entity-grant, compartment & HR Class-0 PII predicates evaluate BEFORE any
-- caller filters.
-- ============================================================================

CREATE OR REPLACE VIEW audit_ro.v_statutory_events
WITH (security_barrier = true) AS
SELECT
    e.event_id,
    e.core_schema_version,
    e.entity_id,
    e.chain_id,
    e.recorded_seq,
    e.recorded_at,
    e.occurred_on,
    e.governing_contract_signed_on,
    e.attributed_period,
    e.book_id,
    e.pack_id,
    e.pack_semver,
    e.payload_schema_version,
    e.record_type,
    e.record_id,
    e.version_no,
    e.status,
    e.authority_mode,
    e.compartment_id,
    e.derived_wall_set,
    e.security_fence_tags,
    e.parent_event_id,
    e.causal_root_event_id,
    e.causal_hop_depth,
    e.target_ref,
    e.violation_flags,
    e.declined_options_json,
    e.outcome_watch_json,
    e.intervention_tag,
    e.context_provenance_json,
    e.evidence_anchors_json,
    e.payload_json,
    e.text_envelopes_json,
    e.content_sha256,
    encode(e.zk_leaf_sha256, 'hex') AS zk_leaf_sha256_hex,
    e.actor_ref,
    e.taint_envelope,
    e.evidence_refs,
    e.prior_authority_act_ids,
    e.matched_mandate_ids,
    e.extracted_facts_json,
    e.authority_act_id
FROM public.event e
WHERE e.entity_id = NULLIF(current_setting('app.current_entity_id', true), '')
  AND EXISTS (
      SELECT 1
      FROM audit_ro.auditor_entity_grant _aeg
      WHERE _aeg.role_name = current_user
        AND _aeg.role_name = session_user
        AND _aeg.entity_id = e.entity_id
        AND _aeg.active = TRUE
  )
  AND lower(e.chain_id) NOT LIKE 'hr_%' AND lower(e.chain_id) NOT LIKE 'class0_hr%'
  AND e.compartment_id NOT IN ('HR_CLASS0_PII', 'CLASS0_HR_PII', 'HR_CONFIDENTIAL', 'HR_PAYROLL')
  AND NOT (e.security_fence_tags && ARRAY['CLASS0_HR_PII', 'HR_CLASS0_PII', 'PII_RESTRICTED'])
  AND NOT (COALESCE(e.derived_wall_set, ARRAY[]::TEXT[]) && ARRAY['HR_CLASS0_PII', 'CLASS0_HR_PII', 'HR_CONFIDENTIAL', 'HR_PAYROLL', 'PII_RESTRICTED'])
  AND (
      e.record_type <> 'sys.person_pii_erasure'
      OR EXISTS (
          SELECT 1
          FROM t3.sealed_act a_ok
          WHERE a_ok.entity_id = e.entity_id
            AND a_ok.act_id = e.authority_act_id
            AND lower(a_ok.chain_id) NOT LIKE 'hr_%'
            AND lower(a_ok.chain_id) NOT LIKE 'class0_hr%'
            AND lower(COALESCE(e.payload_json ->> 'token_id', e.payload_json ->> 'pii_token_id', '')) NOT LIKE 'pii_hr%'
            AND lower(COALESCE(e.payload_json ->> 'token_id', e.payload_json ->> 'pii_token_id', '')) NOT LIKE 'hr_%'
            AND upper(COALESCE(e.payload_json ->> 'legal_basis', '')) NOT LIKE 'HR_%'
            AND (
                (
                    a_ok.act_metadata_json ? 'subject_kind'
                    AND upper(a_ok.act_metadata_json ->> 'subject_kind') NOT LIKE 'HR_%'
                    AND upper(a_ok.act_metadata_json ->> 'subject_kind') <> 'EMPLOYEE'
                )
                OR EXISTS (
                    SELECT 1
                    FROM pii_vault.person_pii p_ok
                    WHERE p_ok.entity_id = e.entity_id
                      AND p_ok.pii_token_id = COALESCE(e.payload_json ->> 'token_id', e.payload_json ->> 'pii_token_id', '')
                      AND upper(p_ok.subject_kind) NOT LIKE 'HR_%'
                      AND upper(p_ok.subject_kind) <> 'EMPLOYEE'
                )
            )
      )
  );

CREATE OR REPLACE VIEW audit_ro.v_statutory_ledger_legs
WITH (security_barrier = true) AS
SELECT
    l.leg_id,
    l.core_schema_version,
    l.entity_id,
    l.recorded_seq,
    l.occurred_on,
    l.attributed_period,
    l.book_id,
    l.event_id,
    l.compartment_id,
    l.resource_class,
    l.item_id,
    l.lot_id,
    l.account_or_bin_id,
    l.stock_status,
    l.unit_code,
    l.unit_scale,
    l.functional_currency,
    l.txn_amount,
    l.functional_amount,
    l.party_id,
    l.order_or_project_id,
    l.org_unit_id,
    l.cost_center_id,
    l.cross_entity_corr_id,
    l.counterparty_entity_id,
    l.allow_negative_bin,
    l.is_external_custody,
    l.is_cash_leg,
    l.anchor_ref_idx,
    encode(l.zk_leaf_sha256, 'hex') AS zk_leaf_sha256_hex,
    l.authority_act_id
FROM public.ledger_leg l
JOIN public.event e
  ON e.entity_id = l.entity_id
 AND e.attributed_period = l.attributed_period
 AND e.event_id = l.event_id
WHERE l.entity_id = NULLIF(current_setting('app.current_entity_id', true), '')
  AND EXISTS (
      SELECT 1
      FROM audit_ro.auditor_entity_grant _aeg
      WHERE _aeg.role_name = current_user
        AND _aeg.role_name = session_user
        AND _aeg.entity_id = l.entity_id
        AND _aeg.active = TRUE
  )
  AND l.compartment_id NOT IN ('HR_CLASS0_PII', 'CLASS0_HR_PII', 'HR_CONFIDENTIAL', 'HR_PAYROLL')
  AND lower(e.chain_id) NOT LIKE 'hr_%' AND lower(e.chain_id) NOT LIKE 'class0_hr%'
  AND e.compartment_id NOT IN ('HR_CLASS0_PII', 'CLASS0_HR_PII', 'HR_CONFIDENTIAL', 'HR_PAYROLL')
  AND NOT (e.security_fence_tags && ARRAY['CLASS0_HR_PII', 'HR_CLASS0_PII', 'PII_RESTRICTED'])
  AND NOT (COALESCE(e.derived_wall_set, ARRAY[]::TEXT[]) && ARRAY['HR_CLASS0_PII', 'CLASS0_HR_PII', 'HR_CONFIDENTIAL', 'HR_PAYROLL', 'PII_RESTRICTED']);

CREATE OR REPLACE VIEW audit_ro.v_statutory_lot_genealogy
WITH (security_barrier = true) AS
SELECT
    g.edge_id,
    g.core_schema_version,
    g.entity_id,
    g.recorded_seq,
    g.occurred_on,
    g.attributed_period,
    g.event_id,
    g.source_entity_id,
    g.source_event_id,
    g.consumed_item_id,
    g.consumed_lot_id,
    g.consumed_unit_code,
    g.consumed_unit_scale,
    g.produced_item_id,
    g.produced_lot_id,
    g.produced_unit_code,
    g.produced_unit_scale,
    g.consumed_qty,
    g.produced_qty,
    g.qty_ratio,
    g.is_reversal,
    g.reversal_of_edge_id,
    g.anchor_ref_idx,
    g.spec_or_recipe_event_id,
    g.import_declaration_ref,
    g.export_declaration_ref
FROM public.lot_genealogy g
JOIN public.event e
  ON e.entity_id = g.entity_id
 AND e.attributed_period = g.attributed_period
 AND e.event_id = g.event_id
WHERE g.entity_id = NULLIF(current_setting('app.current_entity_id', true), '')
  AND EXISTS (
      SELECT 1
      FROM audit_ro.auditor_entity_grant _aeg
      WHERE _aeg.role_name = current_user
        AND _aeg.role_name = session_user
        AND _aeg.entity_id = g.entity_id
        AND _aeg.active = TRUE
  )
  AND lower(e.chain_id) NOT LIKE 'hr_%' AND lower(e.chain_id) NOT LIKE 'class0_hr%'
  AND e.compartment_id NOT IN ('HR_CLASS0_PII', 'CLASS0_HR_PII', 'HR_CONFIDENTIAL', 'HR_PAYROLL')
  AND NOT (e.security_fence_tags && ARRAY['CLASS0_HR_PII', 'HR_CLASS0_PII', 'PII_RESTRICTED'])
  AND NOT (COALESCE(e.derived_wall_set, ARRAY[]::TEXT[]) && ARRAY['HR_CLASS0_PII', 'CLASS0_HR_PII', 'HR_CONFIDENTIAL', 'HR_PAYROLL', 'PII_RESTRICTED'])
  AND (
      e.record_type <> 'sys.person_pii_erasure'
      OR EXISTS (
          SELECT 1
          FROM t3.sealed_act a_ok
          WHERE a_ok.entity_id = e.entity_id
            AND a_ok.act_id = e.authority_act_id
            AND lower(a_ok.chain_id) NOT LIKE 'hr_%'
            AND lower(a_ok.chain_id) NOT LIKE 'class0_hr%'
            AND lower(COALESCE(e.payload_json ->> 'token_id', e.payload_json ->> 'pii_token_id', '')) NOT LIKE 'pii_hr%'
            AND lower(COALESCE(e.payload_json ->> 'token_id', e.payload_json ->> 'pii_token_id', '')) NOT LIKE 'hr_%'
            AND upper(COALESCE(e.payload_json ->> 'legal_basis', '')) NOT LIKE 'HR_%'
            AND (
                (
                    a_ok.act_metadata_json ? 'subject_kind'
                    AND upper(a_ok.act_metadata_json ->> 'subject_kind') NOT LIKE 'HR_%'
                    AND upper(a_ok.act_metadata_json ->> 'subject_kind') <> 'EMPLOYEE'
                )
                OR EXISTS (
                    SELECT 1
                    FROM pii_vault.person_pii p_ok
                    WHERE p_ok.entity_id = e.entity_id
                      AND p_ok.pii_token_id = COALESCE(e.payload_json ->> 'token_id', e.payload_json ->> 'pii_token_id', '')
                      AND upper(p_ok.subject_kind) NOT LIKE 'HR_%'
                      AND upper(p_ok.subject_kind) <> 'EMPLOYEE'
                )
            )
      )
  );

CREATE OR REPLACE VIEW audit_ro.v_statutory_settlement_alloc
WITH (security_barrier = true) AS
SELECT
    a.alloc_id,
    a.entity_id,
    a.recorded_seq,
    a.occurred_on,
    a.attributed_period,
    a.event_id,
    a.settling_leg_period,
    a.settling_leg_id,
    a.settled_leg_period,
    a.settled_leg_id,
    a.unit_code,
    a.unit_scale,
    a.functional_currency,
    a.allocated_txn_amount,
    a.allocated_functional_amount,
    a.realized_fx_gain_loss_minor,
    a.is_cash_settlement,
    a.is_reversal,
    a.authority_act_id
FROM public.leg_settlement_alloc a
JOIN public.event e
  ON e.entity_id = a.entity_id
 AND e.attributed_period = a.attributed_period
 AND e.event_id = a.event_id
WHERE a.entity_id = NULLIF(current_setting('app.current_entity_id', true), '')
  AND EXISTS (
      SELECT 1
      FROM audit_ro.auditor_entity_grant _aeg
      WHERE _aeg.role_name = current_user
        AND _aeg.role_name = session_user
        AND _aeg.entity_id = a.entity_id
        AND _aeg.active = TRUE
  )
  AND lower(e.chain_id) NOT LIKE 'hr_%' AND lower(e.chain_id) NOT LIKE 'class0_hr%'
  AND e.compartment_id NOT IN ('HR_CLASS0_PII', 'CLASS0_HR_PII', 'HR_CONFIDENTIAL', 'HR_PAYROLL')
  AND NOT (e.security_fence_tags && ARRAY['CLASS0_HR_PII', 'HR_CLASS0_PII', 'PII_RESTRICTED'])
  AND NOT (COALESCE(e.derived_wall_set, ARRAY[]::TEXT[]) && ARRAY['HR_CLASS0_PII', 'CLASS0_HR_PII', 'HR_CONFIDENTIAL', 'HR_PAYROLL', 'PII_RESTRICTED'])
  AND (
      e.record_type <> 'sys.person_pii_erasure'
      OR EXISTS (
          SELECT 1
          FROM t3.sealed_act a_ok
          WHERE a_ok.entity_id = e.entity_id
            AND a_ok.act_id = e.authority_act_id
            AND lower(a_ok.chain_id) NOT LIKE 'hr_%'
            AND lower(a_ok.chain_id) NOT LIKE 'class0_hr%'
            AND lower(COALESCE(e.payload_json ->> 'token_id', e.payload_json ->> 'pii_token_id', '')) NOT LIKE 'pii_hr%'
            AND lower(COALESCE(e.payload_json ->> 'token_id', e.payload_json ->> 'pii_token_id', '')) NOT LIKE 'hr_%'
            AND upper(COALESCE(e.payload_json ->> 'legal_basis', '')) NOT LIKE 'HR_%'
            AND (
                (
                    a_ok.act_metadata_json ? 'subject_kind'
                    AND upper(a_ok.act_metadata_json ->> 'subject_kind') NOT LIKE 'HR_%'
                    AND upper(a_ok.act_metadata_json ->> 'subject_kind') <> 'EMPLOYEE'
                )
                OR EXISTS (
                    SELECT 1
                    FROM pii_vault.person_pii p_ok
                    WHERE p_ok.entity_id = e.entity_id
                      AND p_ok.pii_token_id = COALESCE(e.payload_json ->> 'token_id', e.payload_json ->> 'pii_token_id', '')
                      AND upper(p_ok.subject_kind) NOT LIKE 'HR_%'
                      AND upper(p_ok.subject_kind) <> 'EMPLOYEE'
                )
            )
      )
  );

CREATE OR REPLACE VIEW audit_ro.v_statutory_record_links
WITH (security_barrier = true) AS
SELECT
    r.link_id,
    r.entity_id,
    r.recorded_seq,
    r.occurred_on,
    r.attributed_period,
    r.event_id,
    r.from_record_type,
    r.from_record_id,
    r.to_record_type,
    r.to_record_id,
    r.link_kind,
    r.allocated_qty_minor,
    r.unit_code,
    r.unit_scale,
    r.is_reversal,
    r.reversal_of_link_id,
    r.compartment_id,
    r.authority_act_id
FROM public.record_link r
JOIN public.event e
  ON e.entity_id = r.entity_id
 AND e.attributed_period = r.attributed_period
 AND e.event_id = r.event_id
WHERE r.entity_id = NULLIF(current_setting('app.current_entity_id', true), '')
  AND EXISTS (
      SELECT 1
      FROM audit_ro.auditor_entity_grant _aeg
      WHERE _aeg.role_name = current_user
        AND _aeg.role_name = session_user
        AND _aeg.entity_id = r.entity_id
        AND _aeg.active = TRUE
  )
  AND r.compartment_id NOT IN ('HR_CLASS0_PII', 'CLASS0_HR_PII', 'HR_CONFIDENTIAL', 'HR_PAYROLL')
  AND lower(e.chain_id) NOT LIKE 'hr_%' AND lower(e.chain_id) NOT LIKE 'class0_hr%'
  AND e.compartment_id NOT IN ('HR_CLASS0_PII', 'CLASS0_HR_PII', 'HR_CONFIDENTIAL', 'HR_PAYROLL')
  AND NOT (e.security_fence_tags && ARRAY['CLASS0_HR_PII', 'HR_CLASS0_PII', 'PII_RESTRICTED'])
  AND NOT (COALESCE(e.derived_wall_set, ARRAY[]::TEXT[]) && ARRAY['HR_CLASS0_PII', 'CLASS0_HR_PII', 'HR_CONFIDENTIAL', 'HR_PAYROLL', 'PII_RESTRICTED']);

-- Zero-PII statutory evidence manifest (excludes pii_vault_refs and all HR Class-0 PII objects).
CREATE OR REPLACE VIEW audit_ro.v_statutory_evidence_manifest
WITH (security_barrier = true) AS
SELECT
    eo.evidence_id,
    eo.core_schema_version,
    eo.entity_id,
    eo.recorded_seq,
    eo.compartment_id,
    eo.linked_event_id,
    eo.source_channel,
    eo.plaintext_sha256,
    eo.ciphertext_sha256,
    eo.storage_uri,
    eo.object_handle_ref,
    eo.origin_taint,
    eo.security_fence_tags,
    eo.paper_original_retained,
    eo.retention_class,
    eo.encryption_key_token_id,
    eo.redacted_derivative_of_evidence_id,
    eo.bank_settled_at_utc,
    eo.attestation_json,
    eo.authority_act_id,
    eo.document_link_uri,
    eo.retention_until_on
FROM public.evidence_object eo
JOIN t3.sealed_act a
  ON a.act_id = eo.authority_act_id
 AND a.entity_id = eo.entity_id
WHERE eo.entity_id = NULLIF(current_setting('app.current_entity_id', true), '')
  AND EXISTS (
      SELECT 1
      FROM audit_ro.auditor_entity_grant _aeg
      WHERE _aeg.role_name = current_user
        AND _aeg.role_name = session_user
        AND _aeg.entity_id = eo.entity_id
        AND _aeg.active = TRUE
  )
  AND lower(a.chain_id) NOT LIKE 'hr_%' AND lower(a.chain_id) NOT LIKE 'class0_hr%'
  AND eo.compartment_id NOT IN ('HR_CLASS0_PII', 'CLASS0_HR_PII', 'HR_CONFIDENTIAL', 'HR_PAYROLL')
  AND NOT (eo.security_fence_tags && ARRAY['CLASS0_HR_PII', 'HR_CLASS0_PII', 'PII_RESTRICTED'])
  AND (
      eo.linked_event_id IS NULL
      OR NOT EXISTS (
          SELECT 1
          FROM public.event e_hr
          WHERE e_hr.entity_id = eo.entity_id
            AND e_hr.event_id = eo.linked_event_id
            AND (
                lower(e_hr.chain_id) LIKE 'hr_%'
                OR lower(e_hr.chain_id) LIKE 'class0_hr%'
                OR e_hr.compartment_id IN ('HR_CLASS0_PII', 'CLASS0_HR_PII', 'HR_CONFIDENTIAL', 'HR_PAYROLL')
                OR e_hr.security_fence_tags && ARRAY['CLASS0_HR_PII', 'HR_CLASS0_PII', 'PII_RESTRICTED']
                OR COALESCE(e_hr.derived_wall_set, ARRAY[]::TEXT[]) && ARRAY['HR_CLASS0_PII', 'CLASS0_HR_PII', 'HR_CONFIDENTIAL', 'HR_PAYROLL', 'PII_RESTRICTED']
            )
      )
  );

CREATE OR REPLACE VIEW audit_ro.v_t3_entity_chain_head
WITH (security_barrier = true) AS
SELECT
    h.entity_id,
    h.chain_id,
    h.timeline_epoch,
    h.policy_epoch,
    h.last_recorded_seq,
    h.last_t3_seq,
    h.last_recorded_at,
    h.last_entry_sha256,
    h.key_state_smt_root_sha256,
    h.fork_halted
FROM t3.entity_chain_head h
WHERE h.entity_id = NULLIF(current_setting('app.current_entity_id', true), '')
  AND EXISTS (
      SELECT 1
      FROM audit_ro.auditor_entity_grant _aeg
      WHERE _aeg.role_name = current_user
        AND _aeg.role_name = session_user
        AND _aeg.entity_id = h.entity_id
        AND _aeg.active = TRUE
  )
  AND lower(h.chain_id) NOT LIKE 'hr_%' AND lower(h.chain_id) NOT LIKE 'class0_hr%';

CREATE OR REPLACE VIEW audit_ro.v_t3_sealed_acts
WITH (security_barrier = true) AS
SELECT
    a.act_id,
    a.core_schema_version,
    a.entity_id,
    a.chain_id,
    a.bundle_id,
    a.bundle_sha256,
    a.timeline_epoch,
    a.t3_seq,
    a.recorded_seq,
    a.act_kind,
    a.outcome,
    a.ui_lane_label,
    a.committed_ids,
    a.staged_proposal_id,
    a.signature_scope,
    a.authority_basis,
    a.signer_saw_text,
    a.signer_saw_sha256,
    a.high_risk_acks_json,
    a.parent_batch_act_id,
    a.act_metadata_json,
    a.actor_ref_json,
    a.principal_key_id,
    a.model_origin,
    a.model_snapshot_id,
    a.prompt_template_sha256,
    a.network_state,
    a.sig_alg,
    a.key_epoch,
    a.act_payload_sha256,
    a.b1_row_hashes_json,
    a.prev_entry_sha256,
    a.entry_sha256,
    a.recorded_at_utc,
    a.shipped_external
FROM t3.sealed_act a
WHERE a.entity_id = NULLIF(current_setting('app.current_entity_id', true), '')
  AND EXISTS (
      SELECT 1
      FROM audit_ro.auditor_entity_grant _aeg
      WHERE _aeg.role_name = current_user
        AND _aeg.role_name = session_user
        AND _aeg.entity_id = a.entity_id
        AND _aeg.active = TRUE
  )
  AND lower(a.chain_id) NOT LIKE 'hr_%' AND lower(a.chain_id) NOT LIKE 'class0_hr%'
  AND (
      a.act_kind NOT IN ('SYS:PERSON_PII_ERASURE', 'SIGN:PERSON_PII_ERASURE', 'SYS:ERASE_PERSON_PII')
      OR (
          lower(COALESCE(a.act_metadata_json ->> 'token_id', '')) NOT LIKE 'pii_hr%'
          AND lower(COALESCE(a.act_metadata_json ->> 'token_id', '')) NOT LIKE 'hr_%'
          AND upper(COALESCE(a.act_metadata_json ->> 'legal_basis', '')) NOT LIKE 'HR_%'
          AND lower(COALESCE(a.act_metadata_json ->> 'deleted_by_actor', '')) NOT LIKE 'hr:%'
          AND (
              (
                  a.act_metadata_json ? 'subject_kind'
                  AND upper(a.act_metadata_json ->> 'subject_kind') NOT LIKE 'HR_%'
                  AND upper(a.act_metadata_json ->> 'subject_kind') <> 'EMPLOYEE'
              )
              OR EXISTS (
                  SELECT 1
                  FROM pii_vault.deletion_certificate c_ok
                  JOIN pii_vault.person_pii p_ok
                    ON p_ok.entity_id = c_ok.entity_id
                   AND p_ok.pii_token_id = c_ok.token_id
                  WHERE c_ok.entity_id = a.entity_id
                    AND c_ok.authority_act_id = a.act_id
                    AND c_ok.target_kind = 'PERSON_PII'
                    AND upper(p_ok.subject_kind) NOT LIKE 'HR_%'
                    AND upper(p_ok.subject_kind) <> 'EMPLOYEE'
              )
          )
      )
  );

-- T1 / B3a statutory masters & period views (zero personal PII tokens exposed).
CREATE OR REPLACE VIEW audit_ro.v_t1_legal_entity
WITH (security_barrier = true) AS
SELECT
    row_id, entity_id, jurisdiction_code, functional_currency, functional_minor_unit_scale,
    external_reg_ids_json, iana_timezone, fiscal_year_end_mmdd, subledger_modes_json,
    required_packs, attributes_json, valid_from_seq, valid_to_seq
FROM public.t1_legal_entity
WHERE entity_id = NULLIF(current_setting('app.current_entity_id', true), '')
  AND EXISTS (
      SELECT 1
      FROM audit_ro.auditor_entity_grant _aeg
      WHERE _aeg.role_name = current_user
        AND _aeg.role_name = session_user
        AND _aeg.entity_id = public.t1_legal_entity.entity_id
        AND _aeg.active = TRUE
  );

CREATE OR REPLACE VIEW audit_ro.v_t1_counterparty
WITH (security_barrier = true) AS
SELECT
    row_id, party_id, entity_id, external_reg_ids_json, canonical_name,
    alias_names, party_roles, bank_master_ref, attributes_json,
    valid_from_seq, valid_to_seq
FROM public.t1_counterparty
WHERE entity_id = NULLIF(current_setting('app.current_entity_id', true), '')
  AND EXISTS (
      SELECT 1
      FROM audit_ro.auditor_entity_grant _aeg
      WHERE _aeg.role_name = current_user
        AND _aeg.role_name = session_user
        AND _aeg.entity_id = public.t1_counterparty.entity_id
        AND _aeg.active = TRUE
  );

CREATE OR REPLACE VIEW audit_ro.v_t1_item
WITH (security_barrier = true) AS
SELECT
    row_id, item_id, entity_id, sku_code, alias_skus, unit_of_measure,
    unit_scale, default_fence_tags, attributes_json, valid_from_seq, valid_to_seq
FROM public.t1_item
WHERE entity_id = NULLIF(current_setting('app.current_entity_id', true), '')
  AND EXISTS (
      SELECT 1
      FROM audit_ro.auditor_entity_grant _aeg
      WHERE _aeg.role_name = current_user
        AND _aeg.role_name = session_user
        AND _aeg.entity_id = public.t1_item.entity_id
        AND _aeg.active = TRUE
  );

CREATE OR REPLACE VIEW audit_ro.v_t1_book
WITH (security_barrier = true) AS
SELECT
    row_id, entity_id, book_id, book_kind, base_book_id, currency_code,
    valid_from_seq, valid_to_seq
FROM public.t1_book
WHERE entity_id = NULLIF(current_setting('app.current_entity_id', true), '')
  AND EXISTS (
      SELECT 1
      FROM audit_ro.auditor_entity_grant _aeg
      WHERE _aeg.role_name = current_user
        AND _aeg.role_name = session_user
        AND _aeg.entity_id = public.t1_book.entity_id
        AND _aeg.active = TRUE
  );

CREATE OR REPLACE VIEW audit_ro.v_periods
WITH (security_barrier = true) AS
SELECT
    row_id, entity_id, book_id, period_id, start_on, end_on, state,
    correction_window_json, filings_json, legs_merkle_root_sha256,
    acts_merkle_root_sha256, ers_archive_root_sha256, closed_at_seq,
    valid_from_seq, valid_to_seq
FROM public.period
WHERE entity_id = NULLIF(current_setting('app.current_entity_id', true), '')
  AND EXISTS (
      SELECT 1
      FROM audit_ro.auditor_entity_grant _aeg
      WHERE _aeg.role_name = current_user
        AND _aeg.role_name = session_user
        AND _aeg.entity_id = public.period.entity_id
        AND _aeg.active = TRUE
  );

CREATE OR REPLACE VIEW audit_ro.v_t1_org_seats
WITH (security_barrier = true) AS
SELECT
    row_id, seat_id, entity_id, seat_code, seat_kind, parent_edges_json,
    compartment_ids, role_tags, quorum_fn_id, external_privilege_tags,
    status, valid_from_seq, valid_to_seq
FROM public.t1_org_seat
WHERE entity_id = NULLIF(current_setting('app.current_entity_id', true), '')
  AND EXISTS (
      SELECT 1
      FROM audit_ro.auditor_entity_grant _aeg
      WHERE _aeg.role_name = current_user
        AND _aeg.role_name = session_user
        AND _aeg.entity_id = public.t1_org_seat.entity_id
        AND _aeg.active = TRUE
  );

CREATE OR REPLACE VIEW audit_ro.v_t1_seat_holdings
WITH (security_barrier = true) AS
SELECT
    row_id, holding_id, entity_id, seat_id, person_token_id, principal_key_id,
    holding_type, effective_from_utc, valid_to_utc, valid_from_seq, valid_to_seq
FROM public.t1_seat_holding
WHERE entity_id = NULLIF(current_setting('app.current_entity_id', true), '')
  AND EXISTS (
      SELECT 1
      FROM audit_ro.auditor_entity_grant _aeg
      WHERE _aeg.role_name = current_user
        AND _aeg.role_name = session_user
        AND _aeg.entity_id = public.t1_seat_holding.entity_id
        AND _aeg.active = TRUE
  );

CREATE OR REPLACE VIEW audit_ro.v_t1_entity_pack_pins
WITH (security_barrier = true) AS
SELECT
    row_id, entity_id, pack_id, pack_semver, manifest_sha256,
    ir_ast_json, smt_proof_receipt_json, source_artifact_evidence_id,
    status, valid_from_seq, valid_to_seq
FROM public.t1_entity_pack_pin
WHERE entity_id = NULLIF(current_setting('app.current_entity_id', true), '')
  AND EXISTS (
      SELECT 1
      FROM audit_ro.auditor_entity_grant _aeg
      WHERE _aeg.role_name = current_user
        AND _aeg.role_name = session_user
        AND _aeg.entity_id = public.t1_entity_pack_pin.entity_id
        AND _aeg.active = TRUE
  );

CREATE OR REPLACE VIEW audit_ro.v_b3a_policy_rules
WITH (security_barrier = true) AS
SELECT
    row_id, rule_id, entity_id, tier, law_or_crutch_tag, hardness, lifecycle_state,
    ratification_channel, precedent_domain, contract_bound, taint_verified_clean,
    created_by_seat_id, source_approval_act_id, source_event_id, revoked_by_act_id,
    compartment_ids, scope_filter_json, write_gate_lane, effective_occurred_from,
    effective_occurred_to, statutory_citation_ref, overrides_rule_ids,
    predicate_json, effect_json, phase_rank, valid_from_seq, valid_to_seq
FROM public.b3a_policy_rule
WHERE entity_id = NULLIF(current_setting('app.current_entity_id', true), '')
  AND EXISTS (
      SELECT 1
      FROM audit_ro.auditor_entity_grant _aeg
      WHERE _aeg.role_name = current_user
        AND _aeg.role_name = session_user
        AND _aeg.entity_id = public.b3a_policy_rule.entity_id
        AND _aeg.active = TRUE
  )
  AND NOT (compartment_ids && ARRAY['HR_CLASS0_PII', 'CLASS0_HR_PII', 'HR_CONFIDENTIAL', 'HR_PAYROLL']);

CREATE OR REPLACE VIEW audit_ro.v_b3a_authority_matrix
WITH (security_barrier = true) AS
SELECT
    row_id, entity_id, seat_id, org_unit_id, pack_id, record_type, transition_edge,
    max_amount_minor, max_24h_amount_minor, currency_code, minor_unit_scale,
    valid_from_seq, valid_to_seq
FROM public.b3a_authority_matrix
WHERE entity_id = NULLIF(current_setting('app.current_entity_id', true), '')
  AND EXISTS (
      SELECT 1
      FROM audit_ro.auditor_entity_grant _aeg
      WHERE _aeg.role_name = current_user
        AND _aeg.role_name = session_user
        AND _aeg.entity_id = public.b3a_authority_matrix.entity_id
        AND _aeg.active = TRUE
  );

-- ============================================================================
-- PII GOVERNANCE ZERO-PII / ZERO-DEK-MATERIAL SECURITY-BARRIER VIEWS
-- ============================================================================

-- Active statutory DEK metadata only: ZERO raw key_material_b64, ZERO SEPARATED_STORAGE,
-- and fail-closed exclusion of all HR Class-0 PII events and evidence blobs (M-01 / HP-23).
CREATE OR REPLACE VIEW audit_ro.v_active_field_key_manifest
WITH (security_barrier = true) AS
SELECT
    d.key_token_id,
    d.entity_id,
    d.key_kind,
    d.target_id,
    d.slot_name,
    d.kek_id,
    d.wrap_alg,
    d.backup_wrap_epoch_id,
    'sha256:' || encode(
        sha256(convert_to('DEK_WRAP_V1:' || d.wrapped_by_epoch_key_b64, 'UTF8')),
        'hex'
    ) AS wrapped_dek_digest_sha256,
    d.vault_state,
    d.created_at_utc
FROM pii_vault.dek d
WHERE d.entity_id = NULLIF(current_setting('app.current_entity_id', true), '')
  AND EXISTS (
      SELECT 1
      FROM audit_ro.auditor_entity_grant _aeg
      WHERE _aeg.role_name = current_user
        AND _aeg.role_name = session_user
        AND _aeg.entity_id = d.entity_id
        AND _aeg.active = TRUE
  )
  AND d.vault_state = 'ACTIVE'
  AND d.wrapped_by_epoch_key_b64 IS NOT NULL
  AND (
      (
          d.key_kind = 'FIELD_KEY'
          AND EXISTS (
              SELECT 1
              FROM public.event e
              WHERE e.entity_id = d.entity_id
                AND e.event_id = d.target_id
                AND lower(e.chain_id) NOT LIKE 'hr_%' AND lower(e.chain_id) NOT LIKE 'class0_hr%'
                AND e.compartment_id NOT IN ('HR_CLASS0_PII', 'CLASS0_HR_PII', 'HR_CONFIDENTIAL', 'HR_PAYROLL')
                AND NOT (e.security_fence_tags && ARRAY['CLASS0_HR_PII', 'HR_CLASS0_PII', 'PII_RESTRICTED'])
                AND NOT (COALESCE(e.derived_wall_set, ARRAY[]::TEXT[]) && ARRAY['HR_CLASS0_PII', 'CLASS0_HR_PII', 'HR_CONFIDENTIAL', 'HR_PAYROLL', 'PII_RESTRICTED'])
          )
      )
      OR (
          d.key_kind = 'BLOB_KEY'
          AND EXISTS (
              SELECT 1
              FROM public.evidence_object eo
              JOIN t3.sealed_act a
                ON a.act_id = eo.authority_act_id
               AND a.entity_id = eo.entity_id
              WHERE eo.entity_id = d.entity_id
                AND eo.encryption_key_token_id = d.key_token_id
                AND lower(a.chain_id) NOT LIKE 'hr_%' AND lower(a.chain_id) NOT LIKE 'class0_hr%'
                AND eo.compartment_id NOT IN ('HR_CLASS0_PII', 'CLASS0_HR_PII', 'HR_CONFIDENTIAL', 'HR_PAYROLL')
                AND NOT (eo.security_fence_tags && ARRAY['CLASS0_HR_PII', 'HR_CLASS0_PII', 'PII_RESTRICTED'])
                AND (
                    eo.linked_event_id IS NULL
                    OR NOT EXISTS (
                        SELECT 1
                        FROM public.event e_hr
                        WHERE e_hr.entity_id = eo.entity_id
                          AND e_hr.event_id = eo.linked_event_id
                          AND (
                              lower(e_hr.chain_id) LIKE 'hr_%'
                              OR lower(e_hr.chain_id) LIKE 'class0_hr%'
                              OR e_hr.compartment_id IN ('HR_CLASS0_PII', 'CLASS0_HR_PII', 'HR_CONFIDENTIAL', 'HR_PAYROLL')
                              OR e_hr.security_fence_tags && ARRAY['CLASS0_HR_PII', 'HR_CLASS0_PII', 'PII_RESTRICTED']
                              OR COALESCE(e_hr.derived_wall_set, ARRAY[]::TEXT[]) && ARRAY['HR_CLASS0_PII', 'CLASS0_HR_PII', 'HR_CONFIDENTIAL', 'HR_PAYROLL', 'PII_RESTRICTED']
                          )
                    )
                )
          )
          AND NOT EXISTS (
              SELECT 1
              FROM public.evidence_object eo_hr
              LEFT JOIN t3.sealed_act a_hr
                ON a_hr.act_id = eo_hr.authority_act_id
               AND a_hr.entity_id = eo_hr.entity_id
              WHERE eo_hr.entity_id = d.entity_id
                AND eo_hr.encryption_key_token_id = d.key_token_id
                AND (
                    a_hr.chain_id IS NULL
                    OR lower(a_hr.chain_id) LIKE 'hr_%'
                    OR lower(a_hr.chain_id) LIKE 'class0_hr%'
                    OR eo_hr.compartment_id IN ('HR_CLASS0_PII', 'CLASS0_HR_PII', 'HR_CONFIDENTIAL', 'HR_PAYROLL')
                    OR eo_hr.security_fence_tags && ARRAY['CLASS0_HR_PII', 'HR_CLASS0_PII', 'PII_RESTRICTED']
                    OR (
                        eo_hr.linked_event_id IS NOT NULL
                        AND EXISTS (
                            SELECT 1
                            FROM public.event e_hr2
                            WHERE e_hr2.entity_id = eo_hr.entity_id
                              AND e_hr2.event_id = eo_hr.linked_event_id
                              AND (
                                  lower(e_hr2.chain_id) LIKE 'hr_%'
                                  OR lower(e_hr2.chain_id) LIKE 'class0_hr%'
                                  OR e_hr2.compartment_id IN ('HR_CLASS0_PII', 'CLASS0_HR_PII', 'HR_CONFIDENTIAL', 'HR_PAYROLL')
                                  OR e_hr2.security_fence_tags && ARRAY['CLASS0_HR_PII', 'HR_CLASS0_PII', 'PII_RESTRICTED']
                                  OR COALESCE(e_hr2.derived_wall_set, ARRAY[]::TEXT[]) && ARRAY['HR_CLASS0_PII', 'CLASS0_HR_PII', 'HR_CONFIDENTIAL', 'HR_PAYROLL', 'PII_RESTRICTED']
                              )
                        )
                    )
                )
          )
      )
  );

-- Non-PII deletion certificates scoped strictly to attested non-HR T3 authority acts (fail-closed INNER JOIN).
CREATE OR REPLACE VIEW audit_ro.v_deletion_certificates
WITH (security_barrier = true) AS
SELECT
    c.cert_id,
    c.entity_id,
    c.target_kind,
    c.token_id,
    c.deleted_at_utc,
    c.legal_basis,
    c.deleted_by_actor,
    c.smt_proof_json,
    c.authority_act_id
FROM pii_vault.deletion_certificate c
INNER JOIN t3.sealed_act a
  ON a.act_id = c.authority_act_id
 AND a.entity_id = c.entity_id
WHERE c.entity_id = NULLIF(current_setting('app.current_entity_id', true), '')
  AND EXISTS (
      SELECT 1
      FROM audit_ro.auditor_entity_grant _aeg
      WHERE _aeg.role_name = current_user
        AND _aeg.role_name = session_user
        AND _aeg.entity_id = c.entity_id
        AND _aeg.active = TRUE
  )
  AND lower(a.chain_id) NOT LIKE 'hr_%'
  AND lower(a.chain_id) NOT LIKE 'class0_hr%'
  AND (
      c.target_kind <> 'PERSON_PII'
      OR (
          lower(c.token_id) NOT LIKE 'pii_hr%'
          AND lower(c.token_id) NOT LIKE 'hr_%'
          AND upper(c.legal_basis) NOT LIKE 'HR_%'
          AND lower(c.deleted_by_actor) NOT LIKE 'hr:%'
          AND (
              (
                  a.act_metadata_json ? 'subject_kind'
                  AND upper(a.act_metadata_json ->> 'subject_kind') NOT LIKE 'HR_%'
                  AND upper(a.act_metadata_json ->> 'subject_kind') <> 'EMPLOYEE'
              )
              OR EXISTS (
                  SELECT 1
                  FROM pii_vault.person_pii p_ok
                  WHERE p_ok.entity_id = c.entity_id
                    AND p_ok.pii_token_id = c.token_id
                    AND upper(p_ok.subject_kind) NOT LIKE 'HR_%'
                    AND upper(p_ok.subject_kind) <> 'EMPLOYEE'
              )
          )
      )
  )
  AND NOT EXISTS (
      SELECT 1
      FROM pii_vault.person_pii p
      WHERE c.target_kind = 'PERSON_PII'
        AND p.entity_id = c.entity_id
        AND p.pii_token_id = c.token_id
        AND (upper(p.subject_kind) LIKE 'HR_%' OR upper(p.subject_kind) = 'EMPLOYEE')
  );

-- Non-PII legal holds (fail-closed exclusion of HR events, derived_wall_set HR events, HR evidence, and HR/unattested PERSON_PII).
CREATE OR REPLACE VIEW audit_ro.v_legal_holds
WITH (security_barrier = true) AS
SELECT
    h.hold_id,
    h.entity_id,
    h.target_kind,
    h.target_id,
    h.reason_code,
    h.active,
    h.created_at_utc
FROM pii_vault.legal_hold h
WHERE h.entity_id = NULLIF(current_setting('app.current_entity_id', true), '')
  AND EXISTS (
      SELECT 1
      FROM audit_ro.auditor_entity_grant _aeg
      WHERE _aeg.role_name = current_user
        AND _aeg.role_name = session_user
        AND _aeg.entity_id = h.entity_id
        AND _aeg.active = TRUE
  )
  AND NOT EXISTS (
    SELECT 1
    FROM public.event e
    WHERE h.target_kind = 'EVENT'
      AND e.entity_id = h.entity_id
      AND e.event_id::text = h.target_id
      AND (
          lower(e.chain_id) LIKE 'hr_%'
          OR lower(e.chain_id) LIKE 'class0_hr%'
          OR e.compartment_id IN ('HR_CLASS0_PII', 'CLASS0_HR_PII', 'HR_CONFIDENTIAL', 'HR_PAYROLL')
          OR e.security_fence_tags && ARRAY['CLASS0_HR_PII', 'HR_CLASS0_PII', 'PII_RESTRICTED']
          OR COALESCE(e.derived_wall_set, ARRAY[]::TEXT[]) && ARRAY['HR_CLASS0_PII', 'CLASS0_HR_PII', 'HR_CONFIDENTIAL', 'HR_PAYROLL', 'PII_RESTRICTED']
      )
)
AND NOT EXISTS (
    SELECT 1
    FROM public.evidence_object eo
    LEFT JOIN t3.sealed_act a
      ON a.act_id = eo.authority_act_id
     AND a.entity_id = eo.entity_id
    WHERE h.target_kind = 'EVIDENCE'
      AND eo.entity_id = h.entity_id
      AND (eo.evidence_id::text = h.target_id OR eo.encryption_key_token_id = h.target_id)
      AND (
          a.chain_id IS NULL
          OR lower(a.chain_id) LIKE 'hr_%'
          OR lower(a.chain_id) LIKE 'class0_hr%'
          OR eo.compartment_id IN ('HR_CLASS0_PII', 'CLASS0_HR_PII', 'HR_CONFIDENTIAL', 'HR_PAYROLL')
          OR eo.security_fence_tags && ARRAY['CLASS0_HR_PII', 'HR_CLASS0_PII', 'PII_RESTRICTED']
          OR (
              eo.linked_event_id IS NOT NULL
              AND EXISTS (
                  SELECT 1
                  FROM public.event e_hr
                  WHERE e_hr.entity_id = eo.entity_id
                    AND e_hr.event_id = eo.linked_event_id
                    AND (
                        lower(e_hr.chain_id) LIKE 'hr_%'
                        OR lower(e_hr.chain_id) LIKE 'class0_hr%'
                        OR e_hr.compartment_id IN ('HR_CLASS0_PII', 'CLASS0_HR_PII', 'HR_CONFIDENTIAL', 'HR_PAYROLL')
                        OR e_hr.security_fence_tags && ARRAY['CLASS0_HR_PII', 'HR_CLASS0_PII', 'PII_RESTRICTED']
                        OR COALESCE(e_hr.derived_wall_set, ARRAY[]::TEXT[]) && ARRAY['HR_CLASS0_PII', 'CLASS0_HR_PII', 'HR_CONFIDENTIAL', 'HR_PAYROLL', 'PII_RESTRICTED']
                    )
              )
          )
      )
)
AND NOT EXISTS (
    SELECT 1
    FROM pii_vault.person_pii p
    WHERE h.target_kind = 'PERSON_PII'
      AND p.entity_id = h.entity_id
      AND p.pii_token_id = h.target_id
      AND (upper(p.subject_kind) LIKE 'HR_%' OR upper(p.subject_kind) = 'EMPLOYEE')
)
AND NOT EXISTS (
    SELECT 1
    FROM pii_vault.deletion_certificate dc
    LEFT JOIN t3.sealed_act a_dc
      ON a_dc.act_id = dc.authority_act_id
     AND a_dc.entity_id = dc.entity_id
    WHERE h.target_kind = 'PERSON_PII'
      AND dc.entity_id = h.entity_id
      AND dc.target_kind = 'PERSON_PII'
      AND dc.token_id = h.target_id
      AND (
          a_dc.chain_id IS NULL
          OR lower(a_dc.chain_id) LIKE 'hr_%'
          OR lower(a_dc.chain_id) LIKE 'class0_hr%'
          OR lower(dc.token_id) LIKE 'pii_hr%'
          OR lower(dc.token_id) LIKE 'hr_%'
          OR upper(dc.legal_basis) LIKE 'HR_%'
          OR lower(dc.deleted_by_actor) LIKE 'hr:%'
          OR NOT (a_dc.act_metadata_json ? 'subject_kind')
          OR upper(a_dc.act_metadata_json ->> 'subject_kind') LIKE 'HR_%'
          OR upper(a_dc.act_metadata_json ->> 'subject_kind') = 'EMPLOYEE'
      )
)
AND (
    h.target_kind <> 'PERSON_PII'
    OR EXISTS (
        SELECT 1
        FROM pii_vault.person_pii p_ok
        WHERE p_ok.entity_id = h.entity_id
          AND p_ok.pii_token_id = h.target_id
          AND upper(p_ok.subject_kind) NOT LIKE 'HR_%'
          AND upper(p_ok.subject_kind) <> 'EMPLOYEE'
    )
    OR EXISTS (
        SELECT 1
        FROM pii_vault.deletion_certificate dc_ok
        INNER JOIN t3.sealed_act a_ok
          ON a_ok.act_id = dc_ok.authority_act_id
         AND a_ok.entity_id = dc_ok.entity_id
        WHERE dc_ok.entity_id = h.entity_id
          AND dc_ok.target_kind = 'PERSON_PII'
          AND dc_ok.token_id = h.target_id
          AND lower(a_ok.chain_id) NOT LIKE 'hr_%'
          AND lower(a_ok.chain_id) NOT LIKE 'class0_hr%'
          AND lower(dc_ok.token_id) NOT LIKE 'pii_hr%'
          AND lower(dc_ok.token_id) NOT LIKE 'hr_%'
          AND upper(dc_ok.legal_basis) NOT LIKE 'HR_%'
          AND lower(dc_ok.deleted_by_actor) NOT LIKE 'hr:%'
          AND a_ok.act_metadata_json ? 'subject_kind'
          AND upper(a_ok.act_metadata_json ->> 'subject_kind') NOT LIKE 'HR_%'
          AND upper(a_ok.act_metadata_json ->> 'subject_kind') <> 'EMPLOYEE'
    )
);

-- Zero-PII read-access Merkle leaves (opaque UUID, UTC bucket, timestamp & SHA-256 leaf digest ONLY;
-- zero actor_ref_json, zero target_ids, zero pii_vault_refs, zero session_or_ip).
CREATE OR REPLACE VIEW audit_ro.v_read_access_merkle_leaves
WITH (security_barrier = true) AS
SELECT
    l.log_id,
    l.entity_id,
    l.sealed_hour_bucket,
    l.accessed_at_utc,
    l.entry_sha256
FROM pii_vault.read_access_log l
WHERE l.entity_id = NULLIF(current_setting('app.current_entity_id', true), '')
  AND EXISTS (
      SELECT 1
      FROM audit_ro.auditor_entity_grant _aeg
      WHERE _aeg.role_name = current_user
        AND _aeg.role_name = session_user
        AND _aeg.entity_id = l.entity_id
        AND _aeg.active = TRUE
  );

-- ============================================================================
-- LEAST-PRIVILEGE ROLE WALLS & DOS HARDENING (m-01 TEMP, m-02 advisory locks)
-- ============================================================================

REVOKE ALL ON SCHEMA audit_ro FROM PUBLIC;
REVOKE ALL ON SCHEMA public, t3, pii_vault FROM PUBLIC;
REVOKE ALL ON ALL TABLES IN SCHEMA public, t3, pii_vault FROM PUBLIC;
REVOKE ALL ON ALL SEQUENCES IN SCHEMA public, t3, pii_vault FROM PUBLIC;
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA public, t3, pii_vault FROM PUBLIC;

REVOKE ALL ON SCHEMA public, t3, pii_vault FROM l0_auditor_readonly;
REVOKE ALL ON ALL TABLES IN SCHEMA public, t3, pii_vault FROM l0_auditor_readonly;
REVOKE ALL ON ALL SEQUENCES IN SCHEMA public, t3, pii_vault FROM l0_auditor_readonly;
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA public, t3, pii_vault FROM l0_auditor_readonly;

GRANT USAGE ON SCHEMA audit_ro TO l0_auditor_readonly;
REVOKE CREATE ON SCHEMA audit_ro FROM l0_auditor_readonly;
GRANT SELECT ON ALL TABLES IN SCHEMA audit_ro TO l0_auditor_readonly;
REVOKE ALL ON TABLE audit_ro.auditor_entity_grant FROM PUBLIC, l0_auditor_readonly;
REVOKE ALL ON FUNCTION audit_ro.fn_set_auditor_entity_context(TEXT) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION audit_ro.fn_set_auditor_entity_context(TEXT) TO l0_auditor_readonly;

DO $$
DECLARE
    v_db TEXT := current_database();
    v_fn RECORD;
BEGIN
    -- Preserve explicit core-layer0 grants for l0_core_writer and l0_pack_reader after revoking PUBLIC on public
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
        -- Preserve pg_trgm, pg_bigm, and vector extension function execution for l0_core_writer when :memory-engine coexists in unified DB
        FOR v_fn IN
            SELECT p.oid::regprocedure AS sig
            FROM pg_proc p
            JOIN pg_namespace n ON n.oid = p.pronamespace
            JOIN pg_depend d ON d.objid = p.oid AND d.classid = 'pg_proc'::regclass AND d.refclassid = 'pg_extension'::regclass
            JOIN pg_extension e ON e.oid = d.refobjid
            WHERE n.nspname = 'public'
              AND e.extname IN ('pg_trgm', 'pg_bigm', 'vector')
        LOOP
            EXECUTE format('GRANT EXECUTE ON FUNCTION %s TO l0_core_writer', v_fn.sig);
        END LOOP;
    END IF;
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'l0_pack_reader') THEN
        GRANT USAGE ON SCHEMA public TO l0_pack_reader;
    END IF;

    -- m-01: Block CREATE TEMP TABLE / pg_temp function creation for l0_auditor_readonly
    EXECUTE format('REVOKE TEMP ON DATABASE %I FROM PUBLIC', v_db);
    EXECUTE format('REVOKE TEMP ON DATABASE %I FROM l0_auditor_readonly', v_db);
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'l0_core_writer') THEN
        EXECUTE format('GRANT TEMP ON DATABASE %I TO l0_core_writer', v_db);
    END IF;
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'l0_pack_reader') THEN
        EXECUTE format('GRANT TEMP ON DATABASE %I TO l0_pack_reader', v_db);
    END IF;

    -- m-02: Block advisory-lock DoS from l0_auditor_readonly while preserving l0_core_writer xact locks
    FOR v_fn IN
        SELECT p.oid::regprocedure AS sig
        FROM pg_proc p
        JOIN pg_namespace n ON n.oid = p.pronamespace
        WHERE n.nspname = 'pg_catalog'
          AND p.proname LIKE 'pg_%advisory_%lock%'
    LOOP
        EXECUTE format('REVOKE EXECUTE ON FUNCTION %s FROM PUBLIC', v_fn.sig);
        EXECUTE format('REVOKE EXECUTE ON FUNCTION %s FROM l0_auditor_readonly', v_fn.sig);
        IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'l0_core_writer') THEN
            EXECUTE format('GRANT EXECUTE ON FUNCTION %s TO l0_core_writer', v_fn.sig);
        END IF;
    END LOOP;
END
$$;
