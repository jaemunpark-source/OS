-- Forward Migration V005: CG4 Security & Integrity Hardening for `web_workbench.shadow_workflow_case`.
-- Strictly additive & forward-only in schema `web_workbench`; ZERO mutations to `V001..V004` or `:core-layer0` 41-table schema_v52.sql.
-- Closes CG4-WB-B01 (structured maker != checker columns & constraints), CG4-WB-B03 (diff_sha256 & monotonic diff_revision),
-- CG4-WB-B04 (BEFORE INSERT initial-stage guard & tightened signed/SW01 CHECK constraints), CG4-WB-B05 (immutable SW01_VERIFIED receipt columns),
-- CG4-WB-B07 (opaque PII-free source_file_name enforcement on insert), and Major 1 (multi-date signed_commit_refs_json).

ALTER TABLE web_workbench.shadow_workflow_case
    ADD COLUMN IF NOT EXISTS maker_person_token_id TEXT,
    ADD COLUMN IF NOT EXISTS maker_principal_key_id TEXT,
    ADD COLUMN IF NOT EXISTS maker_seat_id TEXT,
    ADD COLUMN IF NOT EXISTS reviewer_person_token_id TEXT,
    ADD COLUMN IF NOT EXISTS reviewer_principal_key_id TEXT,
    ADD COLUMN IF NOT EXISTS diff_sha256 TEXT,
    ADD COLUMN IF NOT EXISTS diff_revision INTEGER NOT NULL DEFAULT 0,
    ADD COLUMN IF NOT EXISTS signed_commit_refs_json JSONB,
    ADD COLUMN IF NOT EXISTS sw01_bundle_dir TEXT,
    ADD COLUMN IF NOT EXISTS sw01_verified_at_utc TIMESTAMPTZ;

DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE conname = 'chk_wb_case_maker_seat_human'
          AND conrelid = 'web_workbench.shadow_workflow_case'::regclass
    ) THEN
        ALTER TABLE web_workbench.shadow_workflow_case
            ADD CONSTRAINT chk_wb_case_maker_seat_human
            CHECK (maker_seat_id IS NULL OR maker_seat_id !~* '^(AI_|AGENT_)') NOT VALID;
        ALTER TABLE web_workbench.shadow_workflow_case
            VALIDATE CONSTRAINT chk_wb_case_maker_seat_human;
    END IF;

    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE conname = 'chk_wb_case_diff_revision_consistency'
          AND conrelid = 'web_workbench.shadow_workflow_case'::regclass
    ) THEN
        ALTER TABLE web_workbench.shadow_workflow_case
            ADD CONSTRAINT chk_wb_case_diff_revision_consistency
            CHECK (
                diff_revision >= 0
                AND (
                    (stage IN ('SOURCE_DOC', 'DRAFT_READY') AND diff_revision = 0 AND diff_sha256 IS NULL)
                    OR
                    (stage IN ('DIFF_READY', 'REVIEWER_SIGNED', 'SW01_VERIFIED')
                        AND diff_revision >= 1
                        AND diff_sha256 IS NOT NULL
                        AND diff_sha256 ~ '^sha256:[0-9a-f]{64}$')
                )
            ) NOT VALID;
        ALTER TABLE web_workbench.shadow_workflow_case
            VALIDATE CONSTRAINT chk_wb_case_diff_revision_consistency;
    END IF;

    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE conname = 'chk_wb_case_signed_stage_complete'
          AND conrelid = 'web_workbench.shadow_workflow_case'::regclass
    ) THEN
        ALTER TABLE web_workbench.shadow_workflow_case
            ADD CONSTRAINT chk_wb_case_signed_stage_complete
            CHECK (
                (stage IN ('REVIEWER_SIGNED', 'SW01_VERIFIED')
                    AND signed_b1_ref IS NOT NULL
                    AND signed_t3_ref IS NOT NULL
                    AND reviewer_seat_id IS NOT NULL AND length(trim(reviewer_seat_id)) > 0
                    AND reviewer_person_token_id IS NOT NULL AND length(trim(reviewer_person_token_id)) > 0
                    AND reviewer_principal_key_id IS NOT NULL AND length(trim(reviewer_principal_key_id)) > 0
                    AND reviewer_decision IS NOT NULL
                    AND maker_person_token_id IS NOT NULL AND length(trim(maker_person_token_id)) > 0
                    AND maker_principal_key_id IS NOT NULL AND length(trim(maker_principal_key_id)) > 0
                    AND maker_seat_id IS NOT NULL AND length(trim(maker_seat_id)) > 0
                    AND maker_person_token_id <> reviewer_person_token_id
                    AND maker_principal_key_id <> reviewer_principal_key_id
                    AND maker_seat_id <> reviewer_seat_id)
                OR
                (stage IN ('SOURCE_DOC', 'DRAFT_READY', 'DIFF_READY')
                    AND signed_b1_ref IS NULL
                    AND signed_t3_ref IS NULL
                    AND reviewer_seat_id IS NULL
                    AND reviewer_person_token_id IS NULL
                    AND reviewer_principal_key_id IS NULL
                    AND reviewer_decision IS NULL
                    AND signed_commit_refs_json IS NULL)
            ) NOT VALID;
        ALTER TABLE web_workbench.shadow_workflow_case
            VALIDATE CONSTRAINT chk_wb_case_signed_stage_complete;
    END IF;

    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE conname = 'chk_wb_case_sw01_stage_complete'
          AND conrelid = 'web_workbench.shadow_workflow_case'::regclass
    ) THEN
        ALTER TABLE web_workbench.shadow_workflow_case
            ADD CONSTRAINT chk_wb_case_sw01_stage_complete
            CHECK (
                (stage = 'SW01_VERIFIED'
                    AND sw01_verdict IS NOT NULL
                    AND sw01_manifest_sha256 IS NOT NULL
                    AND sw01_manifest_sha256 ~ '^sha256:[0-9a-f]{64}$'
                    AND sw01_bundle_dir IS NOT NULL AND length(trim(sw01_bundle_dir)) > 0
                    AND sw01_verified_at_utc IS NOT NULL
                    AND sw01_checks_passed IS NOT NULL
                    AND sw01_checks_total IS NOT NULL
                    AND sw01_receipt_json IS NOT NULL)
                OR
                (stage <> 'SW01_VERIFIED'
                    AND sw01_verdict IS NULL
                    AND sw01_manifest_sha256 IS NULL
                    AND sw01_bundle_dir IS NULL
                    AND sw01_verified_at_utc IS NULL
                    AND sw01_checks_passed IS NULL
                    AND sw01_checks_total IS NULL
                    AND sw01_receipt_json IS NULL)
            ) NOT VALID;
        ALTER TABLE web_workbench.shadow_workflow_case
            VALIDATE CONSTRAINT chk_wb_case_sw01_stage_complete;
    END IF;
END
$$;

CREATE OR REPLACE FUNCTION web_workbench.fn_enforce_case_insert_initial_stage()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
BEGIN
    IF NEW.stage <> 'SOURCE_DOC' THEN
        RAISE EXCEPTION 'ERR_WORKBENCH_INSERT_STAGE_FORBIDDEN: new case % must insert in SOURCE_DOC stage (got %)', NEW.case_id, NEW.stage;
    END IF;
    IF NEW.signed_b1_ref IS NOT NULL
        OR NEW.signed_t3_ref IS NOT NULL
        OR NEW.signed_commit_refs_json IS NOT NULL
        OR NEW.reviewer_seat_id IS NOT NULL
        OR NEW.reviewer_person_token_id IS NOT NULL
        OR NEW.reviewer_principal_key_id IS NOT NULL
        OR NEW.reviewer_decision IS NOT NULL
        OR NEW.reviewer_note IS NOT NULL
        OR NEW.draft_json IS NOT NULL
        OR NEW.diff_json IS NOT NULL
        OR NEW.diff_sha256 IS NOT NULL
        OR NEW.diff_revision <> 0
        OR NEW.diff_exception_count <> 0
        OR NEW.sw01_verdict IS NOT NULL
        OR NEW.sw01_manifest_sha256 IS NOT NULL
        OR NEW.sw01_checks_passed IS NOT NULL
        OR NEW.sw01_checks_total IS NOT NULL
        OR NEW.sw01_receipt_json IS NOT NULL
        OR NEW.sw01_bundle_dir IS NOT NULL
        OR NEW.sw01_verified_at_utc IS NOT NULL
    THEN
        RAISE EXCEPTION 'ERR_WORKBENCH_INSERT_STAGE_FORBIDDEN: new case % must have null draft/diff/reviewer/signed/sw01 fields on insert', NEW.case_id;
    END IF;
    IF NEW.maker_person_token_id IS NULL OR length(trim(NEW.maker_person_token_id)) = 0
        OR NEW.maker_principal_key_id IS NULL OR length(trim(NEW.maker_principal_key_id)) = 0
        OR NEW.maker_seat_id IS NULL OR length(trim(NEW.maker_seat_id)) = 0
        OR NEW.maker_seat_id ~* '^(AI_|AGENT_)'
    THEN
        RAISE EXCEPTION 'ERR_WORKBENCH_MAKER_IDENTITY_REQUIRED: new case % requires non-blank human maker_person_token_id, maker_principal_key_id, and maker_seat_id', NEW.case_id;
    END IF;
    IF NEW.source_file_name !~ '^upload_[0-9a-f]{16}\.(csv|tsv|xlsx|xml)$' THEN
        RAISE EXCEPTION 'ERR_WORKBENCH_UNSANITIZED_FILE_NAME: source_file_name must use opaque PII-free label upload_<16hex>.<ext> (got %)', NEW.source_file_name;
    END IF;
    RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS trg_wb_case_insert_guard ON web_workbench.shadow_workflow_case;
CREATE TRIGGER trg_wb_case_insert_guard
    BEFORE INSERT ON web_workbench.shadow_workflow_case
    FOR EACH ROW EXECUTE FUNCTION web_workbench.fn_enforce_case_insert_initial_stage();

CREATE OR REPLACE FUNCTION web_workbench.fn_enforce_case_stage_monotonicity()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
DECLARE
    v_old_rank INTEGER;
    v_new_rank INTEGER;
BEGIN
    v_old_rank := CASE OLD.stage
        WHEN 'SOURCE_DOC' THEN 1
        WHEN 'DRAFT_READY' THEN 2
        WHEN 'DIFF_READY' THEN 3
        WHEN 'REVIEWER_SIGNED' THEN 4
        WHEN 'SW01_VERIFIED' THEN 5
        ELSE 0
    END;
    v_new_rank := CASE NEW.stage
        WHEN 'SOURCE_DOC' THEN 1
        WHEN 'DRAFT_READY' THEN 2
        WHEN 'DIFF_READY' THEN 3
        WHEN 'REVIEWER_SIGNED' THEN 4
        WHEN 'SW01_VERIFIED' THEN 5
        ELSE 0
    END;

    IF OLD.signed_b1_ref IS NOT NULL AND NEW.signed_b1_ref IS DISTINCT FROM OLD.signed_b1_ref THEN
        RAISE EXCEPTION 'ERR_WORKBENCH_SIGNED_REF_IMMUTABLE: signed_b1_ref cannot be modified or cleared on case %', OLD.case_id;
    END IF;
    IF OLD.signed_t3_ref IS NOT NULL AND NEW.signed_t3_ref IS DISTINCT FROM OLD.signed_t3_ref THEN
        RAISE EXCEPTION 'ERR_WORKBENCH_SIGNED_REF_IMMUTABLE: signed_t3_ref cannot be modified or cleared on case %', OLD.case_id;
    END IF;
    IF OLD.signed_commit_refs_json IS NOT NULL AND NEW.signed_commit_refs_json IS DISTINCT FROM OLD.signed_commit_refs_json THEN
        RAISE EXCEPTION 'ERR_WORKBENCH_SIGNED_REF_IMMUTABLE: signed_commit_refs_json cannot be modified or cleared on case %', OLD.case_id;
    END IF;
    IF OLD.signed_b1_ref IS NOT NULL AND NEW.stage NOT IN ('REVIEWER_SIGNED', 'SW01_VERIFIED') THEN
        RAISE EXCEPTION 'ERR_WORKBENCH_STAGE_REWIND_FORBIDDEN: signed case % cannot rewind to stage %', OLD.case_id, NEW.stage;
    END IF;
    IF v_new_rank < v_old_rank THEN
        RAISE EXCEPTION 'ERR_WORKBENCH_STAGE_REWIND_FORBIDDEN: cannot regress stage from % to % on case %', OLD.stage, NEW.stage, OLD.case_id;
    END IF;
    IF OLD.signed_b1_ref IS NOT NULL AND (
        NEW.case_id IS DISTINCT FROM OLD.case_id
        OR NEW.entity_id IS DISTINCT FROM OLD.entity_id
        OR NEW.workflow_code IS DISTINCT FROM OLD.workflow_code
        OR NEW.source_format IS DISTINCT FROM OLD.source_format
        OR NEW.source_file_name IS DISTINCT FROM OLD.source_file_name
        OR NEW.source_sha256 IS DISTINCT FROM OLD.source_sha256
        OR NEW.lane5a_mode IS DISTINCT FROM OLD.lane5a_mode
        OR NEW.staff_ai_enabled IS DISTINCT FROM OLD.staff_ai_enabled
        OR NEW.daily_double_approval_enabled IS DISTINCT FROM OLD.daily_double_approval_enabled
        OR NEW.total_debit_krw IS DISTINCT FROM OLD.total_debit_krw
        OR NEW.total_credit_krw IS DISTINCT FROM OLD.total_credit_krw
        OR NEW.voucher_count IS DISTINCT FROM OLD.voucher_count
        OR NEW.normalized_lines_json IS DISTINCT FROM OLD.normalized_lines_json
        OR NEW.draft_json IS DISTINCT FROM OLD.draft_json
        OR NEW.diff_json IS DISTINCT FROM OLD.diff_json
        OR NEW.diff_sha256 IS DISTINCT FROM OLD.diff_sha256
        OR NEW.diff_revision IS DISTINCT FROM OLD.diff_revision
        OR NEW.diff_exception_count IS DISTINCT FROM OLD.diff_exception_count
        OR NEW.maker_person_token_id IS DISTINCT FROM OLD.maker_person_token_id
        OR NEW.maker_principal_key_id IS DISTINCT FROM OLD.maker_principal_key_id
        OR NEW.maker_seat_id IS DISTINCT FROM OLD.maker_seat_id
        OR NEW.reviewer_seat_id IS DISTINCT FROM OLD.reviewer_seat_id
        OR NEW.reviewer_person_token_id IS DISTINCT FROM OLD.reviewer_person_token_id
        OR NEW.reviewer_principal_key_id IS DISTINCT FROM OLD.reviewer_principal_key_id
        OR NEW.reviewer_decision IS DISTINCT FROM OLD.reviewer_decision
        OR NEW.reviewer_note IS DISTINCT FROM OLD.reviewer_note
        OR NEW.created_at_utc IS DISTINCT FROM OLD.created_at_utc
    ) THEN
        RAISE EXCEPTION 'ERR_WORKBENCH_SIGNED_CASE_IMMUTABLE: signed case % cannot mutate committed source/draft/diff/maker/reviewer columns', OLD.case_id;
    END IF;

    IF OLD.stage = 'SW01_VERIFIED'
        OR OLD.sw01_verdict IS NOT NULL
        OR OLD.sw01_manifest_sha256 IS NOT NULL
        OR OLD.sw01_bundle_dir IS NOT NULL
        OR OLD.sw01_verified_at_utc IS NOT NULL
    THEN
        RAISE EXCEPTION 'ERR_WORKBENCH_SW01_RECEIPT_IMMUTABLE: SW01_VERIFIED receipt columns are permanently immutable on case % (record re-verifications append-only in shadow_stage_audit)', OLD.case_id;
    END IF;

    IF NEW.case_id IS DISTINCT FROM OLD.case_id
        OR NEW.entity_id IS DISTINCT FROM OLD.entity_id
        OR NEW.workflow_code IS DISTINCT FROM OLD.workflow_code
        OR NEW.source_format IS DISTINCT FROM OLD.source_format
        OR NEW.source_file_name IS DISTINCT FROM OLD.source_file_name
        OR NEW.source_sha256 IS DISTINCT FROM OLD.source_sha256
        OR NEW.total_debit_krw IS DISTINCT FROM OLD.total_debit_krw
        OR NEW.total_credit_krw IS DISTINCT FROM OLD.total_credit_krw
        OR NEW.voucher_count IS DISTINCT FROM OLD.voucher_count
        OR NEW.normalized_lines_json IS DISTINCT FROM OLD.normalized_lines_json
        OR NEW.maker_person_token_id IS DISTINCT FROM OLD.maker_person_token_id
        OR NEW.maker_principal_key_id IS DISTINCT FROM OLD.maker_principal_key_id
        OR NEW.maker_seat_id IS DISTINCT FROM OLD.maker_seat_id
        OR NEW.created_at_utc IS DISTINCT FROM OLD.created_at_utc
    THEN
        RAISE EXCEPTION 'ERR_WORKBENCH_IMMUTABLE_CASE_IDENTITY: immutable source/maker identity columns cannot be modified on case %', OLD.case_id;
    END IF;

    IF v_new_rank > v_old_rank + 1 THEN
        RAISE EXCEPTION 'ERR_WORKBENCH_STAGE_SKIP_FORBIDDEN: cannot skip stage directly from % to % on case %', OLD.stage, NEW.stage, OLD.case_id;
    END IF;

    IF v_new_rank = v_old_rank THEN
        IF OLD.stage = 'DIFF_READY' AND OLD.signed_b1_ref IS NULL AND NEW.signed_b1_ref IS NULL THEN
            IF NEW.diff_revision <> OLD.diff_revision + 1 OR NEW.diff_sha256 IS NULL THEN
                RAISE EXCEPTION 'ERR_WORKBENCH_DIFF_REVISION_NON_MONOTONIC: DIFF_READY recomputation must increment diff_revision by +1 on case %', OLD.case_id;
            END IF;
        ELSE
            RAISE EXCEPTION 'ERR_WORKBENCH_STAGE_REWIND_FORBIDDEN: non-monotonic same-stage update % on case %', OLD.stage, OLD.case_id;
        END IF;
    END IF;

    IF OLD.stage = 'DRAFT_READY' AND NEW.stage = 'DIFF_READY' THEN
        IF NEW.diff_revision <> 1 OR NEW.diff_sha256 IS NULL THEN
            RAISE EXCEPTION 'ERR_WORKBENCH_DIFF_REVISION_NON_MONOTONIC: initial DIFF_READY transition requires diff_revision = 1 and non-null diff_sha256 on case %', OLD.case_id;
        END IF;
    END IF;

    IF OLD.signed_b1_ref IS NULL AND NEW.signed_b1_ref IS NOT NULL THEN
        IF OLD.stage <> 'DIFF_READY' OR NEW.stage <> 'REVIEWER_SIGNED' THEN
            RAISE EXCEPTION 'ERR_WORKBENCH_STAGE_ORDER: signing transition requires DIFF_READY -> REVIEWER_SIGNED (got % -> %)', OLD.stage, NEW.stage;
        END IF;
        IF NEW.diff_sha256 IS DISTINCT FROM OLD.diff_sha256 OR NEW.diff_revision IS DISTINCT FROM OLD.diff_revision THEN
            RAISE EXCEPTION 'ERR_WORKBENCH_DIFF_STALE: signing transition cannot alter diff_sha256 or diff_revision on case %', OLD.case_id;
        END IF;
        IF NEW.maker_person_token_id = NEW.reviewer_person_token_id
            OR NEW.maker_principal_key_id = NEW.reviewer_principal_key_id
            OR NEW.maker_seat_id = NEW.reviewer_seat_id
        THEN
            RAISE EXCEPTION 'ERR_WORKBENCH_MAKER_CHECKER_VIOLATION: reviewer must be distinct from maker across person_token_id, principal_key_id, and seat_id on case %', OLD.case_id;
        END IF;
    END IF;

    RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS trg_wb_case_stage_monotonic ON web_workbench.shadow_workflow_case;
CREATE TRIGGER trg_wb_case_stage_monotonic
    BEFORE UPDATE ON web_workbench.shadow_workflow_case
    FOR EACH ROW EXECUTE FUNCTION web_workbench.fn_enforce_case_stage_monotonicity();
