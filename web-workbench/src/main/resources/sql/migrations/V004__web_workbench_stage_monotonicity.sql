-- Forward Migration V004: Monotonic stage transitions & immutable B1/T3 signed references on `web_workbench.shadow_workflow_case`.
-- Prevents stage rewind (e.g., REVIEWER_SIGNED -> DIFF_READY or SW01_VERIFIED -> DRAFT_READY) and duplicate B1 ledger posting.
-- Strictly additive & forward-only in schema `web_workbench`; zero mutations to `:core-layer0` 41-table schema_v52.sql.

DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE conname = 'chk_wb_case_signed_stage_consistency'
          AND conrelid = 'web_workbench.shadow_workflow_case'::regclass
    ) THEN
        ALTER TABLE web_workbench.shadow_workflow_case
            ADD CONSTRAINT chk_wb_case_signed_stage_consistency
            CHECK (signed_b1_ref IS NULL OR stage IN ('REVIEWER_SIGNED', 'SW01_VERIFIED')) NOT VALID;
        ALTER TABLE web_workbench.shadow_workflow_case
            VALIDATE CONSTRAINT chk_wb_case_signed_stage_consistency;
    END IF;

    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE conname = 'chk_wb_case_signed_refs_pair'
          AND conrelid = 'web_workbench.shadow_workflow_case'::regclass
    ) THEN
        ALTER TABLE web_workbench.shadow_workflow_case
            ADD CONSTRAINT chk_wb_case_signed_refs_pair
            CHECK ((signed_b1_ref IS NULL) = (signed_t3_ref IS NULL)) NOT VALID;
        ALTER TABLE web_workbench.shadow_workflow_case
            VALIDATE CONSTRAINT chk_wb_case_signed_refs_pair;
    END IF;
END
$$;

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
    IF OLD.signed_b1_ref IS NOT NULL AND NEW.stage NOT IN ('REVIEWER_SIGNED', 'SW01_VERIFIED') THEN
        RAISE EXCEPTION 'ERR_WORKBENCH_STAGE_REWIND_FORBIDDEN: signed case % cannot rewind to stage %', OLD.case_id, NEW.stage;
    END IF;
    IF v_new_rank < v_old_rank THEN
        RAISE EXCEPTION 'ERR_WORKBENCH_STAGE_REWIND_FORBIDDEN: cannot regress stage from % to % on case %', OLD.stage, NEW.stage, OLD.case_id;
    END IF;
    IF v_new_rank = v_old_rank THEN
        IF NOT (
            (OLD.stage = 'DIFF_READY' AND OLD.signed_b1_ref IS NULL AND NEW.signed_b1_ref IS NULL)
            OR (OLD.stage = 'SW01_VERIFIED' AND OLD.signed_b1_ref IS NOT NULL)
        ) THEN
            RAISE EXCEPTION 'ERR_WORKBENCH_STAGE_REWIND_FORBIDDEN: non-monotonic same-stage update % on case %', OLD.stage, OLD.case_id;
        END IF;
    END IF;
    IF OLD.signed_b1_ref IS NULL AND NEW.signed_b1_ref IS NOT NULL THEN
        IF OLD.stage <> 'DIFF_READY' OR NEW.stage <> 'REVIEWER_SIGNED' THEN
            RAISE EXCEPTION 'ERR_WORKBENCH_STAGE_ORDER: signing transition requires DIFF_READY -> REVIEWER_SIGNED (got % -> %)', OLD.stage, NEW.stage;
        END IF;
    END IF;

    RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS trg_wb_case_stage_monotonic ON web_workbench.shadow_workflow_case;
CREATE TRIGGER trg_wb_case_stage_monotonic
    BEFORE UPDATE ON web_workbench.shadow_workflow_case
    FOR EACH ROW EXECUTE FUNCTION web_workbench.fn_enforce_case_stage_monotonicity();
