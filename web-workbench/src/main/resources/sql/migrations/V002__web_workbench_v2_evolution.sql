-- Forward Migration V002: G5-3 Additive Expand -> Migrate -> Verify Evolution (v1 -> v2) for `web_workbench`
-- Strictly additive with lock-safe NOT VALID -> VALIDATE CONSTRAINT; zero schema drops.

ALTER TABLE web_workbench.shadow_workflow_case
    ADD COLUMN IF NOT EXISTS diff_review_mode TEXT NOT NULL DEFAULT 'BT03_DIFF_EXCEPTION_ONLY',
    ADD COLUMN IF NOT EXISTS sw01_receipt_schema_ver SMALLINT NOT NULL DEFAULT 2;

ALTER TABLE web_workbench.g53_workbench_monthly_summary
    ADD COLUMN IF NOT EXISTS evolution_schema_tag TEXT NOT NULL DEFAULT 'v2',
    ADD COLUMN IF NOT EXISTS v2_verified_flag BOOLEAN NOT NULL DEFAULT TRUE;

DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE conname = 'chk_wb_case_diff_review_mode_v2'
          AND conrelid = 'web_workbench.shadow_workflow_case'::regclass
    ) THEN
        ALTER TABLE web_workbench.shadow_workflow_case
            ADD CONSTRAINT chk_wb_case_diff_review_mode_v2
            CHECK (diff_review_mode = 'BT03_DIFF_EXCEPTION_ONLY' AND sw01_receipt_schema_ver >= 2) NOT VALID;
        ALTER TABLE web_workbench.shadow_workflow_case
            VALIDATE CONSTRAINT chk_wb_case_diff_review_mode_v2;
    END IF;

    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE conname = 'chk_wb_g53_summary_v2'
          AND conrelid = 'web_workbench.g53_workbench_monthly_summary'::regclass
    ) THEN
        ALTER TABLE web_workbench.g53_workbench_monthly_summary
            ADD CONSTRAINT chk_wb_g53_summary_v2
            CHECK (evolution_schema_tag IN ('v1', 'v2')) NOT VALID;
        ALTER TABLE web_workbench.g53_workbench_monthly_summary
            VALIDATE CONSTRAINT chk_wb_g53_summary_v2;
    END IF;
END
$$;
