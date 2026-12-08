-- Forward Migration V003: Fail-Closed FORCE ROW LEVEL SECURITY across all 3 `web_workbench.*` tables (B-03)
-- and composite tenant parent FK on `web_workbench.shadow_stage_audit`.
-- Strictly additive & forward-only in schema `web_workbench`; zero mutations to `:core-layer0` 41-table schema_v52.sql.

DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE conname = 'uq_wb_case_entity_id'
          AND conrelid = 'web_workbench.shadow_workflow_case'::regclass
    ) THEN
        ALTER TABLE web_workbench.shadow_workflow_case
            ADD CONSTRAINT uq_wb_case_entity_id UNIQUE (entity_id, case_id);
    END IF;

    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE conname = 'fk_wb_audit_case_tenant'
          AND conrelid = 'web_workbench.shadow_stage_audit'::regclass
    ) THEN
        ALTER TABLE web_workbench.shadow_stage_audit
            ADD CONSTRAINT fk_wb_audit_case_tenant
            FOREIGN KEY (entity_id, case_ref)
            REFERENCES web_workbench.shadow_workflow_case(entity_id, case_id) NOT VALID;
        ALTER TABLE web_workbench.shadow_stage_audit
            VALIDATE CONSTRAINT fk_wb_audit_case_tenant;
    END IF;
END
$$;

DO $$
DECLARE
    v_tbl TEXT;
BEGIN
    FOREACH v_tbl IN ARRAY ARRAY[
        'shadow_workflow_case',
        'shadow_stage_audit',
        'g53_workbench_monthly_summary'
    ]
    LOOP
        EXECUTE format('ALTER TABLE web_workbench.%I ENABLE ROW LEVEL SECURITY', v_tbl);
        EXECUTE format('ALTER TABLE web_workbench.%I FORCE ROW LEVEL SECURITY', v_tbl);
        EXECUTE format('DROP POLICY IF EXISTS %I ON web_workbench.%I', 'p_rls_tenant_' || v_tbl, v_tbl);
        EXECUTE format(
            'CREATE POLICY %I ON web_workbench.%I AS PERMISSIVE FOR ALL ' ||
            'USING (entity_id = NULLIF(current_setting(''app.current_entity_id'', true), '''')) ' ||
            'WITH CHECK (entity_id = NULLIF(current_setting(''app.current_entity_id'', true), ''''))',
            'p_rls_tenant_' || v_tbl,
            v_tbl
        );
    END LOOP;
END
$$;
