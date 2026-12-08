-- Forward Migration V003: G5-3 Additive Expand -> Migrate -> Verify Schema Evolution (v1 -> v2)
-- Evolves populated v1 tables inside `onboarding` without data loss and without unfreezing `:core-layer0`.

-- 1. Expand: add v2 columns with safe non-rewriting PG18 defaults on populated tables
ALTER TABLE onboarding.sw00_scan_run
    ADD COLUMN IF NOT EXISTS evolution_schema_tag TEXT NOT NULL DEFAULT 'v2',
    ADD COLUMN IF NOT EXISTS migration_lineage_sha256 TEXT;

ALTER TABLE onboarding.bt17_discovered_mapper
    ADD COLUMN IF NOT EXISTS mapper_generation SMALLINT NOT NULL DEFAULT 2 CHECK (mapper_generation >= 1),
    ADD COLUMN IF NOT EXISTS tie_out_verified_krw BIGINT NOT NULL DEFAULT 0 CHECK (tie_out_verified_krw = 0);

ALTER TABLE onboarding.g53_monthly_snapshot
    ADD COLUMN IF NOT EXISTS evolution_schema_tag TEXT NOT NULL DEFAULT 'v2',
    ADD COLUMN IF NOT EXISTS v2_reconciled_flag BOOLEAN NOT NULL DEFAULT TRUE,
    ADD COLUMN IF NOT EXISTS v2_evolution_epoch SMALLINT NOT NULL DEFAULT 2;

-- 2. Verify: attach NOT VALID constraints and validate in lock-safe pattern
DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE conname = 'chk_sw00_scan_run_evolution_tag'
          AND conrelid = 'onboarding.sw00_scan_run'::regclass
    ) THEN
        ALTER TABLE onboarding.sw00_scan_run
            ADD CONSTRAINT chk_sw00_scan_run_evolution_tag
            CHECK (evolution_schema_tag IN ('v1', 'v2')) NOT VALID;
        ALTER TABLE onboarding.sw00_scan_run
            VALIDATE CONSTRAINT chk_sw00_scan_run_evolution_tag;
    END IF;

    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE conname = 'chk_g53_monthly_evolution_v2'
          AND conrelid = 'onboarding.g53_monthly_snapshot'::regclass
    ) THEN
        ALTER TABLE onboarding.g53_monthly_snapshot
            ADD CONSTRAINT chk_g53_monthly_evolution_v2
            CHECK (evolution_schema_tag IN ('v1', 'v2') AND v2_evolution_epoch >= 2) NOT VALID;
        ALTER TABLE onboarding.g53_monthly_snapshot
            VALIDATE CONSTRAINT chk_g53_monthly_evolution_v2;
    END IF;
END
$$;
