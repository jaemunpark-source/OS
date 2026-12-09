-- Forward Migration V005: CG3 & CG4 Security/Accounting Hardening for `:onboarding-sbs-ingest`
-- Strictly additive & forward-only in schema `onboarding`; ZERO mutations to `:core-layer0` or V001..V004.
-- Covers:
--   1. CG4 Major #4: Composite `(entity_id, scan_id, cert_id)` FK binding `sw00_scan_run` to its own scan certificate.
--   2. CG4-OB-B06: `RED` bouncer CHECK enforcing `working_capital_net_krw = 0` + trigger forbidding nonzero monetary
--      Tier 1-3 findings on `RED` scans.
--   3. CG4-OB-B11: Tenant-scoped DB binding on `sbs_export_batch.outbox_id` (trigger verifying `outbox.entity_id = NEW.entity_id`)
--      plus 1:1 partial unique index preventing multi-batch outbox hijacking.
--   4. CG4 Major #5: Unique `(entity_id, header_fingerprint_sha256)` index on `bt17_discovered_mapper` eliminating
--      concurrent freeze races across differing profile labels.

-- 1. Bind `sw00_scan_run` strictly to the `(entity_id, scan_id, cert_id)` certificate issued for that exact scan (CG4 Major #4)
DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE conname = 'uq_sw00_cert_entity_scan_cert'
          AND conrelid = 'onboarding.sw00_zero_pii_certificate'::regclass
    ) THEN
        ALTER TABLE onboarding.sw00_zero_pii_certificate
            ADD CONSTRAINT uq_sw00_cert_entity_scan_cert UNIQUE (entity_id, scan_id, cert_id);
    END IF;

    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE conname = 'fk_sw00_scan_cert_same_scan'
          AND conrelid = 'onboarding.sw00_scan_run'::regclass
    ) THEN
        ALTER TABLE onboarding.sw00_scan_run
            ADD CONSTRAINT fk_sw00_scan_cert_same_scan
            FOREIGN KEY (entity_id, scan_id, zero_pii_cert_id)
            REFERENCES onboarding.sw00_zero_pii_certificate(entity_id, scan_id, cert_id) NOT VALID;
        ALTER TABLE onboarding.sw00_scan_run
            VALIDATE CONSTRAINT fk_sw00_scan_cert_same_scan;
    END IF;
END
$$;

-- 2. Enforce zeroed `working_capital_net_krw` on BouncerTier.RED and zero monetary Tier 1-3 findings on RED scans (CG4-OB-B06)
DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE conname = 'chk_sw00_red_zeroes_working_capital'
          AND conrelid = 'onboarding.sw00_scan_run'::regclass
    ) THEN
        ALTER TABLE onboarding.sw00_scan_run
            ADD CONSTRAINT chk_sw00_red_zeroes_working_capital
            CHECK (bouncer_tier <> 'RED' OR working_capital_net_krw = 0) NOT VALID;
        ALTER TABLE onboarding.sw00_scan_run
            VALIDATE CONSTRAINT chk_sw00_red_zeroes_working_capital;
    END IF;
END
$$;

CREATE OR REPLACE FUNCTION onboarding.fn_enforce_sw00_finding_zero_on_red()
RETURNS TRIGGER
LANGUAGE plpgsql
SET search_path = onboarding, pg_catalog
AS $$
DECLARE
    v_tier TEXT;
BEGIN
    IF NEW.reporting_tier IN (
        'TIER1_SETTLED_HARD_WON',
        'TIER2_WORKING_CAPITAL_SPEED',
        'TIER3_STATUTORY_CONTROL_FLOOR'
    ) AND NEW.amount_krw <> 0 THEN
        SELECT bouncer_tier
          INTO v_tier
          FROM onboarding.sw00_scan_run
         WHERE entity_id = NEW.entity_id
           AND scan_id = NEW.scan_id;
        IF v_tier = 'RED' THEN
            RAISE EXCEPTION 'ERR_SW00_RED_MONETARY_FINDING_FORBIDDEN: Tier 1-3 finding % cannot carry nonzero amount_krw=% on RED scan %',
                NEW.workflow_code, NEW.amount_krw, NEW.scan_id
                USING ERRCODE = '23514';
        END IF;
    END IF;
    RETURN NEW;
END
$$;

DROP TRIGGER IF EXISTS trg_sw00_finding_zero_on_red ON onboarding.sw00_diagnostic_finding;
CREATE TRIGGER trg_sw00_finding_zero_on_red
    BEFORE INSERT OR UPDATE ON onboarding.sw00_diagnostic_finding
    FOR EACH ROW EXECUTE FUNCTION onboarding.fn_enforce_sw00_finding_zero_on_red();

-- 3. Tenant-scoped outbox binding + 1:1 unique index on `onboarding.sbs_export_batch.outbox_id` (CG4-OB-B11 / CG4-OB-B07)
CREATE UNIQUE INDEX IF NOT EXISTS uq_sbs_export_batch_outbox_id
    ON onboarding.sbs_export_batch (outbox_id)
    WHERE outbox_id IS NOT NULL;

CREATE OR REPLACE FUNCTION onboarding.fn_enforce_sbs_batch_outbox_tenant()
RETURNS TRIGGER
LANGUAGE plpgsql
SET search_path = onboarding, public, pg_catalog
AS $$
DECLARE
    v_outbox_entity TEXT;
BEGIN
    IF NEW.outbox_id IS NOT NULL THEN
        SELECT entity_id
          INTO v_outbox_entity
          FROM public.outbound_dispatch_outbox
         WHERE outbox_id = NEW.outbox_id;
        IF v_outbox_entity IS NULL OR v_outbox_entity <> NEW.entity_id THEN
            RAISE EXCEPTION 'ERR_OUTBOX_TENANT_MISMATCH: sbs_export_batch.outbox_id % belongs to entity %, not %',
                NEW.outbox_id, COALESCE(v_outbox_entity, 'NULL'), NEW.entity_id
                USING ERRCODE = '23503';
        END IF;
    END IF;
    RETURN NEW;
END
$$;

DROP TRIGGER IF EXISTS trg_sbs_batch_outbox_tenant_bind ON onboarding.sbs_export_batch;
CREATE TRIGGER trg_sbs_batch_outbox_tenant_bind
    BEFORE INSERT OR UPDATE ON onboarding.sbs_export_batch
    FOR EACH ROW EXECUTE FUNCTION onboarding.fn_enforce_sbs_batch_outbox_tenant();

-- 4. Prevent concurrent BT-17 freeze race across distinct erp_profile names for the same header fingerprint (CG4 Major #5)
CREATE UNIQUE INDEX IF NOT EXISTS uq_bt17_mapper_entity_header_fp
    ON onboarding.bt17_discovered_mapper (entity_id, header_fingerprint_sha256);
