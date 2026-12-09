-- Forward Migration V005: CG3 & CG4 Security/Accounting Hardening for `:onboarding-sbs-ingest`
-- Strictly additive & forward-only in schema `onboarding`; ZERO mutations to `:core-layer0` or V001..V004.
-- Upgrade-safe on immutable V004-era populated tables (`B-01` / `M-11`):
--   - All new CHECK/FK constraints are added `NOT VALID` (strictly enforced on ALL new INSERT/UPDATE without
--     failing on immutable historical V004 rows or holding long table-wide validation locks).
--   - Forward-only uniqueness on `sbs_export_batch.outbox_id` and `bt17_discovered_mapper(entity_id, header_fingerprint_sha256)`
--     is enforced via advisory-locked `BEFORE INSERT OR UPDATE` triggers (concurrency-safe on all new rows while
--     tolerating immutable V004-era historical rows).
-- Covers:
--   1. CG4 Major #4: Composite `(entity_id, scan_id, cert_id)` NOT VALID FK binding `sw00_scan_run` to its own scan certificate.
--   2. CG4-OB-B06: `RED` bouncer NOT VALID CHECK enforcing `working_capital_net_krw = 0` + trigger forbidding nonzero monetary
--      Tier 1-3 findings on `RED` scans.
--   3. CG4-OB-B07 / B11 / B-07: Tenant + channel (`SBS_ERP_FILE`) + `export_batch_key` + 1:1 advisory-locked outbox binding trigger
--      on `onboarding.sbs_export_batch.outbox_id`.
--   4. CG4 Major #5 / B-01: Advisory-locked forward-only unique `(entity_id, header_fingerprint_sha256)` trigger on
--      `onboarding.bt17_discovered_mapper` eliminating concurrent freeze races across differing profile labels.

-- 1. Bind `sw00_scan_run` strictly to the `(entity_id, scan_id, cert_id)` certificate issued for that exact scan (CG4 Major #4, B-01)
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
        -- NOT VALID: enforces on all new INSERT/UPDATE without crashing immutable V004 historical rows or taking full-table locks.
        ALTER TABLE onboarding.sw00_scan_run
            ADD CONSTRAINT fk_sw00_scan_cert_same_scan
            FOREIGN KEY (entity_id, scan_id, zero_pii_cert_id)
            REFERENCES onboarding.sw00_zero_pii_certificate(entity_id, scan_id, cert_id) NOT VALID;
    END IF;
END
$$;

-- 2. Enforce zeroed `working_capital_net_krw` on BouncerTier.RED and zero monetary Tier 1-3 findings on RED scans (CG4-OB-B06, B-01)
DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE conname = 'chk_sw00_red_zeroes_working_capital'
          AND conrelid = 'onboarding.sw00_scan_run'::regclass
    ) THEN
        -- NOT VALID: enforces strictly on all new INSERT/UPDATE while remaining upgrade-safe on immutable V004 RED rows.
        ALTER TABLE onboarding.sw00_scan_run
            ADD CONSTRAINT chk_sw00_red_zeroes_working_capital
            CHECK (bouncer_tier <> 'RED' OR working_capital_net_krw = 0) NOT VALID;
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

-- 3. Tenant, channel (`SBS_ERP_FILE`), `export_batch_key`, and advisory-locked 1:1 outbox binding on `sbs_export_batch` (B-01 / B-07 / CG4-OB-B11)
CREATE OR REPLACE FUNCTION onboarding.fn_enforce_sbs_batch_outbox_tenant()
RETURNS TRIGGER
LANGUAGE plpgsql
SET search_path = onboarding, public, pg_catalog
AS $$
DECLARE
    v_outbox_entity TEXT;
    v_target_channel TEXT;
    v_export_key TEXT;
    v_batch_len INTEGER;
    v_prefix TEXT;
BEGIN
    IF NEW.outbox_id IS NOT NULL THEN
        PERFORM pg_advisory_xact_lock(hashtext('sbs_batch_outbox'), hashtext(NEW.outbox_id::text));

        SELECT entity_id, target_channel, export_batch_key
          INTO v_outbox_entity, v_target_channel, v_export_key
          FROM public.outbound_dispatch_outbox
         WHERE outbox_id = NEW.outbox_id;

        IF v_outbox_entity IS NULL OR v_outbox_entity <> NEW.entity_id THEN
            RAISE EXCEPTION 'ERR_OUTBOX_TENANT_MISMATCH: sbs_export_batch.outbox_id % belongs to entity %, not %',
                NEW.outbox_id, COALESCE(v_outbox_entity, 'NULL'), NEW.entity_id
                USING ERRCODE = '23503';
        END IF;

        IF v_target_channel <> 'SBS_ERP_FILE' THEN
            RAISE EXCEPTION 'ERR_OUTBOX_CHANNEL_MISMATCH: sbs_export_batch.outbox_id % has target_channel %, expected SBS_ERP_FILE',
                NEW.outbox_id, COALESCE(v_target_channel, 'NULL')
                USING ERRCODE = '23514';
        END IF;

        v_batch_len := char_length(NEW.batch_id);
        v_prefix := left(v_export_key, v_batch_len + 1);
        IF v_export_key <> NEW.batch_id
           AND v_prefix <> (NEW.batch_id || '-')
           AND v_prefix <> (NEW.batch_id || '_')
           AND v_prefix <> (NEW.batch_id || ':') THEN
            RAISE EXCEPTION 'ERR_OUTBOX_BATCH_KEY_MISMATCH: outbox % export_batch_key % is not bound to SBS batch_id %',
                NEW.outbox_id, COALESCE(v_export_key, 'NULL'), NEW.batch_id
                USING ERRCODE = '23514';
        END IF;

        IF EXISTS (
            SELECT 1
              FROM onboarding.sbs_export_batch
             WHERE outbox_id = NEW.outbox_id
               AND batch_id <> NEW.batch_id
        ) THEN
            RAISE EXCEPTION 'ERR_SBS_OUTBOX_ALREADY_BOUND: outbox_id % is already bound to another SBS export batch',
                NEW.outbox_id
                USING ERRCODE = '23505';
        END IF;
    END IF;
    RETURN NEW;
END
$$;

DROP TRIGGER IF EXISTS trg_sbs_batch_outbox_tenant_bind ON onboarding.sbs_export_batch;
CREATE TRIGGER trg_sbs_batch_outbox_tenant_bind
    BEFORE INSERT OR UPDATE ON onboarding.sbs_export_batch
    FOR EACH ROW EXECUTE FUNCTION onboarding.fn_enforce_sbs_batch_outbox_tenant();

-- 4. Advisory-locked forward-only unique `(entity_id, header_fingerprint_sha256)` trigger on `bt17_discovered_mapper` (B-01 / CG4 Major #5)
CREATE OR REPLACE FUNCTION onboarding.fn_enforce_bt17_mapper_unique_header_fp()
RETURNS TRIGGER
LANGUAGE plpgsql
SET search_path = onboarding, pg_catalog
AS $$
BEGIN
    PERFORM pg_advisory_xact_lock(
        hashtext('bt17_mapper_fp:' || NEW.entity_id),
        hashtext(NEW.header_fingerprint_sha256)
    );
    IF EXISTS (
        SELECT 1
          FROM onboarding.bt17_discovered_mapper
         WHERE entity_id = NEW.entity_id
           AND header_fingerprint_sha256 = NEW.header_fingerprint_sha256
           AND mapper_id <> NEW.mapper_id
    ) THEN
        RAISE EXCEPTION 'ERR_BT17_MAPPER_FP_CONFLICT: header_fingerprint_sha256 % already frozen for entity %',
            NEW.header_fingerprint_sha256, NEW.entity_id
            USING ERRCODE = '23505';
    END IF;
    RETURN NEW;
END
$$;

DROP TRIGGER IF EXISTS trg_bt17_mapper_unique_header_fp ON onboarding.bt17_discovered_mapper;
CREATE TRIGGER trg_bt17_mapper_unique_header_fp
    BEFORE INSERT OR UPDATE ON onboarding.bt17_discovered_mapper
    FOR EACH ROW EXECUTE FUNCTION onboarding.fn_enforce_bt17_mapper_unique_header_fp();
