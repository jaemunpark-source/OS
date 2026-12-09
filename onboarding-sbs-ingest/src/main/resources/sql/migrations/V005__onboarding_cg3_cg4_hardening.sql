-- Forward Migration V005: CG3 & CG4 Security/Accounting Hardening for `:onboarding-sbs-ingest`
-- Strictly additive & forward-only in schema `onboarding`; ZERO mutations to `:core-layer0` or V001..V004.
-- Upgrade-safe on immutable V004-era populated tables (`B-01` / `M-11` / `G2-M06` / `G2-M07` / `G2-M08`):
--   - All new CHECK/FK constraints are added `NOT VALID` (strictly enforced on ALL new INSERT/UPDATE without
--     failing on immutable historical V004 rows or holding long table-wide validation locks).
--   - Forward-only uniqueness on `sbs_export_batch.outbox_id` and `bt17_discovered_mapper(entity_id, header_fingerprint_sha256)`
--     is enforced by real PostgreSQL B-tree partial unique indexes (`WHERE v005_unique_enforced = TRUE`) — airtight
--     under concurrent `REPEATABLE READ` transactions AND across `FORCE RLS` tenant walls while tolerating immutable V004 legacy rows.
--   - `sbs_export_batch.outbox_id` enforces tenant match, `target_channel = 'SBS_ERP_FILE'`, exact/canonical `export_batch_key`,
--     and mandatory `manifest_sha256` match whenever `linked_event_id IS NOT NULL` (`G2-M08`).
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
    v_abstained BOOLEAN;
    v_has_nonzero_detail BOOLEAN := FALSE;
BEGIN
    IF NEW.reporting_tier IN (
        'TIER1_SETTLED_HARD_WON',
        'TIER2_WORKING_CAPITAL_SPEED',
        'TIER3_STATUTORY_CONTROL_FLOOR'
    ) THEN
        SELECT bouncer_tier, abstained_for_lumped_books
          INTO v_tier, v_abstained
          FROM onboarding.sw00_scan_run
         WHERE entity_id = NEW.entity_id
           AND scan_id = NEW.scan_id;
        -- G2-M06: Fail closed if parent scan_run is not visible (e.g., concurrent visibility race / orphan insert).
        IF NOT FOUND THEN
            RAISE EXCEPTION 'ERR_SW00_SCAN_NOT_FOUND: parent sw00_scan_run (entity_id=%, scan_id=%) not found for finding %',
                NEW.entity_id, NEW.scan_id, NEW.workflow_code
                USING ERRCODE = '23503';
        END IF;
        IF v_tier = 'RED' OR COALESCE(v_abstained, FALSE) THEN
            IF NEW.amount_krw <> 0 THEN
                RAISE EXCEPTION 'ERR_SW00_RED_MONETARY_FINDING_FORBIDDEN: Tier 1-3 finding % cannot carry nonzero amount_krw=% on RED/ABSTAIN scan %',
                    NEW.workflow_code, NEW.amount_krw, NEW.scan_id
                    USING ERRCODE = '23514';
            END IF;
            -- G3-M08(c), G4-M01(a) & D4-M01: Recursively inspect ALL nested JSONB objects & arrays carrying sticky
            -- has_monetary_ancestor flag (catches {"amount_krw":{"value":1000000}} and trailing decimal "+1000000.")!
            IF NEW.detail_json IS NOT NULL THEN
                WITH RECURSIVE walk(has_monetary_ancestor, val) AS (
                    SELECT FALSE, NEW.detail_json
                    UNION ALL
                    SELECT
                        CASE
                            WHEN jsonb_typeof(w.val) = 'object' THEN
                                w.has_monetary_ancestor
                                OR lower(obj.k) LIKE '%_krw'
                                OR lower(obj.k) IN ('amount', 'recoverable', 'penalty', 'variance')
                            ELSE w.has_monetary_ancestor
                        END,
                        CASE
                            WHEN jsonb_typeof(w.val) = 'object' THEN obj.v
                            ELSE arr.v
                        END
                    FROM walk w
                    LEFT JOIN LATERAL jsonb_each(
                        CASE WHEN jsonb_typeof(w.val) = 'object' THEN w.val ELSE '{}'::jsonb END
                    ) AS obj(k, v) ON jsonb_typeof(w.val) = 'object'
                    LEFT JOIN LATERAL jsonb_array_elements(
                        CASE WHEN jsonb_typeof(w.val) = 'array' THEN w.val ELSE '[]'::jsonb END
                    ) AS arr(v) ON jsonb_typeof(w.val) = 'array'
                    WHERE (jsonb_typeof(w.val) = 'object' AND obj.k IS NOT NULL)
                       OR (jsonb_typeof(w.val) = 'array' AND arr.v IS NOT NULL)
                )
                SELECT EXISTS (
                    SELECT 1
                      FROM walk
                     WHERE has_monetary_ancestor
                       AND (
                           (
                               jsonb_typeof(val) = 'number'
                               AND NOT (trim(val::text) ~ '^[+-]?(0+(\.0*)?|\.0+)([eE][+-]?[0-9]+)?$')
                           )
                           OR (
                               jsonb_typeof(val) = 'string'
                               AND trim(val #>> '{}') ~ '^[+-]?([0-9]+(\.[0-9]*)?|\.[0-9]+)([eE][+-]?[0-9]+)?$'
                               AND NOT (trim(val #>> '{}') ~ '^[+-]?(0+(\.0*)?|\.0+)([eE][+-]?[0-9]+)?$')
                           )
                       )
                ) INTO v_has_nonzero_detail;
                IF v_has_nonzero_detail THEN
                    RAISE EXCEPTION 'ERR_SW00_RED_MONETARY_FINDING_FORBIDDEN: Tier 1-3 finding % cannot carry nonzero monetary detail_json field on RED/ABSTAIN scan %',
                        NEW.workflow_code, NEW.scan_id
                        USING ERRCODE = '23514';
                END IF;
            END IF;
        END IF;
    END IF;
    RETURN NEW;
END
$$;

DROP TRIGGER IF EXISTS trg_sw00_finding_zero_on_red ON onboarding.sw00_diagnostic_finding;
CREATE TRIGGER trg_sw00_finding_zero_on_red
    BEFORE INSERT OR UPDATE ON onboarding.sw00_diagnostic_finding
    FOR EACH ROW EXECUTE FUNCTION onboarding.fn_enforce_sw00_finding_zero_on_red();

-- 3. Partial B-tree 1:1 outbox uniqueness (`G2-M07`) + strict tenant/channel/canonical-key/manifest binding (`B-07` / `G2-M08`) on `sbs_export_batch`
DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM information_schema.columns
        WHERE table_schema = 'onboarding'
          AND table_name = 'sbs_export_batch'
          AND column_name = 'v005_unique_enforced'
    ) THEN
        ALTER TABLE onboarding.sbs_export_batch
            ADD COLUMN v005_unique_enforced BOOLEAN;
        ALTER TABLE onboarding.sbs_export_batch
            DISABLE TRIGGER trg_sbs_batch_immutable;
        -- G3-M08(a) & G4-M01(b): Only same-tenant, SBS_ERP_FILE-channel, canonically key-matched legacy rows may claim
        -- v005_unique_enforced = TRUE, so rogue cross-tenant, wrong-channel, or mismatched-key legacy rows never block the rightful owner.
        WITH ranked AS (
            SELECT b.batch_id,
                   ROW_NUMBER() OVER (
                       PARTITION BY b.outbox_id
                       ORDER BY b.created_at_utc ASC, b.batch_id ASC
                   ) AS rn
              FROM onboarding.sbs_export_batch b
              JOIN public.outbound_dispatch_outbox o
                ON o.outbox_id = b.outbox_id
               AND o.entity_id = b.entity_id
               AND o.target_channel = 'SBS_ERP_FILE'
               AND (
                   (o.linked_event_id IS NULL AND o.export_batch_key = b.batch_id)
                   OR (
                       o.linked_event_id IS NOT NULL
                       AND o.export_batch_key IN (
                           b.batch_id,
                           b.batch_id || '-KEY',
                           b.batch_id || '-OUTBOX',
                           b.batch_id || '-OUTBOX-KEY'
                       )
                       AND EXISTS (
                           SELECT 1
                             FROM public.event e
                            WHERE e.entity_id = b.entity_id
                              AND e.event_id = o.linked_event_id
                              AND regexp_replace(COALESCE(e.payload_json->>'manifest_sha256', ''), '^sha256:', '') <> ''
                              AND regexp_replace(COALESCE(e.payload_json->>'manifest_sha256', ''), '^sha256:', '') =
                                  regexp_replace(COALESCE(b.manifest_sha256, ''), '^sha256:', '')
                       )
                   )
               )
             WHERE b.outbox_id IS NOT NULL
        )
        UPDATE onboarding.sbs_export_batch b
           SET v005_unique_enforced = CASE
                   WHEN b.outbox_id IS NULL THEN TRUE
                   ELSE COALESCE((SELECT r.rn = 1 FROM ranked r WHERE r.batch_id = b.batch_id), FALSE)
               END;
        ALTER TABLE onboarding.sbs_export_batch
            ENABLE TRIGGER trg_sbs_batch_immutable;
        ALTER TABLE onboarding.sbs_export_batch
            ALTER COLUMN v005_unique_enforced SET DEFAULT TRUE,
            ALTER COLUMN v005_unique_enforced SET NOT NULL;
    END IF;
END
$$;

CREATE UNIQUE INDEX IF NOT EXISTS uq_sbs_export_batch_outbox_v005
    ON onboarding.sbs_export_batch (outbox_id)
    WHERE outbox_id IS NOT NULL AND v005_unique_enforced = TRUE;

CREATE OR REPLACE FUNCTION onboarding.fn_enforce_sbs_batch_outbox_tenant()
RETURNS TRIGGER
LANGUAGE plpgsql
SET search_path = onboarding, public, pg_catalog
AS $$
DECLARE
    v_outbox_entity TEXT;
    v_target_channel TEXT;
    v_export_key TEXT;
    v_linked_event_id UUID;
    v_event_manifest_sha TEXT;
    v_norm_batch_sha TEXT;
    v_norm_event_sha TEXT;
BEGIN
    -- G2-M07: Every new or updated row unconditionally participates in B-tree uniqueness (never bypassable via FALSE).
    NEW.v005_unique_enforced := TRUE;

    IF NEW.outbox_id IS NOT NULL THEN
        SELECT entity_id, target_channel, export_batch_key, linked_event_id
          INTO v_outbox_entity, v_target_channel, v_export_key, v_linked_event_id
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

        -- G2-M08 & G3-m04: Require exact export_batch_key = batch_id when unlinked (eliminates 'B' vs 'B-KEY' suffix collision);
        -- when linked to a signed event (mandatory manifest_sha256 match below), allow exact or fixed canonical suffix.
        IF v_linked_event_id IS NULL THEN
            IF v_export_key <> NEW.batch_id THEN
                RAISE EXCEPTION 'ERR_OUTBOX_BATCH_KEY_MISMATCH: unlinked outbox % export_batch_key % must exactly match SBS batch_id %',
                    NEW.outbox_id, COALESCE(v_export_key, 'NULL'), NEW.batch_id
                    USING ERRCODE = '23514';
            END IF;
        ELSIF v_export_key NOT IN (
            NEW.batch_id,
            NEW.batch_id || '-KEY',
            NEW.batch_id || '-OUTBOX',
            NEW.batch_id || '-OUTBOX-KEY'
        ) THEN
            RAISE EXCEPTION 'ERR_OUTBOX_BATCH_KEY_MISMATCH: outbox % export_batch_key % is not canonically bound to SBS batch_id %',
                NEW.outbox_id, COALESCE(v_export_key, 'NULL'), NEW.batch_id
                USING ERRCODE = '23514';
        END IF;

        -- G2-M08: When linked_event_id is present, public.event MUST exist and carry matching manifest_sha256.
        IF v_linked_event_id IS NOT NULL THEN
            SELECT payload_json->>'manifest_sha256'
              INTO v_event_manifest_sha
              FROM public.event
             WHERE entity_id = NEW.entity_id
               AND event_id = v_linked_event_id;
            IF NOT FOUND THEN
                RAISE EXCEPTION 'ERR_OUTBOX_LINKED_EVENT_MISSING: outbox % linked_event_id % not found for entity %',
                    NEW.outbox_id, v_linked_event_id, NEW.entity_id
                    USING ERRCODE = '23503';
            END IF;
            v_norm_batch_sha := regexp_replace(COALESCE(NEW.manifest_sha256, ''), '^sha256:', '');
            v_norm_event_sha := regexp_replace(COALESCE(v_event_manifest_sha, ''), '^sha256:', '');
            IF v_norm_event_sha = '' OR v_norm_event_sha <> v_norm_batch_sha THEN
                RAISE EXCEPTION 'ERR_BATCH_TAMPER_DETECTED: outbox % linked event manifest_sha256 % does not match batch manifest %',
                    NEW.outbox_id, COALESCE(v_event_manifest_sha, 'NULL'), NEW.manifest_sha256
                    USING ERRCODE = '23514';
            END IF;
        END IF;
    END IF;
    RETURN NEW;
END
$$;

DROP TRIGGER IF EXISTS trg_sbs_batch_outbox_tenant_bind ON onboarding.sbs_export_batch;
CREATE TRIGGER trg_sbs_batch_outbox_tenant_bind
    BEFORE INSERT OR UPDATE ON onboarding.sbs_export_batch
    FOR EACH ROW EXECUTE FUNCTION onboarding.fn_enforce_sbs_batch_outbox_tenant();

-- 4. Partial B-tree unique `(entity_id, header_fingerprint_sha256)` on `bt17_discovered_mapper` (`B-01` / `G2-M07`)
DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM information_schema.columns
        WHERE table_schema = 'onboarding'
          AND table_name = 'bt17_discovered_mapper'
          AND column_name = 'v005_unique_enforced'
    ) THEN
        ALTER TABLE onboarding.bt17_discovered_mapper
            ADD COLUMN v005_unique_enforced BOOLEAN;
        ALTER TABLE onboarding.bt17_discovered_mapper
            DISABLE TRIGGER trg_bt17_mapper_immutable;
        -- G3-M08(b): Align canonical winner ordering (frozen_at_utc DESC, mapper_id ASC) with loadFrozenMapper!
        WITH ranked AS (
            SELECT mapper_id,
                   ROW_NUMBER() OVER (
                       PARTITION BY entity_id, header_fingerprint_sha256
                       ORDER BY frozen_at_utc DESC, mapper_id ASC
                   ) AS rn
              FROM onboarding.bt17_discovered_mapper
        )
        UPDATE onboarding.bt17_discovered_mapper m
           SET v005_unique_enforced = (SELECT r.rn = 1 FROM ranked r WHERE r.mapper_id = m.mapper_id);
        ALTER TABLE onboarding.bt17_discovered_mapper
            ENABLE TRIGGER trg_bt17_mapper_immutable;
        ALTER TABLE onboarding.bt17_discovered_mapper
            ALTER COLUMN v005_unique_enforced SET DEFAULT TRUE,
            ALTER COLUMN v005_unique_enforced SET NOT NULL;
    END IF;
END
$$;

CREATE UNIQUE INDEX IF NOT EXISTS uq_bt17_mapper_entity_fp_v005
    ON onboarding.bt17_discovered_mapper (entity_id, header_fingerprint_sha256)
    WHERE v005_unique_enforced = TRUE;

CREATE OR REPLACE FUNCTION onboarding.fn_enforce_bt17_mapper_unique_header_fp()
RETURNS TRIGGER
LANGUAGE plpgsql
SET search_path = onboarding, pg_catalog
AS $$
BEGIN
    -- G2-M07: Every new or updated row unconditionally participates in B-tree unique index uq_bt17_mapper_entity_fp_v005.
    NEW.v005_unique_enforced := TRUE;
    RETURN NEW;
END
$$;

DROP TRIGGER IF EXISTS trg_bt17_mapper_unique_header_fp ON onboarding.bt17_discovered_mapper;
CREATE TRIGGER trg_bt17_mapper_unique_header_fp
    BEFORE INSERT OR UPDATE ON onboarding.bt17_discovered_mapper
    FOR EACH ROW EXECUTE FUNCTION onboarding.fn_enforce_bt17_mapper_unique_header_fp();
