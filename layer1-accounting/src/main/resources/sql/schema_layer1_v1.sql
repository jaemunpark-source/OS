-- Wave-1/Wave-2 Additive SQL Migration for :layer1-accounting (kr.ai.os.accounting)
-- Strictly additive in dedicated schema `l1_acct`; zero mutations to :core-layer0 41-table schema_v52.sql.
-- Enforces D3 (NULL commercial defaults), TX-03a FY valuation method lock, CS-051 10-won withholding truncation
-- (excluding HR-03 payroll), CS-040 commercial-safe official FX (ECOS 731Y001 / KoreaExim AP01 / UNI-PASS TRIF /
-- IBK 15047817) & >$5,000 threshold, Spec 11 v1.1 dual-human bank master & TLS 1.3 audit log,
-- FB-1.3 rolling 24h-30d (counterparty, contract) splitting ledger, and r2d immutable contra-reversal evolution.

CREATE SCHEMA IF NOT EXISTS l1_acct;

-- ============================================================================
-- 1. D3 Parameter Catalog & Per-Entity Commercial Policy Table
-- ============================================================================

CREATE TABLE IF NOT EXISTS l1_acct.l1_parameter_catalog (
    param_key TEXT PRIMARY KEY,
    module_id TEXT NOT NULL,
    param_class TEXT NOT NULL CHECK (param_class IN ('STATUTORY', 'COMMERCIAL')),
    value_type TEXT NOT NULL CHECK (value_type IN ('INT64_MINOR', 'BPS_INT', 'DAYS_INT', 'ENUM', 'JSON_SCHEDULE')),
    statute_ref TEXT,
    default_value_json JSONB,
    description_ko TEXT NOT NULL,
    -- D3 (Fair Trade Act Art. 40(1)9): Layer 1 commercial defaults MUST remain NULL.
    CONSTRAINT chk_d3_commercial_default_null CHECK (
        param_class <> 'COMMERCIAL' OR default_value_json IS NULL
    ),
    CONSTRAINT chk_d3_statutory_populated CHECK (
        param_class <> 'STATUTORY' OR (default_value_json IS NOT NULL AND statute_ref IS NOT NULL)
    )
);

CREATE TABLE IF NOT EXISTS l1_acct.entity_commercial_param (
    row_id UUID PRIMARY KEY,
    entity_id TEXT NOT NULL,
    module_id TEXT NOT NULL,
    param_key TEXT NOT NULL REFERENCES l1_acct.l1_parameter_catalog(param_key),
    value_json JSONB NOT NULL,
    unit_code TEXT,
    unit_scale SMALLINT CHECK (unit_scale IS NULL OR unit_scale BETWEEN 0 AND 18),
    cfo_approval_act_id UUID NOT NULL REFERENCES t3.sealed_act(act_id),
    valid_from_seq BIGINT NOT NULL,
    valid_to_seq BIGINT
);
CREATE INDEX IF NOT EXISTS idx_l1_ecp_lookup
    ON l1_acct.entity_commercial_param (entity_id, module_id, param_key, valid_from_seq DESC);
DROP TRIGGER IF EXISTS trg_l1_ecp_temporal ON l1_acct.entity_commercial_param;
CREATE TRIGGER trg_l1_ecp_temporal
    BEFORE UPDATE OR DELETE ON l1_acct.entity_commercial_param
    FOR EACH ROW EXECUTE FUNCTION public.fn_t1_temporal_guard();

-- Seed canonical Korean statutory constants (populated) and commercial parameters (strictly NULL)
INSERT INTO l1_acct.l1_parameter_catalog
    (param_key, module_id, param_class, value_type, statute_ref, default_value_json, description_ko)
VALUES
    -- Statutory Constants (100% Populated)
    ('STAT_VAT_STANDARD_RATE_BPS', 'TX-02', 'STATUTORY', 'BPS_INT', '부가가치세법 제30조', '{"bps": 1000}'::jsonb, '부가가치세 표준세율 10%'),
    ('STAT_VAT_ZERO_RATE_BPS', 'TX-02', 'STATUTORY', 'BPS_INT', '부가가치세법 제21조', '{"bps": 0}'::jsonb, '수출 등 영세율 0%'),
    ('STAT_ETAX_ISSUE_CLIFF_DAY', 'TX-02', 'STATUTORY', 'DAYS_INT', '부가가치세법 제34조제1항', '{"day_of_next_month": 10}'::jsonb, '전자세금계산서 익월 10일 발급기한'),
    ('STAT_VAT_RETURN_DUE_DAY', 'TX-02', 'STATUTORY', 'DAYS_INT', '부가가치세법 제48조·제49조', '{"day_of_following_month": 25}'::jsonb, '부가가치세 분기 익월 25일 신고납부기한'),
    ('STAT_POST_LOCAL_LC_WINDOW_DAYS', 'TX-02', 'STATUTORY', 'DAYS_INT', '부가가치세법 시행령 제70조제1항제4호', '{"days": 25}'::jsonb, '내국신용장·구매확인서 사후개설 과세기간 종료 후 25일'),
    ('STAT_WHT_BIZ_NAT_RATE_BPS', 'CS-051', 'STATUTORY', 'BPS_INT', '소득세법 제129조제1항제3호', '{"bps": 300}'::jsonb, '사업소득 원천징수 국세 3.0%'),
    ('STAT_WHT_OTHER_EXPENSE_BPS', 'CS-051', 'STATUTORY', 'BPS_INT', '소득세법 시행령 제87조', '{"bps": 6000}'::jsonb, '기타소득 법정 필요경비율 60.0%'),
    ('STAT_WHT_OTHER_NAT_RATE_BPS', 'CS-051', 'STATUTORY', 'BPS_INT', '소득세법 제129조제1항제6호', '{"bps": 2000}'::jsonb, '기타소득금액 원천징수 국세 20.0% (실효 8.0%)'),
    ('STAT_WHT_LOCAL_SURTAX_BPS', 'CS-051', 'STATUTORY', 'BPS_INT', '지방세법 제103조의13', '{"bps": 1000}'::jsonb, '지방소득세 국세의 10% (실효 0.3% / 0.8%)'),
    ('STAT_WHT_SMALL_AMOUNT_EXEMPT_KRW', 'CS-051', 'STATUTORY', 'INT64_MINOR', '소득세법 제86조제1호', '{"amount_minor": 1000, "unit_code": "KRW", "unit_scale": 0}'::jsonb, '원천징수 소액부징수 기준 1,000원 미만'),
    ('STAT_WHT_OTHER_MIN_TAXABLE_KRW', 'CS-051', 'STATUTORY', 'INT64_MINOR', '소득세법 제84조제3호', '{"amount_minor": 50000, "unit_code": "KRW", "unit_scale": 0}'::jsonb, '기타소득 과세최저한 건별 50,000원 이하'),
    ('STAT_FX_REPORT_THRESHOLD_USD_CENTS', 'CS-040', 'STATUTORY', 'INT64_MINOR', '외국환거래법·외국환거래규정', '{"amount_minor": 500000, "unit_code": "USD", "unit_scale": 2}'::jsonb, '미화 5,000달러 초과 외환거래 증빙·신고 기준'),
    ('STAT_COMM_ACT_398_QUORUM', 'TX-01', 'STATUTORY', 'JSON_SCHEDULE', '상법 제398조', '{"numerator": 2, "denominator": 3}'::jsonb, '자기거래 이사회 재적이사 3분의 2 이상 승인'),
    ('STAT_SUBCONTRACT_PAY_DAYS', 'FN-01', 'STATUTORY', 'DAYS_INT', '하도급법 제13조', '{"days": 60}'::jsonb, '하도급대금 목적물 수령일로부터 60일 이내 지급'),
    ('STAT_ACT_21340_GUARANTEE_EXEMPT_KRW', 'FN-01', 'STATUTORY', 'INT64_MINOR', '하도급법 제13조의2 (법률 제21340호)', '{"amount_minor": 10000000, "unit_code": "KRW", "unit_scale": 0}'::jsonb, '건설하도급 지급보증 면제 소액공사 기준 1,000만원 이하'),
    ('STAT_ACT_21340_ENERGY_LINKAGE_BPS', 'FN-01', 'STATUTORY', 'BPS_INT', '하도급법 제2조제17항 (법률 제21340호)', '{"bps": 1000}'::jsonb, '하도급대금 연동 대상 주요 에너지 비중 10% 이상'),
    -- Commercial Parameters (STRICTLY NULL in Layer 1 per D3)
    ('ap_price_variance_tolerance_bps', 'FN-01', 'COMMERCIAL', 'BPS_INT', NULL, NULL, '매입 3자 대조 단가 허용 오차(bps)'),
    ('ap_qty_variance_tolerance_bps', 'FN-01', 'COMMERCIAL', 'BPS_INT', NULL, NULL, '매입 3자 대조 수량 허용 오차(bps)'),
    ('ar_credit_limit_minor', 'FN-05', 'COMMERCIAL', 'INT64_MINOR', NULL, NULL, '거래처 여신 한도(원)'),
    ('sales_margin_floor_bps', 'SL-03', 'COMMERCIAL', 'BPS_INT', NULL, NULL, '매출 마진 하한선(bps)'),
    ('default_payment_terms_days', 'FN-01', 'COMMERCIAL', 'DAYS_INT', NULL, NULL, '기본 대금 지급 조건(일)'),
    ('jeongyeol_single_cap_minor', 'FN-01', 'COMMERCIAL', 'INT64_MINOR', NULL, NULL, '건별 전결 한도(원)'),
    ('jeongyeol_rolling_24h_cap_minor', 'FN-01', 'COMMERCIAL', 'INT64_MINOR', NULL, NULL, '거래처·계약 기준 24시간 누적 쪼개기 차단 한도(원)'),
    ('jeongyeol_rolling_30d_cap_minor', 'FN-01', 'COMMERCIAL', 'INT64_MINOR', NULL, NULL, '거래처·계약 기준 30일 누적 쪼개기 차단 한도(원)'),
    ('netting_priority_order', 'FN-01', 'COMMERCIAL', 'JSON_SCHEDULE', NULL, NULL, '월합·상계 우선순위 규칙'),
    ('rebate_tier_schedule', 'FN-01', 'COMMERCIAL', 'JSON_SCHEDULE', NULL, NULL, '판매장려금·리베이트 구간표')
ON CONFLICT (param_key) DO NOTHING;

-- ============================================================================
-- 2. TX-03a Fiscal-Year Valuation Method Lock & Inventory Cost Layers
-- ============================================================================

CREATE TABLE IF NOT EXISTS l1_acct.entity_fy_valuation_method (
    entity_id TEXT NOT NULL,
    fiscal_year SMALLINT NOT NULL CHECK (fiscal_year BETWEEN 2000 AND 2100),
    valuation_method TEXT NOT NULL CHECK (valuation_method IN ('PERIODIC_WEIGHTED_AVG', 'MOVING_AVG', 'FIFO')),
    cfo_approval_act_id UUID NOT NULL REFERENCES t3.sealed_act(act_id),
    locked_at_utc TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (entity_id, fiscal_year)
);
DROP TRIGGER IF EXISTS trg_l1_fy_val_immutable ON l1_acct.entity_fy_valuation_method;
CREATE TRIGGER trg_l1_fy_val_immutable
    BEFORE UPDATE OR DELETE ON l1_acct.entity_fy_valuation_method
    FOR EACH ROW EXECUTE FUNCTION public.fn_forbid_mutation();

CREATE TABLE IF NOT EXISTS l1_acct.inventory_cost_layer (
    layer_id UUID PRIMARY KEY,
    entity_id TEXT NOT NULL,
    attributed_period TEXT NOT NULL CHECK (attributed_period ~ '^[0-9]{4}-(0[1-9]|1[0-2])(-ADJ[1-9][0-9]?)?$'),
    fiscal_year SMALLINT NOT NULL CHECK (fiscal_year BETWEEN 2000 AND 2100),
    item_id TEXT NOT NULL,
    lot_id TEXT NOT NULL,
    movement_kind TEXT NOT NULL,
    occurred_on DATE NOT NULL,
    qty_minor BIGINT NOT NULL,
    unit_code TEXT NOT NULL DEFAULT 'EA',
    unit_scale SMALLINT NOT NULL DEFAULT 0 CHECK (unit_scale BETWEEN 0 AND 18),
    unit_cost_krw BIGINT NOT NULL DEFAULT 0,
    total_cost_krw BIGINT NOT NULL DEFAULT 0,
    event_id UUID NOT NULL,
    authority_act_id UUID NOT NULL REFERENCES t3.sealed_act(act_id),
    is_reversal BOOLEAN NOT NULL DEFAULT FALSE,
    reversal_of_id UUID REFERENCES l1_acct.inventory_cost_layer(layer_id),
    reversal_act_id UUID REFERENCES t3.sealed_act(act_id),
    created_at_utc TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT chk_inv_layer_movement_kind CHECK (
        movement_kind IN (
            'OPENING', 'RECEIPT', 'ISSUE', 'STOCK_COUNT_GAIN', 'STOCK_COUNT_LOSS',
            'PRICE_ADJ_RETRO', 'CLOSING_SNAPSHOT', 'CONTRA_REVERSAL'
        )
    ),
    CONSTRAINT chk_inv_layer_signed_reversal CHECK (
        (
            NOT is_reversal
            AND reversal_of_id IS NULL
            AND reversal_act_id IS NULL
            AND movement_kind <> 'CONTRA_REVERSAL'
            AND qty_minor >= 0
            AND (total_cost_krw >= 0 OR movement_kind = 'PRICE_ADJ_RETRO')
        )
        OR (
            is_reversal
            AND reversal_of_id IS NOT NULL
            AND reversal_act_id IS NOT NULL
            AND movement_kind = 'CONTRA_REVERSAL'
            AND qty_minor <= 0
        )
    )
);
CREATE INDEX IF NOT EXISTS idx_l1_inv_layer_item
    ON l1_acct.inventory_cost_layer (entity_id, item_id, attributed_period, occurred_on, created_at_utc);
CREATE INDEX IF NOT EXISTS idx_l1_inv_layer_event
    ON l1_acct.inventory_cost_layer (entity_id, event_id);
DROP TRIGGER IF EXISTS trg_l1_inv_layer_immutable ON l1_acct.inventory_cost_layer;
CREATE TRIGGER trg_l1_inv_layer_immutable
    BEFORE UPDATE OR DELETE ON l1_acct.inventory_cost_layer
    FOR EACH ROW EXECUTE FUNCTION public.fn_forbid_mutation();

-- ============================================================================
-- 3. CS-051 AP Contractor Withholding Ledger (3.3% / 8.8% ONLY; HR-03 Excluded)
-- ============================================================================

CREATE TABLE IF NOT EXISTS l1_acct.contractor_withholding_ledger (
    withholding_id UUID PRIMARY KEY,
    entity_id TEXT NOT NULL,
    attributed_period TEXT NOT NULL CHECK (attributed_period ~ '^[0-9]{4}-(0[1-9]|1[0-2])(-ADJ[1-9][0-9]?)?$'),
    payment_date DATE NOT NULL,
    filing_due_date DATE NOT NULL,
    income_kind TEXT NOT NULL CHECK (income_kind IN ('BUSINESS_INCOME_3_3', 'OTHER_INCOME_8_8')),
    contractor_party_id TEXT NOT NULL,
    pii_subject_token TEXT NOT NULL,
    gross_amount_krw BIGINT NOT NULL,
    necessary_expense_krw BIGINT NOT NULL DEFAULT 0,
    taxable_base_krw BIGINT NOT NULL,
    national_tax_krw BIGINT NOT NULL,
    local_tax_krw BIGINT NOT NULL,
    net_payable_krw BIGINT NOT NULL,
    small_amount_exempt BOOLEAN NOT NULL DEFAULT FALSE,
    exempt_reason TEXT CHECK (exempt_reason IS NULL OR exempt_reason IN ('SMALL_AMOUNT_ART86', 'MIN_TAXABLE_ART84_3')),
    event_id UUID NOT NULL,
    authority_act_id UUID NOT NULL REFERENCES t3.sealed_act(act_id),
    is_reversal BOOLEAN NOT NULL DEFAULT FALSE,
    reversal_of_id UUID REFERENCES l1_acct.contractor_withholding_ledger(withholding_id),
    reversal_act_id UUID REFERENCES t3.sealed_act(act_id),
    created_at_utc TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT chk_wht_ten_won_truncation CHECK (national_tax_krw % 10 = 0 AND local_tax_krw % 10 = 0),
    CONSTRAINT chk_wht_signed_amounts CHECK (
        (
            NOT is_reversal
            AND reversal_of_id IS NULL
            AND reversal_act_id IS NULL
            AND gross_amount_krw > 0
            AND necessary_expense_krw >= 0
            AND taxable_base_krw >= 0
            AND national_tax_krw >= 0
            AND local_tax_krw >= 0
            AND net_payable_krw >= 0
        )
        OR (
            is_reversal
            AND reversal_of_id IS NOT NULL
            AND reversal_act_id IS NOT NULL
            AND gross_amount_krw < 0
            AND necessary_expense_krw <= 0
            AND taxable_base_krw <= 0
            AND national_tax_krw <= 0
            AND local_tax_krw <= 0
            AND net_payable_krw <= 0
        )
    ),
    CONSTRAINT chk_wht_taxable_conservation CHECK (gross_amount_krw = necessary_expense_krw + taxable_base_krw),
    CONSTRAINT chk_wht_payout_conservation CHECK (gross_amount_krw = national_tax_krw + local_tax_krw + net_payable_krw)
);
CREATE INDEX IF NOT EXISTS idx_l1_wht_entity_period
    ON l1_acct.contractor_withholding_ledger (entity_id, attributed_period, income_kind);
CREATE INDEX IF NOT EXISTS idx_l1_wht_event
    ON l1_acct.contractor_withholding_ledger (entity_id, event_id);
DROP TRIGGER IF EXISTS trg_l1_wht_immutable ON l1_acct.contractor_withholding_ledger;
CREATE TRIGGER trg_l1_wht_immutable
    BEFORE UPDATE OR DELETE ON l1_acct.contractor_withholding_ledger
    FOR EACH ROW EXECUTE FUNCTION public.fn_forbid_mutation();

-- ============================================================================
-- 4. CS-040 Commercial-Safe Official FX Rates & FX Transactions Act >$5,000 Packs
-- ============================================================================

CREATE TABLE IF NOT EXISTS l1_acct.official_fx_rate (
    rate_date DATE NOT NULL,
    currency_code TEXT NOT NULL CHECK (currency_code ~ '^[A-Z]{3}$' AND currency_code <> 'KRW'),
    rate_source TEXT NOT NULL CHECK (
        rate_source IN (
            'ECOS_731Y001',
            'KOREAEXIM_3068846_AP01',
            'UNIPASS_15101230_TRIF',
            'IBK_15047817'
        )
    ),
    rate_purpose TEXT NOT NULL DEFAULT 'SPOT_ACCOUNTING' CHECK (
        rate_purpose IN ('SPOT_ACCOUNTING', 'MONTH_END_CLOSING', 'CUSTOMS_IMPORT_VAT_WEEKLY')
    ),
    rate_basis_unit INTEGER NOT NULL DEFAULT 1 CHECK (rate_basis_unit IN (1, 100)),
    rate_v BIGINT NOT NULL CHECK (rate_v > 0),
    rate_scale SMALLINT NOT NULL CHECK (rate_scale BETWEEN 0 AND 18),
    is_month_end_closing BOOLEAN NOT NULL DEFAULT FALSE,
    ingested_at_utc TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (rate_date, currency_code, rate_source, rate_purpose),
    CONSTRAINT chk_unipass_customs_only CHECK (
        rate_source <> 'UNIPASS_15101230_TRIF'
        OR (rate_purpose = 'CUSTOMS_IMPORT_VAT_WEEKLY' AND is_month_end_closing = FALSE)
    ),
    CONSTRAINT chk_non_unipass_not_customs_only CHECK (
        rate_source = 'UNIPASS_15101230_TRIF'
        OR rate_purpose <> 'CUSTOMS_IMPORT_VAT_WEEKLY'
    )
);
CREATE INDEX IF NOT EXISTS idx_l1_official_fx_lookup
    ON l1_acct.official_fx_rate (currency_code, rate_purpose, rate_date DESC);

CREATE TABLE IF NOT EXISTS l1_acct.fx_regulatory_report_pack (
    pack_id UUID PRIMARY KEY,
    entity_id TEXT NOT NULL,
    linked_event_id UUID NOT NULL,
    counterparty_id TEXT NOT NULL,
    txn_currency TEXT NOT NULL CHECK (txn_currency ~ '^[A-Z]{3}$' AND txn_currency <> 'KRW'),
    txn_amount_minor BIGINT NOT NULL CHECK (txn_amount_minor > 0),
    txn_unit_scale SMALLINT NOT NULL CHECK (txn_unit_scale BETWEEN 0 AND 18),
    usd_equiv_cents BIGINT NOT NULL CHECK (usd_equiv_cents > 500000),
    krw_equiv_minor BIGINT NOT NULL CHECK (krw_equiv_minor > 0),
    official_rate_date DATE NOT NULL,
    official_rate_source TEXT NOT NULL DEFAULT 'ECOS_731Y001' CHECK (
        official_rate_source IN ('ECOS_731Y001', 'KOREAEXIM_3068846_AP01', 'IBK_15047817')
    ),
    export_format TEXT NOT NULL CHECK (export_format IN ('UNSIGNED_FX_DECL_JSON', 'UNSIGNED_BANK_UPLOAD_CSV')),
    unsigned_payload_sha256 TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'UNSIGNED_EXPORT_READY' CHECK (status IN ('UNSIGNED_EXPORT_READY', 'HUMAN_EXPORTED', 'CANCELLED')),
    authority_act_id UUID NOT NULL REFERENCES t3.sealed_act(act_id),
    created_at_utc TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_l1_fx_pack_entity
    ON l1_acct.fx_regulatory_report_pack (entity_id, created_at_utc DESC);

-- ============================================================================
-- 5. TX-02 VAT Invoice & Art. 70(1) 9-Ground Amendment Registry
-- ============================================================================

CREATE TABLE IF NOT EXISTS l1_acct.vat_invoice_registry (
    invoice_id UUID PRIMARY KEY,
    entity_id TEXT NOT NULL,
    attributed_period TEXT NOT NULL CHECK (attributed_period ~ '^[0-9]{4}-(0[1-9]|1[0-2])(-ADJ[1-9][0-9]?)?$'),
    vat_quarter TEXT NOT NULL CHECK (vat_quarter ~ '^[0-9]{4}-Q[1-4]$'),
    direction TEXT NOT NULL CHECK (direction IN ('SALES_OUTPUT', 'PURCHASE_INPUT')),
    tax_kind TEXT NOT NULL CHECK (tax_kind IN ('TAXABLE_10', 'ZERO_RATED_EXPORT', 'EXEMPT')),
    counterparty_id TEXT NOT NULL,
    write_date DATE NOT NULL,
    issue_date DATE,
    supply_amount_krw BIGINT NOT NULL,
    vat_amount_krw BIGINT NOT NULL,
    nts_confirm_num TEXT,
    org_nts_confirm_num TEXT,
    amendment_ground TEXT CHECK (
        amendment_ground IS NULL OR amendment_ground IN (
            'ART70_1_GOODS_RETURN',
            'ART70_2_CONTRACT_RESCISSION',
            'ART70_3_SUPPLY_PRICE_CHANGE',
            'ART70_4_POST_LOCAL_LC',
            'ART70_5_MATERIAL_ERROR',
            'ART70_6_NON_ERROR_CORRECTION',
            'ART70_7_DUPLICATE_ISSUANCE',
            'ART70_8_NON_TAXABLE_ISSUED',
            'ART70_9_TAX_RATE_ERROR'
        )
    ),
    nts_modify_code TEXT CHECK (nts_modify_code IS NULL OR nts_modify_code IN ('01', '02', '03', '04', '05', '06')),
    zero_rate_doc_ref TEXT,
    nts_handoff_mode TEXT NOT NULL DEFAULT 'PORTAL_DRAFT_EXPORT' CHECK (
        nts_handoff_mode IN ('NEXT_BUSINESS_DAY_1500', 'IMMEDIATE_SEND_TO_NTS', 'PORTAL_DRAFT_EXPORT')
    ),
    nts_state TEXT NOT NULL DEFAULT 'DRAFT_STAGED' CHECK (
        nts_state IN ('DRAFT_STAGED', 'DRAFT_CANCELLED', 'ISSUED_PRE_NTS', 'CANCELLED_PRE_NTS', 'TRANSMITTED_NTS', 'AMENDMENT_STAGED')
    ),
    draft_mode TEXT NOT NULL DEFAULT 'PHASE1_DRAFT_ONLY' CHECK (
        draft_mode IN ('PHASE1_DRAFT_ONLY', 'PHASE2_LIVE_ISSUANCE')
    ),
    draft_xml_sha256 TEXT,
    event_id UUID NOT NULL,
    outbox_id UUID,
    authority_act_id UUID NOT NULL REFERENCES t3.sealed_act(act_id),
    created_at_utc TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT chk_draft_mode_nts_state CHECK (
        direction <> 'SALES_OUTPUT' OR draft_mode <> 'PHASE1_DRAFT_ONLY' OR nts_state IN ('DRAFT_STAGED', 'DRAFT_CANCELLED')
    ),
    CONSTRAINT chk_zero_rate_requires_doc CHECK (
        tax_kind <> 'ZERO_RATED_EXPORT' OR (vat_amount_krw = 0 AND zero_rate_doc_ref IS NOT NULL AND btrim(zero_rate_doc_ref) <> '')
    ),
    CONSTRAINT chk_exempt_zero_vat CHECK (
        tax_kind <> 'EXEMPT' OR vat_amount_krw = 0
    )
);
CREATE INDEX IF NOT EXISTS idx_l1_vat_entity_qtr
    ON l1_acct.vat_invoice_registry (entity_id, vat_quarter, direction, tax_kind);
CREATE INDEX IF NOT EXISTS idx_l1_vat_event
    ON l1_acct.vat_invoice_registry (entity_id, event_id);

-- ============================================================================
-- 6. FB-1.3 Rolling 24h-30d (Counterparty, Contract) Splitting Guard Ledger
-- ============================================================================

CREATE TABLE IF NOT EXISTS l1_acct.counterparty_contract_spend_log (
    spend_id UUID PRIMARY KEY,
    entity_id TEXT NOT NULL,
    counterparty_id TEXT NOT NULL,
    contract_id TEXT NOT NULL,
    record_type TEXT NOT NULL,
    amount_minor BIGINT NOT NULL,
    currency_code TEXT NOT NULL DEFAULT 'KRW',
    unit_scale SMALLINT NOT NULL DEFAULT 0 CHECK (unit_scale BETWEEN 0 AND 18),
    recorded_at_utc TIMESTAMPTZ NOT NULL,
    event_id UUID,
    staged_proposal_id UUID,
    actor_seat_id TEXT,
    authority_act_id UUID NOT NULL REFERENCES t3.sealed_act(act_id),
    is_reversal BOOLEAN NOT NULL DEFAULT FALSE,
    reversal_of_id UUID REFERENCES l1_acct.counterparty_contract_spend_log(spend_id),
    reversal_act_id UUID REFERENCES t3.sealed_act(act_id),
    CONSTRAINT chk_split_spend_signed CHECK (
        (
            NOT is_reversal
            AND reversal_of_id IS NULL
            AND reversal_act_id IS NULL
            AND amount_minor > 0
        )
        OR (
            is_reversal
            AND reversal_of_id IS NOT NULL
            AND reversal_act_id IS NOT NULL
            AND amount_minor < 0
        )
    )
);
CREATE INDEX IF NOT EXISTS idx_l1_split_rolling
    ON l1_acct.counterparty_contract_spend_log (entity_id, counterparty_id, contract_id, currency_code, recorded_at_utc DESC);
CREATE INDEX IF NOT EXISTS idx_l1_split_event
    ON l1_acct.counterparty_contract_spend_log (entity_id, event_id);
DROP TRIGGER IF EXISTS trg_l1_split_immutable ON l1_acct.counterparty_contract_spend_log;
CREATE TRIGGER trg_l1_split_immutable
    BEFORE UPDATE OR DELETE ON l1_acct.counterparty_contract_spend_log
    FOR EACH ROW EXECUTE FUNCTION public.fn_forbid_mutation();

-- ============================================================================
-- 6B. Additive Forward-Only Migration (SQLSTATE 23514 Reversal-Safe Evolution)
-- ============================================================================
-- Safely upgrades existing Wave-1 l1_acct side tables in place so immutable r2d
-- contra-reversals succeed without mutating historical rows or dropping tables.

DO $$
DECLARE
    rec RECORD;
BEGIN
    -- 1. l1_acct.inventory_cost_layer additive columns & reversal-safe constraints
    ALTER TABLE l1_acct.inventory_cost_layer
        ADD COLUMN IF NOT EXISTS is_reversal BOOLEAN NOT NULL DEFAULT FALSE,
        ADD COLUMN IF NOT EXISTS reversal_of_id UUID REFERENCES l1_acct.inventory_cost_layer(layer_id),
        ADD COLUMN IF NOT EXISTS reversal_act_id UUID REFERENCES t3.sealed_act(act_id);

    FOR rec IN
        SELECT conname, pg_get_constraintdef(oid) AS def
        FROM pg_constraint
        WHERE conrelid = 'l1_acct.inventory_cost_layer'::regclass
          AND contype = 'c'
          AND conname NOT IN ('chk_inv_layer_movement_kind', 'chk_inv_layer_signed_reversal')
          AND pg_get_constraintdef(oid) ILIKE '%movement_kind%'
    LOOP
        EXECUTE format('ALTER TABLE l1_acct.inventory_cost_layer DROP CONSTRAINT IF EXISTS %I', rec.conname);
    END LOOP;

    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE conrelid = 'l1_acct.inventory_cost_layer'::regclass AND conname = 'chk_inv_layer_movement_kind'
    ) THEN
        ALTER TABLE l1_acct.inventory_cost_layer ADD CONSTRAINT chk_inv_layer_movement_kind CHECK (
            movement_kind IN (
                'OPENING', 'RECEIPT', 'ISSUE', 'STOCK_COUNT_GAIN', 'STOCK_COUNT_LOSS',
                'PRICE_ADJ_RETRO', 'CLOSING_SNAPSHOT', 'CONTRA_REVERSAL'
            )
        );
    END IF;

    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE conrelid = 'l1_acct.inventory_cost_layer'::regclass AND conname = 'chk_inv_layer_signed_reversal'
    ) THEN
        ALTER TABLE l1_acct.inventory_cost_layer ADD CONSTRAINT chk_inv_layer_signed_reversal CHECK (
            (
                NOT is_reversal
                AND reversal_of_id IS NULL
                AND reversal_act_id IS NULL
                AND movement_kind <> 'CONTRA_REVERSAL'
                AND qty_minor >= 0
                AND (total_cost_krw >= 0 OR movement_kind = 'PRICE_ADJ_RETRO')
            )
            OR (
                is_reversal
                AND reversal_of_id IS NOT NULL
                AND reversal_act_id IS NOT NULL
                AND movement_kind = 'CONTRA_REVERSAL'
                AND qty_minor <= 0
            )
        );
    END IF;

    -- 2. l1_acct.contractor_withholding_ledger additive columns & signed CHECK evolution
    ALTER TABLE l1_acct.contractor_withholding_ledger
        ADD COLUMN IF NOT EXISTS is_reversal BOOLEAN NOT NULL DEFAULT FALSE,
        ADD COLUMN IF NOT EXISTS reversal_of_id UUID REFERENCES l1_acct.contractor_withholding_ledger(withholding_id),
        ADD COLUMN IF NOT EXISTS reversal_act_id UUID REFERENCES t3.sealed_act(act_id);

    FOR rec IN
        SELECT conname
        FROM pg_constraint
        WHERE conrelid = 'l1_acct.contractor_withholding_ledger'::regclass
          AND contype = 'c'
          AND conname NOT IN (
              'chk_wht_ten_won_truncation',
              'chk_wht_signed_amounts',
              'chk_wht_taxable_conservation',
              'chk_wht_payout_conservation'
          )
          AND (
              pg_get_constraintdef(oid) ILIKE '%gross_amount_krw%'
              OR pg_get_constraintdef(oid) ILIKE '%necessary_expense_krw%'
              OR pg_get_constraintdef(oid) ILIKE '%taxable_base_krw%'
              OR pg_get_constraintdef(oid) ILIKE '%national_tax_krw%'
              OR pg_get_constraintdef(oid) ILIKE '%local_tax_krw%'
              OR pg_get_constraintdef(oid) ILIKE '%net_payable_krw%'
          )
    LOOP
        EXECUTE format('ALTER TABLE l1_acct.contractor_withholding_ledger DROP CONSTRAINT IF EXISTS %I', rec.conname);
    END LOOP;

    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE conrelid = 'l1_acct.contractor_withholding_ledger'::regclass AND conname = 'chk_wht_ten_won_truncation'
    ) THEN
        ALTER TABLE l1_acct.contractor_withholding_ledger
            ADD CONSTRAINT chk_wht_ten_won_truncation CHECK (national_tax_krw % 10 = 0 AND local_tax_krw % 10 = 0);
    END IF;

    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE conrelid = 'l1_acct.contractor_withholding_ledger'::regclass AND conname = 'chk_wht_signed_amounts'
    ) THEN
        ALTER TABLE l1_acct.contractor_withholding_ledger ADD CONSTRAINT chk_wht_signed_amounts CHECK (
            (
                NOT is_reversal
                AND reversal_of_id IS NULL
                AND reversal_act_id IS NULL
                AND gross_amount_krw > 0
                AND necessary_expense_krw >= 0
                AND taxable_base_krw >= 0
                AND national_tax_krw >= 0
                AND local_tax_krw >= 0
                AND net_payable_krw >= 0
            )
            OR (
                is_reversal
                AND reversal_of_id IS NOT NULL
                AND reversal_act_id IS NOT NULL
                AND gross_amount_krw < 0
                AND necessary_expense_krw <= 0
                AND taxable_base_krw <= 0
                AND national_tax_krw <= 0
                AND local_tax_krw <= 0
                AND net_payable_krw <= 0
            )
        );
    END IF;

    -- 3. l1_acct.counterparty_contract_spend_log additive columns & signed CHECK evolution
    ALTER TABLE l1_acct.counterparty_contract_spend_log
        ADD COLUMN IF NOT EXISTS is_reversal BOOLEAN NOT NULL DEFAULT FALSE,
        ADD COLUMN IF NOT EXISTS reversal_of_id UUID REFERENCES l1_acct.counterparty_contract_spend_log(spend_id),
        ADD COLUMN IF NOT EXISTS reversal_act_id UUID REFERENCES t3.sealed_act(act_id);

    FOR rec IN
        SELECT conname
        FROM pg_constraint
        WHERE conrelid = 'l1_acct.counterparty_contract_spend_log'::regclass
          AND contype = 'c'
          AND conname <> 'chk_split_spend_signed'
          AND pg_get_constraintdef(oid) ILIKE '%amount_minor%'
    LOOP
        EXECUTE format('ALTER TABLE l1_acct.counterparty_contract_spend_log DROP CONSTRAINT IF EXISTS %I', rec.conname);
    END LOOP;

    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE conrelid = 'l1_acct.counterparty_contract_spend_log'::regclass AND conname = 'chk_split_spend_signed'
    ) THEN
        ALTER TABLE l1_acct.counterparty_contract_spend_log ADD CONSTRAINT chk_split_spend_signed CHECK (
            (
                NOT is_reversal
                AND reversal_of_id IS NULL
                AND reversal_act_id IS NULL
                AND amount_minor > 0
            )
            OR (
                is_reversal
                AND reversal_of_id IS NOT NULL
                AND reversal_act_id IS NOT NULL
                AND amount_minor < 0
            )
        );
    END IF;

    -- 4. l1_acct.fx_regulatory_report_pack additive evolution (official_rate_date + official_rate_source)
    FOR rec IN
        SELECT column_name
        FROM information_schema.columns
        WHERE table_schema = 'l1_acct'
          AND table_name = 'fx_regulatory_report_pack'
          AND column_name LIKE '%\_rate\_date' ESCAPE '\'
          AND column_name <> 'official_rate_date'
    LOOP
        IF NOT EXISTS (
            SELECT 1 FROM information_schema.columns
            WHERE table_schema = 'l1_acct'
              AND table_name = 'fx_regulatory_report_pack'
              AND column_name = 'official_rate_date'
        ) THEN
            EXECUTE format(
                'ALTER TABLE l1_acct.fx_regulatory_report_pack RENAME COLUMN %I TO official_rate_date',
                rec.column_name
            );
        END IF;
    END LOOP;

    ALTER TABLE l1_acct.fx_regulatory_report_pack
        ADD COLUMN IF NOT EXISTS official_rate_source TEXT NOT NULL DEFAULT 'ECOS_731Y001';

    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE conrelid = 'l1_acct.fx_regulatory_report_pack'::regclass
          AND conname = 'chk_fx_pack_official_rate_source'
    ) THEN
        ALTER TABLE l1_acct.fx_regulatory_report_pack
            ADD CONSTRAINT chk_fx_pack_official_rate_source CHECK (
                official_rate_source IN ('ECOS_731Y001', 'KOREAEXIM_3068846_AP01', 'IBK_15047817')
            );
    END IF;
END
$$;

CREATE UNIQUE INDEX IF NOT EXISTS uq_l1_inv_layer_reversal_of
    ON l1_acct.inventory_cost_layer (entity_id, reversal_of_id)
    WHERE is_reversal = TRUE;
CREATE UNIQUE INDEX IF NOT EXISTS uq_l1_wht_reversal_of
    ON l1_acct.contractor_withholding_ledger (entity_id, reversal_of_id)
    WHERE is_reversal = TRUE;
CREATE UNIQUE INDEX IF NOT EXISTS uq_l1_split_reversal_of
    ON l1_acct.counterparty_contract_spend_log (entity_id, reversal_of_id)
    WHERE is_reversal = TRUE;

-- ============================================================================
-- 7. Spec 11 v1.1 ASP Custody Audit, 2-Human Bank Master & Hometax Readiness
-- ============================================================================

CREATE TABLE IF NOT EXISTS l1_acct.asp_bank_master_verification (
    entity_id TEXT NOT NULL,
    party_id TEXT NOT NULL,
    bank_code TEXT NOT NULL CHECK (bank_code ~ '^[0-9]{3}$'),
    bank_master_hash TEXT NOT NULL,
    approver1_person_token_id TEXT NOT NULL,
    approver2_person_token_id TEXT NOT NULL,
    approver1_principal_key_id TEXT NOT NULL,
    approver2_principal_key_id TEXT NOT NULL,
    account_check_verified BOOLEAN NOT NULL DEFAULT FALSE,
    nts_business_status TEXT NOT NULL DEFAULT 'UNKNOWN' CHECK (
        nts_business_status IN ('ACTIVE_CONTINUING', 'SUSPENDED', 'CLOSED', 'UNKNOWN')
    ),
    verified_at_utc TIMESTAMPTZ NOT NULL,
    authority_act_id UUID NOT NULL REFERENCES t3.sealed_act(act_id),
    PRIMARY KEY (entity_id, party_id),
    CONSTRAINT chk_dual_human_bank_master CHECK (
        approver1_person_token_id <> approver2_person_token_id
        AND approver1_principal_key_id <> approver2_principal_key_id
        AND approver1_person_token_id !~* '^(AI_|AGENT_)'
        AND approver2_person_token_id !~* '^(AI_|AGENT_)'
        AND approver1_principal_key_id !~* '^(AI_|AGENT_)'
        AND approver2_principal_key_id !~* '^(AI_|AGENT_)'
    )
);

CREATE TABLE IF NOT EXISTS l1_acct.asp_hometax_tenant_readiness (
    entity_id TEXT PRIMARY KEY,
    corp_num TEXT NOT NULL CHECK (corp_num ~ '^[0-9]{10}$'),
    dept_user_verified BOOLEAN NOT NULL DEFAULT FALSE,
    signing_cert_valid BOOLEAN NOT NULL DEFAULT FALSE,
    cert_expire_date DATE,
    last_checked_at_utc TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS l1_acct.asp_connector_audit_log (
    call_id UUID PRIMARY KEY,
    entity_id TEXT NOT NULL,
    vendor_id TEXT NOT NULL,
    endpoint_host TEXT NOT NULL,
    tls_version TEXT NOT NULL CHECK (tls_version = 'TLSv1.3'),
    tls_cipher TEXT NOT NULL,
    server_cert_alg TEXT NOT NULL,
    http_status SMALLINT NOT NULL,
    latency_ms INTEGER NOT NULL CHECK (latency_ms >= 0),
    outbox_id UUID,
    recorded_at_utc TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_l1_asp_audit_entity
    ON l1_acct.asp_connector_audit_log (entity_id, recorded_at_utc DESC);
DROP TRIGGER IF EXISTS trg_l1_asp_audit_immutable ON l1_acct.asp_connector_audit_log;
CREATE TRIGGER trg_l1_asp_audit_immutable
    BEFORE UPDATE OR DELETE ON l1_acct.asp_connector_audit_log
    FOR EACH ROW EXECUTE FUNCTION public.fn_forbid_mutation();

-- ============================================================================
-- 8. Read-Only Accounting Projection Views
-- ============================================================================

CREATE OR REPLACE VIEW l1_acct.v_trial_balance_period AS
SELECT
    entity_id,
    book_id,
    attributed_period,
    functional_currency,
    account_or_bin_id,
    unit_code,
    unit_scale,
    SUM(txn_amount)::BIGINT AS net_txn_minor,
    SUM(functional_amount)::BIGINT AS net_functional_minor
FROM public.ledger_leg
WHERE resource_class = 'CURRENCY'
GROUP BY entity_id, book_id, attributed_period, functional_currency, account_or_bin_id, unit_code, unit_scale;

CREATE OR REPLACE VIEW l1_acct.v_vat_quarter_summary AS
SELECT
    entity_id,
    vat_quarter,
    direction,
    tax_kind,
    COUNT(*)::INTEGER AS invoice_count,
    SUM(supply_amount_krw)::BIGINT AS total_supply_krw,
    SUM(vat_amount_krw)::BIGINT AS total_vat_krw
FROM l1_acct.vat_invoice_registry
WHERE nts_state NOT IN ('CANCELLED_PRE_NTS', 'DRAFT_CANCELLED')
GROUP BY entity_id, vat_quarter, direction, tax_kind;

CREATE OR REPLACE VIEW l1_acct.v_withholding_monthly_summary AS
SELECT
    entity_id,
    attributed_period,
    income_kind,
    SUM(CASE WHEN is_reversal THEN -1 ELSE 1 END)::INTEGER AS payout_count,
    SUM(gross_amount_krw)::BIGINT AS total_gross_krw,
    SUM(necessary_expense_krw)::BIGINT AS total_necessary_expense_krw,
    SUM(taxable_base_krw)::BIGINT AS total_taxable_base_krw,
    SUM(national_tax_krw)::BIGINT AS total_national_tax_krw,
    SUM(local_tax_krw)::BIGINT AS total_local_tax_krw,
    SUM(net_payable_krw)::BIGINT AS total_net_payable_krw
FROM l1_acct.contractor_withholding_ledger
GROUP BY entity_id, attributed_period, income_kind;

CREATE OR REPLACE VIEW l1_acct.v_physical_inventory_position AS
SELECT
    entity_id,
    item_id,
    lot_id,
    account_or_bin_id,
    stock_status,
    unit_code,
    unit_scale,
    txn_balance AS qty_minor
FROM public.balance_current
WHERE book_id = 'PHYSICAL'
  AND resource_class = 'INVENTORY_LOT';
