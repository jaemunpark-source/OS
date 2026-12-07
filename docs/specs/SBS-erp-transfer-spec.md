# Side-by-Side Incumbent-ERP Daily Transfer Specification (`r15` / `IN10` · Closing `C3` / `W7` / `G7`)

**Lane:** `Active Engineering Queue (C3 / W7 / G7)` · **Scope:** Isolated Spike Deliverable (`work/spikes/sbs-erp-transfer/`) · **Date:** `2026-12-05`  
**Status:** **`ISOLATED SPIKE SPEC (ZERO EDITS TO CANON / EXISTING SPECS)`** — Closes the design gap flagged in `2026-12-05-fable-whole-project-review.md` (`§2 #3`, `§3 #12`, `§6 G7`) and `2026-12-05-fable-audit-dispositions-v1.md` (`C3`, `W7`, `G7`) without mutating `state/`, `pages/`, `Spec 11`, or any prior workspace file.  
**Read-Only Grounding Baselines:** `active_canon.md` · [11-spec-korean-asp-connectors-v1.1.md](./11-spec-korean-asp-connectors-v1.1.md) (`Spec 11 v1.1`) · `02-spec-4a-layer0-and-write-gate-v5.1.md` (`Spec 4A v5.1`) · `2026-12-03-migration-component-catalog-v3.1.md` (`Catalog v3.1`, `IN10`).  
**Companion Deliverables in This Folder:** `sbs_transfer_proto.py` · `test_sbs_transfer.py` · `D01_FRIEND_ERP_7CHECK_SHEET.md`.

> **Evidence & Authority Key (Applied Strictly Throughout)**
> - **`Locked`** — Explicitly ruled by Jae in `state/active_canon.md` (zero direct legacy ERP database writes, zero stored portal logins/passwords, zero `공동인증서`/OTP/`인감` custody, zero payment initiation, zero screen-scraping RPA, zero Room-1 internet egress, Year-1 Room-1 external MCP ban).
> - **`Verified Primary`** — Directly confirmed against official vendor documentation (`ecount.com`, `help.sap.com`) checked on `2026-12-05`.
> - **`Reported`** — Documented vendor integration behavior or published implementation guides (`systemever.co.kr`, `douzoneon.com`, `bizplay.co.kr`) checked on `2026-12-05`.
> - **`Not Disclosed`** — Endpoint URLs, exact fixed Excel column schemas, or API rate limits withheld behind customer ERP logins or per-firm customizations (never invented).
> - **`Observed (Local Synthetic Prototype)`** — Directly measured by executing `test_sbs_transfer.py` (`19/19` passing) locally on `2026-12-05`.
> - **`Assumption` / `Estimate`** — Explicit time-motion clerk-minute arithmetic awaiting live stopwatch validation on a real incumbent ERP (`G7`).
> - **`AUTO-DEFAULT (Reversible)`** — Cheap reversible engineering default adopted under the 5 Dec Two-Way Door rule (never stamped `LOCKED`).

---

## 0. Plain-English Founder Summary (Under One Page)

**What this specification solves:** During the 4-to-8 week Side-by-Side stage, customers keep their existing accounting system as their official tax and statutory book of record while running daily operational approvals and voucher preparation inside Fable. Previously, our migration catalog expected an automated two-way voucher push and status read-back into incumbent ERPs, even though our security rules ban direct legacy database writes, stored ERP portal passwords, screen-scraping bots, and external MCP connections. That left Side-by-Side with no concrete daily transfer path and risked forcing finance clerks to re-type 100 vouchers a day by hand.

**The design that closes the gap cleanly inside every security ban:** Incumbent ERPs are treated strictly as neutral, customer-owned legacy systems we interoperate with via **one-way daily transfers** (zero concurrent two-way ledger edits) using only two sanctioned paths:

1. **Universal Default — Human-Authorized Sealed Batch File + 1-Click Posting-Log Reconciler (`Mode 1`):** Works on every Korean mid-market ERP (`ECOUNT`, `Younglimwon K-System / SystemEver`, `SAP Business One DTW`, `iCUBE / Smart A 10 / Amaranth 10`, and generic/custom ERPs) with zero vendor API dependencies and zero stored credentials. Once a day, Fable exports a deterministic, balanced Korean journal file (Excel-safe UTF-8 BOM CSV/TSV or strict CP949 for older Windows desktop ERPs) sealed with a SHA-256 tamper lock and a 15-byte ASCII tag (`[FB261205-0001]`) at the very front of the memo (`적요`) so even brutal 20-byte legacy truncation cannot erase it. The finance clerk uploads that file inside their own already-open ERP session, approves the batch, exports today's posting list (`전표조회`), and drops it into Fable's **1-Click Posting-Log Reconciler**—replacing unavailable automated two-way read-back. If an upload fails halfway or gets accidentally uploaded twice, the reconciler automatically produces either a filtered **Delta Retry** file (only the missing vouchers, zero double-posts) or a balanced **Contra-Reversal (`역분개`)** file verified against the ERP's Trial Balance (`합계잔액시산표`) to return every account to **`₩0` drift**.
2. **Optional Official API Path (`Mode 2` — Only Where Security-Clean):** Used only when the customer's incumbent ERP offers an official token or OAuth API that stores **zero human portal passwords and zero certificates** (specifically: `ECOUNT` customer-issued `API_CERT_KEY` with static IP whitelisting, `SAP Business One 10.0 FP 2208+` with OAuth 2.0/OIDC IAM, customer-IT-deployed `K-System Ace` token OpenAPI, or Firm `#1`'s custom AWS ERP using AWS IAM/OIDC). Legacy password-based APIs (such as pre-IAM `SAP B1 /Login`), intermediate SQL staging tables, stored procedures, and screen-scraping bots stay permanently hard-blocked in code.

**Clerk time against the `G7` (`≤15` clerk-minutes/day) bar (`Assumption`):** For 100 daily vouchers (~280 lines), modeled daily clerk time is **`6.5` min/day (`4.5–9.0` min)** on a clean file-upload day, **`12.0` min/day (`8.5–15.0` min)** on a 5% exception/retry day, and **`3.5` min/day (`2.0–5.0` min)** on an official API path—compared to **`160–270` min/day** (`150–250` min manual double-keying + `10–20` min manual tie-out). The two real-world traps that can break `15` minutes are corporate PC DRM encryption on downloaded CSVs and ERPs lacking `"Select All → Batch Approve"`; both are caught upfront by the 1-page `D01_FRIEND_ERP_7CHECK_SHEET.md`.

**What is proven now vs. what still requires field proof:** Our local Python prototype (`19/19` passing tests) deterministically proves 100-voucher K-GAAP export (`₩492,127,500`, `280` lines, `6` `역분개` reversals), SHA-256 tamper blocking, 20-byte truncation survival, partial-failure delta retries, duplicate-upload contra-reversals verified against per-account Trial Balances returning `₩0` drift across all 14 accounts, and fail-closed security-ban enforcement. Closing `G7` in the real world still requires running 100 vouchers into one live customer incumbent ERP under a stopwatch.

---

### 0.1 Open Founder Decisions vs. Reversible Auto-Defaults

#### A. Open Founder / Legal Checkpoints (One-Way or External Commitments Only)

| # | Checkpoint (Plain Words) | Recommended Default | Why It Escalates |
|---|---|---|---|
| **S3-1** | **ECOUNT `API_CERT_KEY` Mode-2 Terms-of-Service Boundary** | Use **Mode 1 (Human-Authorized File Export)** as default Day 1; enable **Mode 2 (`ECOUNT OAPI`)** strictly using a customer-issued `API_CERT_KEY` under customer authorization **after** Korean IP counsel clears `S5-1` (`Catalog v3.1 §5.1` / `Counsel Brief v2.2 Q6`) on customer-authorized interoperability vs. SaaS ToS. | External legal/ToS boundary on commercial SaaS API interoperability. |
| **S3-2** | **Firm `#1` Transfer Seam (`D-01` Meeting Outcome)** | Score Firm `#1`'s AWS ERP using `D01_FRIEND_ERP_7CHECK_SHEET.md` alongside the Dec 1 core architecture diagnostic before writing any Firm `#1` bridge code. | Determines Fork A vs. Fork B engineering seam before Customer `#1` data writes. |

#### B. Reversible Engineering Knobs — `AUTO-DEFAULT (Reversible)`

*(Reversible internal defaults under the 5 Dec Two-Way Door rule; never stamped `LOCKED` and never attributed as "Jae decided".)*

| Knob | Adopted `AUTO-DEFAULT (Reversible)` | Flip Cost |
|---|---|---|
| **Compact prefix reference tag format** | 15-byte pure-ASCII `[FBYYMMDD-NNNN]` (originals/retries) and `[FRYYMMDD-NNNN]` (contra-reversals) prepended to `적요` + mirrored in external reference field when present. | Config template (`<1 hr`) |
| **Daily batch cut-off & delivery cadence** | Single daily cut-off at **`16:30 KST`** (giving clerks a `30`-min pre-`17:30` upload/approve/reconcile window) + optional `11:30 KST` midday batch for high-volume (`>150` vouchers/day) firms. | Tenant scheduler flag |
| **Default file encoding & line-chunk cap** | **`UTF-8 with BOM (utf-8-sig)`** + CRLF default (`strict CP949` opt-in for legacy Windows desktop ERPs); **`≤300` lines/chunk** whole-voucher auto-split for web-paste uploaders. | Per-tenant profile config |
| **Master-data snapshot staleness guard** | Warn at **`>7` days** stale; hard-block batch export if any line references an unmapped `account_code`, `partner_code`, `cost_center_code`, or `vat_code`. | Config threshold |

---

## 1. Verified Public Interoperability Matrix — Mid-Market Incumbent ERPs

Every incumbent ERP below is treated strictly as a neutral, customer-owned legacy system of record during Side-by-Side. All vendor capabilities carry explicit verification labels; any endpoint or column schema sitting behind a customer login wall or per-firm build is explicitly marked **`Not Disclosed`** and never invented.

| Incumbent ERP Target | Sanctioned Mode 1 — Human-Authorized Batch File (Default) | Sanctioned Mode 2 — Official Customer-Owned API (Optional) | Hard-Banned Paths (Blocked in Code) | Verified Technical Constraints & Limits | Exact Schema / Endpoint Disclosure Status |
|---|---|---|---|---|---|
| **ECOUNT ERP** (`ecount.com`) | **`웹자료올리기` / `엑셀자료올리기`** inside accounting voucher screens (`회계I > FastEntry` / voucher input bottom bar). Customer downloads own Excel template (`엑셀서식 내려받기`); `순번` groups debit/credit lines of one voucher (`Verified Primary`). | **Official `OAPI`** (`POST https://oapi{ZONE}.ecount.com/OAPI/V2/OAPILogin`; staging `sboapi{ZONE}.ecount.com/OAPI/V2/OAPILogin`) using customer-issued `COM_CODE` + `USER_ID` + **`API_CERT_KEY`** (`SESSION_ID` returned) with customer-configured **IP allowlist (up to `20` IPs)** (`Verified Primary`). Zero portal password stored. | Stored human portal password; screen-scraping RPA; unapproved reverse engineering (`ToS` `S5-1` check required before enabling Mode 2). | • Web upload: **`≤300` rows recommended/upload**; Excel uploader program max **`10,000` rows/upload**; max **`1,000` lines/voucher**; cannot edit posted vouchers via upload (requires reversal or delete + re-upload) (`Verified Primary`).<br>• OAPI limits: **`300` calls/window** (1-hr block), **`5,000` calls/day** (24-hr block), **`30` consecutive errors/hr** (1-hr block → HTTP 500); recommended pacing `~10s` / batched rows (`Verified Primary`).<br>• Master codes (`거래처`, `계정과목`) must pre-exist (`Verified Primary`). | Login URL, auth key model, IP cap, upload caps & rate limits: **`Verified Primary`**. Exact accounting slip OAPI endpoint URLs, JSON field schemas, and per-firm customized Excel column lists live inside customer's logged-in `[API 매뉴얼]` / `입력화면설정` → **`Not Disclosed`** publicly. |
| **SAP Business One** (`help.sap.com`) | **Data Transfer Workbench (`DTW`)** importing paired tab-delimited (`.txt`/`.tsv`) or `.csv` templates mapped to native `OJDT` (header: `RefDate`, `TaxDate`, `Memo`, `Ref1`, `Ref2`) + `JDT1` (lines: `Line_ID`, `Account`, `ShortName`, `Debit`, `Credit`) via native DI API validation (`Verified Primary`). | **Service Layer OData REST API** (`/b1s/v1/JournalEntries` OData v3 or `/b1s/v2/JournalEntries` OData v4; supports OData **`$batch`** chunked `50–200` entries) **STRICTLY on `10.0 FP 2208+` with OAuth 2.0 / OIDC IAM** (`Access Token` + `x-b1-companyid` header) (`Verified Primary`). | **Legacy `/b1s/v1/Login` (`UserName`/`Password` → `B1SESSION`) is HARD-BLOCKED (`ERR_ERP_PORTAL_LOGIN_FORBIDDEN`)** because it requires storing an ERP user password. Direct SQL/HANA DB writes banned (`ERR_LEGACY_DB_ACCESS_FORBIDDEN`). | • **NO native idempotency on `POST /JournalEntries`** (`Verified Primary` / `Reported`): retries duplicate financial entries unless Fable embeds a deterministic key in a customer User-Defined Field (`U_FableBatchKey`) or `Ref2` + runs a pre-POST `GET ...?$filter=` check (or customer IT installs `SBO_SP_TransactionNotification` guard).<br>• `$batch` is not a single cross-document DB transaction across massive loads (`Verified Primary`). | Service Layer OData paths, `OJDT`/`JDT1` core table fields, `$batch`, DTW, and `FP 2208+` OAuth/OIDC IAM: **`Verified Primary`**. Per-customer custom UDF names & local tax-code mappings: **`Not Disclosed`** (customer-configured). |
| **Younglimwon K-System** (`K-System Ace` / `SystemEver`) | **Standard Excel Batch Upload (`회계전표일괄입력` / Excel upload menu):** customer downloads their build's standard voucher template, uploads populated `.xlsx`/CSV, validates master codes, and triggers `전표 기표/승인` (`Reported`, `systemever.co.kr`). | **Optional Customer-Provisioned K-System OpenAPI (`K-System Ace`):** token/API-key HTTPS endpoint registered by customer IT under `[Ksystem API 등록]` with IP allowlist (`Reported`). Activated **only** if customer IT already operates HTTPS OpenAPI. | **Direct MSSQL/Oracle Stored Procedure (`SP`) or DB DSN integrations are PERMANENTLY BANNED (`ERR_LEGACY_DB_ACCESS_FORBIDDEN`)**, even though legacy SI projects commonly use them (`Reported`). Screen-scraping RPA banned. | • Master codes (`계정코드`, `거래처코드`, `부서코드`, `프로젝트`) must pre-match ERP master (`Reported`).<br>• Partial-error handling (all-or-nothing rollback vs. skip-errors) varies by customer `PI` build (`Reported`). | UI Excel upload flow & K-System Ace OpenAPI option: **`Reported`**. Exact OpenAPI URLs, auth headers, and per-firm customized Excel column layouts vary by customer build → **`Not Disclosed`** publicly. |
| **Widely Used Domestic Legacy ERPs** (`iCUBE`, `Smart A 10`, `Amaranth 10` — *neutral legacy targets only*) | **Standard Excel Batch Upload (`회계관리 > 자동전표처리 / 엑셀 불러오기` → `미결전표` staging → human `전표발행`):** customer exports their edition's blank template; Fable maps strictly to that template (`Reported`, `douzoneon.com`, `bizplay.co.kr`). | **None publicly self-serve (`Not Disclosed` / `Reported`):** public open voucher-write APIs are not generally open to third-party software; system-to-system bridges typically require customer-contracted vendor/partner consulting (`Reported`). **Default = Mode 1 File Export.** | **Direct DB writes to intermediate staging tables (`SAUTODOCUD` etc.) are PERMANENTLY BANNED (`ERR_LEGACY_DB_ACCESS_FORBIDDEN`).** Stored portal logins (`ERR_ERP_PORTAL_LOGIN_FORBIDDEN`) and RPA (`ERR_RPA_FORBIDDEN`) banned. | • Uploaded rows land first as pending vouchers (`미결전표`) requiring clerk `전표발행` approval (`Reported`).<br>• Legacy desktop builds (`iCUBE`, older `Smart A`) commonly require Windows Excel/CP949 safety and enforce short `적요` byte limits (`20–40` bytes, `Catalog v3.1 §5.1`). | Excel batch import → pending voucher → human post pattern: **`Reported`**. Exact edition-specific column schemas & partner API specs: **`Not Disclosed`** publicly. |
| **Generic Korean ERP Template** (Universal Fallback) | **Fable Canonical Korean Voucher CSV/TSV** (`UTF-8 BOM` default or `strict CP949` opt-in) mapped declaratively 1-to-1 to the customer's downloaded blank import sheet via `r15` Template Mapper. | N/A (File-only floor). | All DB, login, cert, and RPA bans apply identically. | • Formula-injection neutralization (`'=` prefix on text cells only).<br>• Strict CP949 fail-closed check (`ERR_CP949_ENCODING_LOSS` instead of silent `???`).<br>• 15-byte ASCII prefix tag survives `20`-byte `적요` truncation. | Canonical interchange schema owned by Fable; customer column map captured Day 1 from customer's own blank template. |
| **Custom AWS-Hosted ERP** (`Firm #1` — Friend's ERP) | **Fork B (Air-Gapped File Bridge):** Same Mode 1 SHA-256-sealed CSV/JSON + 1-Click Posting-Log Reconciler (`0` coupling into friend's DB). | **Fork A (Extended Core) or Fork B (One-Way API Seam):** Customer-owned internal HTTPS batch endpoint (`POST /api/v1/sbs/voucher-batches`) authenticated strictly via **AWS IAM SigV4 or OAuth 2.0/OIDC** over VPC PrivateLink/internal ALB, with native `voucher_idempotency_key UNIQUE` constraint and synchronous JSON receipt. | Direct cross-service SQL writes bypassing the ERP's own service/validation layer (`ERR_LEGACY_DB_ACCESS_FORBIDDEN`); static shared admin passwords. | • Zero concurrent dual writes: single write leader per record class and period (`2026-12-01-friend-erp-diagnostic.md`).<br>• Exact seam determined in 20-min meeting via `D01_FRIEND_ERP_7CHECK_SHEET.md`. | Firm `#1` production schema/API capabilities: **`Not Disclosed`** until `D-01` whiteboard inspection. |

---

## 2. Exact Daily Side-by-Side Transfer Protocol (`r15` / `IN10`)

### 2.1 Single-Leader Write Boundary & Network Placement (`Spec 4A v5.1` + `Spec 11 v1.1` Alignment)

1. **Zero Concurrent Dual Writes:** During Side-by-Side (`Weeks 1–8`), Fable is the **operational preparation and approval leader** for in-scope daily workflows (PO/SO matching, expense/VAT prep, `결재` sign-off), while the incumbent ERP remains the **statutory General Ledger and VAT filing book of record**. Vouchers move **one way** (`Fable → Incumbent ERP`), and reconciliation moves via **read-only posting-log snapshots (`Incumbent ERP → Fable`, `EXTERNAL_SYSTEM_SNAPSHOT_READ` / `DOC_UPLOAD`)**. Nobody edits the same operational voucher in two places.
2. **Zero Room-1 Egress (`F-10` `Locked`):** Identical to `Spec 11 v1.1 §1.1–1.2`, the `r15` Legacy-ERP Transfer Worker sits in the customer's isolated **Band-1 `B2` Connector Gateway Zone** inside the single-tenant Seoul AWS VPC (`Option B` two-layer custody — vendor-managed per-tenant KMS + executive Application Freeze + nightly `SW01` backups in Layer 1; optional customer-held CMK in Layer 2). `r15` holds **zero direct PostgreSQL credentials**; it claims committed batches strictly via Room-1 internal mTLS **`OutboxClaim` / `OutboxFinalize`** RPCs (`outbound_dispatch_outbox`, checking `outbox_status != 'HOLD_UNWIND'`).
3. **Locked Security Wall Enforced in Code (`5` Non-Negotiable Hard Blocks):**
   - `ERR_LEGACY_DB_ACCESS_FORBIDDEN` — Blocks any JDBC/ODBC/MSSQL/Oracle DSN, staging-table SQL insert, or stored-procedure invocation against a customer's legacy ERP database.
   - `ERR_ERP_PORTAL_LOGIN_FORBIDDEN` — Blocks storing human ERP portal usernames/passwords or calling password-based login endpoints (including legacy `SAP B1 /b1s/v1/Login`).
   - `ERR_CERT_CUSTODY_FORBIDDEN` — Blocks any `.der`/`.key`/`.pfx`/PEM private key, certificate password, or bank/ERP OTP field (aligned with `Spec 11 v1.1 §1.2`).
   - `ERR_RPA_FORBIDDEN` — Blocks headless browser bots, GUI clickers, and screen-scraping scripts.
   - `ERR_RAW_PII_IN_VOUCHER_MEMO` — Blocks Korean RRN/FRN and personal mobile numbers inside voucher memos (`적요`), enforcing `PIPA §24-2(1)` and `Counsel Brief v2.2 Q1B.1` (`If B`) hygiene so exported files carry strictly ERP master codes (`거래처코드`) and corporate references.

### 2.2 Daily End-to-End Sequence (Mode 1 Universal File Path & Mode 2 Official API Path)

```text
  [16:30 KST Cut-Off] Room 1 (WriteGate / l0_core_writer)
     │  1. Commits approved day's K-GAAP vouchers (integer KRW, ∑Dr == ∑Cr, 0 raw PII)
     │     into outbound_dispatch_outbox (export_batch_key UNIQUE).
     ▼  Internal mTLS OutboxClaim RPC (aborts if r2d set HOLD_UNWIND)
  [r15 Transfer Worker — Band-1 B2 Zone]
     │  2. Pre-Export Master Gate: validates every account_code, partner_code, cost_center_code,
     │     and vat_code against customer's latest read-only ERP Master Snapshot.
     │     (Unmapped codes surface BEFORE export so clerk never hits surprise upload failures.)
     │  3. Deterministic Formatter + Prefix Idempotency Tag + SHA-256 Seal:
     │     • Computes canonical voucher_idempotency_key (SHA-256) per voucher.
     │     • Prepends 15-byte pure-ASCII tag [FBYYMMDD-NNNN] to 적요 (survives 20-byte truncation).
     │     • Sanitizes CSV/Excel formula-injection chars (=, +, -, @) on text cells only.
     │     • Encodes UTF-8 BOM (or fail-closed strict CP949) & splits <=300 lines/chunk if needed.
     │     • Emits payload file(s) + self-sealed batch_manifest.json (file_sha256 + manifest_sha256
     │       + exact per-account net Trial Balance vector).
     ▼
  ┌──────────────────────────────────────────────┬──────────────────────────────────────────────────┐
  │ MODE 1 (UNIVERSAL DEFAULT — FILE EXPORT)     │ MODE 2 (OFFICIAL CUSTOMER-OWNED API ONLY)        │
  │ 4a. Clerk verifies batch card (count, ∑Dr,   │ 4b. Clerk clicks "Authorize Dispatch" (1 click). │
  │     SHA-256 green lock) & downloads file.    │     r15 sends via pinned Static NAT EIP using    │
  │ 5a. Clerk uploads file inside THEIR OWN      │     customer-owned OAuth/API_CERT_KEY (0 portal  │
  │     open incumbent ERP session & clicks      │     passwords), pacing inside published limits   │
  │     "전체선택 → 일괄발행" (approve pending). │     & executing pre-POST idempotency lookup.     │
  │ 6a. Clerk exports ERP daily posting log      │ 5b. Captures synchronous per-voucher ERP receipt │
  │     (전표조회 → CSV/XLSX) & drops into       │     + optional daily/weekly posting-log cross-   │
  │     Fable's 1-Click Reconciler.              │     check into the exact same Reconciler.        │
  └──────────────────────┬───────────────────────┴────────────────────────┬─────────────────────────┘
                         ▼                                                ▼
  [G7 1-Click Posting-Log Reconciler — Fail-Closed Deterministic Diff Engine]
     • Cryptographically verifies manifest_sha256 on original & all reversal manifests unconditionally
       (catches any manifest or ₩1 payload edit -> ERR_BATCH_TAMPER_DETECTED).
     • Matches ERP POSTED rows via [FB...]/[FR...] prefix tag, posting_date, debit_krw, credit_krw,
       and line_count; fails closed if ANY original or reversal tag sits in PENDING (미결전표).
     • Clean (100/100, 0 PENDING, ₩0 drift, 0 double-posts) -> OutboxFinalize('RECONCILED_POSTED'),
       advances mirror_sync_watermark(entity_id, 'SBS_ERP_GL').
     • Partial Failure (N missing) -> 1-click emits sealed DELTA_RETRY batch (STRICTLY the N missing
       vouchers preserving original [FB...] tags -> 0 double-posts).
     • Accidental Duplicate Upload -> 1-click emits sealed balanced CONTRA_REVERSAL (역분개) batch
       with monotonic same-day [FR...] tags offsetting ONLY excess duplicate ERP voucher IDs;
       reconciling any contra-reversal REQUIRES ERP Trial Balance (합계잔액시산표) tie-out
       (ERR_REVERSAL_REQUIRES_TRIAL_BALANCE if omitted) to prove exact DR/CR polarity -> ₩0 TB drift!
     • Amount/Date/Line Mismatch or Out-of-Band ERP Manual Entry -> flagged for 회계팀장 review.
```

### 2.3 Idempotency, Truncation Survival & Failure-Recovery State Machine

1. **Two-Tier Deterministic Voucher Keys:**
   - **Full Cryptographic Key (`voucher_idempotency_key`):** `SHA-256` over NFC-normalized canonical JSON of `(entity_id, posting_date, source_event_id, revision_no, voucher_type, is_reversal, reversal_of_key, lines[])`. Stored in `batch_manifest.json`, API payloads (`CUSTOM_AWS_ERP_JSON`, SAP B1 `U_FableBatchKey`), and `outbound_dispatch_outbox`.
   - **Truncation-Proof 15-Byte Prefix Tag (`short_ref_tag`):** Pure 7-bit ASCII **`[FBYYMMDD-NNNN]`** (originals & retries) and **`[FRYYMMDD-NNNN]`** (duplicate-recovery contra-reversals), placed at **byte 0** of `적요` (and mirrored in external reference fields when available). Because it is strictly `15` ASCII bytes, it survives **even `20`-byte legacy Korean ERP `적요` truncation** (`Catalog v3.1 §5.1`), avoids UTF-8/CP949 mojibake, and supports `9,999` vouchers/entity/day.
2. **Exact Recovery Guarantees Across All 6 Real-World Failure Modes:**

| Failure Mode | Detection Mechanism | Automated Deterministic Recovery | Resulting Balance Drift / Double-Posts |
|---|---|---|---|
| **1. Mid-batch crash / session timeout** (e.g., 65 posted, 35 dropped) | 1-Click Reconciler matches 65 `[FB...]` tags in ERP posting log; flags exact 35 `missing_short_ref_tags`. | 1-click generates sealed **`DELTA_RETRY`** (`RETRY-01`) containing **only** the 35 missing vouchers with original `[FB...]` tags. | **`₩0` drift / `0` double-posts** |
| **2. Unmapped master code** (new vendor not yet created in legacy ERP) | Caught **pre-export** by Master Snapshot validator (`ERR_UNMAPPED_MASTER_CODE`); if snapshot was stale, caught identically to Failure #1 on ERP rejection. | Clerk adds missing vendor code in ERP once, uploads filtered `DELTA_RETRY`, re-drops posting log. | **`₩0` drift / `0` double-posts** |
| **3. Accidental full-file double upload** (clerk uploads same CSV twice into non-unique ERP) | Reconciler sees `2` posted ERP rows per `[FB...]` tag, surfaces exact excess `erp_voucher_no`s and `+₩X` over-post. | 1-click generates sealed balanced **`CONTRA_REVERSAL` (`역분개`)** batch with monotonic same-day `[FR...]` tags flipping every DR↔CR leg of strictly the excess duplicate rows; clerk exports ERP Trial Balance (`합계잔액시산표`) alongside `전표조회` so reconciler verifies exact per-account DR/CR polarity (`ERR_REVERSAL_REQUIRES_TRIAL_BALANCE` if omitted). | **`₩0` net per-account TB drift / `0` unresolved duplicates** |
| **4. Unapproved drafts stuck in `미결전표` (`PENDING`)** *(incl. duplicate staging rows)* | Reconciler captures ALL `PENDING` rows for both `[FB...]` and `[FR...]` tags in `pending_unapproved_tags` and forces `ACTION_REQUIRED` even when `100` copies are already `POSTED`. | Clerk approves genuine pending vouchers via `일괄발행` (or deletes accidental duplicate `미결` rows before posting) and re-exports posting log. | **`₩0` drift / `0` unapproved duplicates** |
| **5. Tampered CSV or post-import clerk edit in ERP** | Pre-reconcile SHA-256 check catches file edits (`ERR_BATCH_TAMPER_DETECTED`); reconciler catches ERP edits (`amount_mismatches`, exact won delta). | Hard-blocks silent sign-off; escalates exact tampered voucher ID + won variance to `회계팀장`. | **Fail-closed (`ACTION_REQUIRED`)** |
| **6. Post-export `r2d` unwind (error found after ERP already posted)** | `r2d` never mutates an already-exported batch; if pre-dispatch, `HOLD_UNWIND` aborts export; if post-dispatch, `r2d` writes a linked `역분개` voucher into next batch. | Exported as a new balanced `REVERSAL` voucher linked via `reversal_of_key`—honoring ECOUNT/legacy ERP immutability rules (`Verified Primary`). | **`₩0` net drift** |

### 2.4 Master-Data Alignment Discipline (Preventing Daily Rejections)

Incumbent Korean ERPs reject voucher imports whenever `계정과목`, `거래처코드`, or `부서코드` does not already exist in the ERP's master tables (`Verified Primary` on ECOUNT; `Reported` on K-System and domestic legacy ERPs). During Side-by-Side:
- **Master Direction:** Incumbent ERP stays the master-code owner (`ERP → Fable` read-only snapshot via weekly/daily Excel export uploaded into `r15` under `EXTERNAL_SYSTEM_SNAPSHOT_READ`, `Spec 11 v1.1 §1.2`).
- **Pre-Export Gate:** `r15` runs deterministic `validate_master_codes()` against the latest snapshot before generating the daily batch file. Any brand-new supplier approved in Fable today generates a crisp **"Create These N New Vendors in Legacy ERP First"** mini-checklist alongside the `16:30 KST` batch card so the clerk creates them *before* uploading, preventing mid-batch upload errors.

---

## 3. Clerk-Minute Time-Motion Budget (`G7 <= 15` Clerk-Minutes/Day Bar)

All step durations below are explicitly labeled **`Assumption`** (desk time-motion estimates for **`100` daily vouchers / `~280` journal lines** on a 250–499 staff Korean enterprise) and await live stopwatch verification against one real incumbent ERP to close `G7` in the field.

| Operational Step (`100` Daily Vouchers · `~280` Lines) | Mode 1A: File Happy Path (`0` Rejects) | Mode 1B: File Exception Day (`5%` = `5` Rejects + Retry) | Mode 2: Official API (`ECOUNT OAPI` / `SAP OAuth` / `Firm #1`) | Counterfactual: Manual Double-Keying *(No `r15`)* | Evidence Label |
|---|---:|---:|---:|---:|---|
| **1. Pre-export check & batch download / dispatch auth** (check master green light, verify count=`100` & `∑Dr==∑Cr`, click download or Authorize) | `1.0` min (`0.5–1.5`) | `1.0` min (`0.5–1.5`) | `1.0` min (`0.5–1.5`) | `—` | `Assumption` |
| **2. Upload into open incumbent ERP session** (`웹자료올리기` / `엑셀 불러오기` / `DTW`; `1` batch ≤300 lines) | `2.0` min (`1.5–2.5`) | `2.0` min (`1.5–2.5`) | `0.0` min *(automated paced POST)* | `150.0–250.0` min *(`100 × 1.5–2.5m`)* | `Assumption` |
| **3. Batch validation & `전체선택 → 일괄발행` approval** (verify ERP staging totals match Fable batch card; post pending vouchers) | `2.0` min (`1.5–3.0`) | `2.0` min (`1.5–3.0`) | `2.0` min (`1.0–2.5`) *(review API receipts / post drafts)* | *(included above)* | `Assumption` |
| **4. Export ERP daily posting log (`전표조회`) & 1-Click Reconcile** (download CSV + drag-drop into Fable; `<0.1s` automated tie-out) | `1.5` min (`1.0–2.0`) | `1.5` min (`1.0–2.0`) | `0.5` min (`0.5–1.0`) *(amortized daily/weekly cross-check)* | `10.0–20.0` min *(manual TB check)* | `Assumption` |
| **5. Exception triage (new master creation + `DELTA_RETRY` generation)** (add `2–3` unmapped counterparties in ERP + 1-click `RETRY-01`) | `0.0` min | `3.0` min (`2.0–3.5`) | `0.0` min *(or `1–2m` rare retry)* | `—` | `Assumption` |
| **6. Upload `RETRY-01` (`5` vouchers) + re-export & re-verify (`₩0` drift)** | `0.0` min | `2.5` min (`2.0–2.5`) | `0.0` min | `—` | `Assumption` |
| **Total Daily Clerk Time (`100` Vouchers)** | **`6.5` min** (`4.5–9.0`) | **`12.0` min** (`8.5–15.0`) | **`3.5` min** (`2.0–5.0`) | **`160.0–270.0` min** (`2.7–4.5` hrs) | **`Assumption`** |
| **Verdict vs. `G7` Binary Bar (`<= 15.0` Clerk-Min/Day)** | **`PASS`** (`6.0–10.5m` headroom) | **`PASS`** (`0.0–6.5m` headroom) | **`PASS`** (`10.0–13.0m` headroom) | **`FAIL`** *(instant Day-10 mutiny)* | **Pre-Registered Bar** |

**Explicit Real-World Break-Points That Push Mode 1 Past `15` Minutes (Checked Upfront in `D-01`):**
1. **Endpoint DRM Encryption (`Fasoo` / `MarkAny` / `SoftCamp`):** If corporate PCs auto-encrypt downloaded CSV/Excel files so the legacy ERP rejects uploads until a manager approves a manual `반출` decryption ticket (`+5–15` min/day), Mode 1 **fails `G7`** unless customer IT whitelists the ERP upload folder or enables Mode 2 API.
2. **Missing Batch Approve (`일괄발행`):** If an incumbent ERP forces line-by-line individual click confirmation across `100` pending vouchers (`100 × 10s = +16.7` min), Mode 1 **fails `G7`**.
3. **High Unmapped Master Rate (`>8–10%`/day):** If `>8–10` brand-new counterparties appear daily without pre-export master creation, exception triage pushes Mode 1B over `15` min.
4. **Heavy Daily Line Volume (`>900` lines/day on a 300-line web-paste cap):** `4+` manual web paste chunks push upload time past `8–10` min; firms above `~200` daily vouchers (`>600` lines) should use the incumbent ERP's desktop Excel uploader (`10,000`-row cap on ECOUNT) or Mode 2 Official API.

---

## 4. Executable Local Prototype Verification (`Observed — Local Synthetic Prototype`)

All core protocol mechanics were implemented in standard-library Python (`sbs_transfer_proto.py`) and verified via `19` adversarial tests (`test_sbs_transfer.py`) at `$0` external API spend.

| Verification Gate | Exact Pre-Registered Bar | Verbatim Observed Local Result (`2026-12-05`) | Verdict |
|---|---|---|---|
| **1. 100-Voucher K-GAAP Batch & Conservation** | `100` deterministic vouchers incl. multi-line VAT & `역분개`; integer KRW only; `∑Dr == ∑Cr`. | Batch `SBS-20261205-001`: `100` vouchers, `280` lines (`32` taxable purchase, `30` taxable sales, `6` zero-rated export, `6` non-deductible card, `14` settlements, `6` compound withholding, `6` `역분개`), `∑Dr = ∑Cr = ₩492,127,500`, gross input VAT `₩12,680,000` / net input VAT (`13500`) `₩11,667,500`, net output VAT (`25500`) `₩16,305,000`, `0` floats, repeatable `manifest_sha256` `4a4dc424…` (`payload_sha256` `4b933c25…`). | **`PASS` *(Synthetic)*** |
| **2. Clean Upload + 20-Byte Truncation + 1-Click Reconcile** | `100/100` matched despite `20`-byte legacy `적요` truncation; `₩0` drift; `0` TB drifts; `0` double-posts. | `100/100` `RECONCILED_CLEAN`, `[FB261205-0001]` survived `≤20`-byte CP949 truncation intact, `net_debit_drift_krw = 0`, `tb_account_drifts = 0/14`, `double_posts = 0`. | **`PASS` *(Synthetic)*** |
| **3. SHA-256 Tamper Seal (Payload & Reconciler Manifest)** | Catch `₩1` CSV edit, manifest edit (both `verify_batch_seal` & `reconcile_posting_log`), and missing paired file. | All tamper injections hard-rejected with `ERR_BATCH_TAMPER_DETECTED` (`SBS-20261205-001` `payload_sha256` `4b933c25…`, `manifest_sha256` `4a4dc424…`). | **`PASS` *(Synthetic)*** |
| **4. Partial Failure + Idempotent Delta Retry** | Mid-batch crash (`65` posted / `35` failed) & missing partners → filtered `RETRY-01` → `0` double-posts, `₩0` drift. | Attempt 1: `65` posted / `35` missing → `RETRY-01` exported strictly `35` vouchers → Attempt 2: `35` posted → `RECONCILED_CLEAN`, `final_drift_krw = 0`, `final_tb_drifts = 0`, `final_double_posts = 0`. | **`PASS` *(Synthetic)*** |
| **5. Hostile Double-Upload, Polarity & Multi-Round `역분개` Recovery** | `2×` accidental upload (`200` rows) → detect `100` duplicates → auto-generate balanced `역분개` → require ERP TB tie-out → `₩0` TB drift; multi-round same-day reversals increment `[FR...]` cleanly. | Detected `100` duplicates (`+₩492,127,500` over-post) → sealed `100` `[FR...]` reversals → post-recovery `RECONCILED_CLEAN`, `resolved_duplicates = 100`, `final_unresolved_duplicates = 0`, `final_drift_krw = 0`, `final_tb_drifts = 0/14`. Omitting TB raised `ERR_REVERSAL_REQUIRES_TRIAL_BALANCE`; unflipped reversals caught `14/14` TB drifts; mutated reversal date/lines/amount, `100` `PENDING` duplicates, colliding `[FR...]` manifests, and double-uploaded reversals all failed closed. | **`PASS` *(Synthetic)*** |
| **6. Official API Timeout Retry Idempotency** | Timeout after `50` committed vouchers + blind retry of all `100` → `0` double-posts, `₩0` drift. | `50` idempotent skips + `50` newly posted = `100/100`, `0` double-posts, `₩0` TB drift. | **`PASS` *(Synthetic)*** |
| **7. Encoding, Multi-Profile & Hostile Security Guards** | Strict `CP949` fail-closed (incl. `line_memo`), `UTF-8 BOM`, `SAP B1 DTW` (`RecordKey` `OJDT`+`JDT1`), chunking, all-text formula-injection guard, normalized security/PII bans (incl. SAP B1 `/b1s/v1/Login` + snake_case keys). | `19/19` unit tests passed in `0.188s` (`25.95ms` full 3-scenario demo); `20/20` banned transport/credential/URL/DSN payloads rejected (`API_CERT_KEY` allowed); all text CSV cells formula-neutralized; raw RRN, float, unbalanced voucher, unmapped master, `PENDING` `미결전표`, and `₩1,000` ERP amount drift all failed closed. | **`PASS` *(Synthetic)*** |

---

## 5. Source Verification & Data Vintage Register (`Checked 2026-12-05`)

| Target / Source | Official / Public Reference Checked (`2026-12-05`) | Key Facts Verified | Evidence Label |
|---|---|---|---|
| **ECOUNT ERP** | `ecount.com` official help center (`API인증키발급`, `웹자료올리기`, `엑셀자료올리기`) | `OAPILogin` (`oapi{ZONE}` / `sboapi{ZONE}`), `API_CERT_KEY` + `20`-IP allowlist, `300`/window (`1h` block), `5,000`/day (`24h` block), `30` consecutive errors/hr (`1h` block), `≤300`-row recommended web upload, `10,000`-row Excel uploader cap, `1,000` lines/voucher cap, `순번` grouping, no in-place edits via web upload. Exact accounting OAPI JSON endpoints & customized sheet layouts sit behind customer login (`Not Disclosed`). | `Verified Primary` / `Not Disclosed` |
| **SAP Business One** | `help.sap.com` (*Service Layer API Reference*, *Working with Service Layer*, *IAM Guide*, *SDK DB Tables Reference*) | OData v3/v4 `/b1s/v1|v2/JournalEntries`, `$batch` (`50–200` recommended chunking), `OJDT`/`JDT1` header/line tables, `DTW` bulk file import, `10.0 FP 2208+` OAuth 2.0/OIDC IAM (`Access Token` + `x-b1-companyid`) vs. legacy `/Login` password (`B1SESSION`), lack of native `POST` idempotency requiring UDF/pre-check or `SBO_SP_TransactionNotification`. | `Verified Primary` / `Reported` |
| **Younglimwon K-System / SystemEver** | `systemever.co.kr` & public K-System implementation guides | Built-in `회계전표일괄입력` Excel upload templates with master-code validation & `전표 기표/승인`; `K-System Ace` customer-configured OpenAPI option (`Ksystem API 등록`) vs. legacy SP DB integrations (banned here). Exact endpoints & customized columns `Not Disclosed`. | `Reported` / `Not Disclosed` |
| **Domestic Legacy ERPs (`iCUBE`, `Smart A 10`, `Amaranth 10`)** | `douzoneon.com`, `bizplay.co.kr`, `douzone.it` public user/integration guides | Standard `자동전표처리` / Excel upload → `미결전표` staging → human `전표발행` workflow; no general public self-serve write API (typically partner consulting or banned staging-table DB bridges). Exact edition column layouts `Not Disclosed`. | `Reported` / `Not Disclosed` |
| **Workspace Anchors** | `active_canon.md`, `Spec 11 v1.1`, `Spec 4A v5.1`, `Catalog v3.1`, `Fable Dispositions v1` | Locked security bans, `Option B` two-layer custody, `W7` daily per-ERP sync, `G7` (`100` vouchers at `≤15` clerk-min/day), `Q1B.1` PII wall, `S5-1` ToS gate. | `Locked` / `Working Baseline` |

---

## 6. World-Bound Ceiling

Passing this specification and the `19/19` local synthetic test suite **still does not prove four live external realities** that require real customer infrastructure and `G7` field execution:
1. **Zero Real Incumbent ERP Uploads Executed Yet:** No file or API batch has yet been uploaded into a live customer instance of `ECOUNT`, `K-System`, `SAP B1`, `iCUBE`/`Amaranth 10`, or Firm `#1`'s AWS ERP; exact login-walled column schemas and undocumented ERP validation quirks remain `Not Disclosed` until onboarding template capture.
2. **Unmeasured Real Clerk Stopwatch Time (`G7`):** The `6.5` min (happy path) and `12.0` min (5% exception) budgets are desk `Assumption`s—actual finance-clerk wall-clock time on real Windows PCs (including ERP UI lag, `일괄발행` clicks, and `전표조회` export speed) can only be proven by timing 100 real vouchers live.
3. **Corporate Endpoint DRM & IT Friction:** Whether Firm `#1` or target 250–499 staff customers run endpoint DRM (`Fasoo`/`MarkAny`/`SoftCamp`) that silently encrypts downloaded CSV/Excel files and breaks Mode 1 uploads is unknown until checked in `D-01`.
4. **Legal Clearance on Mode-2 SaaS API Interoperability (`S5-1`):** Enabling optional Mode 2 API posting against commercial Korean SaaS ERPs (`ECOUNT OAPI`) awaits Korean IP counsel confirmation (`Counsel Brief v2.2 Q6`) alongside customer-owned export portability.
