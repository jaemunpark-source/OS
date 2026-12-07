# `E3`: Multi-ERP Cold-Credible Free-Scan Toolkit (`SW00`) — Execution Scorecard

**Scope:** Isolated local deliverable inside `work/spikes/sw00-multi-erp-toolkit/` (`$0` paid external API spend; zero touches to `state/`, `pages/`, `topic-board/`, `GEMINI.md`, `archive/`, or `migration/`).  
**Runtime Verification:** Python `3.9.6` stdlib + OpenSSL `4.1.0` (`-pass file:` 0600 keyfile, zero `argv` key exposure) + live ephemeral **PostgreSQL `18.7`** on dedicated TCP port **`55443`** (`unix_socket_directories = ''`, cleanly stopped and verified closed on exit).  
**Evidence Key:** `Observed (Local Synthetic + Live PG18)` = directly measured in `results.json` & `test_sw00_toolkit.py` · `Locked` / `Working Baseline` = standing canon in `state/active_canon.md`, `Spec 10 v1.1`, `Spec 13 v1`, `Spec 4E v1`, `SBS_ERP_TRANSFER_SPEC`, and `Lane D War Room v1` · `World-Bound` = external reality unprovable on synthetic books (`§5`).

---

## 0. Plain-English Summary (<1 Page)

**What this toolkit solves for arms-length Korean prospects:** After moving beyond single-friend ERP assumptions and auditing CISO/CFO objections (`Lane D F-02`), an arms-length mid-market Korean company will not give us legacy ERP logins, will not amend its public `개인정보 처리방침` (`PIPA §26(2)`) just to run a free 2-week diagnostic, and will not let an outside tool upload plaintext resident numbers, bank accounts, or employee names off its corporate PCs. This standalone offline toolkit closes that top-of-funnel gap end-to-end across **4 real Korean ERP export shapes** (`ECOUNT`, `Younglimwon K-System`, `Douzone / SAP B1`, and ugly shifted-header `CP949`/`.xlsx` legacy dumps) and **4 real file formats** (`CP949`/UTF-8 CSV, TSV, OOXML `.xlsx` incl. multi-sheet & formulas, and KS X 6101 `.hwpx`) at `$0` external API cost:

1. **Zero-PII Local Pre-Upload Scrubber (`sw00_scrub_cli.py`):** Runs 100% locally on the customer's PC or IT jump box with zero third-party packages and zero network calls. Deterministically tokenizes Korean RRNs/FRNs (including full-width, Excel numeric/float `.0`, rich-text split runs, and cached `t="str"` formulas), mobile phones, emails, personal/counterparty bank accounts (both hyphenated and unhyphenated digit forms), individual names across role columns/`적요`/all `.xlsx` worksheets & comments & metadata/`.hwpx` previews (including common Korean names ending in `비`/`사` while keeping accounting nouns intact), and `개인사업자` sole-proprietor IDs using a customer-local salt that never leaves the machine. Blocks Fasoo/MarkAny/SoftCamp DRM wrappers, legacy binary `.hwp`, unmasked raster PDFs/images, and ZIP traversal fail-closed, then re-reads every written artifact from disk to emit a verifiable **`zero_pii_certificate.json`** (`0` plaintext escapes across all 10 firms, addressing the `PIPA §26(2)` public privacy-policy edit blocker via `PIPA §58-2` local zero-PII mode).
2. **Multi-ERP Ingest, Data-Joinability Bouncer & `12` Honest Day-1 Checks (`erp_adapters.py`, `sw00_engine.py`, `kr_statutory.py`):** Auto-detects all 4 ERP export shapes, strips shifted preamble banners/page breaks/subtotals/NUL bytes with exact 1-based physical line lineage, enforces strict integer-Won arithmetic (`0` floats), scores **Data Joinability & Unexplained-Residual %** (`GREEN / AMBER / RED` with hard `ABSTAIN` on `>15%` lumped `세무사` monthly summaries), executes all **`12` verified Day-1 Finance checks** (`Spec 4E` rows `[4, 5, 6, 13, 14, 15, 16, 22, 29, 32, 36, 37]`, incl. duplicate/alias/overbill, holiday-adjusted 10th-cliff VAT traps, `부가세법 시행령 §70(1)` amended-invoice dating errors, orphan cash/bank reconciliation, `법인세법 §116` `>₩30,000` missing evidence, `하도급법 §13` 60-day cap, `상법 §398` related-party checks parsed from `.hwpx` `위임전결규정`, `의제매입세액`, and weekend/holiday/golf/late-night/split-billing corporate card traps), keeps all **4 reporting tiers strictly unblended with zero cross-tier double-counting**, applies **Brake B** to collapse `>10` routine convention alerts into `1` review card without ever hiding individual misconduct, and renders a **buyer-safe Korean/English 1-page scorecard** addressed privately to CFO & `회계팀장` with zero internal codes.
3. **Live Ephemeral PostgreSQL `18.7` Enclave & Day-30 Crypto-Shred Proof (`enclave_shred.py`):** Stages every prospect inside an isolated temporary PostgreSQL `18.7` database (port `55443`, verified `l0_sw00_reader` write & envelope-read denial + integer `BIGINT` `CHECK` constraints) with OpenSSL AES-256-CTR (`-pass file:` 0600 keyfile) + HKDF-SHA256 + HMAC-SHA256 authenticated encryption, then executes Day-30 crypto-shred (secure KEK/DEK wipe, `DROP DATABASE WITH (FORCE)`, byte-level plaintext scan, wrong-key AEAD rejection) emitting a SHA-256-sealed **`파기확인서`** (`0` recoverable plaintext bytes across `10/10` firms).

**Headline Result (`Observed` on `10`-Archetype Stress Suite + `13/13` Adversarial Unit/Live-PG18 Tests):** **`9 / 9` Pre-Registered Binary Gates `PASS`** — `10/10` firms completed in **`530–646 ms`/firm** (`<60s` bar), **`9/9` balanced books tied to `₩0`** (both in Python and PG `18.7` SQL; unbalanced disaster Firm #10's `₩3,500,000` break caught explicitly in Tier 4 Statement Bridge without silent plugging), **`0` plaintext RRN/FRN/PII escapes** (`4,075` total PII redactions), **`63 / 63` (`100%`) recall on planted leaks**, **`16 / 16` (`0` FP) on tricky benign negative controls**, **`2 / 2` `RED` disaster firms bounced** (`0` false-clean passes; `10/10` exact `GREEN/AMBER/RED` and `4`-ERP auto-detection), and **`10 / 10` Day-30 crypto-shred proofs verified** with port `55443` cleanly closed.

---

## 1. Pre-Registered Binary Gate Scorecard (`Observed` — `results.json`)

| Gate | Pre-Registered Bar | Measured / Observed Result | Oracle Tier | Verdict |
|---|---|---|---|---|
| **G1. Per-Firm Processing Latency** | `10/10` firms `< 60,000 ms` (`<60s`)/firm | **`10/10` firms**, range **`530–646 ms`/firm** (incl. local scrub, multi-ERP ingest, scan, live PG18 stage & PBKDF2/AEAD shred) | Executable (`run_benchmark.py`) | **`PASS`** |
| **G2. Trial Balance Conservation** | `₩0` TB drift on all balanced books (`0` floats) | **`9/9` balanced books = `₩0` drift** (Python + PG18 `BIGINT` SQL); F10's `₩3,500,000` break caught explicitly (`0` silent plugs) | Executable (`Python + PG 18.7`) | **`PASS`** |
| **G3. Local Zero-PII Pre-Upload Scrub** | `0` plaintext RRN/FRN/PII escapes across `10/10` runs | **`0` escapes across `10/10` firms** (`4,075` total PII redactions across CSV/TSV/`.xlsx`/`.hwpx` + metadata; `0` network calls) | Executable (`Post-Scrub Verifier`) | **`PASS`** |
| **G4. Planted Leak Recall (`≥50` Traps)** | `100%` recall on `≥50` planted leaks across 10 firms | **`63 / 63` (`100.00%`) recall** (`0` missed traps across all `12` Day-1 Finance rows) | Executable (`Blind Ground-Truth Oracle`) | **`PASS`** |
| **G5. `RED` Disaster Bouncer Accuracy** | `2/2` `RED` disaster firms bounced (`0` false-clean) | **`2/2` `RED` bounced** (`F09` `31.86%` lumped `ABSTAIN`, `F10` `72.82%` joinable + `₩3.5M` TB break; `0` false-clean) | Executable (`sw00_engine.py`) | **`PASS`** |
| **G6. Day-30 Ephemeral Crypto-Shred** | `100%` (`10/10`) shred verified, `0` recoverable plaintext | **`10/10` verified** (`파기확인서` SHA-256, `0` residual PG18 DBs, `0` plaintext bytes in ciphertext, AEAD wrong-key blocked) | Executable (`OpenSSL + PG 18.7`) | **`PASS`** |
| **G7. Full Bouncer & 4-ERP Detection** | `10/10` exact `GREEN/AMBER/RED` + `4`-ERP auto-detect | **`10/10` Bouncer** (`6 GREEN`, `2 AMBER`, `2 RED`) + **`10/10` ERP adapters** auto-detected (`ecount`, `ksystem`, `douzone_sap`, `ugly_legacy`) | Executable (`run_benchmark.py`) | **`PASS`** |
| **G8. Benign Controls & Brake B Floor** | `0` FP on benign controls; `>10` routine conventions collapsed; `0` fraud clustered | **`16/16` benign controls clean (`0` FP)** incl. May 12 holiday-extended 10th cliff; Brake B collapsed `14` `COST_CENTER` (`F07`) & `12` `VENDOR_ALIAS` (`F08`) into `1` card each | Executable (`run_benchmark.py` + `unittest`) | **`PASS`** |
| **G9. PG18 `55443` Isolation & Hygiene** | `l0_sw00_reader` write denied `10/10`; port `55443` closed on exit | **`10/10` role denials** verified live on PostgreSQL `18.7`; `lsof -i :55443` confirmed closed; `13/13` `test_sw00_toolkit.py` passed (`1.599s`) | Executable (`Live PG 18.7`) | **`PASS`** |

---

## 2. `10`-Archetype Korean Dirty-Book Stress Matrix (`Observed` — Verbatim From `results.json`)

| # | Firm ID (`Synthetic`) | Vertical (Top-5) | ERP Adapter & Format | Elapsed | PII Redacted (Escapes) | Joinability / Lumped / Resid | TB Drift | Bouncer (Exp → Act) | Planted Recall | Unblended Tiers (`T1 / T2 / T3 / T4`) | Shred |
|---:|---|---|---|---:|---:|---|---:|---|---|---|---|
| 1 | `F01_HANBIT_WHOLESALE` | B2B Wholesale | `ecount` (`UTF-8 BOM CSV` + `.xlsx` + `.hwpx`) | `632 ms` | `441` (`0`) | `100.00%` / `0.00%` / `0.00%` | `₩0` | `GREEN → GREEN` | `8/8` | `₩24.17M / ₩19.80M / ₩0.16M / ₩0` | `PASS` |
| 2 | `F02_SEORIM_COSMETICS` | Cosmetics & F&B ODM | `ksystem` (`UTF-8 TSV` + `.xlsx` + `.hwpx`) | `637 ms` | `522` (`0`) | `100.00%` / `0.00%` / `0.00%` | `₩0` | `GREEN → GREEN` | `8/8` | `₩14.64M / ₩12.10M / ₩18.30M / ₩0` | `PASS` |
| 3 | `F03_DAESUNG_METALS` | Metals & Packaging | `douzone_sap` (`SAP B1 CSV` + `.hwpx`) | `602 ms` | `520` (`0`) | `100.00%` / `0.00%` / `0.00%` | `₩0` | `GREEN → GREEN` | `7/7` | `₩19.06M / ₩0 / ₩17.85M / ₩0` | `PASS` |
| 4 | `F04_KORYO_MACHINERY` | Industrial Machinery | `ugly_legacy` (`CP949 CSV` w/ NUL/inches + `.xlsx` + `.hwpx`) | `592 ms` | `430` (`0`) | `97.50%` / `0.00%` / `2.50%` | `₩0` | `GREEN → GREEN` | `7/7` | `₩32.65M / ₩0 / ₩19.80M / ₩0.60M` | `PASS` |
| 5 | `F05_NEXUS_ENG` | Engineering & Services | `douzone_sap` (`CP949 Douzone CSV` + `.hwpx`) | `606 ms` | `525` (`0`) | `100.00%` / `0.00%` / `0.00%` | `₩0` | `GREEN → GREEN` | `6/6` | `₩10.39M / ₩26.40M / ₩0.15M / ₩0` | `PASS` |
| 6 | `F06_BARUN_FOOD_ODM` | Cosmetics & F&B ODM | `ecount` (`.xlsx` serial dates/comments + `.hwpx`) | `530 ms` | `176` (`0`) | `100.00%` / `0.00%` / `0.00%` | `₩0` | `GREEN → GREEN` | `7/7` | `₩16.78M / ₩0 / ₩0.12M / ₩0` | `PASS` |
| 7 | `F07_SHINWOO_PACK` | Metals & Packaging | `ksystem` (`CP949 TSV` + `.xlsx` + `.hwpx`; Brake B `14→1`) | `646 ms` | `445` (`0`) | `91.04%` / `8.96%` / `0.00%` | `₩0` | `AMBER → AMBER` | `6/6` | `₩3.77M / ₩16.50M / ₩13.85M / ₩0` | `PASS` |
| 8 | `F08_TAEYANG_WHOLESALE` | B2B Wholesale | `ugly_legacy` (Shifted `.xlsx` + `CP949` + `.hwpx`; Brake B `12→1`) | `546 ms` | `177` (`0`) | `90.44%` / `5.88%` / `3.68%` | `₩0` | `AMBER → AMBER` | `6/6` | `₩12.73M / ₩23.10M / ₩0.18M / ₩0` | `PASS` |
| 9 | `F09_CHAOS_MACHINERY_RED` | Industrial Machinery | `ugly_legacy` (`CP949 CSV` `31.86%` lumped + `.hwpx`) | `532 ms` | `431` (`0`) | `68.14%` / `31.86%` (`ABSTAIN`) / `0.00%` | `₩0` | **`RED → RED`** | `4/4` | `₩15.10M / ₩0 / ₩21.50M / ₩0` | `PASS` |
| 10 | `F10_BROKEN_ENG_RED` | Engineering & Services | `douzone_sap` (`CP949 CSV` un-joinable + TB break + `.hwpx`) | `536 ms` | `408` (`0`) | `72.82%` / `0.00%` / `27.18%` | **`₩3,500,000`** *(caught)* | **`RED → RED`** | `4/4` | `₩3.35M / ₩0 / ₩0 / ₩3.50M` | `PASS` |

*(Exact integer KRW values in `results.json`: `F01 T3=₩158,400`, `F05 T3=₩151,000`, `F06 T3=₩120,000`, `F08 T3=₩183,600`, `F04 T4=₩600,000`, `F10 T4=₩3,500,000`; sum of redactions across all 10 firms = `441+522+520+430+525+176+445+177+431+408 = 4,075`.)*

---

## 3. Deliverable Module Map & Key Artifacts

| File | Responsibility & Key Contracts |
|---|---|
| `models.py` | Frozen domain types, `ERR_*` fail-closed exceptions, `assert_int_krw` (`ERR_FLOAT_FORBIDDEN`), exact integer `bps_ratio`, NFC canonical SHA-256 |
| `kr_statutory.py` | `2025–2026` Korean public holidays, `국세기본법 §5` holiday-adjusted 10th-cliff math, `부가세법 시행령 §70(1)`, `법인세법 §116` (`₩30,000`), `하도급법 §13` (`60d`), `의제매입세액` (`4/104`), `12` Day-1 rows, Brake B allowlist (`D3` statutory-only constants) |
| `ooxml_hwpx_io.py` | Pure-stdlib multi-sheet OOXML `.xlsx` (`read_all_xlsx_sheets` incl. `t="str"` formulas) & KS X 6101 `.hwpx` reader/writer + fail-closed DRM (`Fasoo`/`MarkAny`/`SoftCamp`), raster PDF/PNG, legacy binary `.hwp`, and ZIP path-traversal gates |
| `sw00_scrub_cli.py` | Standalone offline local-CLI zero-PII scrubber (2-pass local name & hyphen/digit bank harvest across all `.xlsx` sheets & comments, numeric/float/formula cell scrubbing, deterministic HMAC-SHA256 tokenization, independent post-scrub verifier + `zero_pii_certificate.json`) |
| `erp_adapters.py` | Auto-detecting 4-ERP multi-adapter normalizer (`ecount`, `ksystem`, `douzone_sap`, `ugly_legacy`), `CP949` `￦` & broken-date parsing, 1-based physical line lineage, `.hwpx` `위임전결규정` parser |
| `sw00_engine.py` | Joinability & Residual Bouncer (`GREEN/AMBER/RED` + `ABSTAIN`), all `12` honest Day-1 Finance checks, Brake B clustering with hard misconduct floor, strictly unblended 4-tier sums with zero cross-tier double-counting, non-tautological Tier 4 Statement Bridge, `₩0` TB tie-out |
| `enclave_shred.py` | Live PostgreSQL `18.7` (`port 55443`, TCP-only long-path-safe) ephemeral cluster & DB lifecycle, `l0_sw00_reader` role denial, OpenSSL AES-256-CTR (`-pass file:` 0600 keyfile) + HKDF-SHA256 + HMAC-SHA256 AEAD, Day-30 crypto-shred & `파기확인서` |
| `scorecard_renderer.py` | Buyer-safe Korean/English 1-page Free-Scan Scorecard generator + `assert_buyer_safe_copy` internal-code leak blocker |
| `dirty_book_generator.py` | `10`-archetype Korean dirty-book stress generator (`63` planted leaks + `16` benign controls) & separate ground-truth oracle |
| `run_benchmark.py` · `test_sw00_toolkit.py` | Full 10-firm end-to-end PG18 benchmark runner (`results.json`) & `13`-test unit/adversarial/live-PG18 verification suite |
| Sample Buyer Scorecards | `F01 (GREEN)` · `F07 (AMBER)` · `F09 (RED Lumped)` · `F10 (RED TB Break)` |

---

## 4. `pstack-eng` Pre-Handoff Diff Hygiene & Blind QA Patch Summary

1. **Real runtime passed:** Executed live Python `3.9.6`, OpenSSL `4.1.0`, and real PostgreSQL `18.7` on dedicated TCP port `55443` (`13/13` unit/adversarial/regression tests in `1.599s`, `9/9` benchmark gates `PASS`, `lsof -i :55443` verified closed).
2. **Scope isolation audited:** Zero edits outside `work/spikes/sw00-multi-erp-toolkit/`; `$0` paid API calls; zero blind test keys accessed.
3. **Blind QA Loop-1 patches closed (`7/7` defects: `2B / 2M / 3m`):**
   - `B-1`: Harvested & verified both raw and digits-only bank accounts (`110445889911`), expanded `.xlsx` harvest/scrub to EVERY `sheet*.xml` and `comments*.xml` (`read_all_xlsx_sheets`), and enabled 3-char role-anchored names ending in `비`/`사` (`박은비`, `김은사`) while keeping accounting nouns (`출장비`, `세무사`) intact.
   - `B-2`: Reclassified structural tie-out items (`ERR_VOUCHER_UNBALANCED`, `FN03_BANK_RECON_VARIANCE`, `TX01_ALLOCATION_IMBALANCE`) into `TIER4_STATEMENT_BRIDGE`, eliminated Tier-1/Tier-3 cross-tier double-counting, and replaced the tautological `₩0` Tier-4 bridge with exact non-overlapping `tb_imbalance + alloc_imbalance + unexplained_bank_recon`.
   - `M-1`: Reconciled every latency, redaction (`4,075`), and 4-tier figure verbatim against `results.json`.
   - `M-2`: Added `.xlsx` scrubbing for float-serialized RRNs (`.0`), numeric bank/RRN/phone column cells, and `t="str"` cached formula cells (stripping PII-bearing `<f>` expressions).
   - `m-1`/`m-2`/`m-3`: Set `unix_socket_directories = ''` for macOS long `TMPDIR` safety, expanded `assert_buyer_safe_copy` to block `G9` and unhyphenated check codes (`FN01_*`, `TX02_*`, `SL03_*`, `AI_WKCARD*`), moved OpenSSL keys to wiped `0600` temp keyfiles (zero `ps argv` leak), and removed stale comment text.
4. **Reversible engineering knobs noted:** Brake B collapse floor (`>10`) and Day-2 Bouncer numeric cutoffs (`92%/80%`, `5%/15%`, `3%/8%`, `2%/5%`) remain `AUTO-DEFAULT (Reversible)` / `Proposal` thresholds awaiting Firms `#1–#3` field calibration (`Spec 13 §0.2`).

---

## 5. World-Bound Ceiling

Passing all `9/9` local executable gates, `13/13` unit/live-PG18 tests, and clean-room blind QA on synthetic dirty books **still does not prove five external real-world realities**:
1. **Unseen Real Korean Mid-Market ERP Export Variants & Legacy Binary `.hwp`/`.xls`:** Real customer exports from customized `ECOUNT`, `K-System`, `iCUBE`/`Smart A 10`/`Amaranth 10`, or `SAP B1` builds may contain merged multi-row headers, legacy BIFF8 `.xls`/OLE2 `.hwp` files, or idiosyncratic non-standard COA labels not present in our synthetic corpus.
2. **Real-World Korean Personal-Name Recall vs. False-Redaction Balance Under Paid Privacy Counsel Review (`PIPA §58-2` / `§26(2)`):** Rule-based local scrubbing of arbitrary bare Korean names in free-text `적요` (e.g., rare surnames or bare 2–3 character names absent from role columns) has not yet been calibrated on real messy mid-market books or signed off in writing by licensed Korean Privacy Counsel as exempting the `PIPA §26(2)` public privacy-policy amendment.
3. **Live Corporate PC Endpoint DRM & Windows Execution Friction:** Real Windows jump-box friction with `Fasoo`/`MarkAny`/`SoftCamp` DRM decryption (`반출`), `AhnLab`/EDR alerts on customer-run CLI scripts, and `1–3+` generalist IT handoff time remain unmeasured until executed on a real customer PC.
4. **Live AWS Seoul (`ap-northeast-2`) KMS/RDS Ephemeral Teardown (`OB-01`):** Local OpenSSL + PostgreSQL `18.7` teardown proves our application-level crypto-shred mechanics, but does not exercise live AWS KMS key destruction, S3 object lifecycle purge, EBS snapshot teardown, or CloudTrail audit receipt generation in `ap-northeast-2`.
5. **Cold-Prospect CFO / `회계팀장` Conversion & Willingness to Upload:** Whether arms-length Korean CFOs and `회계팀장`s trust running a local CLI scrubber and uploading tokenized financial figures without a warm introduction remains strictly a live field test (`B3`/`B4`).
