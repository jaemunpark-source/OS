# Build Status (`OS` Monorepo — `9/9` Wave-1/2 Modules LIVE · Wave 1 PR `#12b` Core Unfreeze Complete & Re-Frozen)

**Updated:** `2026-12-07` (`Canon Sync #6` · Wave-1 PR `#12b` `feat/wave1-pr12-core-unfreeze-fix`) · **Core Gate:** `./gradlew check` against live PostgreSQL `18.7` · **Canon:** [ENG_CANON.md](ENG_CANON.md) · **Contracts:** [contracts/README.md](../contracts/README.md)

> **`:core-layer0` Re-Frozen Post-PR `#12` & Single-Writer Rule (`ALLOWLISTED_KNOWN_DEFECT=0`):** `:core-layer0` (`schema_v52.sql`, Kotlin/tests) is **RE-FROZEN** following authorized Wave-1 PR `#12b` (`[allow-core-layer0]`). `approval-desk/.../T3AtomicHelper.kt` has been deleted and folded into `:core-layer0` `WriteGate`, all `4` legacy `ALL TABLES DELETE` grants have been tightened, and both `KNOWN_DEFECT_1` and `KNOWN_DEFECT_2` allowlists have been removed (`0` allowlisted defects across all `13` mechanical guards).

---

## Live Module Status Matrix (`9/9` Wave-1/2 Modules LIVE — `90` `@Test` Methods)

| Module | Status | Implemented Scope (Post-PR `#12b`) | Tests (`@Test`) | Next Roadmap Target (Wave 2 / Wave 3) |
|---|---|---|---:|---|
| `:core-layer0` | **LIVE** *(Re-Frozen Post-PR `#12`)* | `Spec 4A v5.2` `41`-table PG18 schema (`schema_v52.sql`, `BT-06` `document_link_uri` + `retention_until_on` columns), single-writer `WriteGate` (hardened `SHA256_CHAIN_V2_HARDENED` 33-field seal + AES-256-GCM wrapped epoch DEKs + canonical `bundleSha` retry fingerprint), `CanonicalJson`, `17`-channel `SourceChannel`, `PiiVault`, `SparseMerkleTree256`, idempotent post-extension privilege lockdown (`DatabasePool.enforcePostExtensionPrivilegeLockdown`), `FeatureFlagGuard`, `CardRenderSanitizer`, `TelemetryValidator`. | `6` (`CoreLayer0Test`) | **RE-FROZEN.** Stage `BT-06` `3`-domain backup key split & `10s` read-log seal daemon later before first real customer upload / auditor login. |
| `:adapter-kr-docs` | **LIVE** *(Wave 0)* | Deterministic Kotlin parsers & surgical round-trippers (`OoxmlSurgicalParser`, `HwpxSurgicalParser` via Apache-2.0 `hwpxlib 1.0.9`, `Cp949ApParser` `x-windows-949` 20-byte safe truncation). `FB-1.2`: compiled Kotlin/JVM (not microVM). | `4` (`AdapterKrDocsTest`) | **`BT-02`:** Exclusive image/PDF OCR owner (`DISABLED_VERIFIED` until scan evals pass behind Wks 1–2 flat exports; pixel outputs tagged `TaintedPayload<T>`/`STAGED_UNVERIFIED`). Add Zip-Slip/legacy `.hwp` v5 adversarial tests. |
| `:vertical-slice` | **LIVE** *(PR `#1`/`#8`/`#12`)* | End-to-end AP posting pipeline (`KoreanApPostingService`, `SigkillWorkerMain`), real single-entity 2026 unified 4-schema Wave-1 E2E suite (`Wave1EndToEndIntegrationTest` — zero 2025 raw-SQL stand-in; live `WriteGate` -> period close -> `9`-file `TX-05a` PBC `₩0` tie-out -> `SW01` CLI exit `0` + 1-byte tamper exit `1`), plus `11` independent `Wave1Pr12CoreRedTests` (`test01a`–`test06`) verifying Defects `#1`–`#5` + `BT-06`. | `18` (`5` VerticalSlice + `2` Wave1E2E + `11` Pr12Core) | Extend E2E regression coverage in Wave 2/3 (`r2d` side-table unwinds, Golden Thread UI). |
| `:memory-engine` | **LIVE** *(PR `#3` + `#12b`)* | `Spec 4B v2.1` temporal `b3b_playbook_card` (`fn_t1_temporal_guard()`), `memory_docs`/`memory_embeddings`, `CS-016` `FIELD_KEY` erasure on `DROP SCHEMA brain CASCADE`, `FB-1.3`/`FB-1.4` fences, `WR-01` `B-07` accounting hard-block (`F-03` Tier-1 prefs only), zero `DELETE` grant on Band-1 `core_memory` + post-extension privilege lockdown. | `6` (`5` Adversarial + `1` Stub) | Wave 3: upgrade `DOUBLE PRECISION[]` / `pg_trgm` to `pg_bigm` + `pgvector` HNSW. |
| `:layer1-accounting` | **LIVE** *(PR `#5` + `#12b`)* | Korean statutory Layer-1 engines (`TX-01` w/ 1:1 `sys.period_transition` audit events, `TX-02` `9` VAT grounds -> `6` NTS codes, `TX-03a` `총평균법`/`이동평균법`/`FIFO`, `FN-01`/`FN-05`), `3.3%`/`8.8%` AP WHT, `SMBS` FX, `Spec 11 v1.1` 6-bank CSV & ASP outbox (`ERR_CERT_CUSTODY_FORBIDDEN`, `r2d`), `WR-01` hard-locked closed months & draft-only tax invoices, zero `DELETE` grant on `l1_acct` + post-extension lockdown. | `9` (`8` Integration + `1` Stub) | Wave 2 follow-on PRs: `§87` `80%`/`0%` subtypes + `inventory`/`withholding`/`splitting` unwind side-tables. Keep Dec 2 `3.3%->2.2%` draft gated behind retained `세무사` confirmation (`CS-051` intact). |
| `:cpa-verifier` | **LIVE** *(PR `#6` + `#12b`)* | `외감법 §21` `l0_auditor_readonly` + `22` zero-PII `security_barrier` views (`audit_ro.*`, incl. `BT-06` `document_link_uri` & `retention_until_on`), `TX-05a` `9`-file PBC packager (`₩0` tie-outs), and zero-bypass offline `SW01` CLI verifier (`50/50` tamper vectors, `B-01`–`B-06`, real 2026 `WriteGate` V2 seal parity, `BT-06` export/manifest parity). | `7` (`CpaVerifierIntegrationTest`) | Stage `BT-06` `3`-domain backup key split before first real customer upload & `10s` read-log seal daemon before first auditor login. |
| `:model-gateway-harness` | **LIVE** *(PR `#7` + `#12b`)* | `r8a`/`r8b` Seoul gateway & harness (`HarnessProfile`, quarterly version pinning + `1d` recall, `ERR_CN_MODEL_BANNED` incl. `joey-1`/`Clef`/`SWE-1.7/2`, zero provider state `FB-1.4`, `5`-bucket telemetry + `FB-1.8` effort guard, Room-2 MCP air-lock `CS-013`, `CardRenderSanitizer` `CS-001`, Two-Box traces & `WR-05` freeze hooks, post-extension lockdown). | `12` (`11` Integration + `1` Stub) | Wave 2 follow-on: align `TwoBoxTelemetryService.kt` Box 2 schema strictly to `BT-08` (`contracts/store3_telemetry_allowlist.json`) + enforce `BT-04` uncached-first / `0`-customer-data KV prefix rules. |
| `:approval-desk` | **LIVE** *(PR `#9` + `#12b`)* | `Spec 4C v1` Approval & Attention Desk (`C1`–`C5` defaults, `5A–5D` lanes, `HARD_BLOCK` on `전결`, `24h–30d` `(counterparty, contract)` splitting blocks, `A-04` `15/6` autonomy with `event_id` distinct-event uniqueness & `COUNT(DISTINCT event_id)`, `상법 §398` quorum, `T1` `TLS 1.3`/OIDC/WebAuthn/2-of-3 recovery, `M4` `0`-LLM CFO SQL views, `r2d` unwind), 100% routed through `:core-layer0` `WriteGate` (zero `T3AtomicHelper`), zero `DELETE` grant on `approval_desk` + post-extension lockdown. | `14` (`13` Integration + `1` Stub) | Wave 2 follow-on: enforce `BT-01` simulation-only `Lane 5A` & `BT-03` diff-review shadow mode. |
| `:onboarding-sbs-ingest` | **LIVE** *(PR `#10` + `#12b`)* | `SW00` local zero-PII scrubber (`CS-021` flat `CSV`/`Excel`/`XML`, `WR-01` private CFO/`회계팀장` mode, `PIPA §58-2`), Joinability Bouncer & `12` Day-1 Finance checks; `r15`/`IN10` daily Side-by-Side ERP transfer & `G7` reconciler (`15`-byte `[FB/FR]` tags, `DELTA_RETRY`/`역분개` TB `₩0` tie-out); `IN07B` read-only plant ingest (`CS-006`, `EX-H04`); post-extension lockdown. | `14` (`13` Integration + `1` Stub) | Apply `BT-05` Firm `#1` shadow scope (`1` entity, `1` format, `1` P2P workflow; fixed assets & unsupported branches `DISABLED_VERIFIED`); run Track B `4` pre-customer public-data testing levers. |

---

## Planned Wave-3 / UI Modules (`4` Registered in `contracts/module_registry.json` — `13` Total)

| Planned Module | Target Wave | Role & Key Dependencies |
|---|---|---|
| `:web-workbench` | **Wave 3 / Track B Wk 1** | Thin HTTP/session API and clickable browser UI (`source doc -> draft -> incumbent diff -> reviewer decision -> signed sample`), aligned to `BT-03` & `FB-Skip-Update`. |
| `:rule-factory-l15` | **Wave 3 (Firms `#3–#5`)** | Declarative `L1.5` rule compiler, `12`-month `AS OF` counterfactual replay-diff, `D3` `NULL` L1 commercial defaults, and hardware-microVM untrusted rule synthesis (`Spec 13 v1`). |
| `:evals-and-outcomes` | **Wave 3** | `Spec 4E v1` Dual-Eval engine enforcing `Eval Set 1` (engineering reliability, always vetoes) over `Eval Set 2` (settled cash/margin `₩0` double-entry tie-out, zero self-crediting). |
| `:infra-security-ops` | **Wave 3** | Seoul AWS (`ap-northeast-2`) single-tenant `Option B` Terraform/CDK, OIDC deploy pipelines, `WR-05` native AWS monitoring (`GuardDuty`/`Security Hub`/`CloudTrail`), and `OB-01`/`BT-07` drills. |

---

## Wave 1 Engineering & Governance Roadmap (`PR #11` -> `PR #12b` -> Wave 2)

1. **PR `#11` (Merged — Build/CI/Governance/Contracts/Docs Only):**
   - `auditSingleWriterLedger`, `B3` mechanical guards in `gradle/verification.gradle.kts` + `.github/workflows/ci.yml`, `BT-09` `[WIP]` Draft-PR Heartbeat rule, `contracts/` registries, `.github/CODEOWNERS`, and `Canon Sync #5`.
2. **PR `#12b` (Active — Shrunk `B2` Single `:core-layer0` Unfreeze & Re-Freeze):**
   - Authorized `[allow-core-layer0]` unfreeze turning all `11/11` `Wave1Pr12CoreRedTests` (`test01a`–`test06`) GREEN without touching PR `#12a`'s red tests: folded `T3AtomicHelper.kt` into `:core-layer0` `WriteGate` (`ALLOWLISTED_KNOWN_DEFECT=0`), unified single-entity 2026 E2E -> period close -> `9`-file PBC -> `SW01` CLI (exit `0` + 1-byte tamper / shortened pack exit `1`) and removed `seedMinimalHardenedSw01Ledger`, enforced 3-DB PG 18.7 privilege invariance & removed all `4` legacy `DELETE` grants (`knownLegacyDeleteGrants` removed), hardened `WriteGate.submit` `bundleSha` retry fingerprint, enforced distinct `event_id` uniqueness + `COUNT(DISTINCT event_id)` on `A04AutonomyEngine`, landed `BT-06` `10`-year document-link & retention columns (`document_link_uri`, `retention_until_on`) end-to-end across `41` base tables, pinned real `jaemunpark-source/OS-sealed-evals` `main@da25269099` hashes in `contracts/sealed_evals_manifest.sha256`, synced `BT-10`–`BT-16` into `docs/ENG_CANON.md`, and **re-froze `:core-layer0`**.
3. **Wave 2 Follow-On PRs (Outside `:core-layer0` Freeze):**
   - Remaining non-core Defects `#6`–`#11` (`BT-01`/`BT-03`/`BT-04`/`BT-08`, `§87` `80%`/`0%`, `r2d` side-table unwinds) plus `:web-workbench` Golden Thread UI and staged `BT-06` key split / `10s` read-log seal daemon.

---

## Portable Specifications in `docs/` (`100%` Untouched)

| Document | Scope |
|---|---|
| `docs/ENG_CANON.md` | Scrubbed `Canon Sync #6` (`2026-12-07`) engineering, trust (`T1–T5`), `D0–D5`, `CS-*`, `FB-*`, `WR-01`–`WR-05`, `BT-01`–`BT-16`, and `RET-*` rules. |
| `docs/specs/02-spec-4a-layer0-and-write-gate-v5.2.md` | `Spec 4A v5.2` 41-table Layer-0 core & write-gate contract (`:core-layer0` baseline). |
| `docs/specs/04-spec-4b-memory-and-context-engine-v2.1.md` | `Spec 4B v2.1` `b3b_playbook_card`, `memory_docs`, `memory_embeddings`, `B-07` fences & sanitizer (`:memory-engine`). |
| `docs/specs/07-security-and-gates-sizing-v1.1.md` | `Option B` two-layer custody sizing, `12` Bucket-2 safety gates, `OB-01` lockout drill & tokenflow boundary (`:model-gateway-harness`). |
| `docs/specs/09-spec-4c-approval-and-attention-desk-v1.md` | `Spec 4C v1` Approval & Attention Desk, `r2d` unwind & `C1–C5` defaults (`:approval-desk`). |
| `docs/specs/10-spec-4e-outcome-linkage-and-clean-room-v1.md` | `Spec 4E v1` Dual-Eval linkage & zero-PII telemetry boundary (`:model-gateway-harness`). |
| `docs/specs/10-spec-layer1-layer2-boundary-v1.1.md` | `Spec 10 v1.1` `D0–D5` ownership × trust × execution boundary (`TX-03a`/`TX-05a`, `NULL` L1 params). |
| `docs/specs/11-spec-korean-asp-connectors-v1.1.md` | `Spec 11 v1.1` Korean ASP connectors, outbox crash-lease & zero-cert rails (`:layer1-accounting`). |
| `docs/specs/13-spec-q4-rule-factory-v1.md` | `Spec 13 v1` `Rule Factory` hybrid diff/replay/lint specification (`:onboarding-sbs-ingest`). |
| `docs/specs/E4-sw00-toolkit-scorecard.md` | `SW00` multi-ERP zero-PII local scrubber, Joinability Bouncer & `12` Day-1 Finance checks (`:onboarding-sbs-ingest`). |
| `docs/specs/F6-cpa-workbench-scorecard.md` | `F6` Non-Big-4 CPA & `외감` verification scorecard incl. the `6` R2 CLI blockers (`:cpa-verifier`). |
| `docs/specs/F6-auditor-independence-protocol.md` | `F6` External-Auditor Independence & Year-1 Substantive-Testing Protocol (`KO`/`EN`). |
| `docs/specs/SBS-erp-transfer-spec.md` | `r15` / `IN10` Side-by-Side incumbent-ERP daily transfer & `G7` 1-Click Posting-Log Reconciler (`:onboarding-sbs-ingest`). |
