# Build Status (`OS` Monorepo — `9/9` Wave-1/2 Modules LIVE · Wave 1 PR `#11` Guards/Contracts)

**Updated:** `2026-12-07` (`Canon Sync #5` · `main` @ `429bf30075` · PRs `#1–#10` merged) · **Core Gate:** `./gradlew check` against live PostgreSQL `18.7` · **Canon:** [ENG_CANON.md](ENG_CANON.md) · **Contracts:** [contracts/README.md](../contracts/README.md)

> **Wave-1 / Wave-2 `:core-layer0` Freeze & Single-Writer Rule:** `:core-layer0` (`schema_v52.sql`, Kotlin/tests) stays frozen on `main` (`[allow-core-layer0]` PR label required) until **PR `#12` (`B2` Single Unfreeze — Fix-First)**. No non-core production source may write to core ledger/seal tables (`t3.*`, `b1_*`, `ledger_*`, `seal_*`, `event`, `ledger_leg`, `lot_genealogy`, `record_head`, `balance_*`) — enforced by `auditSingleWriterLedger` in `./gradlew check` (only pre-existing `approval-desk/.../T3AtomicHelper.kt` is allowlisted under `KNOWN_DEFECT_1_REMOVE_IN_PR12`).

---

## Live Module Status Matrix (`9/9` Wave-1/2 Modules LIVE — `79` `@Test` Methods)

| Module | Status | Implemented Scope on `main` (`429bf30075`) | Tests (`@Test`) | Next Roadmap Target (`PR #12` / Wave 3) |
|---|---|---|---:|---|
| `:core-layer0` | **LIVE** *(Frozen until PR `#12`)* | `Spec 4A v5.2` `41`-table PG18 schema (`schema_v52.sql`), integer minor-unit `MinorAmount`/`ScaledDecimal` (`0` floats), `CanonicalJson` (`NFC` + RFC 8785), `17`-channel `SourceChannel` allow-list, `PiiVault` (`AES-256-GCM`, `FIELD_KEY`/`PERSON_PII`/`BLOB_KEY`, `legal_hold`, `SparseMerkleTree256`), `WriteGate`, `FeatureFlagGuard`, `CardRenderSanitizer`, `TelemetryValidator`. | `6` (`CoreLayer0Test`) | **PR `#12` (`B2`):** Fold `T3AtomicHelper.kt` (`672L`) into `:core-layer0`, fix Version-2 `t3` seal seam (`:core-layer0` <-> `:cpa-verifier`), land `BT-06` `10`-yr doc-link col, close `11` measured defects + `6` `B1` gaps. |
| `:adapter-kr-docs` | **LIVE** *(Wave 0)* | Deterministic Kotlin parsers & surgical round-trippers (`OoxmlSurgicalParser`, `HwpxSurgicalParser` via Apache-2.0 `hwpxlib 1.0.9`, `Cp949ApParser` `x-windows-949` 20-byte safe truncation). `FB-1.2`: compiled Kotlin/JVM (not microVM). | `4` (`AdapterKrDocsTest`) | **`BT-02`:** Exclusive image/PDF OCR owner (currently `DISABLED_VERIFIED` until scan evals pass behind Wks 1–2 flat exports; pixel outputs tagged `TaintedPayload<T>`/`STAGED_UNVERIFIED`). Add Zip-Slip/legacy `.hwp` v5 adversarial tests. |
| `:vertical-slice` | **LIVE** *(PR `#1` / `#8`)* | End-to-end AP posting pipeline (`KoreanApPostingService`, `SigkillWorkerMain`) + unified 4-schema Wave-1 cross-module E2E suite (`Wave1EndToEndIntegrationTest` proving zero-collision boot + AP/WHT/FX/`TX-03a`/memory/`TX-05a` 9-file PBC `₩0` tie-out + `SW01` CLI). | `7` (`5` VerticalSlice + `2` Wave1E2E) | Extend E2E regression coverage post-PR `#12` (`B2` unfreeze + `r2d` side-table unwinds). |
| `:memory-engine` | **LIVE** *(PR `#3` + `WR-01`)* | `Spec 4B v2.1` temporal `b3b_playbook_card` (`fn_t1_temporal_guard()`), `memory_docs`/`memory_embeddings`, `CS-016` `FIELD_KEY` erasure on `DROP SCHEMA brain CASCADE`, `FB-1.3`/`FB-1.4` fences, `WR-01` `B-07` accounting hard-block (`F-03` Tier-1 prefs only). | `6` (`5` Adversarial + `1` Stub) | **PR `#12`:** Tighten `MemoryDatabaseBootstrap.kt` `DELETE` grant (`KNOWN_DEFECT_2`). Wave 3: upgrade `DOUBLE PRECISION[]` / `pg_trgm` to `pg_bigm` + `pgvector` HNSW. |
| `:layer1-accounting` | **LIVE** *(PR `#5` + `WR-01`)* | Korean statutory Layer-1 engines (`TX-01`, `TX-02` `9` VAT grounds -> `6` NTS codes, `TX-03a` `총평균법`/`이동평균법`/`FIFO`, `FN-01`/`FN-05`), `3.3%`/`8.8%` AP WHT, `SMBS` FX, `Spec 11 v1.1` 6-bank CSV & ASP outbox (`ERR_CERT_CUSTODY_FORBIDDEN`, `r2d`), `WR-01` hard-locked closed months & draft-only tax invoices. | `9` (`8` Integration + `1` Stub) | **PR `#12`:** Tighten `Layer1AccountingModule.kt` `DELETE` grant (`KNOWN_DEFECT_2`); fix `§87` `80%`/`0%` subtypes + `inventory`/`withholding`/`splitting` unwind side-tables. Keep Dec 2 `3.3%->2.2%` draft gated behind retained `세무사` confirmation (`CS-051` intact). |
| `:cpa-verifier` | **LIVE** *(PR `#6` + `4`-Schema)* | `외감법 §21` `l0_auditor_readonly` + `22` zero-PII `security_barrier` views (`audit_ro.*`), `TX-05a` `9`-file PBC packager (`₩0` tie-outs), and zero-bypass offline `SW01` CLI verifier (`50/50` tamper vectors, `B-01`–`B-06`). | `7` (`CpaVerifierIntegrationTest`) | **PR `#12`:** Reconcile Version-2 `t3` seal seam once `:core-layer0` folds `T3AtomicHelper.kt`; stage `BT-06` `3`-domain key split & `10s` read-log seal. |
| `:model-gateway-harness` | **LIVE** *(PR `#7`)* | `r8a`/`r8b` Seoul gateway & harness (`HarnessProfile`, quarterly version pinning + `1d` recall, `ERR_CN_MODEL_BANNED` incl. `joey-1`/`Clef`/`SWE-1.7/2`, zero provider state `FB-1.4`, `5`-bucket telemetry + `FB-1.8` effort guard, Room-2 MCP air-lock `CS-013`, `CardRenderSanitizer` `CS-001`, Two-Box traces & `WR-05` freeze hooks). | `12` (`11` Integration + `1` Stub) | Align `TwoBoxTelemetryService.kt` Box 2 schema strictly to `BT-08` (`contracts/store3_telemetry_allowlist.json` — strip `AGGREGATE_MODULE_QUALITY_RATE` & `SHAPE_*`) + enforce `BT-04` uncached-first / `0`-customer-data KV prefix rules. |
| `:approval-desk` | **LIVE** *(PR `#9`)* | `Spec 4C v1` Approval & Attention Desk (`C1`–`C5` defaults, `5A–5D` lanes, `HARD_BLOCK` on `전결`, `24h–30d` `(counterparty, contract)` splitting blocks, `A-04` `15/6` autonomy + instant fallback, `상법 §398` quorum, `T1` `TLS 1.3`/OIDC/WebAuthn/2-of-3 recovery, `M4` `0`-LLM CFO SQL views, `r2d` unwind). | `14` (`13` Integration + `1` Stub) | **PR `#12`:** Fold `T3AtomicHelper.kt` (`KNOWN_DEFECT_1_REMOVE_IN_PR12`) into `:core-layer0` and tighten `ApprovalDeskModule.kt` `DELETE` grant (`KNOWN_DEFECT_2`). Enforce `BT-01` simulation-only `Lane 5A` & `BT-03` diff-review shadow mode. |
| `:onboarding-sbs-ingest` | **LIVE** *(PR `#10` @ `429bf30075`)* | `SW00` local zero-PII scrubber (`CS-021` flat `CSV`/`Excel`/`XML`, `WR-01` private CFO/`회계팀장` mode, `PIPA §58-2`), Joinability Bouncer & `12` Day-1 Finance checks; `r15`/`IN10` daily Side-by-Side ERP transfer & `G7` reconciler (`15`-byte `[FB/FR]` tags, `DELTA_RETRY`/`역분개` TB `₩0` tie-out); `IN07B` read-only plant ingest (`CS-006`, `EX-H04`). | `14` (`13` Integration + `1` Stub) | Apply `BT-05` Firm `#1` shadow scope (`1` entity, `1` format, `1` P2P workflow; fixed assets & unsupported branches `DISABLED_VERIFIED`); run Track B `4` pre-customer public-data testing levers. |

---

## Planned Wave-3 / UI Modules (`4` Registered in `contracts/module_registry.json` — `13` Total)

| Planned Module | Target Wave | Role & Key Dependencies |
|---|---|---|
| `:web-workbench` | **Wave 3 / Track B Wk 1** | Thin HTTP/session API and clickable browser UI (`source doc -> draft -> incumbent diff -> reviewer decision -> signed sample`), aligned to `BT-03` & `FB-Skip-Update`. |
| `:rule-factory-l15` | **Wave 3 (Firms `#3–#5`)** | Declarative `L1.5` rule compiler, `12`-month `AS OF` counterfactual replay-diff, `D3` `NULL` L1 commercial defaults, and hardware-microVM untrusted rule synthesis (`Spec 13 v1`). |
| `:evals-and-outcomes` | **Wave 3** | `Spec 4E v1` Dual-Eval engine enforcing `Eval Set 1` (engineering reliability, always vetoes) over `Eval Set 2` (settled cash/margin `₩0` double-entry tie-out, zero self-crediting). |
| `:infra-security-ops` | **Wave 3** | Seoul AWS (`ap-northeast-2`) single-tenant `Option B` Terraform/CDK, OIDC deploy pipelines, `WR-05` native AWS monitoring (`GuardDuty`/`Security Hub`/`CloudTrail`), and `OB-01`/`BT-07` drills. |

---

## Wave 1 Engineering & Governance Roadmap (`PR #11` -> `PR #12`)

1. **PR `#11` (Active — Build/CI/Governance/Contracts/Docs Only, Zero Core SQL or Product `.kt` Edits):**
   - `auditSingleWriterLedger` in `build.gradle.kts` (blocks non-core ledger/seal writes; allowlists solely `T3AtomicHelper.kt` under `KNOWN_DEFECT_1_REMOVE_IN_PR12`).
   - `B3` 19 mechanical checks in `gradle/verification.gradle.kts` + `.github/workflows/ci.yml` (`auditGateIntegrity`, `auditNoSilentCatches`, `auditNoFloatMoney`, `auditSqlGovernanceAndGrants`, `auditModelResidencyAndTelemetry`, `auditInstructionHygieneAndStaleRefs`, `auditCiOidcOnly`, `auditContractsRegistry`, `auditCoreLayer0Freeze`, `auditSpecsImmutable`) + trimmed `AGENTS.md` / `.agents/skills/pstack-eng/`.
   - `BT-09` `[WIP]` Draft-PR Heartbeat rule + `contracts/` (`module_registry.json`, `store3_telemetry_allowlist.json`, `release_profiles_60.json`, `unwind_manifest.json`, `sealed_evals_manifest.sha256`, `README.md`) + `.github/CODEOWNERS` + `Canon Sync #5`.
2. **PR `#12` (`B2` Single `:core-layer0` Unfreeze — Fix-First):**
   - Authorized `[allow-core-layer0]` unfreeze folding `T3AtomicHelper.kt` into `:core-layer0`, narrowing `DELETE` grants in `Layer1AccountingModule.kt` / `ApprovalDeskModule.kt` / `MemoryDatabaseBootstrap.kt`, landing `BT-06` `10`-yr doc-link column, aligning `:core-layer0` <-> `:cpa-verifier` Version-2 seals, and closing the `11` defects + `6` `B1` gaps (each preceded by a separate-model failing test).

---

## Portable Specifications in `docs/` (`100%` Untouched)

| Document | Scope |
|---|---|
| `docs/ENG_CANON.md` | Scrubbed `Canon Sync #5` (`2026-12-07`) engineering, trust (`T1–T5`), `D0–D5`, `CS-*`, `FB-*`, `WR-01`–`WR-05`, `BT-01`–`BT-09`, and `RET-*` rules. |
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
