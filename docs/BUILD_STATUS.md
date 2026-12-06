# Build Status (`OS` Monorepo — Wave 1 Ready)

**Updated:** `2026-12-06` (`Canon Sync #3` Prep) · **Core Gate:** `./gradlew check` against live PostgreSQL `18.7` · **Canon:** [ENG_CANON.md](ENG_CANON.md)

> **Wave-1 `:core-layer0` Freeze Rule:** `:core-layer0` (all Kotlin sources, tests, and `core-layer0/src/main/resources/sql/schema_v52.sql`) stays **read-only / frozen on `main`** throughout Wave 1. Parallel Wave-1 PRs work strictly inside `:layer1-accounting`, `:cpa-verifier`, or `:memory-engine`, keep DDL changes in module-local additive SQL migrations, and update this status table on merge.

## Module Status Matrix (`6` Gradle Modules)

| Module | Status | Implemented Specs / Scope on `main` | Wave-1 PR Target & Key Deliverables |
|---|---|---|---|
| `:core-layer0` | **LIVE** *(Frozen for Wave 1)* | `Spec 4A v5.2` `41`-table PG18 schema (`schema_v52.sql`), integer minor-unit `MinorAmount`/`ScaledDecimal` (`0` floats), `CanonicalJson` (`NFC` + RFC 8785), `17`-channel `SourceChannel` taint allow-list, `PiiVault` (`AES-256-GCM`, `FIELD_KEY`/`PERSON_PII`/`BLOB_KEY`, `legal_hold`, `SparseMerkleTree256` hourly seals), `WriteGate` (`submit`, `signBatch`, `handoverSeat`, `abolishSeat`, `outboxClaim`/`outboxFinalize`), `FeatureFlagGuard`, `CardRenderSanitizer`, `6` PG18 tests (`CoreLayer0Test`). | **FROZEN** (`0` edits in Wave 1). All domain/accounting/verifier/memory additions live in Layer-1/2/module extensions and additive migrations. |
| `:adapter-kr-docs` | **LIVE** | Deterministic Kotlin parsers & surgical round-trippers (`OoxmlSurgicalParser`, `HwpxSurgicalParser` via Apache-2.0 `hwpxlib 1.0.9`, `Cp949ApParser` `x-windows-949` 20-byte safe truncation + RRN/phone/bank extraction), `4` TestNG tests (`AdapterKrDocsTest`). Note `FB-1.2`: deterministic parsers run as compiled Kotlin/JVM (never inside untrusted-code microVMs). | Ready for Wave-1 consumers (`:layer1-accounting`, `:cpa-verifier`, `:memory-engine`). |
| `:vertical-slice` | **LIVE** | End-to-end AP posting pipeline (`KoreanApPostingService`, `SigkillWorkerMain`) bridging `:adapter-kr-docs` + `:core-layer0` with `₩0` KRW double-entry tie-out, `signBatch` `SAVEPOINT` split, `FIELD_KEY`/`PERSON_PII`/`BLOB_KEY` erasure, `20`-thread concurrency, OS `SIGKILL` crash recovery (`5` live PG18 integration tests in `VerticalSliceIntegrationTest`). | Reference integration pattern; remains green as Wave-1 modules land. |
| `:layer1-accounting` | **WAVE-1 STUB READY** | Bootstrap module marker + TestNG smoke test wired into `settings.gradle.kts`, `auditNoPythonInProductModules`, and `:check`. | **Wave-1 PR:** Port Korean statutory Layer-1 engines (`TX-01` close/`§398`, `TX-02` `부가가치세법 시행령 §70(1)` `9` grounds → `6` NTS codes + VAT return packager, `TX-03a` `총평균법`/`이동평균법`/`FIFO`, `FN-01` 3-way/`월합`/`상계`/`법률 제21340호`, `FN-05` AR cash app) + `Spec 11 v1.1` Korean ASP outbox/custody firewall (`ERR_CERT_CUSTODY_FORBIDDEN`, `r2d` `HOLD_UNWIND`) with `D3` `NULL` commercial defaults and additive SQL migration. |
| `:cpa-verifier` | **WAVE-1 STUB READY** | Bootstrap module marker + TestNG smoke test wired into `settings.gradle.kts`, `auditNoPythonInProductModules`, and `:check`. | **Wave-1 PR:** Kotlin port of `F6` CPA Audit Workbench (`docs/specs/F6-cpa-workbench-scorecard.md`, `F6-auditor-independence-protocol.md`) — `외감법 §21` `l0_auditor_readonly` role/`security_barrier` views, `TX-05a` `9`-file PBC packager (`₩0` tie-outs), and zero-bypass `SW01` verifier closing **all `6` R2 blockers (`B-01`–`B-06`)** in additive SQL + Kotlin + TestNG. |
| `:memory-engine` | **WAVE-1 STUB READY** | Bootstrap module marker + TestNG smoke test wired into `settings.gradle.kts`, `auditNoPythonInProductModules`, and `:check`. | **Wave-1 PR:** Kotlin + PG18 engine built directly on **`Spec 4B v2.1 §3.1` temporal version-append `b3b_playbook_card` (`fn_t1_temporal_guard()` blocking in-place `UPDATE`s) + `memory_docs` / `memory_embeddings`** (no separate redundant log wrapper), plus the `6 Dec` `Spec 4B` deltas below in its own additive SQL migration. |

---

## Exact `6 Dec` `Spec 4B` Deltas for `:memory-engine` Wave-1 PR

Built directly on `docs/specs/04-spec-4b-memory-and-context-engine-v2.1.md` (`§2.1`, `§2.4`, `§3.1`) without modifying `:core-layer0`:

1. **`CS-016` (`FIELD_KEY` Erasure on Rebuild):** Exclude `FIELD_KEY` alongside `PERSON_PII` and `BLOB_KEY` deletion certificates (plus `SEPARATED_STORAGE` refs) in all `memory_docs` / `memory_embeddings` rebuild exclusion filters, proved by an executable PostgreSQL `18` full-rebuild erasure test (`PIPA §21`).
2. **`FB-1.4` (Zero Provider-Managed Memory/State & In-Harness Routing):** Never call provider-managed thread, state, or compaction APIs (`OpenAI Responses`, `Claude Managed Agents` server state); keep `100%` durable session/memory state in customer PG18 + `DBOS` + S3 (`Sandbox-as-a-Tool`), use stateless single-call completions only, and confine multi-model routing strictly inside the `r8b` harness to preserve prompt-cache hits.
3. **`FB-1.3` (Staff AI Scope, Splitting Blocks & Empty-Filter Authz):** Pin `Staff AI` retrieval/draft sessions strictly to **`1 entity_id` always** and **`1 work_unit_id` on write/draft sessions only** (allowing read-only cross-department CFO queries inside the same entity); enforce rolling `24h–30d` `(counterparty, contract)` transaction-splitting blocks (`쪼개기 결재 차단`) and deterministic `HARD_BLOCK` on `전결`; test fail-closed `ERR_AUTHZ_EMPTY_FILTER` **both flag-ON and flag-OFF**.
4. **`regime_tag` (Non-Statutory Era Lifecycle Tag):** Add `regime_tag` (`TEXT`, paired with `review_by_date` / bounded `valid_to_kst`) on non-statutory `b3b_playbook_card` precedents so business-model or regime shifts can batch-archive obsolete eras cleanly while preserving 10-year `상법 §33` statutory books.
5. **`retires_terms` (Deterministic Term-Retirement Guard):** Add `retires_terms` (`TEXT[] NOT NULL DEFAULT '{}'`) on temporal version-appended `b3b_playbook_card` records so ratified policy updates deterministically flag/block retired terms at card write/rebuild time (without unreliable probabilistic prose scanning across unlinked memos).

---

## Portable Specifications in `docs/`

| Document | Scope |
|---|---|
| `docs/ENG_CANON.md` | Scrubbed `Canon Sync #3` (`2026-12-06`) engineering, trust (`T1–T5`), `D0–D5`, `CS-*`, `FB-*`, and `RET-*` rules. |
| `docs/specs/02-spec-4a-layer0-and-write-gate-v5.2.md` | `Spec 4A v5.2` 41-table Layer-0 core & write-gate contract (`:core-layer0` baseline). |
| `docs/specs/04-spec-4b-memory-and-context-engine-v2.1.md` | `Spec 4B v2.1` `b3b_playbook_card`, `memory_docs`, `memory_embeddings`, `B-07` fences & sanitizer (`:memory-engine`). |
| `docs/specs/09-spec-4c-approval-and-attention-desk-v1.md` | `Spec 4C v1` Approval & Attention Desk, `r2d` unwind & `C1–C5` defaults. |
| `docs/specs/10-spec-4e-outcome-linkage-and-clean-room-v1.md` | `Spec 4E v1` Dual-Eval linkage & zero-PII telemetry boundary. |
| `docs/specs/10-spec-layer1-layer2-boundary-v1.1.md` | `Spec 10 v1.1` `D0–D5` ownership × trust × execution boundary (`TX-03a`/`TX-05a`, `NULL` L1 params). |
| `docs/specs/11-spec-korean-asp-connectors-v1.1.md` | `Spec 11 v1.1` Korean ASP connectors, outbox crash-lease & zero-cert rails (`:layer1-accounting`). |
| `docs/specs/13-spec-q4-rule-factory-v1.md` | `Spec 13 v1` `Rule Factory` hybrid diff/replay/lint specification. |
| `docs/specs/F6-cpa-workbench-scorecard.md` | `F6` Non-Big-4 CPA & `외감` verification scorecard incl. the `6` R2 CLI blockers (`:cpa-verifier`). |
| `docs/specs/F6-auditor-independence-protocol.md` | `F6` External-Auditor Independence & Year-1 Substantive-Testing Protocol (`KO`/`EN`). |
