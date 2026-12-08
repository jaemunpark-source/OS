# OS — Korea Enterprise AI OS (Kotlin/JVM Monorepo)

Clean-room Kotlin/JVM + PostgreSQL 18 monorepo implementing the Spec 4A v5.2 41-table core write-gate, Korean document ingestion, statutory accounting, external-auditor verifier, temporal memory, approval desk, Seoul model gateway, and onboarding/SBS engines (`9/9` Wave-1/2 modules live).

## Monorepo Layout

| Module / Path | Purpose |
|---|---|
| `:core-layer0` | Domain-agnostic Spec 4A v5.2 41-table PostgreSQL 18 DDL, integer minor-unit money primitives, `T1`–`T5` trust invariants, `AES-256-GCM` `pii_vault`, `WriteGate`, `FeatureFlagGuard`, `CardRenderSanitizer`, and `TelemetryValidator` *(frozen until PR #12 `B2`)*. |
| `:adapter-kr-docs` | Compiled Kotlin OOXML `.xlsx`, OWPML `.hwpx` (`hwpxlib 1.0.9`), and strict `x-windows-949` CP949 CSV parsers; exclusive `BT-02` image/PDF OCR owner (`DISABLED_VERIFIED` behind Wks 1–2 flat exports). |
| `:vertical-slice` | End-to-end Kotlin + PostgreSQL 18 posting pipeline and unified 4-schema Wave-1 cross-module integration & `SIGKILL` crash-recovery harness. |
| `:layer1-accounting` | Korean statutory close, VAT (`9` grounds), `TX-03a` inventory/COGS, `3.3%`/`8.8%` AP withholding, commercial-safe official FX (`ECOS`/`KoreaExim`/`UNI-PASS`/`IBK`), `Spec 11 v1.1` 6-bank CSV & ASP outbox/custody firewall, `WR-01` hard-locked closed months & draft-only tax invoices. |
| `:cpa-verifier` | `외감법 §21` `l0_auditor_readonly` role + `22` `security_barrier` views (`audit_ro.*`), `TX-05a` 9-file PBC packager, and offline `SW01` CLI verifier (`50/50` tamper vectors). |
| `:memory-engine` | `Spec 4B v2.1` temporal `b3b_playbook_card`, `memory_docs`/`memory_embeddings`, `CS-016` `FIELD_KEY` erasure on `DROP SCHEMA brain CASCADE`, `FB-1.3`/`FB-1.4` fences, and `WR-01` `B-07` accounting lock. |
| `:approval-desk` | `Spec 4C v1` Approval & Attention Desk (`C1`–`C5`), `r2d` unwind, `HARD_BLOCK` on `전결`, `24h–30d` splitting blocks (`FB-1.3`), `A-04` `15/6`, `T1` OIDC/Passkey/2-of-3 quorum, and `M4` `0`-LLM CFO SQL views. |
| `:model-gateway-harness` | `r8a`/`r8b` Seoul gateway (`HarnessProfile`, quarterly pinning w/ `1d` recall, `ERR_CN_MODEL_BANNED`, zero provider state, `5`-bucket telemetry, Room-2 MCP air-lock, `CardRenderSanitizer`, Two-Box traces & `WR-05` freeze hooks). |
| `:onboarding-sbs-ingest` | `SW00` zero-PII Free Scan (`E4`, `CS-021` flat files, `WR-01` private CFO/`회계팀장`), `r15`/`IN10` daily Side-by-Side ERP transfer & `G7` reconciler (`15`-byte `[FB/FR]` tags), and `IN07B` read-only plant ingest (`CS-006`, `EX-H04`). |
| `contracts/` | Versioned, human-auditable declarative governance contracts (`module_registry.json` covering all `13` live+planned modules, `store3_telemetry_allowlist.json`, `release_profiles_60.json`, `unwind_manifest.json`, `sealed_evals_manifest.sha256`). |
| `docs/ENG_CANON.md` & `docs/BUILD_STATUS.md` | Scrubbed engineering canon (`docs/ENG_CANON.md`) and static status pointer (`docs/BUILD_STATUS.md`; live test readiness is emitted to `build/reports/release_profile_status.json` by `./gradlew check`). |
| `docs/specs/` | Canonical technical specifications (`12` files, `100%` untouched). |
| `.agents/skills/pstack-eng/` | Lean coding craft, live runtime proof, and diff-hygiene skill + `02`/`03` playbooks. |
| `gradle/verification.gradle.kts` & `.github/` | Zero-dependency Gradle/CI mechanical checks, PR diff freezes (`CODEOWNERS`, `:core-layer0`, `docs/specs/`), and `postgres:18` + Temurin 21 CI workflow. |

## Local Verification (`./gradlew check`)

### Prerequisites
- **OpenJDK 21**
- **PostgreSQL 18** (`18.x`)

### Quick Start with Isolated Local PostgreSQL 18 (Port `55455`)

```bash
# 1. Start an isolated local PG 18 cluster on port 55455 (creates .pgdata/ & os_layer0_test)
./scripts/pg18_local.sh start
./scripts/pg18_local.sh doctor

# 2. Run the full verification gate (compiles, tests against live PG 18, audits all mechanical guards)
./gradlew check

# 3. Tear down cleanly when finished (leaves zero orphan PG processes)
./scripts/pg18_local.sh stop
```

### Environment Variables
`DatabasePool` reads `PgConfig.fromEnv()` with local isolated defaults:
- `OS_PG_HOST` (default `127.0.0.1`)
- `OS_PG_PORT` (default `55455`)
- `OS_PG_DB` (default `os_layer0_test`)
- `OS_PG_ADMIN_USER` (default `$USER` or `postgres`)
- `OS_PG_ADMIN_PASSWORD` (default empty for local `trust` auth; set to `postgres` in CI)

## Cross-Module Checks Enforced by `./gradlew check`
1. **Compilation & Live PG18 Tests (`79` `@Test` across `9` modules):** Compiles all `9` Kotlin modules (`JVM 21`) and executes unit + live PostgreSQL 18 integration tests (`0` skipped tests, protected minimum per-module test counts).
2. **Single-Writer Ledger Guard (`auditSingleWriterLedger`):** Blocks any non-core production source from writing core ledger/seal tables (`t3.*`, `b1_*`, `ledger_*`, `seal_*`, `event`, `ledger_leg`, `lot_genealogy`, `record_head`, `balance_*`, or duplicate `T3Atomic*` writers).
3. **`B3` Mechanical Guards (`gradle/verification.gradle.kts`):** `auditLicenses` (`Apache-2.0`/`MIT`/`BSD`), `auditNoPythonInProductModules` (Kotlin+SQL only), `auditCorePurity` (`0/52`), `auditRepoHygiene`, `auditGateIntegrity`, `auditNoSilentCatches`, `auditNoFloatMoney`, `auditSqlGovernanceAndGrants`, `auditModelResidencyAndTelemetry`, `auditInstructionHygieneAndStaleRefs`, `auditCiOidcOnly`, `auditContractsRegistry` (plus CI PR diffs `auditCoreLayer0Freeze` & `auditSpecsImmutable`).

## Remote Agent Pull Request Workflow (`BT-09`)
1. Ensure sandbox dependencies are ready via `./.antigravity/setup.sh` (and start PG18 on `55455` if not managed by CI).
2. Within **`2` minutes** of starting, branch off `main` (`feat/...`, `fix/...`, `chore/...`), push an initial commit, and open a **`[WIP]` Draft PR** (`gh pr create --draft`) posting phase updates in PR comments.
3. Implement minimal root-cause changes strictly in your assigned scope (never edit `contracts/`, thresholds, or protected tests), pass `./gradlew check` green, confirm `0` orphan DB processes, and run blind QA before marking Ready for Review.
