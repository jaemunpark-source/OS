# OS — Korea Enterprise AI OS (Kotlin/JVM Monorepo)

Clean-room Kotlin/JVM + PostgreSQL 18 monorepo implementing the Spec 4A v5.2 41-table core write-gate, Korean document ingestion adapters, and end-to-end double-entry + PII redaction verification.

## Monorepo Layout

| Module / Path | Purpose |
|---|---|
| `:core-layer0` | Domain-agnostic Spec 4A v5.2 41-table PostgreSQL 18 DDL, integer minor-unit money primitives, `T1`–`T5` trust invariants, `AES-256-GCM` `pii_vault` with `FIELD_KEY`/`PERSON_PII`/`BLOB_KEY` erasure + `legal_hold` + hourly Merkle read log, `WriteGate` (`submit`, `signBatch`, `handoverSeat`, `abolishSeat`, `outboxClaim`/`outboxFinalize`), `FeatureFlagGuard`, and `CardRenderSanitizer`. |
| `:adapter-kr-docs` | Compiled Kotlin OOXML `.xlsx` (`OoxmlSurgicalParser`), OWPML `.hwpx` (`HwpxSurgicalParser` via Apache-2.0 `hwpxlib`), and strict `x-windows-949` CP949 CSV (`Cp949ApParser`) parsers and surgical round-trippers using synthetic fixtures only. |
| `:vertical-slice` | End-to-end Kotlin + PostgreSQL 18 posting pipeline bridging `:adapter-kr-docs` and `:core-layer0` with double-entry KRW conservation (`₩0` drift), `signBatch` two-way CAS-drift `SAVEPOINT` split, `FIELD_KEY`/`PERSON_PII`/`BLOB_KEY` redaction, OS `SIGKILL` crash recovery, and hostile security probes. |
| `docs/specs/` | Portable technical architecture reference specifications (`Spec 4A v5.2`, `Spec 4B v2.1`, `Spec 4C v1`, `Spec 4E v1`, `Spec 10 v1.1`, `Spec Q4 v1`). |
| `.agents/skills/pstack-eng/` | Engineering rigor, runtime proof, and diff-hygiene skill for Remote Agents. |
| `.antigravity/setup.sh` | Cloud sandbox bootstrap script verifying/installing OpenJDK 21, Gradle, and PostgreSQL 18. |
| `.github/workflows/ci.yml` | GitHub Actions CI running `./gradlew check` against a `postgres:18` service container on Temurin 21. |

## Local Verification (`./gradlew check`)

### Prerequisites
- **OpenJDK 21**
- **PostgreSQL 18** (`18.x`)

### Quick Start with Isolated Local PostgreSQL 18 (Port `55455`)

```bash
# 1. Start an isolated local PG 18 cluster on port 55455 (creates .pgdata/ & os_layer0_test)
./scripts/pg18_local.sh start
./scripts/pg18_local.sh doctor

# 2. Run the full verification gate (compiles, tests against live PG 18, audits licenses/purity/hygiene)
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
1. **Compilation & Tests:** Compiles all Kotlin modules (`JVM 21`) and executes `:core-layer0`, `:adapter-kr-docs`, and `:vertical-slice` unit + live PostgreSQL 18 integration tests.
2. **License Audit (`auditLicenses`):** Verifies `100%` Apache-2.0 / MIT / BSD dependencies (`0` AGPL/GPL/LGPL/EPL/UNKNOWN).
3. **Zero-Python Gate (`auditNoPythonInProductModules`):** Verifies `0` Python files or dependency manifests exist inside product modules.
4. **Layer-0 Domain Purity (`auditCorePurity`):** Verifies `0` domain, statute, or vendor tokens exist inside `:core-layer0`.
5. **Repo Hygiene (`auditRepoHygiene`):** Verifies `0` secrets, personal emails, or local host paths across tracked source and documentation files.

## Remote Agent Pull Request Workflow
1. Ensure sandbox dependencies are ready via `./.antigravity/setup.sh` (and start PG18 on `55455` if not managed by CI).
2. Create a feature branch off `main` (`git checkout -b feat/<topic>`).
3. Implement minimal, root-cause changes following `AGENTS.md` and `.agents/skills/pstack-eng/SKILL.md`.
4. Run `./gradlew check` cleanly against live PostgreSQL 18 and confirm `0` orphan database processes.
5. Open a pull request targeting `main` with `./gradlew check` green.
