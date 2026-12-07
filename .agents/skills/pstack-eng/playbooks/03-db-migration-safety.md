# Playbook 03 — Database Schema & Migration Safety (PostgreSQL 18)

**Use for:** Additive SQL migrations, index/trigger edits, partitioning, role permissions, or backfills (`Spec 4A v5.2`).

## Steps

1. **Inspect existing schema, roles, triggers & non-grep consumers.**
   - Check prior DDL, `fn_forbid_mutation()`, `fn_t1_temporal_guard()`, restricted roles (`l0_core_writer`, `l0_pack_reader`, `l0_auditor_readonly`), views, indexes, JSONB canonicalizers, and `:cpa-verifier` offline checks.
2. **Verify partitioning & type rules.**
   - Tables partitioned by `LIST (attributed_period)` (`event`, `ledger_leg`, `lot_genealogy`) require composite PKs/FKs `(entity_id, attributed_period, ...)` — never add single-column FKs into partitioned tables.
   - Keep `pii_vault.*` physical `DELETE` erasure intact; use `BIGINT`/`SMALLINT`/`TEXT` (zero floats).
3. **Keep DDL idempotent and lock-safe.**
   - Guard DDL (`IF NOT EXISTS`); on production-targeted migrations set `lock_timeout = '2s'`, `statement_timeout = '30s'`, build indexes with `CREATE INDEX CONCURRENTLY`, add constraints `NOT VALID` -> `VALIDATE CONSTRAINT`, and batch multi-period backfills.
4. **Sequence breaking edits & bump versions.**
   - Sequence `Expand -> Backfill -> Verify -> Contract`; bump schema versions if hashed structures change; provide explicit down/forward recovery.
5. **Prove on live PG 18 & record World-Bound Ceiling.**
   - Run on fresh empty DB + populated multi-period DB + idempotent re-run; verify restricted role denials, `EXPLAIN (ANALYZE, BUFFERS)` partition pruning, and `./gradlew check` green; note local loopback vs. multi-AZ Seoul RDS ceiling.
