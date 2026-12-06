# Playbook 03 — Database Schema & Migration Safety (PostgreSQL 18)

**Use for:** Any DDL change, table/column/index/trigger edit, native partitioning change, role/permission adjustment, or data backfill on PostgreSQL 18 (`layer0` / `layer0_v5` / production migrations).

*Adapted from `pstack` `make-operations-idempotent`, `sequence-verifiable-units`, `blast-radius`, and `prove-it-works`.*

## Steps

1. **Inspect existing schema, roles, triggers, and downstream readers first.**
   - Read current DDL (`schema.sql` / prior migrations), immutability triggers (`fn_forbid_mutation()`), temporal guards (`fn_t1_temporal_guard()`), restricted roles (`l0_core_writer`, `l0_pack_reader`), and offline hash/audit verifiers (`T3 <-> B1`).
   - Check every non-grep consumer: SQL views, `EXPLAIN` covering indexes, JSONB payload canonicalizers, and rollback scripts.

2. **Verify PostgreSQL 18 partitioning and invariant compliance.**
   - Partitioned tables (`event`, `ledger_leg`, `lot_genealogy` via `LIST (attributed_period)`) require partition-aligned composite PKs and FKs `(entity_id, attributed_period, ...)`. Never introduce a single-column FK pointing into a partitioned table.
   - Verify exact-integer columns (`BIGINT` minor units, `SMALLINT` scale, `TEXT` ISO/UoM codes; zero `FLOAT`/`REAL`/`DOUBLE PRECISION`).
   - Confirm no domain-specific or Korean-statute hardcoding leaks into Layer-0 core DDL (`0` leak tolerance per `Spec 4A v5.1`).
   - Confirm `pii_vault.*` isolation (physical erasure via `DELETE` on `field_key`/`blob_key` stays possible while single-entity composite FK `key_ownership` prevents cross-entity reuse).

3. **Make migrations idempotent and online-lock-safe.**
   - Guard structural DDL against partial-run retries (`IF NOT EXISTS`, explicit migration version table, atomic transactional blocks where PG allows).
   - Protect live tables from unbounded `ACCESS EXCLUSIVE` stalls:
     - Use `SET lock_timeout = '2s';` and `SET statement_timeout = '30s';` on production-targeted migrations.
     - Build indexes with `CREATE INDEX CONCURRENTLY` (outside a transaction block; verify `pg_index.indisvalid = true` afterward).
     - Add constraints on populated tables in two steps: `ADD CONSTRAINT ... NOT VALID` then `VALIDATE CONSTRAINT ...` (`SHARE UPDATE EXCLUSIVE`, non-blocking to reads/writes).
     - Never run an unbatched `UPDATE` across millions of rows in one transaction; batch by `(entity_id, attributed_period)` or PK cursor.

4. **Enforce forward-compatibility and explicit rollback/recovery.**
   - For destructive or breaking schema edits on live systems, sequence **Expand -> Dual-Write/Backfill -> Verify -> Contract** across separate verifiable steps so rolling app containers can read both shapes cleanly.
   - Bump `core_schema_version` or `payload_schema_version` when canonical hashed structures change so offline `T3` replay stays deterministic across epochs.
   - Write and test either a clean down-migration or an explicit forward-fix recovery plan (never assume `DROP` is reversible).

5. **Prove live on an isolated PostgreSQL 18 database.**
   - Run the migration on **(a) a fresh empty DB** AND **(b) a populated pre-migration snapshot** with multi-period partitions.
   - Re-run the migration a second time to prove idempotency (or clean no-op).
   - Verify physical role walls live: connect as `l0_pack_reader` and confirm `CREATE TABLE`, `DELETE`, and `SELECT` on `pii_vault.*` raise PostgreSQL `InsufficientPrivilege`.
   - Test partition lifecycle (`DETACH PARTITION` / `ATTACH PARTITION`) if partitioned tables were touched.
   - Run `EXPLAIN (ANALYZE, BUFFERS)` on affected hot queries (e.g., Monthly Trial Balance) confirming partition pruning and `Index Only Scan` (`Heap Fetches: 0` where required).
   - Re-run `100%` of existing closure/invariant test suites with zero weakened assertions.

6. **Audit diff and record World-Bound Ceiling.**
   - Confirm zero accidental edits to baseline schemas/snapshots; note local single-node PG 18 vs. multi-AZ Seoul RDS WAL replication/failover ceiling.

## Exit Proof Required
- Exact DDL diff + lock-level analysis (`ACCESS EXCLUSIVE` durations / `CONCURRENTLY` / `NOT VALID`).
- Verbatim PG 18 apply + re-apply + role-denial + `EXPLAIN (ANALYZE, BUFFERS)` + full closure-suite pass outputs.
