# Playbook 05 — Runtime Performance & Concurrency Profiling

**Use for:** Slow SQL queries, tail latency spikes, lock contention, group-commit/sequencer bottlenecks, memory bloat, or crash/concurrency stress testing on PostgreSQL 18, Kotlin/JVM, or Python harnesses.

*Adapted from `pstack` `perf-issue` / `hillclimb` playbooks, `explain-the-number`, `separate-before-serializing-shared-state`, and `make-operations-idempotent`.*

## Steps

1. **Declare the decision bar and noise floor before measuring (`Explain the Number`).**
   - Write down (a) the exact target metric that changes an engineering decision (e.g., `p95 < 5 ms`, `>= 1,000 tx/s`, `0` deadlocks under `32` concurrent readers/writers), (b) sample count `N`, warmup iterations, and (c) acceptable run-to-run spread.
   - If observed noise exceeds the measured delta, stop optimizing and fix measurement stability first.

2. **Build a realistic, reproducible benchmark harness.**
   - Never profile an empty table or a 10-row toy fixture. Seed realistic cardinalities, multi-month partitions (`event`, `ledger_leg`), concurrent actors, and real payload/envelope sizes.
   - Freeze the benchmark script before changing code so before/after runs execute identical work.

3. **Capture the baseline and prove the physical limiter (`"Why not double?"`).**
   - Run the frozen harness and record `N`, median/p50, p95/p99, min/max spread, and error count.
   - Measure the real bottleneck with actual tools — never guess from reading code:
     - **PostgreSQL 18:** `EXPLAIN (ANALYZE, BUFFERS, VERBOSE)` (check partition pruning, `Index Only Scan` vs. `Seq Scan`, `Heap Fetches`, temp disk spills, buffer hits/reads), `pg_stat_activity`, `pg_locks`, `pg_stat_statements`.
     - **Kotlin/JVM:** JFR / `async-profiler` CPU + allocation + lock flamegraphs, GC pause logs.
     - **Python spikes:** `cProfile` / `py-spy` / DB round-trip counting (`RTT` budget).
   - Rule out fake speedups: verify zero silent errors, zero skipped validation/hashing, zero warm-cache-only bias, and no untuned comparison side.
   - State in one sentence **what bounds the current number** (e.g., *"single-row `read_access_head` lock serializes concurrent PII reads"* or *"5 sequential DB round trips dominate loopback RTT"*).

4. **Eliminate shared mutable state before adding locks (`Separate Before Serializing`).**
   - First ask: **do concurrent actors actually need one shared mutable row/file/key?**
     - If **no** -> eliminate the sharing (e.g., replace single-row `pii_vault.read_access_head` chaining with append-only `read_access_log` + hourly immutable sealing or sharded append logs per `Spec 4A v5.1` / `Q2B`).
     - If **yes** (one canonical shared writer is a true invariant, e.g., entity ledger sequence) -> enforce serialization structurally (sorted `entity_id` lock order for `submit_two_entity`, atomic CAS, `SAVEPOINT`, or single-writer group commit). Never rely on prose conventions.

5. **Iterate one change at a time and stress under real contention + crashes.**
   - Change one lever per measurement; keep only changes that beat the noise floor without weakening any invariant.
   - Under concurrency, run multi-worker stress tests (`N` parallel connections/threads) asserting **zero deadlocks, zero lost updates, zero conservation drift (`SUM == 0`), and clean `SIGKILL`/mid-transaction crash recovery**.

6. **Keep evidence with the number and document the ceiling.**
   - Save the frozen harness command, raw metrics/spread, and verbatim before/after `EXPLAIN (ANALYZE, BUFFERS)` or profiler excerpts.
   - State the World-Bound Ceiling explicitly (e.g., local `127.0.0.1` loopback vs. multi-AZ `ap-northeast-2` VPC `~1 ms` RTT and cold EBS disk).
   - Run the Pre-Handoff Diff Hygiene Gate (`SKILL.md §5`).

## Exit Proof Required
- Frozen benchmark command + before/after table (`N`, p50/p95/spread, error count, measured limiter).
- Verbatim `EXPLAIN (ANALYZE, BUFFERS)` or profiler proof + multi-worker contention/crash invariance check.
