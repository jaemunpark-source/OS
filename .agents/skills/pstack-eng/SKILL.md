---
name: pstack-eng
description: >-
  Code-level engineering rigor, anti-slop discipline, runtime verification, and
  diff hygiene adapted from Lauren Tan's open-source pstack for the Korea
  Enterprise AI OS Kotlin/JVM + PostgreSQL 18 monorepo. Activate ONLY on
  hands-on software engineering tasks.
---

# pstack-eng — Code-Level Engineering & Anti-Slop Skill

**Scope fence:** Global rules govern blind grading (`strict-grade`) and venture canon. This skill governs **code craft, live runtime proof, and git-diff hygiene**. Mechanical red lines (zero Python, licenses, `0` floats, no silent catches, single-writer ledger, residency/surveillance, stale refs) are enforced by `./gradlew check`.

## 1. Execution Protocol

1. **Restate before editing.** Name the exact technical goal, touched files/tables, and smallest expected diff. If codebase evidence rules out the change, stop and show it.
2. **Route to one playbook.** Read **only** the needed playbook in [Section 3](#3-playbook-router-read-only-the-one-you-need) (`02` or `03`) and copy its steps into your working checklist.
3. **Fix the data shape first.** Settle domain types, SQL keys/constraints, and state transitions before writing logic.
4. **Prove live, then audit the diff.** Run real PostgreSQL `18` / JVM execution (`./gradlew check` — zero mock-only passes), audit `git diff` line-by-line (zero dead code, unused imports, or scope creep), confirm `0` orphan DB processes (`./scripts/pg18_local.sh stop`), and name any unexercised external cloud/vendor/statute dependencies for the **World-Bound Ceiling**.

## 2. Core Engineering Principles

1. **Deep First, Then Fast**
   - Inspect callers, DDL triggers/constraints, and downstream verifiers before editing. Trace bugs to the **first** bad decision; pin defects with a **failing-then-passing behavioral test** before fixing and sweep sibling paths.
   - **2-Fail Circuit Breaker:** If two fixes sharing one premise fail the same check, stop editing, state the premise in one sentence, and probe it directly before fix #3.
2. **Laziness Protocol & Boundary Discipline**
   - Prefer direct code over speculative wrappers; delete obsolete callers/adapters in the same wave (**single-wave caller migration** — leave zero permanent `v1`/`v2` compatibility shims).
   - **30-Second Reader-Load Test:** Separate shared mutable state before adding locks; parse untrusted edges once into typed primitives and keep core math pure.
3. **Real Runtime Proof (`Explain the Number`)**
   - Test observable contracts (SQL side effects, error codes, role denials, `EXPLAIN (ANALYZE, BUFFERS)`), not private helpers. Record `N`, spread, physical limiter (`"why not double?"`), and multi-worker / `SIGKILL` crash convergence on perf/concurrency work.
4. **Comment & Structural Escalation Discipline**
   - Strip narrating comments (`// Step 1`), commented-out code, and alibis; keep comments *only* for non-obvious external vendor/protocol/statute constraints.
   - Fix repeated mistake classes at the highest holding layer: **DB constraint -> Kotlin types -> CI lint -> behavior test -> docs last**.

## 3. Playbook Router (Read Only the One You Need)

| Task | Playbook | Required Proof |
|---|---|---|
| Feature, module, boundary connector, refactor | [02-vertical-slice.md](./playbooks/02-vertical-slice.md) | Typed contract -> minimal core -> live PG 18 + Mock-vs-Live drift check |
| SQL DDL, index/trigger edit, partitioning, backfill | [03-db-migration-safety.md](./playbooks/03-db-migration-safety.md) | Idempotent lock-safe DDL -> live PG 18 apply/replay + role & plan check |

---
*Provenance: Adapted from Lauren Tan's (`@poteto`) open-source `pstack` v0.15.36 (`github.com/cursor/plugins/tree/main/pstack`, commit `6b03002`, MIT license).*
