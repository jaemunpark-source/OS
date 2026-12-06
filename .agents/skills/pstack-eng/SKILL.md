---
name: pstack-eng
description: >-
  Code-level engineering rigor, anti-slop discipline, runtime verification, and
  diff hygiene adapted from Lauren Tan's open-source pstack for the Korea
  Enterprise AI OS stack (Kotlin/JVM, PostgreSQL 18, Python spikes, SQL,
  TypeScript/HTML apps). Activate ONLY on hands-on software engineering tasks:
  implementing features or spikes, root-cause debugging, minimal refactoring or
  code deletion, PostgreSQL/SQL migrations, runtime perf/concurrency profiling,
  integration/security boundary audits, or competing implementation bake-offs.
  Do NOT activate for strategy memos, financial modeling, legal briefs, vertical
  playbooks, market research, or PM tracking chats.
---

# pstack-eng — Code-Level Engineering & Anti-Slop Skill

**Scope fence (zero overlap):** Global rules already govern blind grading (`strict-grade`), anti-sycophancy (`objectivity`), altitude framing, and venture memory. This skill governs strictly **code craft, local runtime proof, and git-diff hygiene** before hand-off to `strict-grade`.

## 1. Execution Protocol (Poteto-Mode Adapted)

1. **Restate before editing.** Name the exact technical goal, touched files/tables, and smallest expected diff. If codebase evidence rules out the requested change, stop and show it.
2. **Route to one playbook.** Pick one row in [Section 4](#4-playbook-router-read-only-the-one-you-need) and read **only** that file under `./playbooks/`. Copy its steps into your working checklist; skipped steps stay visible with `skip: <reason>`.
3. **Fix the data shape first.** Settle domain types, SQL keys/constraints, and state transitions before writing logic (`Model the Domain`, `Foundational Thinking`).
4. **Prove live, then audit the diff.** Run real PostgreSQL 18 / JVM / Python / web execution (zero mock-only passes), pass the Diff Hygiene Gate ([Section 5](#5-pre-handoff-diff-hygiene-gate)), and hand substantive deliverables to `strict-grade`.
5. **Cite only load-bearing principles.** Name a principle only when it actually changed a concrete code or design decision.

## 2. Four Core Anti-Slop Principles

1. **Deep First, Then Fast** *(from `pstack` README, `fix-root-causes`, `foundational-thinking`, `attack-the-premise`)*
   - Inspect surrounding call graphs, types, DDL triggers/constraints, and callers before any edit.
   - Trace bugs to the **first** bad decision, not where the exception surfaces. Guard only legitimate states; otherwise fix what produced the illegal state.
   - **2-Fail Circuit Breaker (`Attack the Premise`):** If two fixes sharing one assumption fail the same check, stop editing. Write the shared premise in one sentence and probe it directly before writing fix #3.

2. **Laziness Protocol — Minimal Diff & Anti-Over-Abstraction** *(from `laziness-protocol`, `subtract-before-you-add`, `minimize-reader-load`, `boundary-discipline`, `type-system-discipline`)*
   - Bias toward deletion and the smallest working diff. Prefer 40 direct lines of Kotlin/SQL/Python over 400 lines of speculative factories, wrappers, or unused configurability.
   - **Subtract Before You Add:** Delete dead code, obsolete adapters, and legacy callers in the same wave before adding new logic.
   - **30-Second Reader-Load Test:** A cold reader must answer *"where does X come from?"* and *"what mutates X?"* in <30s. Collapse single-caller pass-throughs; prefer pure functions and narrow locals over mutable shared state.
   - **Boundary Discipline:** Parse/validate untrusted inputs once at system edges (HTTP, CLI, file parsers, external APIs, add-on packs) into typed/branded primitives; trust internal types downstream.

3. **Real Runtime Proof — Zero Mock-Only Passes** *(from `prove-it-works`, `test-behavior-not-implementation`, `explain-the-number`, `create-verification-skill`)*
   - Static checks, `"it compiles"`, and mocked unit tests never prove production behavior.
   - Boot the real local PostgreSQL 18 DB, JVM service, or Python/TS runner (`Launch -> Doctor -> Drive -> Evidence -> Cleanup`) and assert observable outputs plus persisted DB side effects (rows, role denials, query plans, retry convergence).
   - **Test Behavior, Not Implementation:** Keep tests that fail when observable contracts break and survive internal refactors; drop tests pinned to private helpers or call order.
   - **Explain the Number:** Before reporting any perf/latency gain, record run count, spread, and the measured physical limiter (*"why not double?"*) from a real profile or `EXPLAIN (ANALYZE, BUFFERS)`.
   - **Record the Local Ceiling:** Name every external cloud/KMS/ASP/multi-AZ dependency unexercised locally for the World-Bound Ceiling.

4. **Diff Hygiene & Anti-Test-Weakening Gate** *(from `shipping`, `autopilot-full`, `comment-sicko`, `encode-lessons-in-structure`, `sequence-verifiable-units`)*
   - Audit the full `git diff` (or touched files) line-by-line before finishing.
   - **Zero weakened gates:** Never loosen assertions, widen tolerances/allowlists, delete failing cases, or skip/soft-fail checks (`@Disabled`, `pytest.mark.skip`, `|| true`). Legitimate threshold changes need proof plus human countersign.
   - **Zero silent catches:** Reject bare `catch (Exception) {}` / `except Exception: pass` / discarded errors masking broken state.
   - **Comment Hygiene (`Comment Sicko`):** Delete narrating comments (`// Step 1`), commented-out code, and workaround alibis. Keep comments *only* for non-obvious external vendor/protocol/statute constraints; encode internal rules as types, SQL constraints, lints, or tests.
   - **Structural Escalation (`correct` ladder):** Fix repeated mistake classes at the highest level that holds: **architecture/DB constraint -> types -> lint/CI naming the fix -> behavior test -> docs last**.

## 3. Korea Enterprise AI OS Stack Guardrails

Refs: `AGENTS.md`, `docs/specs/02-spec-4a-layer0-and-write-gate-v5.2.md`. Enforce in code:

| Seam | Hard Code Invariant |
|---|---|
| **Runtime** | 100% Kotlin/JVM + Gradle for all product code modules (`:core-layer0`, `:adapter-kr-docs`, `:vertical-slice`); ZERO Python files inside product modules; PostgreSQL `18.x` canonical store. |
| **Money & Units** | Explicit `(amount_minor BIGINT, unit_code TEXT, unit_scale SMALLINT)` integers; **zero floats** (`ERR_FLOAT_FORBIDDEN`); ratios as `{ "v": "<int64_str>", "scale": <0..18> }`. |
| **Text & Hashes** | Unicode `NFC` + RFC 8785 canonical JSON (`C`-locale) before all hashing, dedup, and alias lookup. |
| **Custody & 결재** | Zero payment initiation; zero `공동인증서`/OTP/`인감` custody (unsigned export files only); agents never hold `전결`; `maker != checker` on `person_token_id` and `principal_key_id`. |
| **4-Store & Packs** | Isolate `B1`, `T3`, 0-PII telemetry, and `pii_vault.*`. Packs get zero DB handles/secrets and run under `l0_pack_reader` (`REVOKE CREATE`, zero `pii_vault` access). |
| **PII & Real Books** | Structured facts only in `payload_json` (no `>64`-char prose); encrypt free text in `text_envelopes_json` at staging AND commit. Zero real customer rows in dev/test code or fixtures. |
| **Room-1 & Models** | Zero outbound egress and Year-1 external-MCP ban in Room 1; zero Chinese models; static `HARD_BLOCK` denial template (zero raw model refusal passthrough). |
| **Anti-Surveillance** | Reject `dwell_ms`, `review_seconds`, `click_latency`, `scroll_pct`, `screen_time`, `keystroke_*`, and individual person IDs in telemetry. |
| **PG 18 DDL** | Native `LIST (attributed_period)` composite PKs/FKs across `event`/`ledger_leg`/`lot_genealogy`; `fn_forbid_mutation()` on immutable tables; `fn_t1_temporal_guard()` blocking retroactive authority. |
| **Cloud Honesty** | Never encode unverified SLAs (e.g., retired `<60s` RDS KMS claim); verify against live Seoul AWS/GCP docs or live drills (`OB-01`). |

## 4. Playbook Router (Read Only the One You Need)

| Task | Playbook | Required Proof |
|---|---|---|
| Bug, regression, flaky test, broken invariant | [01-bug-forensics.md](./playbooks/01-bug-forensics.md) | Failing repro -> root-cause fix -> failing-then-passing behavior test |
| New feature, endpoint, L0/L1/L2 module, spike | [02-vertical-slice.md](./playbooks/02-vertical-slice.md) | Typed contract -> minimal core -> live PG 18 / local service proof |
| SQL DDL, index/trigger edit, partitioning, backfill | [03-db-migration-safety.md](./playbooks/03-db-migration-safety.md) | Idempotent lock-safe DDL -> live PG 18 apply/replay + role & plan check |
| Cleanup, table/API fold, dead-code removal | [04-minimal-refactor.md](./playbooks/04-minimal-refactor.md) | Pinned behavior suite -> subtract first -> migrated callers + smaller diff |
| Slow query, tail latency, lock/group-commit contention | [05-perf-concurrency.md](./playbooks/05-perf-concurrency.md) | Baseline + spread -> `EXPLAIN (ANALYZE, BUFFERS)` / profiler limiter -> contention proof |
| Cloud/ASP/bank connector, auth/PII/egress seam | [06-boundary-security-audit.md](./playbooks/06-boundary-security-audit.md) | Live-doc vs. mock drift table + code-proven safety fact + fail-closed checks |
| High-stakes seam with 2+ viable shapes | [07-arena-bakeoff.md](./playbooks/07-arena-bakeoff.md) | 2-3 isolated parallel builds -> shared oracle -> 1 grafted verified base |

## 5. Pre-Handoff Diff Hygiene Gate

Verify all six before declaring ready (or handing off to `strict-grade`):

1. **Real runtime passed:** Exact command + verbatim output against live local DB/process (zero mock-only pass).
2. **Diff audited line-by-line:** `git diff` checked; zero dead code, unused imports, debug prints, or scope creep.
3. **Zero gate weakening:** No relaxed assertions, skipped tests, widened tolerances, or silenced checks.
4. **Zero silent catches:** Every error path handles legitimate state explicitly or propagates a structured error code.
5. **Comments scrubbed:** Zero narrating comments, commented-out code, or workaround alibis; surviving comments note external constraints only.
6. **External ceiling named:** Every unexercised cloud/vendor/statute dependency listed for the World-Bound Ceiling.

---
*Provenance: Adapted from Lauren Tan's (`@poteto`) open-source `pstack` v0.15.36 (`github.com/cursor/plugins/tree/main/pstack`, commit `6b03002`, MIT license). Stripped Cursor-only tooling (Bugbot, Origin CLI, Grok defaults, automations, 23-playbook router) and deduplicated against global Antigravity rules.*
