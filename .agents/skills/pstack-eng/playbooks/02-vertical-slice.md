# Playbook 02 — Feature / Vertical-Slice Build

**Use for:** Implementing a new Layer-0 operation, Layer-1/Layer-2 module, API endpoint, rule-factory transform, UI screen, or executable spike.

*Adapted from `pstack` `feature` playbook, `foundational-thinking`, `model-the-domain`, `boundary-discipline`, `type-system-discipline`, `laziness-protocol`, `make-operations-idempotent`, and `create-verification-skill`.*

## Steps

1. **Lock the contract and domain data shape before writing logic.**
   - Name the exact input/output types, DB tables/columns, state transitions, and structured error codes (`ERR_*`).
   - Encode invariants in types and schemas so illegal states cannot be represented: Kotlin sealed classes / value classes (`EntityId`, `PeriodId`, `MinorAmount`), PG `CHECK`/FK constraints, Python `@dataclass(frozen=True)` for spikes.
   - Check Korea stack invariants upfront (`SKILL.md §3`): integer minor-unit money (zero floats), `NFC` canonical JSON, `maker != checker`, staging+commit free-text encryption, zero-custody, anti-surveillance denylist.

2. **Draw the boundary vs. pure-core split (`Boundary Discipline`).**
   - Put parsing, schema validation, auth/seat checks, and external wire mapping at the outer shell (HTTP handler, file ingest, pack gateway).
   - Keep business math, conservation rules, and state transitions in pure functions with zero framework, clock, or DB connection dependencies so they remain trivial to trace and test.

3. **Subtract first, then build the smallest vertical slice (`Laziness Protocol`).**
   - Remove obsolete stubs or dead scaffolding in the touched area before adding new code.
   - Write direct, readable code for the observed requirement only. Reject speculative factories, plugin registries with 1 implementation, unused config knobs, and pass-through wrappers.
   - Make every state-mutating operation idempotent (`Make Operations Idempotent`): answer *"what happens if this runs twice?"* and *"what happens if it crashes halfway?"* (use explicit idempotency keys / atomic DB transactions / rename-into-place file writes).

4. **Prove on the real local runtime (`Launch -> Doctor -> Drive -> Evidence -> Cleanup`).**
   - **Launch:** Start real local PostgreSQL 18, JVM service, or Python/TS runner cleanly from known state (migrations + deterministic synthetic seed; zero real customer rows).
   - **Doctor:** Confirm the live instance is actually ready (DB accepts queries, right binary/schema version, port owned by this run).
   - **Drive:** Exercise the real user/caller entry point across (a) happy path, (b) idempotent replay, (c) tampered/conflicting retry, and (d) hostile boundary inputs (float money, forbidden role, bad unit/scale, missing approval ack).
   - **Evidence:** Assert both the response AND persisted side effects (actual SQL rows, T3 chain integrity, zero residual plaintext, exact won conservation).
   - **Cleanup:** Tear down only processes/ports started by this run; confirm saved proof outputs survive teardown.

5. **Run the Diff Hygiene Gate (`SKILL.md §5`).**
   - Review full `git diff` line-by-line; strip narrating comments, dead code, and unrequested refactors; list any unexercised external cloud/vendor behavior for the World-Bound Ceiling.

## Exit Proof Required
- Contract summary (types/tables/error codes) + `git diff --stat`.
- Verbatim live runtime execution output covering happy path + hostile edge cases + DB side-effect assertions.
- Explicit list of unexercised external dependencies (World-Bound Ceiling).
