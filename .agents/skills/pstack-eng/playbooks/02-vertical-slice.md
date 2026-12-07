# Playbook 02 — Vertical-Slice & Boundary Build

**Use for:** New modules, Layer-1/2 workflows, boundary connectors, refactors, or spikes.

## Steps

1. **Lock contract & domain data shape first.**
   - Name input/output types, DB tables/columns, state transitions, and structured error codes (`ERR_*`).
   - Encode invariants in Kotlin value/sealed types and PostgreSQL `CHECK`/FK constraints so illegal states are unrepresentable.
2. **Split boundary parsing from pure core.**
   - Parse, normalize (`NFC`), and tag untrusted inputs (`STAGED_UNVERIFIED`) at the outer shell; keep accounting math, conservation rules, and state transitions pure.
   - For external cloud/ASP/bank seams, verify against official provider docs and record any local mock vs. real service gap in a **Mock-vs-Live Drift Table**.
3. **Subtract first, then implement minimal idempotent code.**
   - Delete dead stubs/adapters first; write direct code with explicit idempotency keys, atomic DB transactions, and crash-safe retries.
4. **Prove live (`Launch -> Doctor -> Drive -> Evidence -> Cleanup`).**
   - Boot local PG 18 (`./scripts/pg18_local.sh start` + `doctor`), exercise happy path, idempotent replay, conflicting retry, and hostile edge inputs, assert persisted SQL/T3 state, then stop PG 18 (`./scripts/pg18_local.sh stop`).
5. **Audit `git diff` and name the World-Bound Ceiling.**

## Exit Proof Required
- Contract summary + `git diff --stat` + Mock-vs-Live Drift Table (if external seam touched).
- Verbatim live PG 18 / `./gradlew check` output + explicit unexercised external World-Bound Ceiling.
