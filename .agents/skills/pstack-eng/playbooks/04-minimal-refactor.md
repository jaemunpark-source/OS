# Playbook 04 — Minimal-Diff Refactoring & Code Deletion

**Use for:** Structural cleanup, deleting dead code, collapsing over-abstracted wrappers, folding redundant tables/APIs, or reorganizing modules without changing external behavior.

*Adapted from `pstack` `refactoring` playbook, `subtract-before-you-add`, `laziness-protocol`, `minimize-reader-load`, `migrate-callers-then-delete-legacy-apis`, `test-behavior-not-implementation`, and `sequence-verifiable-units`.*

## Steps

1. **Pin observable behavior before changing structure.**
   - Separate refactoring strictly from behavior changes. Never sneak feature edits or bug fixes into the same structural unit.
   - Identify existing behavioral tests (or add a thin characterization test first) that assert caller-visible outputs, persisted DB state, and error codes.
   - Run the pinned suite on the clean baseline and record exact verbatim pass counts.

2. **Map callers and non-grep blast radius (`Blast Radius`).**
   - List every direct caller across Kotlin, SQL, Python, and TypeScript.
   - Check what symbol grep misses: JSON/wire field names, SQL views/triggers/foreign keys, reflection/serialization annotations, canonical hash input ordering, error code strings checked by callers or tests.

3. **Subtract before adding (`Subtract Before You Add`).**
   - Delete dead files, unreachable branches, unused helper utilities, redundant internal validators (already guaranteed by boundary types), and stub references first.
   - Run the pinned behavior suite after subtraction to prove nothing depended on the deleted code.

4. **Collapse indirection and shrink reader load (`Minimize Reader Load`).**
   - Inline single-caller wrappers, pass-through service/repository adapters that repeat the exact same signature, and speculative interfaces with only one concrete class.
   - Shrink state scope: replace mutable fields/globals with pure functions and narrow locals; derive values instead of synchronizing two copies.
   - Introduce a new data structure (sealed enum, lookup table, state machine) **only** if it actively deletes scattered `if/else` branches or makes an invalid state unrepresentable.
   - Apply the **30-second test:** can a cold reader trace where key state comes from and what mutates it in under 30 seconds? If not, cut another layer.

5. **Migrate all callers and delete legacy APIs in one wave.**
   - Where no external consumer requires backward compatibility, migrate every internal caller to the new shape and delete the legacy function/table/adapter in the same wave — never leave permanent `v1`/`v2` compatibility shims behind.
   - Update behavioral tests only where the public signature intentionally changed; delete brittle tests that only asserted deleted private helpers. Never weaken assertions on surviving behavior.

6. **Prove equivalence and net simplification.**
   - Re-run the full pinned behavior suite against real local PostgreSQL 18 / runtime and verify identical observable outcomes (`0` regressions, `0` skipped tests).
   - Check `git diff --stat`: confirm net deletion or materially lower reader load, and run the Pre-Handoff Diff Hygiene Gate (`SKILL.md §5`).

## Exit Proof Required
- Baseline vs. post-refactor verbatim test outputs (identical behavior, zero weakened checks).
- `git diff --stat` showing files/LOC removed vs. added and concrete layers/state eliminated.
