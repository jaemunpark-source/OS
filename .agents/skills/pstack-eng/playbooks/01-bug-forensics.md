# Playbook 01 — Root-Cause Bug Forensics

**Use for:** Reported defects, broken invariants, failing/flaky tests, unexpected SQL errors, or runtime regressions across Kotlin/JVM, PostgreSQL 18, Python spikes, or TypeScript/HTML apps.

*Adapted from `pstack` `bug-fix` playbook, `fix-root-causes`, `attack-the-premise`, `tdd`, and `correct`.*

## Steps

1. **Reproduce on the real surface first.**
   - Run the exact failing test, endpoint, SQL query, or CLI command before editing any code. Capture the verbatim error, stack trace, or wrong DB state.
   - If the bug only appears after restart or under concurrency, inspect persisted state first (PostgreSQL rows/locks, `staged_proposal`, caches, timestamps, serialized JSON, lock files).
   - Never guess from reading source alone when you can instrument and observe the live state.

2. **Trace the call graph to the first bad decision.**
   - Walk upstream from where the error surfaced to the first place the system wrote bad data, dropped a constraint, or skipped a boundary check.
   - Ask: **is the triggering state legitimate?**
     - If **yes** -> the consumer that failed on it is the root cause; handle it explicitly there.
     - If **no** -> adding a null-check, retry, or fallback at the symptom hides the bug. Fix what produced the illegal state.

3. **Enforce the 2-Fail Circuit Breaker (`Attack the Premise`).**
   - If two attempted fixes sharing one assumption fail the same check, **stop writing code**.
   - Write the shared premise in one sentence (e.g., *"partition pruning drops the lock on parent table"*).
   - Run a minimal read-only query, log probe, or 10-line script that would output a different result if that premise is false. Follow the evidence before writing fix #3.

4. **Pin the defect with a failing behavior test first.**
   - Write the smallest test through the caller-visible interface (API call, `submit()`/`sign()`, SQL statement) asserting the contract outcome (error code, exact integer minor-unit balance, T3 hash binding) — never internal helper call counts.
   - Run it against the unpatched code and confirm it **fails for the exact bug reason**. A test you never saw fail proves nothing.

5. **Apply the minimal root-cause fix across every matching instance.**
   - Search the codebase (`rg`/`grep`) for sibling paths carrying the same bug pattern and fix all of them in the same minimal diff.
   - Reject symptom band-aids: no blind retries, no silent `catch (Exception)` swallows, no widened tolerances.

6. **Verify live and escalate repeated bug classes (`correct` ladder).**
   - Re-run the new regression test (must now pass) AND the full touched-module runtime suite against real PostgreSQL 18 / local service.
   - If this mistake class has occurred twice, encode prevention at the highest level that holds: **DB constraint/trigger -> Kotlin type/sealed class -> lint/CI check naming the fix -> behavioral test -> docs last**.
   - Run the Pre-Handoff Diff Hygiene Gate (`SKILL.md §5`).

## Exit Proof Required
- Verbatim failing repro before fix -> verbatim passing output after fix.
- Exact `file:line` of root cause (and any sibling instances fixed).
- Structural check added if recurring class, plus clean `git diff`.
