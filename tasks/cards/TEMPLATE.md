# Task Card Template

- **Task ID:** `example-001`
- **Zone:** `GREEN` | `ARENA` | `RED` *(use `RED` for founder hold or core/specs/CI/contracts/build/factory/`bakeoffs/`/existing-test paths; `ARENA` for unsolved frontier memory/unseen-schema/bundle-reconciliation production code — run via `bakeoff_runner.py`, never auto-merged; `GREEN` for isolated leaf modules & brand-new tests)*
- **Target Module(s):** e.g., `:adapter-kr-docs`
- **Exclusive Allowed Paths Lock:** e.g., `adapter-kr-docs/**` *(enforced across parallel accounts via `queue.json` `allowed_paths` and PR body marker `<!-- allowed-paths: adapter-kr-docs/** -->`)*
- **Locked Acceptance Rows (`tasks/acceptance_specs.md`):** e.g., `ACC-003` *(add `ACC-006` whenever touching ledgers, outboxes, quotas, or sync watermarks)*

## Sizing & Anti-Bloat Check
1. **Sizing:** *"If Part A passes and Part B fails, would I still want Part A merged today?"* If **YES**, split into two task cards.
2. **Anti-Bloat:** *"Can a naive frontier prompt + existing deterministic gate solve `>=90%` of this without a new module or table?"* If unclear on an AI/UX subsystem, run a `30`-min `Pool 1` spike first.

## Plain-English Goal
Describe in 2–4 plain-English sentences what user-facing or system behavior should change.

## Must-Pass Checks
1. Add brand-new `*Test.kt` / `*IntegrationTest.kt` proving the new behavior against real local PostgreSQL 18 (zero mock-only passes; do NOT edit or delete existing test files or test seeders).
2. **Mandatory Async & Transaction-Boundary Checks (required whenever touching ledgers, outboxes, quotas, splitting caps, or sync watermarks — `ACC-006`):**
   - **Crash-atomicity probe:** Inject a fault/rollback between state update and outbox/quota/watermark write and assert all-or-nothing (`0` partial commits).
   - **Concurrency race probe:** Run `>=4` concurrent threads racing on the same spending cap, batch sign, or sync watermark and assert zero cap bypass or duplicate finalize.
3. Run `./gradlew check --no-daemon --stacktrace --build-cache` (respecting `OS_PG_PORT` in env) and stop local Postgres (`./scripts/pg18_local.sh stop`).

## Explicitly Out of Scope
- Do not modify `:core-layer0`, `docs/specs/`, `.github/`, `contracts/`, `**/build.gradle.kts`, `settings.gradle.kts`, `gradle.properties`, `gradle/`, `AGENTS.md`, `docker/`, `scripts/factory/`, `bakeoffs/`, `tasks/acceptance_specs.md`, any existing files under `*/src/test/**`, or any path outside `Exclusive Allowed Paths Lock`.
