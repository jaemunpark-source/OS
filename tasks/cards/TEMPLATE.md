# Task Card Template

- **Task ID:** `example-001`
- **Zone:** `GREEN` *(use `RED` if you want a mandatory founder morning hold OR if touching `:core-layer0`, `docs/specs/`, `.github/`, `contracts/`, `**/build.gradle.kts`, `settings.gradle.kts`, `gradle.properties`, `gradle/`, `gradlew*`, `AGENTS.md`, `docker/`, `scripts/factory/`, `tasks/acceptance_specs.md`, any unallowlisted root path, or modifying/deleting existing test files)*
- **Target Module(s):** e.g., `:adapter-kr-docs`
- **Locked Acceptance Rows (`tasks/acceptance_specs.md`):** e.g., `ACC-003` *(leave blank if no new behavioral contract)*

## Sizing Rule Check
> *"If Part A passes and Part B fails, would I still want Part A merged today?"*
> - If **YES**, split into two separate task cards.
> - If **NO** (Part A is broken or untestable without Part B), keep them in one card.

## Plain-English Goal
Describe in 2–4 plain-English sentences what user-facing or system behavior should change.

## Must-Pass Checks
1. Add brand-new `*Test.kt` / `*IntegrationTest.kt` proving the new behavior against real local PostgreSQL 18 (zero mock-only passes; do NOT edit or delete existing test files or test seeders).
2. Run `./gradlew check --no-daemon --stacktrace --build-cache` (respecting `OS_PG_PORT` in env) and stop local Postgres (`./scripts/pg18_local.sh stop`).

## Explicitly Out of Scope
- Do not modify `:core-layer0`, `docs/specs/`, `.github/`, `contracts/`, `**/build.gradle.kts`, `settings.gradle.kts`, `gradle.properties`, `gradle/`, `AGENTS.md`, `docker/`, `scripts/factory/`, `tasks/acceptance_specs.md`, or any existing files under `*/src/test/**`.
