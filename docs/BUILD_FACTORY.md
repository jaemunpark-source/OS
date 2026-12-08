# Unattended `$0`-API Build Factory Guide

This guide explains how to operate the two-speed merge conveyor, independent second-AI reviewer, overnight multi-step build controller, and four-layer verification loop using your existing flat-rate subscriptions (`agy` + `codex`, and optionally `claude`). Metered API keys (`OPENAI_API_KEY`, `ANTHROPIC_API_KEY`, `GEMINI_API_KEY`) are stripped automatically from reviewer and worker environments to enforce `$0` API billing.

---

## 1. Two-Speed Merge Rules (Default-RED Allowlist)

| Zone | Paths Covered | Merge Policy |
| :--- | :--- | :--- |
| **Red Zone (Default for everything else)** | `core-layer0/`, `docs/specs/`, `.github/`, `contracts/`, `build.gradle.kts`, `*/build.gradle.kts`, `settings.gradle.kts`, `gradle.properties`, `gradle/`, `gradlew`, `gradlew.bat`, `AGENTS.md`, `docker/`, `scripts/factory/`, `tasks/acceptance_specs.md`, **modifications/renames/deletions** of ANY existing file under `*/src/test/**` or frozen/red/acceptance tests, any unrecognized path, OR any task marked `"expected_zone": "RED"`. | **Manual founder gate.** Override labels must be applied by the repo owner *after* the latest PR commit. Auto-merge is disarmed automatically if a PR enters Red Zone. |
| **Green Zone (Explicit Allowlist)** | Isolated product modules behind off-switches (`adapter-kr-docs/`, `layer1-accounting/`, `memory-engine/`, `model-gateway-harness/`, `approval-desk/`, `onboarding-sbs-ingest/`, `cpa-verifier/`, `vertical-slice/`, `web-workbench/`, `dark-packs/` excluding `build.gradle.kts`), `tasks/cards/`, `tasks/queue*.json`, `docs/` (excluding `docs/specs/`), and **brand-new** (`status = A`) test files. | **Hands-free auto-merge** only after BOTH GitHub Actions `check` AND independent `second-model-review` pass on the exact same commit SHA. |

- **Fast path-scoped CI:** Only non-executable docs and task files (`docs/` outside `docs/specs/`, `tasks/cards/`, `tasks/queue*.json`) run the fast hygiene-only check; all executable Kotlin changes (including `dark-packs/`) run full compilation and tests.
- **Immutable Dockerfile-hashed PG18 image:** `.github/workflows/build-pg18-image.yml` publishes `ghcr.io/<owner>/<repo>/os-pg18-extensions:18-<dockerfile_sha12>` from `main` only (smoke-tested over TCP), and `ci.yml` pulls that exact matching hash.
- **Explicit-queue branch conveyor:** Both `.github/workflows/auto-update-pr.yml` (with optional `PR_CONVEYOR_TOKEN`) and local `second_model_review.py watch` update ONLY behind-`main` PRs explicitly opted in via `auto_merge` or the `auto-update` label.

---

## 2. Task-Sizing Rule

Ask one plain-English question before writing a task card (`tasks/cards/TEMPLATE.md`):
> *"If Part A passes and Part B fails, would I still want Part A merged today?"*
- **Yes** -> split into two task cards (run in parallel or in sequence).
- **No** (Part A cannot work or be tested without Part B) -> keep them together in one task card.

---

## 3. Four-Layer Verification Stack (No Code Reading Needed)

1. **Layer 1 — Founder-Locked Plain-English Specs (`tasks/acceptance_specs.md`):** You approve plain-English scenarios (`ACC-*`). A separate Test-Writer pass creates brand-new `*AcceptanceLockedTest.kt` files with real assertions (`0` empty test bodies, `0` edits to other files) *before* the Builder codes, and the orchestrator verifies tracked Git blobs on the exact pushed commit SHA.
2. **Layer 2 — Sealed Math & Law Oracles:** Deterministic Gradle checks, live PostgreSQL 18 tests, and `OS-sealed-evals` checks grade exact integer won amounts and hard rules without AI opinion.
3. **Layer 3 — Plain-English Summaries & Morning Briefing:** Every PR review inspects `100%` of the pinned diff (context-preserving chunks, zero silent truncation) and updates one clean PR comment; overnight runs write `../.os-factory-state/<ns>/morning_briefing.md`.
4. **Layer 4 — Nightly Adversarial Breaker (`scripts/factory/nightly_breaker.py`):** A separate model family runs read-only against a detached worktree pinned to `origin/main`'s exact SHA (with recent commit history pre-injected) and writes `../.os-factory-state/nightly_breaker_report.md` plus timestamped regression cards under `../.os-factory-state/proposed_tasks/<YYYYMMDD-HHMMSS>/`.

---

## 4. Exact Commands (`$0` API Rates)

### Check local logins (`gh`, `agy`, `codex`, `claude`)
```bash
python3 scripts/factory/second_model_review.py doctor
```

### Daytime watcher for Antigravity Remote-Agent PRs (updates queued behind-main branches, reviews & auto-merges Green Zone)
```bash
python3 scripts/factory/second_model_review.py watch --auto-merge-green --interval 60
```

### Review a single PR on demand
```bash
python3 scripts/factory/second_model_review.py review --pr 16 --post-status --comment --auto-merge-green
```

### Overnight unattended multi-step build queue (exclusive process lock + macOS `caffeinate`)
```bash
# 1. Create your active queue from the example template
cp tasks/queue.example.json tasks/queue.json

# 2. Validate queue DAG, card paths, branch rules, and acceptance IDs first
python3 scripts/factory/overnight_orchestrator.py --queue tasks/queue.json --dry-run

# 3. Run unattended overnight (plug Mac in; read morning_briefing.md under ../.os-factory-state/<ns>/)
python3 scripts/factory/overnight_orchestrator.py --queue tasks/queue.json --max-parallel 2
```

### Nightly Adversarial Breaker (Layer 4)
```bash
python3 scripts/factory/nightly_breaker.py
```

### Standalone `docs/ENG_CANON.md` sync PR (decoupled from engineering PRs)
```bash
python3 scripts/factory/sync_canon_pr.py --source <path-to-scrubbed-ENG_CANON.md>
```

---

## 5. Why These Decisions Exist & When to Retire Workarounds

- **Default-RED allowlist & four-layer verification (`Permanent boundary`):** Jae steers the codebase in plain English rather than reviewing Kotlin diffs manually. Every unrecognized path, build/CI file, or modification to an existing test fails closed behind manual approval, while plain-English locked acceptance specs, deterministic math/DB checks, an independent second-model reviewer, and the nightly adversarial breaker replace manual line-by-line code review.
- **`$0` metered API billing across builders and reviewers (`Active cost constraint`):** Metered API keys are stripped from worker and reviewer environments so high-volume automation runs solely on flat-rate subscriptions (`agy`, `codex`, `claude`). **Unlock trigger:** relax only if Jae explicitly approves metered API spend for a hosted CI reviewer or cloud orchestrator.
- **Local Mac overnight runner instead of cloud remote agents (`Temporary tooling crutch`):** `agy` CLI `1.5.25` does not yet support non-interactive `--print` execution on `--remote-agent` cloud sandboxes, and unattended runs cannot bill metered API rates. **Unlock trigger:** move the overnight queue to cloud remote agents once flat-rate unattended remote execution ships cleanly.
- **Local user-token branch updating & optional `second-model-review` branch rule (`Temporary platform crutch`):** GitHub silently suppresses `pull_request` CI runs when `GITHUB_TOKEN` updates a branch, so local `watch`/orchestrator updates queued branches under the user's `gh` session (or an optional `PR_CONVEYOR_TOKEN`). `second-model-review` stays out of GitHub's mandatory branch-protection check list until live watcher reliability is proven, avoiding deadlocks on urgent manual merges. **Unlock trigger:** add `PR_CONVEYOR_TOKEN` (if cloud branch updates are desired) and require `second-model-review` on `main` once live watch/overnight runs are proven steady.
