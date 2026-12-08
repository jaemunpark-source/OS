# Unattended `$0`-API Build Factory Guide (`v2` — Three-Zone Conveyor & Frontier Arena)

This guide explains how to operate the three-zone merge conveyor (`RED` / `ARENA` / `GREEN`), vertical Frontier Arena tournament runner (`bakeoff_runner.py`), independent second-AI reviewer with bounded daytime Green auto-patching, overnight multi-step build controller, and four-layer verification stack using flat-rate subscriptions (`agy` + `codex`, and optionally `claude`). Metered API keys (`OPENAI_API_KEY`, `ANTHROPIC_API_KEY`, `GEMINI_API_KEY`, `GOOGLE_API_KEY`) are stripped automatically across all builders, reviewers, and default runs to enforce `$0` API billing — unlocking ONLY on explicit operator opt-in (`--allow-metered-api`) with a two-stage `$5–$15` screening slice before the full `$35` gate against a test-only external `Pool 1` dataset (`Canon Sync #9.4`). `$0` flat-rate CLIs (`codex`/`claude`, strictly outside `src/main`) serve only as commercial counterfactual baselines, never to eliminate internal Arena architectures.

---

## 1. Three-Zone Merge Rules (Default-RED Precedence: `RED > ARENA > GREEN`)

| Zone | Technical Physics & Paths Covered | Merge Policy |
| :--- | :--- | :--- |
| **Red Zone (Default Fail-Closed)** | **Core state-machine floor & governance:** `core-layer0/`, `docs/specs/`, `.github/`, `contracts/`, `build.gradle.kts`, `*/build.gradle.kts`, `settings.gradle.kts`, `gradle.properties`, `gradle/`, `gradlew`, `gradlew.bat`, `AGENTS.md`, `docker/`, `scripts/factory/`, `bakeoffs/`, `tasks/acceptance_specs.md`, **modifications/renames/deletions** of ANY existing file under `*/src/test/**` or frozen/red/acceptance tests, any unrecognized path, OR any task marked `"expected_zone": "RED"`. | **Manual founder gate.** Owner labels must post-date latest PR commit. Auto-merge is disarmed automatically if a PR enters Red Zone. |
| **Arena Zone (Unsolved Frontier)** | **Vertical parallel tournament paths (production `src/main/` only):**<br>• **#1 Memory & 30d Context:** `memory-engine/src/main/`<br>• **#2 Unseen-Schema Induction:** `Sw00ErpNormalizer.kt`, `Sw00FreeScanEngine.kt`, `onboarding-sbs-ingest/src/main/**/{schema,induction}/`, `*UnseenSchema*`, `*SchemaInduction*`, `*SchemaMapper*`<br>• **#3 Messy Bundle Reconciliation:** `adapter-kr-docs` & `layer1-accounting` `reconcile/`, `*BundleReconcil*`, `*P2pReconcil*`<br>• **Deferred #4–#5 (fail-closed):** `rule-factory-l15/src/main/`, `adapter-kr-docs/.../ocr/`, `*OcrExtract*`<br>• OR any task marked `"expected_zone": "ARENA"`. | **NEVER auto-merges on unit tests alone.** Auto-merge is disarmed automatically. Run 3–5 competing branches (`bakeoff/<arena>/<design>`) behind one frozen contract via `bakeoff_runner.py` against `Pool 1` + naive baseline + stub-swap; promote **only #1 winner** into 1 PR for founder 1-click go. |
| **Green Zone (Explicit Leaf Allowlist)** | **Isolated leaves & deterministic plumbing:** `adapter-kr-docs/` (parsers/feeds), `dark-packs/` (excluding `build.gradle.kts`), pure statutory calculators in `layer1-accounting/`, deterministic transfer/PII/plant plumbing in `onboarding-sbs-ingest/`, `approval-desk/`, `cpa-verifier/`, `model-gateway-harness/`, `vertical-slice/`, `web-workbench/` (outside `ARENA` paths), `tasks/cards/`, `tasks/queue*.json`, `docs/` (excluding `docs/specs/`), and **brand-new** (`status = A`) test files. | **Hands-free auto-merge** only after BOTH GitHub Actions `check` AND independent `second-model-review` pass on the exact same commit SHA AND `allowed_paths` holds. *(Hold unattended auto-merge until Step-0 PRs `#19`, `#17`, `#15` land on `main`.)* |

- **Explicitly Excluded from `ARENA` (6 Non-Arena Traps):** (1) message queuing, transactional outbox & cascade unwind ACID mechanics (`RED` + `ACC-006` crash/race checks); (2) authority (`전결`), splitting caps, RLS & PII air-locks (`RED`/`GREEN` deterministic red tests); (3) approval UX ergonomics (no valid machine oracle — live dogfooding + bookkeeper teardowns); (4) hostile binary file security (`GREEN`); (5) pure statutory math calculators (`GREEN`/`dark-packs/`); (6) premature model cost routing (`GREEN` until accuracy clears).
- **Exclusive Multi-Account Path Locks (`allowed_paths`):** Concurrent tasks in `tasks/queue.json` not ordered by `depends_on` are rejected at `--dry-run` if their `allowed_paths` overlap. Daytime Remote-Agent PRs enforce the same disjoint lock via `<!-- allowed-paths: adapter-kr-docs/** -->` in the PR body (fail-closed `ALLOWED_PATHS_VIOLATION` before burning reviewer calls).
- **Fast path-scoped CI & immutable PG18 image:** Only non-executable `.md`/`.json` doc and queue changes run the fast hygiene-only check; all executable Kotlin changes (`GREEN`, `ARENA`, `RED`) run full compilation and live PG18 (`pgvector` + `pg_bigm`) tests via `ghcr.io/<owner>/<repo>/os-pg18-extensions:18-<dockerfile_sha12>`.

---

## 2. Task-Sizing, Anti-Bloat & Transaction-Boundary Rules

Before writing a task card (`tasks/cards/TEMPLATE.md`):
1. **Sizing:** *"If Part A passes and Part B fails, would I still want Part A merged today?"* If **Yes**, split into two cards.
2. **Anti-Bloat:** *"Can a naive prompt + existing deterministic gate solve `>=90%` without a new module/table?"*
3. **Async / Transaction-Boundary Gate (`ACC-006`):** Every card touching ledgers, outboxes, quotas, splitting caps, or sync watermarks MUST include both a **crash-atomicity probe** (all-or-nothing on mid-step fault) and a **`>=4`-thread concurrency race probe**.

---

## 3. Four-Layer Verification Stack (No Code Reading Needed)

1. **Layer 1 — Founder-Locked Plain-English Specs (`tasks/acceptance_specs.md`, `ACC-001`–`ACC-006`):** Separate Test-Writer pass locks brand-new `*AcceptanceLockedTest.kt` files with real assertions (`0` empty bodies) before Builder codes; orchestrator verifies tracked Git blobs on the exact pushed SHA.
2. **Layer 2 — Sealed Math, Law & Arena Oracles:** Deterministic Gradle checks, live PG18 tests, `OS-sealed-evals` `Pool 1` naive-baseline showdowns (`bakeoff_runner.py`), and `ACC-006` crash/race tests grade exact integer won amounts and hard invariants without AI opinion.
3. **Layer 3 — Plain-English Summaries & Morning Briefing:** Every PR review inspects `100%` of the pinned diff in context-preserving chunks; overnight runs write `../.os-factory-state/<ns>/morning_briefing.md` splitting Red Zone, Arena Gate, Blocked, and Auto-Merged Green PRs.
4. **Layer 4 — Nightly Adversarial Breaker (`scripts/factory/nightly_breaker.py`):** Independent model family attacks `origin/main` read-only overnight and emits regression cards outside the repo to `../.os-factory-state/proposed_tasks/<YYYYMMDD-HHMMSS>/`.

---

## 4. Multi-Account Operating Loop & Exact Commands

| Account / Runner | Zone | Workload | Merge Path |
| :--- | :--- | :--- | :--- |
| **Account 1 (Core Lane)** | `RED` | Rare contract / schema / governance PRs only. | Manual founder label + merge. |
| **Accounts 2–4 (Frontier Arena)** | `ARENA` | **Same unsolved problem**, 3–5 competing branches (`bakeoff/<arena>/<design>`) behind one frozen interface (`0` merges between them). | `bakeoff_runner.py` ranks all branches; **only #1 winner opens 1 PR** for founder 1-click go. |
| **Accounts 5–6 + Mac Overnight Queue** | `GREEN` | Disjoint leaf buckets (`adapter-kr-docs/**`, `dark-packs/**`, pure statutory calculators, UI polish) locked via `allowed_paths`. | Continuous auto-merge via `watch --auto-merge-green --auto-patch-green`. |

### Check local logins (`gh`, `agy`, `codex`, `claude`)
```bash
python3 scripts/factory/second_model_review.py doctor
```

### Daytime Leaf Conveyor watcher (updates queued PRs, reviews, bounded 2-round Green auto-patch, auto-merges Green Zone)
```bash
python3 scripts/factory/second_model_review.py watch --auto-merge-green --auto-patch-green --max-patch-rounds 2 --interval 60
```

### Vertical Frontier Arena Bake-Off (3–5 competitors, `$5–$15` screen -> `$35` full Pool 1 gate -> promote #1 winner PR)
```bash
# 1. Validate Arena manifest (3+ competitors, disjoint frozen interface vs allowed_paths, $5-$15 screen & Pool 1 env)
python3 scripts/factory/bakeoff_runner.py validate --manifest bakeoffs/memory-v1.example.json

# 2. Run isolated two-stage tournament ($5-$15 screen eliminates weak branches before full $35 Pool 1 gate)
python3 scripts/factory/bakeoff_runner.py run --manifest bakeoffs/memory-v1.example.json --pool1-dir /path/to/pool1-memory --allow-metered-api

# 3. Promote ONLY the #1 full-gate passing winner into 1 unmerged PR targeting main
python3 scripts/factory/bakeoff_runner.py run --manifest bakeoffs/memory-v1.example.json --pool1-dir /path/to/pool1-memory --allow-metered-api --promote-winner
```

### Overnight unattended multi-step build queue (exclusive lock + macOS `caffeinate`)
```bash
cp tasks/queue.example.json tasks/queue.json
python3 scripts/factory/overnight_orchestrator.py --queue tasks/queue.json --dry-run
python3 scripts/factory/overnight_orchestrator.py --queue tasks/queue.json --max-parallel 2
```

### Nightly Adversarial Breaker (Layer 4) & Canon Sync Helper
```bash
python3 scripts/factory/nightly_breaker.py
python3 scripts/factory/sync_canon_pr.py --source <path-to-scrubbed-ENG_CANON.md>
```

---

## 5. Why These Decisions Exist & When to Retire Workarounds

- **Default-RED 3-zone allowlist (`RED > ARENA > GREEN`) & 4-layer verification (`Permanent boundary`):** Jae steers in plain English rather than reading Kotlin diffs. Core floor, build/factory/bakeoff configs, and existing test edits fail closed behind manual founder approval (`RED`); unsolved frontier subsystems require head-to-head naive-baseline tournament proof (`ARENA`); only isolated leaves with disjoint `allowed_paths` auto-merge (`GREEN`).
- **`$0` metered API billing across builders/reviewers + explicit opt-in cap for Arena scoring (`Active cost constraint`):** Metered API keys stay stripped across all workers and reviewers (`agy`, `codex`, `claude` subscriptions). Live `Pool 1` Arena evaluations unlock metered HTTP APIs strictly via `--allow-metered-api` under a manifest `metered_api_budget_usd` cap.
- **Local Mac overnight/patch runner instead of cloud remote agents (`Temporary tooling crutch`):** `agy` CLI `1.5.25` does not yet support non-interactive `--print` execution on `--remote-agent` cloud sandboxes. **Unlock trigger:** move overnight/daytime patching to cloud remote agents once flat-rate unattended remote execution ships cleanly.
- **Local user-token branch updating & optional `second-model-review` branch rule (`Temporary platform crutch`):** GitHub suppresses `pull_request` CI runs when `GITHUB_TOKEN` updates a branch, so local `watch`/orchestrator updates queued branches under the user's `gh` session (or optional `PR_CONVEYOR_TOKEN`). **Unlock trigger:** add `PR_CONVEYOR_TOKEN` and require `second-model-review` on `main` once live watch/overnight runs are proven steady.
