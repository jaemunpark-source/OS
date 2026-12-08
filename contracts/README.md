# Versioned Governance & Verification Contracts (`contracts/`)

This directory holds the **human-auditable declarative governance contracts** for `jaemunpark-source/OS`.
All files under `contracts/` are protected by `.github/CODEOWNERS` (`@jaemunpark-source`) and CI verification gates.

---

## 1. Two-Tier Review & Sign-Off Protocol

### Tier A — Human-Auditable Declarative Contracts (Founder / Retained Korean `세무사` Sign-Off)
Files in `contracts/` use plain JSON/SHA-256 schemas so non-engineer owners (Jae) and external statutory reviewers (retained Korean `세무사` / `회계사`) can inspect boundaries without reading Kotlin:
- `module_registry.json`: Canonical 13-module inventory (`9` live on `main` post-PR `#10` + `4` planned Wave-3/UI modules), dependency graph, single-writer table-write ownership, and minimum enforced TestNG test counts.
- `store3_telemetry_allowlist.json`: `BT-08` hard privacy boundary allowing ONLY fixed-enum infra/gateway codes, step durations, and the `5` token buckets (`input`, `output`, `cache_read`, `cache_write`, `reasoning`) in central vendor `Store 3` telemetry.
- `release_profiles_60.json`: Immutable `9`-profile / `60`-test capability contract (`expected_gate`: `REQUIRED_PASS` or `DISABLED_VERIFIED`; explicitly recording `DISABLED_VERIFIED` gates for `BT-02` image/PDF intake & `BT-05` unsupported Firm `#1` shadow branches including fixed assets). Mutable runtime pass/fail statuses are forbidden here; `./gradlew check` compiles live results from per-test bindings in `<module>/src/test/resources/release-profiles/T*.json` and JUnit XMLs into gitignored `build/reports/release_profile_status.json`.
- `unwind_manifest.json`: Transaction-derived tables and cascade-unwind (`r2d`) reversal ownership manifest (enforced against SQL `REFERENCES` / transaction-ID tables in `./gradlew check`).
- `sealed_evals_manifest.sha256`: SHA-256 pointer manifest referencing private repo `jaemunpark-source/OS-sealed-evals` (**ZERO** sealed holdouts, planted bugs, or attack payloads ever enter `jaemunpark-source/OS`).

**Rule:** Coding agents (local or Remote Agent) **NEVER** edit `contracts/`, thresholds, release-profile gates, or protected golden test files unless the PR scope explicitly authorizes a governance sync and `@jaemunpark-source` approves.

### Tier B — Kotlin Test & Guard Diffs (Clean-Room 2nd-Model Proof Packet)
Until a full-time Founding Principal Engineer / CTO (`G8b` / `WR-05`) takes Kotlin code-owner sign-off:
1. Any diff touching protected integration/golden tests (`*IntegrationTest.kt`, `*Golden*`, `gradle/verification.gradle.kts`, or `build.gradle.kts` verification tasks) requires:
   - Explicit `[allow-test-refactor]` PR marker + `@jaemunpark-source` CODEOWNERS approval, AND
   - A **Clean-Room 2nd-Model Proof Packet** (invoked with zero builder history from a separate model family or clean-room Blind QA subagent) proving:
     - **Zero weakened assertions** (no lowered bounds, loosened `assert*` counts, removed failure cases, `@Disabled`/`@Ignore`, or soft-fail workarounds), AND
     - **Red-before-green controls** (every new behavioral/defect test failed on the buggy baseline before passing on the patched commit).
2. Unverified statutory proposals (e.g., Dec 2 National Assembly `3.3% -> 2.2%` withholding / simplified-bookkeeping drafts) remain gated behind retained `세무사` sign-off before updating active statutory lookup values (`CS-051` remains intact until confirmed).
