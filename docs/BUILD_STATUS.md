# Build Status Pointer (`docs/BUILD_STATUS.md`)

Manual per-PR editing of this file is **retired** (see `Canon Sync #9.3` / Operational Working Memory `Option C`) to eliminate cross-PR merge collisions and stale status drift.

Use the sovereign live sources instead:
- **Static module & dependency inventory (`13` modules):** [contracts/module_registry.json](../contracts/module_registry.json)
- **Immutable `60`-test capability contract:** [contracts/release_profiles_60.json](../contracts/release_profiles_60.json) (paired with per-test bindings in `<module>/src/test/resources/release-profiles/T*.json`)
- **Live runtime test readiness (`PASS` / `DISABLED_VERIFIED_PASS` / `UNWIRED`):** run `./gradlew check` and inspect `build/reports/release_profile_status.json` (also uploaded on CI runs)
- **Live open PRs & CI status:** `gh pr list --repo jaemunpark-source/OS --state open`
- **Canonical engineering rules & untouched specs:** [docs/ENG_CANON.md](ENG_CANON.md) and [docs/specs/](specs/)
