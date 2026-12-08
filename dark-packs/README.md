# Dark-Packs (`dark-packs/`) — Physically Isolated Stage-2 Dark Leaves

`dark-packs/` is a standalone Gradle build root physically walled off from the 9 live modules in root `settings.gradle.kts` (`:core-layer0` through `:onboarding-sbs-ingest`).

## Contained Dark Leaves (Default: `DISABLED_VERIFIED`)

| Module | Roadmap ID | Posture | Scope Summary |
|---|---|---|---|
| `:price-linkage` | `R3-02` | `DISABLED_VERIFIED` | `납품대금 연동제` margin defense (`Act_21340_2026_12_03` energy-cost expansion), `100%` integer minor units / `ScaledDecimal`, draft adjustment packets ONLY (`0` auto-send, `0` core writes). |
| `:distress-radar` | `R3-09` | `DISABLED_VERIFIED` | Single-tenant in-enclave factual counterparty distress radar (`OpenDART` point-in-time `rcept_dt <= asOfDate`, Seoul Bankruptcy Court corporate notice boards `gubun=41/47/172`, `NTS 15081808` offline-stubbed port). Raw factual flags ONLY (`0` credit score/grade/PD per `신용정보법 §§2, 6`). |

## Running Locally (From Repo Root)

```bash
./scripts/pg18_local.sh start
./gradlew -p dark-packs check --no-daemon --stacktrace
./scripts/pg18_local.sh stop
```

## Pre-LIVE Promotion Gate (`F-11` / `A-04`)

Both dark leaves ship `DISABLED_VERIFIED` and refuse runtime execution with `0` DB rows written and `0` model invocations while disabled. Neither leaf may flip to `LIVE` until:
1. `>= 50` sealed blind traps pass in private `OS-sealed-evals`;
2. Blind human-expert sampling passes at `N = 30` pre-LIVE (with `N = 15` quarterly cadence post-LIVE);
3. Explicit founder + statutory reviewer sign-off confirms active `lawVersion` and `lawEffectiveThroughDate`.

## Stop-the-Line Pause Protocol (MANDATORY)

`dark-packs/` is strictly subordinate to core Wave-1/Wave-2 delivery (`Serial #1`, `Serial #2`, and the Core Gauntlet).

**Trigger:** If dark-leaf triage, dependency maintenance, statutory feed upkeep, or `.github/workflows/dark-packs-ci.yml` maintenance pulls founder hours away from or delays `Serial #1`, `Serial #2`, or Core Gauntlet milestones, **freeze/pause `dark-packs/` immediately**:
1. Do NOT fix forward at the expense of core milestones; keep both leaves at `DISABLED_VERIFIED`.
2. Leave `.github/workflows/dark-packs-ci.yml` non-blocking (never add it to `main` branch-protection required checks); optionally disable the workflow in GitHub Actions until core priorities clear.
3. Because `dark-packs/` is physically excluded from root `settings.gradle.kts` and has zero write authority over core tables (`l0_dark_readonly`), pausing `dark-packs/` has **zero impact** on root `./gradlew check`, production deployments, or core customer onboarding.
