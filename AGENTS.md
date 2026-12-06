# Engineering & Security Rules (`AGENTS.md`)

These standing rules govern every local developer and cloud Remote Agent working in this repository.

## 1. Runtime & Build Floor (`100%` Kotlin/JVM)
- **Kotlin/JVM + Gradle only in product modules:** `:core-layer0`, `:adapter-kr-docs`, and `:vertical-slice` MUST contain **`100%` Kotlin/JVM + SQL** (`OpenJDK 21`, `Gradle`).
- **Zero Python in product code modules:** Python (`*.py`, `pyproject.toml`, `requirements*.txt`, or invoking Python subprocesses) is strictly forbidden inside `:core-layer0`, `:adapter-kr-docs`, and `:vertical-slice`.
- **Approved dependency licenses only:** Runtime and test classpaths allow **Apache-2.0, MIT, and BSD** dependencies only (`0` AGPL/GPL/LGPL/EPL/UNKNOWN). Every new dependency must clear `./gradlew auditLicenses`.
- **Single cross-module gate:** `./gradlew check` is the release bar. Never weaken assertions, add `@Ignore`/`@Disabled`, or bypass checks.

## 2. Layer-0 Purity & Exact Arithmetic
- **Zero domain/statute leaks in `:core-layer0`:** `:core-layer0` owns only domain-agnostic record envelopes, `T1`–`T5` trust invariants, `t3.sealed_act`, `pii_vault.*`, double-entry conservation, and pack contracts (`0` hits in `./gradlew auditCorePurity`). Domain-specific schemas, statutory calendars, tax/accounting codes, and Korean document parsers live outside `:core-layer0` (`:adapter-kr-docs` or pack modules).
- **Zero floats on money or quantities:** Represent all amounts as explicit `(amountMinor: Long, unitCode: String, unitScale: Short)` integers or exact `{ "v": "<int64_str>", "scale": <0..18> }` envelopes (`ERR_FLOAT_FORBIDDEN`).
- **Canonical text normalization:** Normalize all text with Unicode `NFC` and serialize canonical JSON (`C`-locale sorted keys) before hashing, dedup, or alias checks.
- **Off-hot-path DDL & lock-free reads:** Pre-provision period partitions strictly outside commit transactions (`0` `ACCESS EXCLUSIVE` commit locks) and keep `pii_vault.read_access_log` lock-free append-only with hourly Merkle seals.

## 3. Non-Negotiable Security & Custody Red Lines
- **Zero real customer rows:** Never commit, paste, or test with real customer accounting, tax, payroll, or bank data. Use clean synthetic fixtures only.
- **Zero secrets, credentials, host paths, or personal emails:** Never commit API keys, private keys, tokens, personal email addresses, or local workstation home-directory paths (`./gradlew auditRepoHygiene`).
- **Zero payment or certificate custody:** Agents never initiate payments (`ERR_PAYMENT_INITIATION_FORBIDDEN`) and never hold `공동인증서`, OTPs, or `인감`. Statutory filings and bank transfers emit unsigned export files only.
- **Human authority & `maker != checker`:** Agents never hold binding approval (`전결`) authority (`ERR_AGENT_NO_JEONGYEOL`) and act only under an `agent_id` bound to an active sponsoring human seat. Human sign-off enforces `maker != checker` on both `person_token_id` and `principal_key_id`.
- **Room-1 egress & model bans:** Zero outbound egress and Year-1 ban on external third-party MCP servers inside Room 1 (`17`-channel compiled `SourceChannel` allow-list). Chinese models are banned (`ERR_CN_MODEL_BANNED`). Output denials use static templates only (`CardRenderSanitizer`).
- **Zero surveillance telemetry:** Reject behavioral timing/surveillance keys (`dwell_ms`, `review_seconds`, `click_latency`, `scroll_pct`, `screen_time`, `keystroke_*`) and individual person IDs in telemetry.

## 4. `pstack-eng` Code Quality & PR Workflow
- Follow `.agents/skills/pstack-eng/SKILL.md`: minimal diff, fix root causes, separate boundary parsing from pure core logic, prove against live PostgreSQL `18`, and zero silent catches or narrating comments.
- **PR workflow:** Branch off `main` (`feat/...` or `fix/...`), keep commits focused, and confirm `./gradlew check` passes `100%` against live PostgreSQL `18` before opening or merging a pull request.
