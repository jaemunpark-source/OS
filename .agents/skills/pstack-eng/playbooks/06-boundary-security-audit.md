# Playbook 06 — External Integration & Security Boundary Audit

**Use for:** Building or auditing AWS/GCP cloud connectors (Bedrock `ap-northeast-2`, Vertex `asia-northeast3`, KMS, S3/WORM), Korean ERP/ASP/bank file exporters, inbound document channels, add-on pack sandboxes, or any trust/egress/PII boundary.

*Adapted from `pstack` `boundary-discipline`, `blast-radius`, `interrogate` ("finding survives only with a run"), and `benny` fail-closed rules.*

## Steps

1. **Inventory every trust, credential, and egress crossing.**
   - Map all four boundary types touched by the change:
     1. **External ingress** (CSV/Excel/XML exports, e-tax/PDF/HWP/Kakao/email attachments, webhook payloads) -> always `STAGED_UNVERIFIED` until parsed, normalized (`NFC`), and approved.
     2. **External egress** (LLM inference routers, cloud backups/WORM, bank/NTS export files, ERP daily sync) -> verify explicit allow-list and zero silent data leakage.
     3. **Internal privilege walls** (`l0_core_writer` vs. `l0_pack_reader`, `pii_vault.*`, `entity_id` & `compartment_id` isolation, `security_fence_tags[]`).
     4. **Subagent / worker credential wall** (no raw DB connections, host secrets, KMS admin keys, or channel posting credentials passed into subagents or add-on packs).

2. **Catch mock-vs-live cloud & vendor drift (Real-Doc Verification).**
   - For every external service, SDK, or format referenced, verify against **current official provider documentation or live non-destructive probes** (never rely on memory or local mock assumptions):
     - Exact regional endpoint availability and invocation mode (e.g., Bedrock Seoul `ON_DEMAND` vs. cross-region; Vertex Seoul `EPHEMERAL` cache retention).
     - Exact IAM/KMS revocation, cache TTL, and failure semantics (e.g., RDS KMS disable `~2h` stop / `7d` recovery cliff vs. Layer-1 executive Application Freeze and `OB-01`-measured Layer-2 app-layer revocation — never encode unverified `<60s` claims).
     - Exact wire schema, character encoding (`UTF-8` NFC vs. legacy `EUC-KR`/`CP949` in Korean ERP/bank files), HTTP error codes (`403`/`404`/`429`), and rate/payload limits.
   - Record every mismatch between local mock behavior and real provider docs in a **Mock-vs-Live Drift Table**.

3. **Audit Korea Enterprise AI OS red lines in executable code (`SKILL.md §3`).**
   - Verify **code/DB enforcement** (not prose comments) for every applicable wall:
     - Zero payment initiation; zero custody of `공동인증서`, OTPs, or `인감` (unsigned export files only).
     - Agents never hold `전결`; `maker != checker` enforced on both `person_token_id` and `principal_key_id`.
     - Zero outbound internet egress and Year-1 external-MCP ban inside Room 1; zero Chinese open-weight models.
     - Pre-inference `security_fence_tags[]` intersection (`empty -> HARD_BLOCK`) and mandatory static denial template (zero raw model refusal passthrough).
     - Hard anti-surveillance denylist (`dwell_ms`, `review_seconds`, `click_latency`, `scroll_pct`, `screen_time`, `keystroke_*`, individual IDs).
     - Staging-time + commit-time free-text encryption (`text_envelopes_json`, `>64`-char prose ban in `payload_json`) and zero real customer rows in dev/test fixtures.

4. **Prove the one load-bearing safety fact by running code (`Blast Radius` + `Interrogate`).**
   - A security claim unsupported by a run is worthless. Write and run a concrete adversarial script/test attempting to break each boundary:
     - Cross-entity DEK or record access (`ForeignKeyViolation` / `InsufficientPrivilege`).
     - Raw PII or `>64`-char prose inside structured JSON or `staged_proposal`.
     - Surveillance telemetry keys, float money, or un-normalized `NFD` bypass.
     - Restricted role (`l0_pack_reader`) attempting DDL/write/`pii_vault` read.
     - Missing credentials, corrupt counterparty master, missing entity pack, or unexpected external error -> must **fail closed** (explicit `ERR_*` block, zero permissive fallback).
   - Keep only findings backed by an exact command and verbatim output.

5. **Run the Diff Hygiene Gate & state the World-Bound Ceiling.**
   - Ensure zero secrets, tokens, or `.env` paths entered diffs or logs (`SKILL.md §5`).
   - State cleanly what local harnesses proved vs. what requires live AWS/GCP IAM/VPC/KMS drills (`OB-01`, `D-02`), real incumbent ERP files, or Korean legal counsel review.

## Exit Proof Required
- Boundary inventory + **Mock-vs-Live Drift Table** (with doc/probe citations).
- Adversarial repro commands and verbatim fail-closed outputs proving each safety wall.
- Explicit separation of locally proven guarantees vs. live-cloud/counsel World-Bound Ceiling.
