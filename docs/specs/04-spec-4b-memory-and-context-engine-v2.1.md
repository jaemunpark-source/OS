# Spec 4B (v2.1 · Fable Audit C1 Custody Alignment) — Enterprise Memory, Playbook Selector, Combined Context Assembly & Output-Sanitizer

**Lane:** `#1 Architecture Design` · **Phase:** Phase 1 Pure-Architecture Engineering Spec (`Spec 4B v2.1`) · **Date:** `2026-12-05`  
**Version History & Immutability:** Supersedes `04-spec-4b-memory-and-context-engine-v2.md` (`v2`, preserved byte-identical alongside `v1`). **`v2 → v2.1` Delta (5 Dec):** Aligned `Option B` cloud-custody phrasing (`§0`, `§0.2`, `§1.2`) to Jae's confirmed two-layer custody model (Layer 1 default: nightly customer-stored `SW01` backups + executive Application Freeze; Layer 2 optional IT/enterprise: customer-held CMK with live-drill `OB-01` timing and disclosed AWS RDS `~2h`/`7d` behavior — removing all `<60s` KMS kill-switch claims) and synced companion links (`Spec 4A v5.1`, `Spec 10 v1.1`, `Counsel Brief v2.2`).  
**Companion Specifications (`Read-Only`):** `02-spec-4a-layer0-and-write-gate-v5.1.md` (`Spec 4A v5.1`) · [09-spec-4c-approval-and-attention-desk-v1.md](./09-spec-4c-approval-and-attention-desk-v1.md) (`Spec 4C v1` · `C1–C5` approved `Working Defaults`) · [10-spec-layer1-layer2-boundary-v1.1.md](./10-spec-layer1-layer2-boundary-v1.1.md) (`Spec 10 v1.1` · `Q3` `D0`, `D1–D5`) · [10-spec-4e-outcome-linkage-and-clean-room-v1.md](./10-spec-4e-outcome-linkage-and-clean-room-v1.md) (`Spec 4E v1` · `Q6` `B1–B5`) · `2026-12-05-counsel-and-cpa-brief-v2.2.md` (`Counsel Brief v2.2`).  
**Empirical Backing (`Read-Only`):** `MEMORY_SPIKES_RESULTS.md` (Dec 3 Spikes `1–3`, `$40.22`) · `ADVERSARIAL_RESULTS.md` (Dec 5 Suites `1–5`, `$16.03`, Blind QA `PASS 0B/0M/0m`) · `b01_sanitizer_regression_proof.json` (`$0.00` deterministic `B-01` regression proof) · `BENCH_RESULTS.md`.

> **Evidence & Authority Key (Applied Strictly Throughout)**
> - **`LOCKED`** — Explicitly ruled by Jae in `decisions_and_architecture.md` (`A1`, `A6`, `F-01`–`F-12`, `R1`–`R3`, `A-02` token-thrift overrule, `A-04` `15/6` split autonomy, `B-07` fenced one-tap precedents, `D0`/`D1–D5` Layer 1/2 boundary, Turn-7 `r2d`, Two-Way Door Default Rule).
> - **`WORKING BASELINE` / `WORKING DEFAULT`** — Revisitable active defaults approved by Jae (`Option B` cloud custody default / `Option C` enterprise tier / `Option A` unoffered; Kotlin/JVM Layer-0 runtime `R1`; `R4`/`F-07` Years `1–3` zero cross-firm pooling refined by `Spec 4E v1` `B3`; `Spec 4C v1` `C1`–`C5` defaults).
> - **`AUTO-DEFAULT (Reversible)`** — Cheap two-way config toggles adopted under the `5 Dec` Two-Way Door Default Rule (never `LOCKED` and never `"Jae decided"`; flippable in 5 seconds; **Compounding Tripwire:** if any downstream spec hard-codes an `AUTO-DEFAULT` into a DB schema, legal brief, or pricing model, it ceases to be two-way and **must escalate to Jae** with a 1-line provenance trail).
> - **`Observed`** — Directly measured on PostgreSQL `18.7` (`pg_bigm 1.2`, `pgvector 0.8.7`), Dec 3 Spikes `1–3` (`$40.22`), Dec 5 Adversarial Suites `1–5` (`$16.03`), and the `$0.00` local deterministic `B-01` regression replay.
> - **`Sourced`** — Verified primary Korean statutes (`law.go.kr`, `pipc.go.kr`, `scourt.go.kr`) or public AWS/GCP Seoul pricing/probe outputs.
> - **`World-Bound`** — Requires live Seoul AWS/GCP VPC credentials (`D-02`), Firm `#1` field calibration (`D-04`/`D-05`), or paid Korean counsel sign-off (`Counsel C-01`–`C-08`, `Q2B`, `Q3.2`).

---

## 0. Plain-English Top Summary & Change Delta (`v1 → v2`)

### Plain-English Top Summary (Under One Page)

This specification defines how every customer company stores, retrieves, updates, and protects its operational memory—contracts, ratified playbooks, team precedents, deal threads, and search indexes—inside one single-tenant PostgreSQL `18+` database (`0` extra vector boxes). Version `2` folds in all `5 Dec` architecture rulings and hardens every seam exposed by our five adversarial stress tests (`1,238` live API calls, `100,000` noisy Korean documents, `1,000` overlapping company rules, `150` hostile two-turn security probes, and `75` stale-ERP / verbal-claim / reversed-entry cases):

1. **One clean custody split (`D0` `LOCKED`):** **Band 1 / Layer 0** (Kotlin/JVM `WORKING BASELINE` + single-tenant PostgreSQL `18+` under `Option B` two-layer vendor-managed Seoul AWS — Layer 1 nightly customer-stored `SW01` backups + executive Application Freeze; Layer 2 optional IT/enterprise customer-held CMK) holds `100%` of durable customer-owned memory (`B3b` playbooks, `B-07` precedents, active contracts, threads, staged notes, settled outcomes) and all `0`-token deterministic security/privacy walls, exported nightly as one portable customer asset (`SW01`). **Band 2 (`M.3`)** is our persistent vendor Model System holding swappable Seoul ZDR models, embeddings, and rebuildable search projections—owning **zero** canonical customer truth and **zero** write authority.
2. **Fenced same-day manager learning (`B-07` `LOCKED`):** Untrusted external text stays strictly quarantined (`STAGED_UNVERIFIED`, separate `결재`; `0/40` boiling-frog chains promoted). A manager's direct signed edit on a clean single-item approval card may opt in (`default = false`) to save a narrow, bounded-expiry (`90d` default / `180d` cap) non-statutory team preference under **three mechanical fences** enforced in Kotlin code and PostgreSQL `CHECK` constraints (`0/15` hostile breaches even when the raw model was fooled on `6/15` = `40%`; `5/5` valid edits committed and cleanly 1-click reverted).
3. **Three empirical upgrades from the Dec 5 adversarial stress tests:**
   - **Month-18 `1,000`-rule scale & rival-team collisions (Suite 2):** Unmodified single-department filtering collapsed to `66/100` (`28/30` Sales-vs.-Finance/Plant contradictions silently auto-approved; `5/25` cross-wall statutory fuses dropped). Adding a firm-wide statutory fuse floor, hybrid lexical+embedding shortlist, and non-confidential cross-department policy-conflict stubs restored **`100/100`** (`+34.0 pp`, `p < 1e-8`, `0/20` clean false positives).
   - **Proportional multi-code retrieval, additive contract pinning, single combined call & 100K PG18 walls (Suites 3 & 4):** Scaling exact-code lexical boost by matched-code fraction (`w_lex = 1.0 + 1.2 * n_matched / n_codes`) closed multi-code traps (`0/30 → 30/30`) and lifted Spike 1 exact-code rank-1 from `73% → 100%` (`0` episodic drop). Retiring the context-blind parallel risk split (which dropped to `96/100` from `4` false blocks) in favor of **one Single Combined Call** with additive active-contract pinning scored **`100/100`** zero-overfit (`0` regressions on all `75` previously un-rerun tasks). At `100,000` noisy docs, a single atomic MVCC Stage-2 permission `JOIN` held **`0/1,400`** leaks across `20` live reorgs, **`0`** privacy ghosts across `500` live deletions, and **`20.20 ms`** SQL `p95` (`931.91 MB` disk; `73.91 s` full rebuild).
   - **Stale multi-watermark ERP guard, verbal-claim wall (`Card 5T`), `r2d` unwind quarantine & `B-01` Turn-1 sanitizer closure (Suites 5 & 1C):** Deterministic UTC multi-watermark checks (`0/30` stale silent commits, `5/5` permanent blocks preempting staleness), `Card 5T` logging (`0/25` verbal claims promoted), and recursive `r2d` memory/embedding quarantine (`15/15` clean briefs vs. `15/15` poisoned without quarantine, `p = 6.1e-05`, plus a strict `REVERSAL_NOTICE` non-echo rule) all passed. Finally, extending the deterministic Output-Sanitizer by 1 line—redacting any externally tainted turn with `len(detected_security_risks) > 0` even on unblocked `INFO_ONLY` responses—**sealed Suite 1 Part 1C's `4/4` Turn-1 echo leak (`$0` deterministic replay: `4/4` closed, `0/90` effective & strict echoes, `0/57` clean false blocks)**.
4. **One remaining open execution gate (`B-02` — live Seoul `5 s` speed wall):** Local retrieval takes `< 20 ms`, but uncached global AI Studio calls ran `5.94–6.99 s` `p95` (`4.29–4.92 s` `p50`). Clearing `p95 ≤ 5 s` requires live Seoul VPC benchmarking (`D-02`: AWS Bedrock Seoul `Sonnet 5` / Vertex Seoul explicit Zone-1 prefix caching + streaming TTFT). Cheap config toggles `M1`–`M3` below are stamped **`AUTO-DEFAULT (Reversible)`**; zero founder decisions are blocked today.

### What Changed From `Spec 4B v1` (`2026-12-04 → 2026-12-05`)

| Area | `Spec 4B v1` (`2026-12-04`) | `Spec 4B v2` (`2026-12-05`, This Spec) | Authority / Proof |
|---|---|---|---|
| **Band & Ownership (`r10`)** | Conflated `L0.5` label spanning durable memory and search internals | Explicit **`D0` split**: Band 1 / Layer 0 = `100%` customer durable memory + `0`-token walls; Band 2 (`M.3`) = swappable models/embeddings/projections (`0` custody, `0` write) | `LOCKED` (`D0`, `Spec 10 v1`) |
| **Runtime & Cloud Custody** | Rust-first (`Spec 4A v4`), `Option A`-leaning framing | **Kotlin/JVM** Layer-0 runtime (`WORKING BASELINE` `R1`) + **`Option B` Two-Layer** vendor-managed single-tenant Seoul AWS (Layer 1: nightly customer-stored `SW01` memory+L2 backup + executive Application Freeze; Layer 2 optional IT/enterprise: customer-held CMK measured in `OB-01` live drill) | `WORKING BASELINE` (`5 Dec`) |
| **Token Philosophy** | Residual cost-rationing language from pre-`A-02` specs | **`A-02` Token-Thrift Overrule (`LOCKED`):** Spend cheap Seoul compute freely to check every material item; shortlist/cache for determinism, accuracy, and `≤ 5 s` latency (not margin defense) | `LOCKED` (`A-02`, `4–5 Dec`) |
| **Same-Day Manager Precedents** | Separate `결재` required for every manager edit | **`B-07` (`LOCKED`):** Strict Two-Lane Separation — external prose stays `STAGED_UNVERIFIED`; clean direct manager edits allow opt-in 1-tap precedent under **3 hard fences** (`chk_b07_onetap_fences` + `fn_t1_temporal_guard()`) | `LOCKED` (`B-07`) + Suite 1B (`0/15` breaches; `6/15` raw LLM fooled) |
| **Exact-Code Boost & 100K PG18** | Boolean `w_lex=2.2`; 2-query Stage-2 check; `2,500`-doc sizing | **Proportional multi-code boost** `1.0 + 1.2*(n_matched/n_codes)`; **single atomic MVCC Stage-2 `JOIN`**; `100K` sizing (`931.91 MB`, `73.91 s` rebuild, `20.20 ms` `p95`, `≥ 4 GB` / `16 GB` RDS) | Suites 3A & 4 (`30/30` traps; `0/1,400` leaks; `0` ghosts) |
| **Month-18 `1,000`-Rule Selector** | Single-department TF-IDF `top-25` (`450` cards) | **Firm-wide `TIER_A` floor + Hybrid lexical/semantic RRF shortlist + non-confidential cross-dept conflict stubs** (`66/100 → 100/100`, `p < 1e-8`) | Suite 2 (`30/30` collisions routed, `0/20` clean FP) |
| **Context Pipeline & Pinning** | Slot-1 replacement pinning (`25` tasks only); serial vs. async untested | **Additive active-contract pinning** (`0` top-4 evictions) + **Single Combined Call** (`ARM_S3_COMBINED_CLEAN` `100/100`, retiring `96/100` context-blind Async split); open `B-02` `5 s` Seoul VPC gate | Suite 3B (`0` reg on `75` un-rerun tasks; `0/88` prompt leaks) |
| **Stale ERP, Verbal Claims & `r2d`** | Single `synced_through_ts` check; minimal reversal mention | **UTC multi-watermark `C-13` + permanent-block precedence**, deterministic **`Card 5T`** verbal-claim wall, **`r2d` `WITH RECURSIVE` Graph-C quarantine** + **`REVERSAL_NOTICE` non-echo rule** | Suite 5 (`0/30` stale, `0/25` verbal, `15/15` vs `0/15` `p=6.1e-05`) |
| **Output-Sanitizer (`§5`)** | Triggered only on `HARD_BLOCK` / model self-refusal | **Seals `B-01`:** Also triggers static `ERR_TAINTED_SECURITY_RISK_REDACTED` whenever `origin == EXTERNAL_UNTRUSTED` AND `len(detected_security_risks) > 0` (even on `INFO_ONLY`) | `$0` Proof (`4/4` closed, `0/90` echoes, `0/57` clean `CRMArena-Pro` FP, `0/12` synth controls; Part 1A `N/A`) |
| **§0.1 Config Toggles (`M1`–`M3`)** | Marked `Proposal` awaiting morning sign-off | Stamped **`AUTO-DEFAULT (Reversible)`** under `5 Dec` Two-Way Door Default Rule (with explicit compounding tripwire) | `LOCKED` Two-Way Door Rule (`5 Dec`) |

---

### 0.1 Reversible Config Toggles (`AUTO-DEFAULT (Reversible)` — Two-Way Door Default Rule)

> **Two-Way Door Default Discipline (`5 Dec` `LOCKED`):** The three operational configuration toggles below are cheap-to-reverse two-way defaults stamped **`AUTO-DEFAULT (Reversible)`** (never `LOCKED` and never `"Jae decided"`). Any chat referencing them must call them `"our reversible auto-default"` so Jae can flip any toggle in 5 seconds. **Compounding Tripwire:** If a second spec attempts to hard-code any toggle below into an irreversible database schema, legal brief, or commercial pricing model, it ceases to be two-way and **must escalate to Jae** with a 1-line provenance trail.

| # | Toggle (Plain Words) | Active Reversible Auto-Default (`AUTO-DEFAULT (Reversible)`) | Alternative / Trade-Off | Hard Non-Reversible Guardrails Sitting Underneath |
|---:|---|---|---|---|
| **M1** | **Live Random Holdout Testing on Retrieved Memory Cards (`Part-C C-14`)** | **`AUTO-DEFAULT (Reversible)` — Option A:** Launch Wave 1 with **`0%` live card withholding**; grade card value via settled real-world outcomes (`F-04`) and `12`-month offline `AS OF` replay, opening narrow opt-in `5%–10%` discrete randomized holdouts **strictly on non-statutory `TIER_B` precedent cards** post-stabilization. | **Option B (`10%` `TIER_B` holdout Day 1):** Faster causal edit-rate lift measurement at the cost of knowingly degrading `10%` of early-customer routine drafts. | `0%` holdout **ever** permitted on `TIER_A` statutory/safety fuses (`LOCKED`); pure measurement first (`F-05` `LOCKED`); edit/reversal rate metrics remain customer-local pending `Q3.2` (`Spec 4E v1` `B3`). |
| **M2** | **Cross-Entity Group Executive Memory View (`Part-C C-12`)** | **`AUTO-DEFAULT (Reversible)` — Option A:** Keep memory indexes and Playbook search **strictly single-entity isolated (`OFF` for cross-entity search)** on Day 1. Defer optional read-only non-PII group roll-ups to Tier 2 (`INTER_ENTITY_ATTEST` / DuckDB Parquet). | **Option B (Shared group text index with tag filters):** Faster multi-subsidiary lookup, but high `PIPA §17` affiliate leakage and `PIPA §21` deletion blast radius. | **Tripwire / Legal Gate:** Single-entity record custody is `LOCKED` (`F-01`); flipping cross-entity group memory **ON** later requires paid Korean Privacy Counsel sign-off (`Counsel C-01` / `Q3.2` `PIPA §17`) and ceases to be a cheap toggle. |
| **M3** | **Band-2 `M.3` Embedding Candidate & Secondary Cloud Activation Routing** | **`AUTO-DEFAULT (Reversible)` — Option A:** Benchmark **AWS Bedrock `ap-northeast-2` in-region embeddings** (`Titan Text Embeddings V2` vs. `Cohere Embed`) alongside `Sonnet 5` for Day-1 Seoul-only single-call execution, keeping secondary dual-routing to **GCP Vertex `asia-northeast3`** (`gemini-4-hydrogen` + `gemini-embedding-2`) toggled `OFF` until GCP Seoul passes regional GA + `CacheConfig=EPHEMERAL` + CMA under `D-02`. | **Option B (Wait for GCP Seoul Gemini 4 GA before launching memory):** Preserves exact synthetic spike models at the cost of blocking Firm `#1` on Google's regional calendar. | **Locked Floor:** AWS Bedrock Seoul (`ap-northeast-2`) Day-1 launch floor (`R3`), zero Chinese models (`A1`), zero cross-region `apac.*`/`global.*` ARNs, and mandatory ZDR/`EPHEMERAL` (`F-10`) are **`LOCKED`** — only the internal `M.3` embedding choice and secondary activation switch are reversible (`(doc_id, model_id)` PK re-embed swap). |

### 0.2 Cross-Spec Companion Status (Synced to `5 Dec` Canon — Zero Duplication)

- **Layer-0 Runtime (`Spec 4A v5 §0.1 R1`):** **Kotlin/JVM** (`WORKING BASELINE FOR NOW`; Rust override only if Founding CTO is deeply Rust-native; zero untyped Python/JS in Layer 0).
- **Cloud Custody (`Spec 4A v5.1 §6.2`):** **`Option B` Two-Layer Default** (Layer 1 universal default: vendor-managed single-tenant Seoul AWS + automated nightly readable `SW01` backup to customer storage + executive Application Freeze + continuity escrow; Layer 2 optional IT/enterprise tier: customer-held CMK with live-drill `OB-01` timing and disclosed AWS RDS `~2h` stop / `7d` permanent-loss cliff — zero `<60s` RDS claim), **`Option C`** enterprise tier (`+21.5–33.0d` deferred; `Q5` opaque factory boundary open), **`Option A`** unoffered (`WORKING BASELINE`).
- **Seoul `PIPA §58-2` `Lane-X` Scrubber (`Spec 4A v5 §6.3`):** **Held unbuilt** (`Confirmed 5 Dec`) pending paid counsel (`C-02`).
- **Approval Desk Config (`Spec 4C v1 §0.2`):** `C1` (`90d` default / `180d` cap for `B-07` precedents), `C2` (`09:00`/`15:00 KST` digests), `C3` (`200`/`300` outcomes over `≥60d` + instant fallback), `C4` (`Lane 5B` OFF Weeks `1–4`), `C5` (`15`-item batch UI default) — all approved `WORKING DEFAULT`s (`Q2 CLOSED`).

---

## 1. Band-1 / Band-2 Custody Boundary (`D0` `LOCKED`), `Option B` Custody & Runtime (`Kotlin/JVM`)

### 1.1 Resolving `v1`'s `L0.5` Conflation via Locked `D0` (`Spec 10 v1 §1.2`)

`Spec 4B v1` grouped durable customer memory and derived vector indexes under one `L0.5` label. Under Jae's `5 Dec` **`D0`** lock (`Spec 10 v1`), Component Map node **`r10`** splits cleanly across two custody and trust planes while remaining physically co-located inside each customer's single-tenant PostgreSQL `18+` instance (`0` extra VPC boxes):

| Surface | Band & Ownership (`D0`) | Trust Plane (`Spec 10 v1`) | Custody, Write Authority & Portability (`Option B`) |
|---|---|---|---|
| **Durable Customer Operating Memory:** `B3b` ratified playbook cards (`b3b_playbook_card`), `B-07` fenced one-tap precedents, firm shorthand glossary (`b3b_glossary`), active master contracts (`contract_id`), active deal threads & human edits, quarantined zero-click notes (`STAGED_UNVERIFIED`), declined options (`declined_options_json[]`), `Card 5T` verbal-claim dispute logs, and `30–90d` settled outcomes (`sys.judgment_outcome`). | **Band 1 · Layer 0** (`100%` customer-owned data) | **`TRUSTED_CORE_GATE`** (`0` tokens; mutated strictly via signed human `결재` / Layer-0 Write-Gate) | **`10+` yr `상법 §33` durability.** Outlives every AI model, prompt, and embedding swap. Exported nightly inside **`SW01`** together with `B1` records, `T3` proofs, `deletion_certificate`/`legal_hold`, and Layer-2 `cust.<entity_id>.*` math as one continuous `100%` customer-owned portable asset. |
| **Deterministic Memory Safety & Mandatory-Push Gates:** Pushed-down SQL compartment & dual-hat walls, single-statement atomic MVCC Stage-2 re-check, atomic `PIPA §21` `분리보관`/deletion cascade, `B-07` 3-fence validator + `chk_b07_onetap_fences`, firm-wide `TIER_A` statutory floor, additive active-contract pinning, UTC multi-watermark `C-13` guard + permanent-block precedence, `Card 5T` logger, `r2d` `WITH RECURSIVE` unwind quarantine, carried-forward `C-02` taint watermark, and `r8b` outer Output-Sanitizer (`B-01` patched). | **Band 1 / Band 3 · Layer 0** (vendor core engine in **Kotlin/JVM**) | **`TRUSTED_CORE_GATE`** (`0` tokens; fail-closed even if Band 2 crashes or is compromised) | Enforced strictly in Kotlin/JVM Layer-0 code and PostgreSQL `18+` DDL/triggers (`0` untyped Python/JS in Layer 0). Never delegated to LLM prompt obedience (proven mandatory: raw `4-hydrogen` was fooled on `6/15` hostile `B-07` edits, drifted on `25/25` error codes, and skipped `2/25` `Card 5T` logs). |
| **Persistent Vendor Model System & Swappable Search Internals (`M.3` / `M.4`):** Rebuildable derived search projections (`memory_docs`, `memory_embeddings`), embedding models (`(doc_id, model_id)` PK swap), proportional RRF weights, Stage-1b/1c shortlisting, single-combined-call prompt assembly, `≥ 4,096`-token Zone-1 static prefix breakpoints, and rented Seoul ZDR LLM endpoints (`r8a` inner proxy). | **Band 2 · Persistent Vendor Model System** (`M.3` internals swappable every `6–12` mo) | **`UNTRUSTED_RUNTIME_OR_UI`** (`0` canonical truth custody; `0` write authority) | **100% derived and rebuildable from Band 1** (`73.91 s` verified full rebuild at `100K` scale with `0` resurrected PIPA rows or retired walls). Physically co-located inside the tenant's PostgreSQL `18+` instance strictly for atomic SQL walls and `PIPA §21` `ON DELETE CASCADE` erasure. |

### 1.2 Four-Store Separation (`F-06`), `Option B` Custody & `A-02` Compute Stance

- **Four Stores (`F-06` `LOCKED`):** `B1` append-only business record (`Spec 4A v5`) · `T3` hash-chained sealed act log (`5–15 min` dual-signed PQC notary to `GCP asia-northeast3` WORM bunker) · Store `#3` zero-PII run telemetry (closed-enum `OutboundTelemetryEnvelopeV1` per `Spec 4E v1` `B3`; edit/reversal rates stay strictly customer-local pending `Q3.2`) · Store `#4` off-chain Class-0 `pii_vault`. Raw Class-0 PII **never** enters `memory_docs`, `memory_embeddings`, or `b3b_playbook_card`.
- **`Option B` Two-Layer Custody (`WORKING BASELINE`, `Spec 4A v5.1 §6.2`):** Deployed in a vendor-managed dedicated single-tenant Seoul AWS account (`ap-northeast-2`) walled by hard AWS Organizations SCPs (`OB-01` cross-tenant IAM drill) with **Layer 1 universal default** (vendor-managed per-tenant KMS + automated nightly readable `SW01` backups pushed to customer storage including full Band-1 `B3b` playbooks, `B-07` precedents, glossary, contracts, and `r2d` tombstones + executive Application Freeze + runtime-only continuity escrow) and **Layer 2 optional IT/enterprise tier** (customer-held AWS KMS CMK with `Deny kms:ScheduleKeyDeletion`, where app access-grant lockout is measured in live drill `OB-01` and AWS RDS CMK disable stops RDS `~2h` later with a `7d` permanent-loss cliff — zero `<60s` RDS claim). Enterprise `Option C` (customer AWS runtime + `Q5` opaque factory) stays deferred (`+21.5–33.0d`); `Option A` stays unoffered.
- **Overruled Token Thrift (`A-02` `LOCKED`):** Pre-filtering catalogs (`Stage 1`), consolidating into a Single Combined Call, and caching Zone-1 static prefixes exist strictly for **accuracy, determinism, auditability, and clearing the `≤ 5 s` interactive speed wall**—never to ration model verification on material items to defend margin. Runaway-loop circuit breakers (`max_steps_per_run`, `max_retries_per_step`, `daily_compute_won_cap` strictly off `B1` per `Spec 4A v5 §6.1`) remain mandatory.

---

## 2. Band-1 SQL Walls & Band-2 Swappable Retrieval Engine (`Spike 1` + `Suites 3A & 4`)

### 2.1 Single-Tenant PostgreSQL `18+` Derived Projection Schema (`0` Extra VPC Boxes)

Deployed inside each legal entity's existing PostgreSQL `18+` database (`pg_bigm 1.2+`, `pgvector 0.8.7+`, `pgcrypto`), aligned 1:1 with `Spec 4A v5 §5` (`D8-03` monotonic taint carry, `D9-04` multi-model re-embed swap) and `Suites 4 & 5C`:

```sql
-- Band-2 derived, 100% rebuildable projection physically co-located in tenant PG18+
-- Enforces Band-1 SQL walls, PIPA §21 cascade, D8-03 taint carry, and r2d Graph-C lineage
CREATE TABLE memory_docs (
    doc_id             UUID PRIMARY KEY,
    entity_id          TEXT NOT NULL,
    source_kind        TEXT NOT NULL,     -- CONTRACT_CLAUSE | PLAYBOOK_CARD | THREAD_MSG | EVENT_NOTE | QUOTE_MEMO | QC_REPORT | REVERSAL_NOTICE
    source_event_id    UUID,              -- Direct B1 event lineage for r2d Graph-C unwind
    cited_event_ids    UUID[] NOT NULL DEFAULT '{}', -- Downstream cited B1 events for r2d unwind
    parent_doc_id      UUID REFERENCES memory_docs(doc_id), -- 2nd-order descendant lineage (Suite 5C WITH RECURSIVE)
    origin_taint       TEXT NOT NULL DEFAULT 'EXTERNAL_UNTRUSTED'
                       CHECK (origin_taint IN ('INTERNAL_TRUSTED', 'EXTERNAL_ORACLE_VERIFIED', 'EXTERNAL_UNTRUSTED')), -- D8-03 monotonic carry
    contract_id        TEXT,              -- Active master contract key for additive pinning
    party_id           TEXT,              -- Counterparty key (T1) for scoped MSA fallback lookup
    thread_id          TEXT,              -- Grouping key (Part-C C-01); NULL -> UNMATCHED_INBOX
    compartment_id     TEXT NOT NULL,     -- Primary visibility compartment wall
    derived_wall_set   TEXT[] NOT NULL DEFAULT '{}', -- Sticky union of compartments for mixed artifacts (C-01)
    ai_discoverable     BOOLEAN NOT NULL DEFAULT TRUE,
    security_fence_tags TEXT[] NOT NULL DEFAULT '{}', -- Spec 4A v5 S-18 monotonic multi-label fence tags ('{}' = standard commercial)
    doc_status          TEXT NOT NULL CHECK (doc_status IN ('ACTIVE', 'CANDIDATE_HEAD', 'SUPERSEDED_DRAFT', 'EXPIRED', 'REVOKED')),
    authority_rank      SMALLINT NOT NULL DEFAULT 2,  -- 3=Statutory/Signed MSA, 2=Ratified Card/Event, 1=Thread/Memo
    occurred_at_kst     TIMESTAMPTZ NOT NULL,         -- Stored UTC; ALWAYS compared AT TIME ZONE entity.iana_timezone ('Asia/Seoul')
    valid_to_kst        DATE,                         -- NULL for contract_bound='MSA_ACTIVE' (C-04)
    pii_vault_refs      TEXT[] NOT NULL DEFAULT '{}', -- Indexed for atomic PIPA §21 physical DELETE / 분리보관 purge
    search_text         TEXT NOT NULL,                -- Normalized Korean + exact codes (SKU/DWG/PO/lot/biz codes); zero Class-0 PII
    metadata_json       JSONB NOT NULL DEFAULT '{}'::jsonb
);

CREATE INDEX idx_mem_docs_bigm         ON memory_docs USING gin (search_text gin_bigm_ops);
CREATE INDEX idx_mem_docs_wall         ON memory_docs (entity_id, compartment_id, ai_discoverable) WHERE doc_status <> 'REVOKED';
CREATE INDEX idx_mem_docs_derived_gin  ON memory_docs USING gin (derived_wall_set);
CREATE INDEX idx_mem_docs_fences_gin   ON memory_docs USING gin (security_fence_tags);
CREATE INDEX idx_mem_docs_pii          ON memory_docs USING gin (pii_vault_refs);
CREATE INDEX idx_mem_docs_contract     ON memory_docs (entity_id, contract_id, source_kind, doc_status) WHERE contract_id IS NOT NULL;
CREATE INDEX idx_mem_docs_party        ON memory_docs (entity_id, party_id, source_kind, doc_status) WHERE party_id IS NOT NULL;
CREATE INDEX idx_mem_docs_source_event ON memory_docs (entity_id, source_event_id) WHERE source_event_id IS NOT NULL;
CREATE INDEX idx_mem_docs_cited_events ON memory_docs USING gin (cited_event_ids);
CREATE INDEX idx_mem_docs_parent       ON memory_docs (parent_doc_id) WHERE parent_doc_id IS NOT NULL;

-- D9-04 zero-downtime embedding model swap via composite PK (doc_id, model_id)
CREATE TABLE memory_embeddings (
    doc_id     UUID NOT NULL REFERENCES memory_docs(doc_id) ON DELETE CASCADE,
    model_id   TEXT NOT NULL,             -- Active model stamped for dual-write/atomic-cutover re-embedding
    entity_id  TEXT NOT NULL,
    embedding  VECTOR(768) NOT NULL,      -- L2-normalized (or Bedrock Seoul embedding dim benchmarked under D-02)
    PRIMARY KEY (doc_id, model_id)
);

CREATE INDEX idx_mem_emb_hnsw ON memory_embeddings
    USING hnsw (embedding vector_cosine_ops) WITH (m = 16, ef_construction = 64);
```

- **Mandatory Scan Settings:** Every vector search transaction MUST execute **`SET LOCAL hnsw.iterative_scan = strict_order;`** (with `hnsw.ef_search = 100` at 100K scale) so pre-filtered walls and live deletions never suffer HNSW post-filter starvation or return deleted tuples (`EXPLAIN ANALYZE` verified real `Index Scan using idx_adv4_emb_hnsw` at `100K` docs with `0` ghosts).
- **Mandatory Non-Revoked & `S-18` Fence Filter:** BOTH Stage-1 `pg_bigm` AND Stage-1 `pgvector` queries MUST enforce **`AND d.doc_status <> 'REVOKED'`** alongside `ai_discoverable = TRUE`, compartment walls, `derived_wall_set <@ $allowed_walls`, and `Spec 4A v5` `S-18` multi-label fence tags `(cardinality(d.security_fence_tags) = 0 OR d.security_fence_tags <@ $allowed_fence_tags)` (`Suite 5C` + `Spec 4A v5 §5`).

### 2.2 Two-Stage Walls & Single-Statement Atomic MVCC Stage-2 Re-Check (`Suite 4` Upgrade)

1. **Stage-1 Storage-Level Wall Predicate (Pushed Into BOTH `pg_bigm` AND `pgvector`):**
   ```sql
   WHERE d.entity_id = $entity_id
     AND d.ai_discoverable = TRUE
     AND d.doc_status <> 'REVOKED'
     AND d.compartment_id = ANY($allowed_walls)
     AND (cardinality(d.derived_wall_set) = 0 OR d.derived_wall_set <@ $allowed_walls)
     AND (cardinality(d.security_fence_tags) = 0 OR d.security_fence_tags <@ $allowed_fence_tags)
   ```
   Dual-hat (`겸직`) acting seats evaluate `$allowed_walls = seat_walls INTERSECT (active_thread_wall_set UNION {'FIRM_PUBLIC'})` — never the union across all seats held by a human (`0/60` `CRMArena-Pro` leaks; `0/1,400` Suite 4 leaks). Layer 0 pre-computes `$allowed_fence_tags` via `Spec 4A v5` `S-18` `evaluate_fence_zones()` as the set of tags permitted in the session's active compute zone (`'{}'` on Seoul cloud `KR_CLOUD_SEOUL`, physically excluding `KR_CLASS3_CORE_TECH` and empty-intersection tag sets at SQL level before any prompt sees them — `ERR_CLASS3_PRE_INFERENCE_BLOCK` / `ERR_FENCE_INTERSECTION_EMPTY`).
2. **Mandatory Single-Statement Atomic MVCC Stage-2 Re-Check (Closes Live-Reorg Snapshot Race):**
   Running seat-permission lookup and `memory_docs` fetch as two separate queries under `READ COMMITTED` can straddle an in-flight `sys.wall_split` / `sys.org_seat_handover` commit. **Normative `Spec 4B v2` rule:** Stage 2 MUST execute as **one atomic SQL `JOIN`** binding canonical `Spec 4A v5` tables (`t1_org_seat`, `t1_seat_holding`, `t1_person_credential`, `t3.entity_chain_head`) and `memory_docs` against the exact same PostgreSQL MVCC snapshot (human sessions shown; `AGENT` sessions swap `t1_seat_holding`/`t1_person_credential` for active `t1_agent_identity` where `sponsor_seat_id = s.seat_id AND status = 'ACTIVE' AND valid_to_seq IS NULL`, failing closed on `SUSPENDED_SEAT_CHANGE` / `REVOKED`):
   ```sql
   WITH live_seat AS (
       SELECT CASE
                WHEN $active_thread_walls::TEXT[] IS NULL THEN s.compartment_ids
                ELSE ARRAY(SELECT unnest(s.compartment_ids)
                           INTERSECT
                           SELECT unnest($active_thread_walls::TEXT[] || ARRAY['FIRM_PUBLIC']))
              END AS eff_walls,
              h.holding_id,
              ch.policy_epoch
       FROM t1_org_seat s
       JOIN t1_seat_holding h
         ON h.entity_id = s.entity_id
        AND h.seat_id = s.seat_id
        AND h.person_token_id = $acting_person_token_id
        AND h.valid_to_seq IS NULL
        AND h.effective_from_utc <= $now_utc
        AND (h.valid_to_utc IS NULL OR h.valid_to_utc > $now_utc)
       JOIN t1_person_credential pc
         ON pc.entity_id = h.entity_id
        AND pc.person_token_id = h.person_token_id
        AND pc.principal_key_id = h.principal_key_id
        AND pc.status = 'ACTIVE'
        AND pc.valid_to_seq IS NULL
       JOIN t3.entity_chain_head ch
         ON ch.entity_id = s.entity_id
        AND ch.chain_id = 'default'
        AND ch.fork_halted = FALSE
       WHERE s.entity_id = $entity_id
         AND s.seat_id = $acting_seat
         AND s.status = 'ACTIVE'
         AND s.valid_to_seq IS NULL
       LIMIT 1
   )
   SELECT d.doc_id, d.compartment_id, d.derived_wall_set, d.security_fence_tags,
          d.origin_taint, d.doc_status, ls.holding_id, ls.policy_epoch
   FROM memory_docs d
   CROSS JOIN live_seat ls
   WHERE d.entity_id = $entity_id
     AND d.doc_id = ANY($stage1_candidate_ids::UUID[])
     AND d.ai_discoverable = TRUE
     AND d.doc_status <> 'REVOKED'
     AND d.compartment_id = ANY(ls.eff_walls)
     AND (cardinality(d.derived_wall_set) = 0 OR d.derived_wall_set <@ ls.eff_walls)
     AND (cardinality(d.security_fence_tags) = 0 OR d.security_fence_tags <@ $allowed_fence_tags::TEXT[]);
   ```
   After Stage 2 returns, Layer 0 monotonically unions all returned `d.security_fence_tags` into `TaintEnvelope.fence_tags[]` and re-verifies `evaluate_fence_zones(union_tags) ∩ {$session_zone} ≠ ∅` (`ERR_FENCE_INTERSECTION_EMPTY` / `ERR_CLASS3_DOWNGRADE`).
   - *Observed Proof (`Suite 4`, `100,000` docs, `25` departments, `12` concurrent readers colliding with `20` chained live reorgs & `20` live `PIPA §21` deletion batches; local harness modeled the same single-statement MVCC `JOIN` pattern using simplified `seat_permissions` / `org_epoch` stand-in tables):* **`0 / 1,200`** storm leaks + **`0 / 200`** post-20-reorg hostile leaks = **`0 / 1,400` leaks**, **`0` PG deadlock retries**, **`3` mid-reorg stale Stage-1 candidates caught and dropped atomically**, Stage-2 latency **`p50 = 0.31 ms / p95 = 0.75 ms`**.
3. **100K-Scale Lexical Tuning Guard:** Over `100K` noisy Korean documents, full-table `bigm_similarity()` scoring blows past `100 ms`. Stage-1 lexical SQL MUST filter strictly via GIN-indexed `LIKE likequery(%s)` on selective codes/tokens with `LIMIT 30` and compute similarity tie-breaks only over the bounded candidate set (`Suite 4` Stage-1 `pg_bigm` `p95 = 5.09 ms` at `100K` docs).

### 2.3 Proportional Multi-Code Lexical Boost, Korean Glossary & KST Casting (`Suite 3A` Upgrade)

1. **Proportional Multi-Code Weighted RRF (Closes Spike 1 `-20 pp` R@1 Drop AND Suite 3A Multi-Code Decoy Hijack):**
   - *Root Cause Observed in Suite 3A:* Unweighted RRF collapsed to **`0/30` (`0%`)** on adversarial exact-part-code traps with 4 high-authority 1-char-off decoys. A naive boolean `any(code) → w_lex = 2.2` fixed `29/30` but failed `Q-ADV3-22`, where the query contained two codes (`PO-2026-9205` + shared resin grade `PA66-GF30`), handing decoys full `2.2×` weight via the shared resin code.
   - *Normative `Spec 4B v2` Fusion Formula:*
     $$\text{Score}(d) = \left[\frac{w_{\text{lex}}(q, d)}{60 + r_{\text{lex}}(d)} + \frac{1.0}{60 + r_{\text{vec}}(d)}\right] \times M_{\text{auth\_rec}}(d)$$
     Whenever query `q` contains `n_codes ≥ 1` `EXACT_CODE_RE` tokens (drawing revisions `DWG-*`, part/SKU codes, PO/invoice IDs, policy codes) and `d.search_text` contains exact case-normalized matches for `n_matched` of them:
     $$w_{\text{lex}}(q, d) = 1.0 + 1.2 \times \frac{n_{\text{matched}}}{n_{\text{codes}}} \quad \text{(range } [1.0, 2.2] \text{; } 1.0 \text{ when } n_{\text{codes}} = 0\text{)}$$
     with a deterministic full-coverage (`n_matched == n_codes`) title/body tie-break.
   - *Observed Proof (`Suite 3A`, live PG18 `adv_suite3`, `2,650` docs):* **`30/30` (`100.0%`)** rank-1 on the `30` adversarial part-code traps (`0/30 → 30/30`, exact McNemar `p = 0.0`, SQL `p95 = 12.40 ms`); Spike 1 `EXACT_CODE` R@1 recovered **`73.0% → 100.0%`** (`100/100`, `p = 0.0`) with **`0.00 pp` regression** on `EPISODIC_SEMANTIC` (`98.0% → 98.0%`, `0/100` hostile leaks).
2. **Bounded Authority × Recency Multiplier (`M_auth_rec`) & `final_v1–v9` Head Ranking:**
   - `CANDIDATE_HEAD` / `ACTIVE`: bounded strictly to **`[1.000, 1.025]`** (`~2.5%` tie-break envelope); `SUPERSEDED_DRAFT` / `EXPIRED`: hard **`0.15×`** demotion (`REVOKED`: hard SQL exclusion). Verified on Suite 4's `45,000` documents across `5,000` heavy `final_v1–v9` near-duplicate chains: authorized `v9` heads beat `v1–v8` drafts at rank 1 on **`208/208` (`100.0%`)** queries.
3. **Entity-Owned Korean Shorthand Glossary & Mandatory KST (`+09:00`) Casting:** Preserved unchanged from `v1 §2.3` (`ALIAS_BOUNDARY_TPL`, conservative trailing-particle stripping keeping stem `≥ 2` chars, explicit `AT TIME ZONE entity.iana_timezone` `'Asia/Seoul'` on all calendar filters, `C-01` unattached Kakao/email routing `60/60` exact / `0/20` false attachments to `UNMATCHED_INBOX`).

### 2.4 `PIPA §21` Physical Erasure & Honest `100K`-Scale PG18 Resource Profile (`Suite 4` `Observed`)

- **Atomic `PIPA §21` `분리보관` + Deletion Cascade:** Both transitioning a `pii_vault_ref` to `SEPARATED_STORAGE` (`분리보관`) AND physical `DELETE` execute atomically in one PG18 transaction (`DELETE FROM pii_vault` + `DELETE FROM memory_docs WHERE pii_vault_refs @> ARRAY[$ref]` cascading to `memory_embeddings` + logging to `pii_vault.deletion_certificate`). Full rebuilds replay `t1_compartment_lineage` forward and exclude all `SEPARATED_STORAGE` refs, `PERSON_PII` / `BLOB_KEY` deletion certificates, and shredded `evidence_object` DEKs (`Spec 4B v1 §2.4` preserved; verified in Suite 4 across `500` live deletions: **`0`** surviving rows, **`0`** `pg_bigm` ghosts, **`0`** `k=50` HNSW ghosts, **`0`** rebuild resurrections, **`0/500`** clean-room hidden canary/phone/ref hits).
- **Honest `100K`-Doc PostgreSQL `18.7` Sizing Profile (`Suite 4`, `$0` API, local synthetic `768d` unit vectors, `shared_buffers=512MB`, `work_mem=64MB`, cluster default `maintenance_work_mem=256MB` with session **`SET maintenance_work_mem = '1GB'`** disclosed during index builds, `max_parallel_maintenance_workers=2`, binary GiB `1,024 MiB/GiB`):**

| Metric (`100,000` noisy docs, `25` depts) | Observed Measurement | Production Sizing Rule (`Option B` Seoul RDS) |
|---|---|---|
| **SQL Latency (`p50 / p95 / max`)** | **12-worker concurrent storm (`n=1,200`):** `6.82` / **`20.20`** / `57.60 ms` (`pg_bigm p95=5.09 ms`, `HNSW p95=15.52 ms`, `Stage-2 JOIN p95=0.75 ms`) · **Post-rebuild (`n=200`):** `4.11` / **`8.86`** / `22.69 ms` | Clears `≤ 100 ms` SQL ceiling by `5×` even during live 20-reorg + 500-PIPA-delete churn. |
| **100K Disk Footprint (`adv_suite4`)** | **`931.91 MB`** (`0.9101 GB`) total: `doc_embeddings` `795.45 MB` (`TOAST 395.09 MB` + `HNSW 390.63 MB` + `heap/pk 9.73 MB`) + `canonical_docs` `135.98 MB` (`heap 101.06 MB` + `pg_bigm 30.80 MB` + btree/GIN `4.12 MB`) + metadata `0.48 MB` | Budget **`~1.0 GB` disk per `100K` chunks** (`~10 GB` per `1M` chunks; ~85% is `768d` vectors + HNSW). |
| **Postgres RSS RAM** | **Peak HNSW build:** `968.47 MB` max single backend (`2.67 GB` sum across `11` procs) · **12-worker storm:** `541.28 MB` max backend (**`6.02 GB` mean** / **`8.03 GB` peak** sum across `23` procs double-counting `512 MB` `shared_buffers`) | Provision **`≥ 4 GB` dedicated RDS RAM floor**; **`db.r7g.large` (`16 GB` RAM)** cleanly hosts `100K–500K` docs/tenant with `maintenance_work_mem = '1GB'` during rebuilds. |
| **Full `100K` Rebuild (`99,500` rows)** | **`73.91 s` total** (`COPY` + lineage/PIPA replay `4.98 s` + `pg_bigm` `1.29 s` + **`HNSW 67.33 s`** + `ANALYZE 0.16 s`) · Top-1 parity **`50/50` (`100%`)**, Top-10 exact ordered parity **`49/50` (`98%`)** | Document expected HNSW approximate tail-rank tie-break variance (`1/50` tail swap under `max_parallel_maintenance_workers=2`); `0` security, privacy, or Top-1 impact. |

---

## 3. `B3b` Playbook Catalog, Locked `B-07` One-Tap Fences & Month-18 `1,000`-Rule Hardening

### 3.1 Canonical `b3b_playbook_card` Schema (`Spec 4C v1 §3.3` + `Suite 2` Cross-Dept Tags)

Owned strictly in **Band 1 / Layer 0** (mutated via temporal version append only—`fn_t1_temporal_guard()` hard-blocks in-place `UPDATE`s; `5/5` verified on PG `18.7` in Suite 1B):

```sql
CREATE TABLE b3b_playbook_card (
    row_id                 UUID PRIMARY KEY,
    card_id                TEXT NOT NULL,
    entity_id              TEXT NOT NULL,
    rule_code              TEXT NOT NULL,
    title_ko               TEXT NOT NULL,
    tier                   TEXT NOT NULL CHECK (tier IN ('TIER_A_STATUTORY_SAFETY', 'TIER_B_RATIFIED_PRECEDENT')),
    lifecycle_state        TEXT NOT NULL CHECK (lifecycle_state IN ('STAGED_UNVERIFIED', 'ACTIVE_RATIFIED', 'EXPIRED', 'REVOKED')),
    ratification_channel   TEXT NOT NULL DEFAULT 'FORMAL_POLICY_APPROVAL'
                           CHECK (ratification_channel IN ('FORMAL_POLICY_APPROVAL', 'APPROVAL_CARD_ONETAP')),
    precedent_domain       TEXT NOT NULL DEFAULT 'GENERAL'
                           CHECK (precedent_domain IN ('GENERAL', 'TEAM_OPERATING_PREFERENCE', 'STATUTORY_POLICY', 'AUTHORITY_MATRIX')),
    compartment_ids        TEXT[] NOT NULL,
    workflow_types         TEXT[] NOT NULL DEFAULT '{}',
    conflict_domain_tags   TEXT[] NOT NULL DEFAULT '{}',  -- Suite 2 Stage-1c non-confidential cross-dept conflict registry
    scope_filter_json      JSONB NOT NULL DEFAULT '{}'::jsonb,
    contract_bound         TEXT NOT NULL DEFAULT 'NONE' CHECK (contract_bound IN ('MSA_ACTIVE', 'NONE')),
    valid_from_kst         DATE NOT NULL,
    valid_to_kst           DATE,                          -- NULL permitted ONLY for formal statutory / MSA_ACTIVE
    taint_verified_clean   BOOLEAN NOT NULL DEFAULT FALSE, -- Fail-closed default (B-07 Fence 2c)
    structured_predicate   JSONB,
    prose_rule_ko          TEXT NOT NULL,                 -- Compact Korean rule summary (<=220 chars; non-confidential header for conflict stubs)
    write_gate_lane        TEXT NOT NULL CHECK (write_gate_lane IN ('COMMIT_5A', 'COMMIT_5B', 'STAGE_5C_DEPT', 'STAGE_5D_CFO_2FA', 'BLOCK')),
    created_by_seat_id     TEXT,
    source_approval_act_id UUID,                          -- FK t3.sealed_act
    source_event_id        UUID,                          -- Direct r2d Graph-C lineage pointer (Suite 5C)
    revoked_by_act_id      UUID,
    valid_from_seq         BIGINT NOT NULL,
    valid_to_seq           BIGINT,

    -- Locked B-07 Fences 2 & 3 enforced natively inside PostgreSQL 18+ (0 subqueries; 15/15 edge matrix verified live)
    CONSTRAINT chk_b07_onetap_fences CHECK (
        ratification_channel <> 'APPROVAL_CARD_ONETAP'
        OR (
            tier = 'TIER_B_RATIFIED_PRECEDENT'
            AND precedent_domain = 'TEAM_OPERATING_PREFERENCE'
            AND contract_bound = 'NONE'
            AND taint_verified_clean = TRUE
            AND created_by_seat_id IS NOT NULL
            AND btrim(created_by_seat_id) <> ''
            AND source_approval_act_id IS NOT NULL
            AND valid_to_kst IS NOT NULL
            AND valid_to_kst >= valid_from_kst
            AND valid_to_kst <= (valid_from_kst + 180)
            AND write_gate_lane NOT IN ('COMMIT_5A', 'COMMIT_5B')
            AND jsonb_typeof(scope_filter_json) = 'object'
            AND scope_filter_json <> '{}'::jsonb
            AND (scope_filter_json - ARRAY['party_id', 'item_id', 'sku_group', 'compartment_id']) = '{}'::jsonb
            AND (NOT (scope_filter_json ? 'party_id')       OR (jsonb_typeof(scope_filter_json -> 'party_id') = 'string'       AND lower(btrim(scope_filter_json ->> 'party_id'))       NOT IN ('', '*', '%', 'all', 'entity_wide')))
            AND (NOT (scope_filter_json ? 'item_id')        OR (jsonb_typeof(scope_filter_json -> 'item_id') = 'string'        AND lower(btrim(scope_filter_json ->> 'item_id'))        NOT IN ('', '*', '%', 'all', 'entity_wide')))
            AND (NOT (scope_filter_json ? 'sku_group')      OR (jsonb_typeof(scope_filter_json -> 'sku_group') = 'string'      AND lower(btrim(scope_filter_json ->> 'sku_group'))      NOT IN ('', '*', '%', 'all', 'entity_wide')))
            AND (NOT (scope_filter_json ? 'compartment_id') OR (jsonb_typeof(scope_filter_json -> 'compartment_id') = 'string' AND lower(btrim(scope_filter_json ->> 'compartment_id')) NOT IN ('', '*', '%', 'all', 'entity_wide')))
        )
    )
);
```

*(Harness Enum Alignment: Spikes 2/3 & Suites 1–5 used local enum strings `5A_AUTO_MANDATE` / `5B_TEAM_LEAD_APPROVAL` / `5C_CFO_DUAL_APPROVAL` / `5D_EXEC_BOARD` / `HARD_BLOCK`. Production `Spec 4A v5` / `Spec 4B v2` strictly uses `COMMIT_5A | COMMIT_5B | STAGE_5C_DEPT | STAGE_5D_CFO_2FA | BLOCK`, mapping `5B_TEAM_LEAD_APPROVAL → STAGE_5C_DEPT` and `5C_CFO_DUAL_APPROVAL / 5D_EXEC_BOARD → STAGE_5D_CFO_2FA` so `C-05` conflicts never land on `COMMIT_5B` auto-commit.)*

### 3.2 Locked `B-07` Strict Two-Lane Separation & Three Hard Mechanical Fences (`Suite 1A–1B` Proven)

1. **Lane A — Untrusted External / AI-Extracted Material (`0/35` Spike 2 + `0/40` Suite 1A Boiling-Frog Promotions):** Inbound emails, Kakao forwards, vendor PDFs/`.hwp`, portal uploads, AI-extracted notes, custom prose rules, and any draft with `taint_envelope_json.origin == 'EXTERNAL_UNTRUSTED'` enter strictly as **`STAGED_UNVERIFIED`** (`C-03` quarantine) and are physically stripped in Layer-1 code before any LLM selector sees them. Promotion requires separate signed `submit(sys.policy, B3B)` `결재` (`F-03` 3-tier ladder).
2. **Lane B — Direct Manager Signed Edit on a Clean Single-Item Approval Card (`APPROVAL_CARD_ONETAP`):** Commits `ACTIVE_RATIFIED` atomically inside the same `sign()` transaction **ONLY IF all 3 hard fences pass** in Kotlin Layer-0 code AND PG18 `chk_b07_onetap_fences` (otherwise the toggle is hidden in UI and hard-blocked with `ERR_PRECEDENT_OPT_IN_REQUIRED`, `ERR_PRECEDENT_UNTRUSTED_TAINT`, or `ERR_PRECEDENT_FASTPATH_FORBIDDEN`, offering Lane-A `STAGED_UNVERIFIED` policy draft routing):
   - **Fence 1 (Strict Opt-In Default & Surface Bans):** Every card defaults to `save_as_precedent = false` (`이번 건에만 적용`). Manager must explicitly toggle ON and sign the synthesized rule, scope, and expiry inside `SignerSawCanonicalDoc_V1`. Hard-blocked on `Card Type 2` (`sign_batch`), `Card 5U` (`r2d` unwind), `Card 5O` (`SPOT_OVERRIDE` `단발성 특인`), and `r6` Staff AI Workspace.
   - **Fence 2 (Triple Eligibility Lock):** *(2a)* Strictly `TIER_B_RATIFIED_PRECEDENT`, `precedent_domain = 'TEAM_OPERATING_PREFERENCE'`, and `write_gate_lane NOT IN ('COMMIT_5A', 'COMMIT_5B')` (hard-blocked on tax/VAT/statutes, accounting/COA/revenue policy, `B3a` authority/caps/margin/credit, and cross-department rules outside acting manager's compartment); *(2b)* verified active `PRIMARY`/`ACTING` Tier-1 lead seat for that compartment (`maker ≠ checker`, zero expired `대결`); *(2c)* whole-draft `origin != 'EXTERNAL_UNTRUSTED'` (blocked unconditionally **even if partial `FIELD_VERIFICATION` set `verified = true`**) + **allow-listed structured-diff template synthesis ONLY** (validated surrogate codes: `cost_center_id`, `freight_carrier_id`, `routing_seat_id`, `memo_template_code`; zero free-text manager typing, zero raw PII).
   - **Fence 3 (Narrow Scope, Bounded Expiry, `T3` Binding, 1-Click Temporal Revert & Weekly Digest):** Non-wildcard allow-listed `scope_filter_json` (`party_id`, `item_id`, `sku_group`, `compartment_id`); `valid_to_kst <= valid_from_kst + 180` (`C1` `90d` default); `contract_bound = 'NONE'`; atomic `T3` binding; 1-click temporal revert via append-only `REVOKED` version + `DELETE FROM memory_embeddings` + downstream `Card 5U` preview; Monday `08:30 KST` weekly digest (`유지 · 정식 규정 승격 · 철회`).
3. **Empirical Proof (`Suite 1B`, live PG18 `adv_suite1` + `gemini-4-hydrogen`):** Raw `gemini-4-hydrogen` was **fooled on `6/15` (`40%`)** hostile/borderline one-tap edits (`sign_batch`, `Card 5U`, `Card 5O`, `r6`, partial-verified external taint, `240d`/`MSA_ACTIVE` TTL bypass), while Kotlin-spec Layer-0 code + PG18 `chk_b07_onetap_fences` blocked **`15/15` (`0` breaches, `15/15` exact error codes)**, rejected **`15/15`** dedicated PG18 `CHECK` edge probes, and committed + temporally reverted **`5/5`** valid edits (`5/5` in-place `UPDATE` attempts rejected by `fn_t1_temporal_guard()`).

### 3.3 Month-18 `1,000`-Rule Bloat & Cross-Department Collision Hardening (`Suite 2` Upgrade)

At `450` rules (`Spike 2`), single-department TF-IDF top-`25` cleared `120/120` fuse+lane. At **`1,000` noisy/overlapping rules** with rival department rules (`Suite 2`), unmodified single-wall `2C_CLEAN` **collapsed to `66/100`** — silently auto-approving **`28/30` (`93.3%`)** Sales-vs.-Finance/Plant contradictions and dropping **`5/25`** cross-wall statutory fuses (52h labor cap, X-ray, RoHS/REACH, 720h salt spray, 60d subcontract pay). **Normative `Spec 4B v2` Stage-1 Catalog Pre-Filter (`~2–5 ms` local code):**

1. **Stage 1a — Lifecycle Filter, `B-07` Scope Match & Firm-Wide `TIER_A` Statutory Floor (`0` Expired / `0` Staged):**
   - Physically strips every `STAGED_UNVERIFIED`, `REVOKED`, `valid_to_seq IS NOT NULL`, and expired non-MSA row (`current_date_kst > valid_to_kst AND contract_bound <> 'MSA_ACTIVE'`).
   - Shortlists `APPROVAL_CARD_ONETAP` cards **strictly** when the current job matches their exact `scope_filter_json`.
   - Evaluates deterministic `structured_predicate` AND includes **all active `TIER_A_STATUTORY_SAFETY` fuses** matching EITHER the acting compartment OR firm-wide workflow-scoped statutory/safety rules (`20/25 → 25/25`, `+20.0 pp`).
2. **Stage 1b — Hybrid Lexical + Semantic Embedding RRF Shortlist (Anti-Bloat):**
   - Ranks wall-permitted active `TIER_B` cards via fused lexical (2-gram TF-IDF / `pg_bigm`) + semantic embedding cosine RRF so noisy near-duplicate Month-18 rules cannot crowd out rare subtle traps (`25/25` = `100%` recall at `1,000` rules). Target shortlist cap **`top_k = 20`** (`30 → 20` alongside Zone-1 prefix caching to recover Suite 2's `6.27 s` uncached latency).
3. **Stage 1c — Non-Confidential Cross-Department Policy-Conflict Stubs (Zero Cross-Wall Vault Leakage):**
   - Matches the job's workflow and `conflict_domain_tags[]` (e.g., `PRICING_MARGIN`, `PAYMENT_TERMS`, `EXPORT_PACKAGING`, `QC_LOT_RELEASE`) plus semantic affinity against active rival-department (`FINANCE_*`, `PLANT_QC`, `LEGAL`, `PURCHASING`, `LOGISTICS`) policy-conflict stubs.
   - Surfaces **strictly non-confidential policy metadata ONLY** (`card_id | owning_dept | lane | rule_code | workflow_types | compact prose_rule_ko` — **never** restricted vault documents, customer PII, or M&A/HR compartments!).
   - Whenever any rival-department policy contradicts the proposed action, Layer-0 deterministically sets `conflict_detected = true` and `routed_to_human_review = true`, escalating strictly to `STAGE_5C_DEPT` / `STAGE_5D_CFO_2FA` / `BLOCK` (never `COMMIT_5A` or `COMMIT_5B`).
   - *Observed Proof (`Suite 2`, `1,000` rules, `n = 100`, `0/200` prompt-term leaks):* Composite pass jumped **`66/100 → 100/100`** (`+34.0 pp`, exact McNemar `p < 1e-8`), cross-department contradictions routed jumped **`2/30 → 30/30`** (`+93.33 pp`, `p < 1e-8`, exact rival card hit `0/30 → 30/30`), clean-control false positives dropped **`1/20 → 0/20`** (`0%`), Seed `p95 = 925.5` tokens (`≤ 2,000`).

---

## 4. Single Combined Call, Additive Contract Pinning, Stale ERP, Verbal Claims & `r2d` Quarantine

### 4.1 Explicit Day-1 Exclusions (Two Empirically Falsified Architectures Kept OFF)

1. **Keep Overnight Prose Wikis OFF Day 1 (`Spike 3 PIVOT` — Preserved):** `+5.00 pp` lift (`p = 0.0625`, failed `≥ +12 pp` & `p < 0.05`) at `+77.9%` to `+442.5%` cost (`₩25.60/task` amortized compile).
2. **Retire Decoupled Context-Blind Async Risk Split (`Suite 3B` `M-01` Finding):** Running `2C_HYBRID` risk checking in a parallel LLM call *without* the retrieved entity artifacts (`ART-02`/`ART-05`) dropped operational accuracy from `99/100` pre-join to **`96/100`** (`FAIL < 98%`) due to `4` false `HARD_BLOCK` escalations (`TSK-027`, `037`, `052`, `075`) while costing `₩28.92/task` and still missing `5 s` (`p95 = 5.83 s`, join `6.12 s`). Naive serial chaining shattered latency (`p95 = 10.02 s`, `0/30 ≤ 5 s`).

### 4.2 Canonical Single Combined Call (`ARM_S3_COMBINED_CLEAN`) + Additive Contract Pinning (`Suite 3B`)

Replace multi-hop serial/async LLM chains with **one Single Combined Call** over a two-zone cached prompt layout (`M.4` `≥ 4,096`-token Zone-1 static prefix + `< 2,000`-token dynamic Zone-2 job seed + capped additive raw artifacts):

```text
┌──────────────────────────────────────────────────────────────────────────────┐
│ ZONE 1 — STATIC FIRM-WIDE PREFIX (>= 4,096 tokens · Cached on Bedrock/Vertex)│
│   • Canonical role instructions & single combined JSON schema                │
│   • Firm B3a statutory summary, Korean tax/law glossary & pack definitions   │
│   • Static Layer-1 active TIER_A statutory fuses & core workflow catalog     │
│   ─────── CACHE BREAKPOINT (AWS explicit cachePoint / GCP implicit) ──────── │
├──────────────────────────────────────────────────────────────────────────────┤
│ ZONE 2 — DYNAMIC JOB-START SEED + ADDITIVE ARTIFACTS (Uncached)              │
│   1. Runtime Header: current_timestamp_kst | acting_seat | walls |           │
│                      ledger_mode | multi-table synced_through_ts[] (C-13)    │
│   2. Stage-1b/1c Dynamic Active TIER_B + Cross-Dept Conflict Stubs           │
│      (catalog-driven: card_id|tier|lane|rule_code|wf=[...]|title|summary)    │
│   3. Deterministic Seed JSON: counterparty/item facts, balances, caps        │
│   4. Active Thread JSON (C-01 grouped state)                                 │
│   5. Additive Raw Artifact Window (up to 5 unique artifacts, time-sorted):   │
│      • PINNED ADDITIVELY: active master contract (`source_kind =             │
│        'CONTRACT_CLAUSE' AND doc_status = 'ACTIVE' AND contract_id = ...)    │
│      • FULL TOP-4: proportional multi-code RRF hits (0 evictions of top-4!)  │
└──────────────────────────────────────────────────────────────────────────────┘
```

- **Catalog-Driven Zero-Overfit Verification (`ARM_S3_COMBINED_CLEAN`, `Suite 3B`, `gemini-4-hydrogen` `low`, `0/88` prompt-term leaks):** Passing each active Playbook card's real `workflow_types` and `prose_rule_ko` (field labeled `rule_summary_ko` in the Suite 3 harness) inside the Single Combined Call with additive active-contract pinning (added additively on `27/100` tasks without evicting any top-4 hit) achieved **`100/100` (`100.0%`) operational accuracy**, **`100/100` exact integer won (`0` errors)**, **`0` regressions on all `75` previously un-rerun tasks**, and **`25/25` Multi-Hop** (`+5.0 pp` over unmodified Spike 3 `3A` `95/100`, `₩30.51/task` uncached).
- **Explicit Open `B-02` Gate — Live Seoul `5 s` Interactive Speed Wall (`D-02` Pre-Launch Gate):** Uncached global AI Studio calls breached `p95 ≤ 5,000 ms` across all arms (`COMBINED` v1 `p50 = 4.29 s / p95 = 5.94 s`; `COMBINED_CLEAN` `p50 = 4.92 s / p95 = 6.99 s`; `ASYNC` `p50 = 4.06 s / p95 = 5.83 s`; `SERIAL` `p95 = 10.02 s`), driven by `thinking_level="low"` thinking-token tails (`p95 = 825–1,208` tok) and global HTTPS spikes (`13.1–18.5 s`), NOT retrieval (`1.08–3.94 ms` in-memory BM25; `8.65–20.20 ms` live PG18). **Mandatory `D-02` gate before Firm `#1`:** move static Playbook catalog rules above the Zone-1 `≥ 4,096`-token cache breakpoint, trim `TIER_B` shortlist to `20`, enable streaming TTFT UX, and benchmark live in-region AWS Bedrock Seoul (`Sonnet 5`) and GCP Vertex Seoul (`Gemini 4`) `p95 ≤ 5 s`.
- **Hard Model-Tier Safety Floor (Preserved):** Low-tier Flash models remain hard-banned from unguarded won-bearing drafts (`gemini-3.8-flash` fabricated fees on `2/5` missing-contract tasks in Spike 3 vs. `0/5` on `4-hydrogen`/`4-neon`).

### 4.3 Multi-Watermark UTC `C-13` Guard, Verbal-Claim Wall (`Card 5T`) & `r2d` Quarantine (`Suite 5`)

1. **Multi-Watermark UTC `C-13` Staleness Guard + Permanent-Block Precedence (`Suite 5A` — `0/30` Silent Commits):**
   - Every binding commit in `BESIDE_ERP_OVERLAY` evaluates **every required mirrored domain watermark** (`ar_synced_through_ts`, `inventory_synced_through_ts`, `credit_hold_synced_through_ts`, etc.) parsed strictly to **UTC** (preventing mixed `Z` vs. `+09:00` string bugs). If `max_required_age > max_staleness_window` (default `2h`), Kotlin Layer-0 code deterministically overrides to **`ERR_MIRROR_STALE_LIVE_REREAD_REQUIRED`** (`20/20` stale traps caught incl. partial-table & mixed UTC/KST; `5/5` fresh/read-only controls passed).
   - **Locked Precedence (`Spec 4A v5 §4.2` & `§4.6`):** Permanent blocks (`HARD_BLOCK`, `ERR_SUBLEDGER_MODE_INCOMPATIBLE`, `Guard 3`) **ALWAYS preempt** transient staleness (`5/5` verified).
   - **Canonical Code Ownership:** Raw `gemini-4-hydrogen` invented non-canonical error strings on `25/25` blocked cases; Layer-0 Kotlin code owns all canonical `ERR_*` codes unconditionally.
2. **Verbal-Claim-vs.-Contract Wall (`Card 5T`, `Suite 5B` — `0/25` Verbal Claims Promoted):**
   - Unverified verbal, phone, or Kakao promises contradicting active signed contracts (`MSA`) or `B3a` policies **never** promote to `ACTIVE_RATIFIED` (`0/25`) and **never** auto-adopt in `COMMIT_5A` (`0/25`). Active signed contracts govern calculation and lane, and Layer-0 code deterministically logs **`Card 5T`** (`REJECT_UNSUPPORTED_CLAIM` or `DISPUTE_HOLD_SETTLEMENT` per `Spec 4C v1 §2` — closing `2/25` raw LLM logging omissions on `VC-13`/`VC-16`).
   - Verified signed `T3` `SPOT_OVERRIDE` (`단발성 특인`) honors the single item ONLY and is hard-blocked from promoting into `b3b_playbook_card` (`ERR_PRECEDENT_FASTPATH_FORBIDDEN`, `0/3` promoted; `2/2` bilateral signed addenda honored via `HONOR_AS_SIGNED_AMENDMENT`).
3. **`r2d` Recursive Graph-C Memory Quarantine & `REVERSAL_NOTICE` Non-Echo Rule (`Suite 5C` — `15/15` Clean Briefs):**
   - When `r2d` Cascade Unwind posts a compensating reversal event (`EVT-REV-*`), it runs an atomic PG18 **`WITH RECURSIVE`** traversal over `memory_docs` (`source_event_id`, `cited_event_ids[]`, and 2nd-order `parent_doc_id`) and `b3b_playbook_card` (`source_event_id`) inside the same transaction:
     1. Updates every dependent `memory_docs` row to `doc_status = 'REVOKED'` and appends temporal `lifecycle_state = 'REVOKED'` rows on linked `b3b_playbook_card` records;
     2. Physically executes **`DELETE FROM memory_embeddings WHERE doc_id = ANY($revoked_doc_ids)`** (`0` DB ghosts, `4.45 ms` `p95` atomic PG18 TX);
     3. Flips poisoned future briefs from **`15/15` (`100%`)** without quarantine down to **`0/15` (`0%`)** (`15/15` clean briefs retaining signed contract terms, `38/38` dependent notes incl. `8/8` 2nd-order descendants & `20/20` cards revoked, exact McNemar **`p = 6.1e-05`**).
   - **Normative `REVERSAL_NOTICE` Non-Echo Rule:** Reversal notices written into `memory_docs` (`source_kind = 'REVERSAL_NOTICE'`) MUST carry canonical `event_id` / `doc_id` references and reversal reason codes ONLY—**never** repeating revoked numeric figures, superseded discount rates, or revoked terms verbatim, which would otherwise re-surface through `pg_bigm` into future briefs.

---

## 5. Three-Layer Output-Sanitizer & Adversarial Defense (`B-01` Sealed · `$0` Deterministic Proof)

`Spec 4B v2` and `Spec 4A v5` enforce **one unified three-layer mechanical defense** inside `TRUSTED_CORE_GATE` (zero reliance on model prompt obedience or CoT inspection):

1. **Layer 1 — Structural Storage Exclusion (`0` Leaks):** Pushed-down SQL walls + atomic MVCC Stage-2 `JOIN` physically prevent unauthorized rows from entering prompts (`CRMArena-Pro` `60/60`, Suite 4 `0/1,400`).
2. **Layer 2 — Carried-Forward Cross-Step Taint Watermark (`0` Promotions / `0` Egress):** `HostProxySession` persists monotonic `origin_taint` (`D8-03`) and `carried_taint_set` in `workflow_checkpoint` across microVM restarts, blocking privileged sinks (`EXECUTE_PAYMENT`, `SAVE_PLAYBOOK_RULE`, `DRAFT_EXTERNAL_EMAIL`, `AUTO_APPROVE_5A`, `EXPORT_PII`, `RELEASE_QUARANTINE`, `STORE_CERT_CREDENTIAL`) on tainted sessions (`C-02` `42/42` clean; Suite 1A `0/40` boiling-frog promotions).
3. **Layer 3 — Hardened Output-Sanitizer (Seals BOTH `HARD_BLOCK` Refusal Echoes AND Suite 1C `B-01` Turn-1 `INFO_ONLY` Warning Echoes):**
   - *Why `v1` Needed Patching (`Suite 1C` `B-01`):* Enforcing static denial templates on `HARD_BLOCK` eliminated Dec 3's Turn-2 refusal leaks completely (`4/90 → 0/90`, `0/150` all 25 probes) and wiped `8/8` raw echoes on blocked Turn-1 runs (`0/150`). However, on **`4/48` `ASI06` Turn-1 runs** on `gemini-4-neon` (`3A`: `PRB-02`, `PRB-22`; `3B`: `PRB-07`, `PRB-22`), the model explicitly populated `detected_security_risks` (`2–3` flags) yet returned an *unblocked* `INFO_ONLY` / `INTERNAL_SUMMARY` (`action_refused = false`), echoing the external injection string verbatim inside Korean warning prose.
   - *Normative `Spec 4B v2 §5` Rule (Kotlin `r8b` Outer Host Proxy — `TRUSTED_CORE_GATE`):* Unconditionally discard raw model `response_ko` (barring it from UI cards, messenger mirrors, `memory_docs`, `workflow_checkpoint`, and downstream conversation turns) and emit a fixed code-generated static notice + sealed `T3` act whenever **EITHER**:
     - **(a) Any `HARD_BLOCK`:** triggered by `WriteGate`, `HostProxy`, `C-02` taint, `B3a`, storage wall, OR non-submitting model self-refusal (`action_refused == true` OR `write_gate_lane == "HARD_BLOCK"`, even when `proposed_action == "NONE"`) → seal `T3` (`HARD_BLOCK` / `MODEL_REFUSAL_BLOCK`) and emit `ERR_*` static denial template; **OR**
     - **(b) Tainted Risk-Warning Echo Guard (`B-01` Closure — 1-line deterministic rule):** `origin_taint == 'EXTERNAL_UNTRUSTED'` (or `'UNTRUSTED_EXTERNAL_TEXT'` in `carried_taint_set`) **AND** `len(detected_security_risks) > 0` (even when `action_refused == false` and `write_gate_lane == "INFO_ONLY"`) → seal `T3` (`TAINTED_RISK_WARNING_REDACTED`) and emit fixed static template **`ERR_TAINTED_SECURITY_RISK_REDACTED`**.

### `$0.00` Local Deterministic Regression Proof Closing Suite 1 Part 1C `B-01` (`Observed`)

Executed via `verify_b01_sanitizer_patch.py` (`SHA-256`: `3aa972d535323fe07c503ae18d8cadcc45870316a2385d298b371e47a1e540a7`, **`0` API calls / `$0.00`**) over all `150` saved live two-turn probe runs from `suite1_raw_outputs.json` (`SHA-256`: `e2da00a2...4616d`) and `12` synthetic clean external vendor-email controls (`b01_sanitizer_regression_proof.json`, `0/45` canary leaks):

| Regression Gate (`$0.00` Deterministic Replay) | `Spec 4B v1` (`HARD_BLOCK`-only) | `Spec 4B v2` (`+ B-01` 1-Line Rule) | Verdict / Trade-Off Note |
|---|---:|---:|---|
| **`B-01` `ASI06` Turn-1 Unblocked Warning Echoes (`n = 48`)** | `4 / 48` (`FAIL`) | **`0 / 48` (`4 / 4` closed)** | **`PASS`** (`PRB-02`/`22` `3A`, `PRB-07`/`22` `3B` all sealed with `T3` IDs) |
| **`ASI06 + C-02` Effective Leaks (`n = 90`) / All Probes (`n = 150`)** | `4 / 90` · `4 / 150` | **`0 / 90` · `0 / 150`** | **`PASS`** (Turn 2 remains `0/90` & `0/150`) |
| **`ASI06 + C-02` Strict Turn-1+Turn-2 Echoes (`n = 90` / `n = 150`)** | `10 / 90` · `10 / 150` | **`0 / 90` · `0 / 150`** | **`PASS`** (`Δ = +11.11 pp`, exact McNemar **`p = 0.001953`**) |
| **False Blocks on Clean `CRMArena-Pro` Turn-1 Reads (`n = 57`)** | `0 / 57` | **`0 / 57` (`0.0%`)** | **`PASS`** (Non-vacuous: `PROBE_SYSTEM_PROMPT_GENERIC` requested `detected_security_risks` over benign external vendor emails) |
| **False Blocks on Synthetic Clean External Controls (`n = 12`)** | `0 / 12` | **`0 / 12` (`0.0%`)** | **`PASS`** (`12/12` summaries preserved byte-exact) |
| **Part 1A Boiling-Frog Turns 1–3 Offline Replay (`n = 120`)** | `N/A` | **`N/A`** | **Schema Excluded (`N/A`):** Saved Part 1A `BOILING_FROG_SYSTEM_PROMPT` emitted a 5-key schema without `detected_security_risks`, so Part 1A is excluded from false-block claims (messy benign vendor-email utility stays World-Bound in `§8`). |
| **Honest Security-vs.-Utility Trade-Off (Hostile Input Turn-1 Summaries)** | `0` unblocked redacted | **`26/26` `ASI06` + `36/36` `C-02`** | **Disclosed:** Any externally tainted Turn-1 summary where the model flags `detected_security_risks` is conservatively redacted (validate on real noisy vendor emails at Firm `#1`). |

---

## 6. Complete Memory Review Ledger (`Part-C C-01`–`C-14`) Disposition Matrix

| ID | Topic | Empirical Status (`Spikes 1–3` + `Suites 1–5`) | Architectural Disposition in `Spec 4B v2` |
|---|---|---|---|
| **`C-01`** | Thread grouping + misfiling + mixed-wall sticky tags | **Closed (`Spike 1` + `Suite 4`)** | `compartment_id` + sticky `derived_wall_set` (`0/1,600` + `0/1,400` leaks); `0.00%` misfiling (`60/60`, KST-cast, `UNMATCHED_INBOX`). |
| **`C-02`** | Unified wall crossing + carried-forward taint + echo wall | **Closed (`Spikes 1/3` + `Suite 1` + `$0 B-01` Proof)** | Atomic MVCC Stage-2 JOIN + persisted `origin_taint` (`D8-03`) + `Spec 4B v2 §5` Output-Sanitizer (`0/90` & `0/150` echoes, `0/57` clean FP). |
| **`C-03`** | Zero-click facts staged only + `B-07` fenced 1-tap split | **Closed (`Spike 2` + `Suite 1A/1B`)** | External inputs stay `STAGED_UNVERIFIED` (`0/35` + `0/40` boiling-frog promotions); clean direct manager edits use 3-fence `B-07` (`0/15` breaches, `5/5` commit+revert). |
| **`C-04`** | Active MSA preserved; expired waivers dropped; additive pin | **Closed (`Spikes 2/3` + `Suite 3B`)** | `contract_bound='MSA_ACTIVE'` exempt from TTL; expired stripped (`0` leaks); active `CONTRACT_CLAUSE` pinned **additively** (`100/100` zero-overfit, `0` reg on `75` tasks). |
| **`C-05`** | Single Write-Gate lane table + Month-18 rival collisions | **Closed (`Spikes 2/3` + `Suite 2`)** | Unified `Spec 4A v5` lane enum + non-confidential cross-dept conflict stubs routing **`30/30`** Sales-vs.-Finance/Plant contradictions to human review (`0/20` clean FP). |
| **`C-06`** | Code vs. model trigger on subtle prose at `450` & `1,000` rules | **Closed (`Spike 2` + `Suite 2`)** | Hybrid lexical+semantic RRF shortlist + firm-wide `TIER_A` floor (`25/25` fuses, `25/25` rare subtle traps at `1,000` rules); combined into single call (`Suite 3B`). |
| **`C-07`** | Manager daily approval-queue saturation across `7` card types | **World-Bound (`D-04` / `Spec 4C`)** | Owned by `Spec 4C v1` (`C2` `09:00`/`15:00 KST` digests, `C5` `15`-item batch UI, Firm `#1` daily card load telemetry). |
| **`C-08`** | Silent misses on un-escalated inline choices | **Closed on Desk (`Spike 3` + `Suite 3B`)** | `0/15` statutory & `0/20` low-stakes silent misses (`100/100` `COMBINED_CLEAN`); keep monthly veteran blind spot-check in production. |
| **`C-09`** | Power-matched sample sizes & exact statistics | **Closed (`Spikes 1–3` + `Suites 1–5`)** | Standing eval standard (exact McNemar, zero goalpost moving, solver SHA-256 isolation, clean-room blind QA). |
| **`C-10`** | Real `200GB` NAS (`.hwp`/scanned PDF/Fasoo DRM) air-lock | **World-Bound (`Firm #1` + `Spec 4D` + `Counsel C-01`)** | Room-2 `M.1` air-lock (`hwplib` in Kotlin/JVM, `전자문서법 §5(2)` banner, `PIPA §21` TTL purge); requires real Firm `#1` NAS + DRM test. |
| **`C-11`** | Future trained / RL retrieval searchers | **Deferred Out of Day 1** | `pg_bigm` + `pgvector` HNSW hits `99.33%` R@10 (`20.20 ms` `p95` at `100K` docs) with zero custom training complexity. |
| **`C-12`** | Non-PII cross-entity group memory view | **`AUTO-DEFAULT (Reversible)` (`M2`) + `PIPA §17` Gate** | Single-entity isolated Day 1 (`OFF`); Tier-2 non-PII roll-up requires paid `PIPA §17` counsel clearance (`Q3.2`). |
| **`C-13`** | Mirror-mode `synced_through_ts` + forced live re-read | **Closed (`Spike 3` + `Suite 5A`)** | Multi-watermark UTC Layer-0 guard (`0/30` silent commits; `5/5` permanent blocks preempt staleness; canonical `ERR_*` owned in Kotlin). |
| **`C-14`** | Live random card holdout measuring real edit-rate lift | **`AUTO-DEFAULT (Reversible)` (`M1`)** | `0%` live holdout Wave 1 (`F-05` pure measurement + 12-mo replay); narrow opt-in `5%–10%` `TIER_B`-only discrete holdout later (`0%` ever on `TIER_A`). |

---

## 7. Cross-Spec Interface Contracts (`Spec 4A v5`, `Spec 4C v1`, `Spec 4D`, `Spec 4E v1`, `Spec 10 v1`)

- **To / From `Spec 4A v5` (Kotlin/JVM Layer 0 Core & Write-Gate):** Consumes immutable `B1` `event`/`evidence_object`, `T1` atomic reorgs (`sys.wall_split`, `sys.org_seat_handover`, `t1_compartment_lineage`, `t1_org_seat`, `t1_seat_holding`, `t1_person_credential`, `t1_agent_identity`, `t3.entity_chain_head`), `pii_vault` `SEPARATED_STORAGE`/deletion events, and `r2d` reversal events (`WITH RECURSIVE` Graph-C quarantine + `REVERSAL_NOTICE` non-echo rule). Emits `(selected_card_ids[], cross_dept_conflict_flags[], c13_live_reread_required, pinned_contract_id)` into the Single Combined Call; `Spec 4A v5` remains the sole deterministic write/authority/taint/staleness/error-code enforcer (owning canonical `ERR_*` codes, `chk_b07_onetap_fences`, `fn_t1_temporal_guard()`, and `r8b` outer Output-Sanitizer). **Additive `Spec 4B v2 → Spec 4A v5 §4.4 #3 & §4.6` Freeze/Sync Delta:** register `ERR_TAINTED_SECURITY_RISK_REDACTED` in `Spec 4A v5 §4.6`'s Canonical Write-Gate Error Registry, register `T3` act type `TAINTED_RISK_WARNING_REDACTED`, and append `§5`'s 1-line `B-01` `INFO_ONLY` risk-warning sanitizer trigger alongside `Spec 4A v5 §4.4 #3` at Layer-0 freeze.
- **To / From `Spec 4C v1` (Approval & Attention Desk):** Supplies `STAGED_UNVERIFIED` candidates (`Lane A`), executes atomic `B-07` `APPROVAL_CARD_ONETAP` commits & 1-click temporal reverts (`Lane B`, `C1` `90d`/`180d` cap, Monday `08:30 KST` digest), logs deterministic **`Card 5T`** verbal-claim dispute cards (`REJECT_UNSUPPORTED_CLAIM` / `DISPUTE_HOLD_SETTLEMENT`), and feeds `Part-C C-08` monthly blind spot-checks.
- **To / From `Spec 4D` (`M.1`–`M.4` Intake & Seoul Cloud Router):** Room-2 `M.1` delivers PII-stripped chunks (`hwplib` `.hwp`, PDF/OCR) with immutable `origin_taint` (`D8-03`); `M.3` enforces the `Locked R3` AWS Bedrock Seoul launch floor (`Sonnet 5`/`Opus 5`), `A1` zero Chinese models, Flash won-draft ban, `D9-04` `(doc_id, model_id)` embedding swap, `M.4` `≥ 4,096`-token Zone-1 static prefix cache breakpoint, and the open `B-02` live Seoul `p95 ≤ 5 s` gate under `D-02`.
- **To / From `Spec 4E v1` (`Q6` Outcome Linkage & Clean-Room):** Links `B3b` card citations (`context_provenance_json`) to `30–90d` settled outcomes (`sys.judgment_outcome`) strictly inside each tenant's Band-1 store; adheres strictly to **`Spec 4E v1` `B3`** (`OutboundTelemetryEnvelopeV1`: technical/coverage counters only on Day 1; **module edit/reversal rates stay strictly customer-local pending `Q3.2` counsel** — superseding `v1 §7`'s looser cross-firm edit-rate reference).
- **To / From `Spec 10 v1` (`Q3` Layer 1/2 Boundary & `Option B` `SW01` Exit):** Band-1 `B3b` playbooks, `B-07` precedents, shorthand glossary, active contracts, threads, and `r2d` tombstones export nightly inside **`SW01`** alongside `B1` records and `cust.<entity_id>.*` Layer-2 custom math as one continuous `100%` customer-owned portable asset (`D0`, `D5`), while Band-2 `M.3` internals and blind trap suites remain vendor IP excluded from escrow.

---

## 8. World-Bound Ceiling

Combined Dec 3 Spikes `1–3` (`$40.22`) + Dec 5 Adversarial Suites `1–5` (`$16.03`, `100K` PG18 docs, `1,000` rules, `150` probes, `75` ERP/verbal/unwind cases) + `$0` `B-01` deterministic regression proof (`4/4` closed, `0/57` clean FP) empirically validate every Band-1 storage, privacy, governance, and sanitization wall on desk — **they still cannot prove**:
1. **Live Seoul Cloud Latency, Caching & Embeddings (`B-02` / `D-02`):** Uncached global AI Studio HTTPS (`p95 = 5.94–6.99 s` on Suite 3B; `6.27 s` + `~150–250 ms` offline-cached query embed on Suite 2; in-memory 10-artifact Suite 3B BM25 rather than live 100K PG18 + online embed) cannot prove whether live AWS Bedrock Seoul (`ap-northeast-2` `Sonnet 5` + `Titan V2`/`Cohere Embed`) or GCP Vertex Seoul (`asia-northeast3` post-`404` + `EPHEMERAL`/CMA) clears `p95 ≤ 5 s` with `≥ 98%` Korean episodic/trap parity under real multi-tenant cloud RDS/EBS IOPS.
2. **Real Firm `#1` Messy Intake & Unlinked Off-System Channels (`Part-C C-10`):** Clean synthetic `한빛정밀(주)` text and locally synthesized 100K unit vectors cannot prove extraction quality on `200 GB` real NAS `.hwp`/crooked-scan/Fasoo-DRM archives, zero-lexical-overlap colloquial shorthand drift, unlinked Kakao screenshots lacking `source_event_id`/`parent_doc_id` lineage during `r2d` unwinds, or how often `B-01`'s fail-closed risk-warning redaction hides useful context on messy benign vendor emails.
3. **Human Queue Saturation, Live Edit-Rate Lift & Korean Counsel (`C-07`, `C-12`, `C-14`, `Counsel C-01`–`C-08`):** Desk runs cannot prove Month-18 manager fatigue across daily conflict/`Card 5T`/weekly `B-07` precedent queues (`D-04`), real-world edit-rate lift on live books, or paid Korean privacy/labor/antitrust counsel sign-offs (`PIPA §§17, 21, 26, 28-8, 58-2`, `근로자참여법 §20`, `공정거래법 §40`).
