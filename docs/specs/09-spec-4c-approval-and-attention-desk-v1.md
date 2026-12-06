# Spec 4C (v1 · Proposal Mode) — Approval & Attention Desk, Reversibility-First Routing, Fenced Precedents & Outcome-Gated Autonomy

**Lane:** `#1 Architecture Design` · **Phase:** Phase 1 Pure-Architecture Desk Specs (`Step 1.5 — Spec 4C v1`) · **Date:** `2026-12-05`  
**Status:** **`PROPOSAL MODE`** — Zero edits to `state/`, `pages/`, `topic-board/`, `archive/`, `migration/`, or any existing file in `work/`. Every unruled ergonomics choice and rollout threshold sits in Section `0.2` for Jae's explicit sign-off (never silently locked).  
**Aligned Companion Specifications (Read-Only Grounding):** `decisions_and_architecture.md` · `02-spec-4a-layer0-and-write-gate-v4.md` (`Spec 4A v4`) · `06-layer0-gap-closures-v1.md` (`Layer-0 Closure Step 1`) · `08-layer0-approvals-hooks-v1.md` (`Layer-0 Closure Step 3 — Approvals Hooks`) · `04-spec-4b-memory-and-context-engine-v1.md` (`Spec 4B v1`) · `2026-12-03-modular-catalog-v3-3layer-redline.md` (`Catalog v3`) · `2026-12-04-founding-engineer-redline-sheet-v1.1.md` (`Redline v1.1`) · `2026-12-04-design-review-ideal-trace-and-own-the-proof-chat.md`.

> **Evidence & Authority Key**
> - **`Locked`** — Explicitly ruled by Jae in `decisions_and_architecture.md` (`F-01`–`F-06`, `F-09`–`F-12`, `R1`–`R3`, Turn-7 minimal unwind + anti-bloat timing fence, `A-02` compute stance overrule, `A-04` split autonomy ceiling, `B-07` fenced one-tap precedent toggle & external-input quarantine, 2-year no-speculative-work-during-waits rule, zero agent `전결`, zero payment initiation, and zero individual monitoring).
> - **`Working Baseline`** — Reversible operating posture (`F-07` / `R4` Years `1–3` single-firm IP boundary; `Catalog v3` 3-layer split).
> - **`Tentative Baseline`** — Revisit-later commercial baseline (`F-08` pricing structure and `20–30 PM` kill line).
> - **`Observed`** — Directly verified against workspace files, deterministic Python checks (`21/21` `EXPERT_SAMPLED` audit against `Catalog v3`), live PostgreSQL `18.7` DDL/constraint verification (`15/15` tests on `§3.3` and `§4.2`), and `Spec 4A`/`4B` synthetic spike proofs.
> - **`Sourced`** — Verified against primary Korean statutes (`law.go.kr`, `pipc.go.kr`, `scourt.go.kr` via `2026-12-03-b20-statute-audit.md`; still awaiting paid Korean counsel/CPA sign-off `Counsel C-01`–`C-08`).
> - **`Proposal`** — Working `Spec 4C` engineering design or configurable default threshold awaiting Jae's explicit sign-off before production lock.
> - **`Assumption`** — Illustrative desk estimate (e.g., review minutes per card) — **never** measured live field data.
> - **`World-Bound`** — Requires live Firm `#1` traffic (`D-04`), paid Korean Labor/Privacy Counsel (`C-03`), or CPA/auditor sign-off (`Q10`–`Q12`).

---

## 0. Plain-English Top Summary & Open Founder Sign-Off Table (`Proposal Mode`)

### 0.1 Plain-English Top Summary (Under One Page)

Once AI drafting and checking become cheap, **manager attention** — not token cost — is the real bottleneck inside a Korean enterprise. Putting a human screen in front of every AI draft fails twice: routine queues overwhelm department leads, and rare errors induce blind rubber-stamping. This specification defines the **Approval & Attention Desk** — the formal human decision (`결재`) layer above our immutable core record — around four plain principles:

1. **Separate what can be undone from what cannot:** Bounded internal entries (staging accruals before cash leaves, quarantining an internal inventory lot pre-shipment, updating internal CRM stages) can earn commit-first execution checked against bank and tax feeds before month-end close, backed by exact pre-close compensating undo. Irreversible external, cash-out, or statutory binding acts (bank payment files, binding quotes, public tenders, contracts, board resolutions, safety and listed-company disclosures, bank-account edits) stay permanently human-signed. Agents never hold signing authority (`전결`).
2. **Five purpose-built decision cards — fully prepared and leak-proof:** Spending cheap in-Korea compute freely, every material item arrives pre-checked against feeds and active contracts rather than sample-skipped to save tokens. End-user screens show only transaction facts, won impact, primary evidence excerpts, and plain-Korean rationale — never internal rule codes, prompts, model names, or shared-pack mechanics. Cards cover single high-risk reviews (with three mandatory checkboxes), clean multi-item batches (up to 25 homogenous items in one signature), upfront plan approvals (zero speculative work during waits), multi-option trade-off cards (logging declined options and settled outcomes for pure measurement), and exception cards for pre-close unwinds, one-off overrides, and verbal-promise gaps.
3. **Fenced same-day team learning without weakening security:** Outside emails, Kakao messages, and vendor files stay quarantined until separate formal approval. Only when a qualified lead directly edits a clean, untainted card can they opt in (default *"this item only"*) to save a narrow, expiring team operating preference — template-built from allow-listed fields, never touching law or caps, visible in a weekly digest, and reversible in one click.
4. **Honest split across all `21` judgment-heavy add-on modules:** `15` stay permanently read-only (`5`) or draft-only (`10`) by Korean law or irreversible external physics; `6` repeatable operational modules launch as drafts and can graduate sub-actions inside pre-approved spending caps once firm-local settled outcomes prove low error — snapping back to drafts automatically if reversals rise.

**Core vs. Desk boundary:** Signing rules, sliding caps, risk locks, anti-surveillance blocks, and graduation locks live permanently in the core record layer (`§6.1`). Card presentation, queues, digests, veteran spot-checks, and Phase-1 aggregate load counters live in this swappable Desk layer. Five unruled defaults await sign-off below.

---

### 0.2 Open Founder Sign-Off Table (`Proposal Mode` — Recommended Option First)

Every unruled `Spec 4C` ergonomics choice or numeric threshold is listed below in plain words. Nothing in this table is locked until Jae rules.

| # | Decision (Plain Words) | Options & Real Trade-Off | Recommended Option (`Proposal`) | Cost to Reverse |
|---:|---|---|---|---|
| **C1** | **Default Auto-Expiry Window for One-Tap Team Precedents** | One-tap precedents save managers from re-editing the same team preference all week, but stale informal preferences silently corrupt drafts after vendor terms or teams change.<br>• **Option A (90-Day Default, Selectable 30/90/180 Days):** Long enough to span a full quarter without nagging leads, short enough to force a clean keep-or-promote check via weekly digest.<br>• **Option B (30-Day Tight Default):** Lowest stale-rule drift, but forces frequent re-confirmations on stable vendor preferences.<br>• **Option C (180-Day Long Default):** Minimal upkeep, but higher risk of forgotten one-tap overrides lingering half a year. | **Option A (90-day default, 30/90/180-day selector; hard 180-day cap)** — forces formal policy promotion or clean expiry once per quarter. | **Cheap** (`B3a` config) |
| **C2** | **Default Daily Schedule for Routine Approval Digests** | Sending push notifications for every routine draft recreates Kakao-style interruption fatigue; batching too aggressively delays same-day orders.<br>• **Option A (Two Fixed Daily Routine Digests: 09:00 & 15:00 KST):** Statutory deadlines and cash-blocking items interrupt immediately; routine single/batch cards land twice daily (per-approver customizable).<br>• **Option B (Single Daily Digest at 14:00 KST):** Maximum deep-work focus, but morning routine drafts wait 5+ hours.<br>• **Option C (Immediate Push for Every Card):** Zero queue latency, but destroys manager attention protection. | **Option A (09:00 & 15:00 KST routine digests; instant push only for Statutory Deadlines & Cash-Blocking)** — balances same-day flow with focus blocks. | **Cheap** (per-seat preference) |
| **C3** | **Firm-Local Outcome Bar & Auto-Fallback Trigger to Graduate Temporary-Crutch Sub-Actions** | Under the split autonomy ruling, `6` repeatable operational modules launch as drafts and earn bounded sub-action execution strictly from that firm's own settled outcomes.<br>• **Option A (Per-Action-Type Bar: 200 Settled Outcomes [300 for High-Volume Retail/A-S] Across Diverse Counterparties & Exposure Bands Over ≥60 Days, 0 Material Reversals, <0.5% Minor Reversals; Auto-Fallback on ≥1 Material Reversal OR Rolling 30-Day Cumulative Reversal Cap Breach OR >1.0% 30-Day Reversal Rate):** Statistically credible inside one mid-sized firm within 2–4 months while stopping gaming and cumulative drift immediately.<br>• **Option B (Lower Bar: 100 Outcomes / 30 Days):** Faster graduation, higher false-confidence risk before a full billing/warranty cycle settles.<br>• **Option C (Uniform 300 Outcomes / 90 Days Across All 6):** Matches core finance statistical rigor (`<1%` at 95% confidence), but low-volume modules take 12+ months to clear 300 cases. | **Option A (`200` standard / `300` high-volume per action type over `≥60` days with diversity/exposure stratification; instant fallback on `≥1` material reversal, rolling 30-day cumulative won cap breach, or `>1.0%` 30d reversals)**. | **Cheap** (dated `B3a` threshold) |
| **C4** | **When to Turn On Reversible Internal Auto-Commit (`5B`) at Early Customers** | Reversible auto-commit cuts daily clicks sharply, but turning it on before a firm's custom accounting/VAT unwind path is battle-tested risks early trust erosion.<br>• **Option A (OFF in Weeks 1–4 of Side-by-Side; Unlock via CFO Sign-Off Only After Exact Undo Passes Replay):** First 4 weeks clear routine internal AP/accounting via fast bounded batches (`5C`), building trust while validating exact undo against live firm entries before switching internal reversible classes to `5B`.<br>• **Option B (Enable `5B` on Day 1 of Side-by-Side):** Fastest Day-1 click reduction, higher early-trust risk if an unmapped firm quirk needs unwinding in Week 1. | **Option A (Bounded batches Weeks 1–4 → CFO-signed `5B` unlock once exact undo clears firm replay)**. | **Cheap** (per-module flag) |
| **C5** | **Default UI Chunk Size for Multi-Item Batch Cards** | Layer 0 sets a hard security ceiling of `25` items per batch signature, but showing `25` rows on a phone screen may encourage skimming.<br>• **Option A (Default UI Chunk `15` Items; Hard Core Cap `25`, Configurable `5–25` per Firm):** Fits cleanly on one tablet/desktop fold or 2 phone scrolls; calibrate from Firm `#1` live load.<br>• **Option B (Pack Up to Full `25` Immediately):** Fewest total signatures, higher mobile skimming risk. | **Option A (UI default `15` items; Layer-0 hard cap `25`)** — tune directly from Firm `#1` observation. | **Cheap** (UI/config param) |

---

## 1. Reversibility-First Routing & Exact Pre-Close Undo (`r2d` Minimal Cascade Unwind Integration)

### 1.1 Why Reversibility — Not Inbox Sorting — Solves Manager Attention

Human attention does not scale with model intelligence, and human visual checking degrades sharply as AI error rates fall (when `99%` of routine drafts are clean, screeners stop catching the `1%` defect). Treating the Approval Desk merely as a nicer inbox for 150 daily drafts guarantees rubber-stamping. `Spec 4C` (`L2.2` / component `r5`) therefore routes every action on **one physical and legal dividing line**:

1. **Reversible Internal Acts (Eligible to Earn Commit-First + Pre-Close Verification + Exact Undo):** Actions confined inside the company's own records that trigger zero cash transfer, zero external statutory filing, and zero binding third-party offer — e.g., internal AP/accrual staging before payment release, internal `INVENTORY_LOT` quarantine (`AVAILABLE → QUARANTINED`), internal CRM pipeline state updates, or within-par replenishment orders inside a pre-dispatch hold window. Once bounded by human-signed caps and backed by deterministic pre-close undo (`r2d`), these can move from `STAGE_5C_DEPT` to `COMMIT_5B` / `COMMIT_5A` so managers spend their limited minutes on exceptions and real trade-offs.
2. **Irreversible External, Cash-Out, or Statutory Binding Acts (Permanently Human-Signed `5C` / `5D`):** Actions that bind the firm externally, move money, alter statutory tax/legal filings, or create legal/criminal exposure — e.g., releasing CMS payment-run files (`FN-04`), issuing binding quotes (`민법 §527`, `SL-01`), submitting `나라장터` bids (`SL-07`), signing contracts/`인감` (`LG-01`), closing/correcting locked periods (`F-09`), editing payee bank masters (`Guard 3`), `상법 §398` related-party resolutions, `중대재해처벌법` (`LG-04`), or `DART/KIND` disclosures (`LG-07`). **Agents never hold `전결` (`Locked`), and no amount of model progress removes human sign-off on irreversible binding acts.**

### 1.2 Reversibility-First Routing Decision Matrix

Every agent or human action entering `Spec 4C` maps deterministically onto the canonical Layer-0 outcomes from `Spec 4A v4 §4.2` (`02-spec-4a-layer0-and-write-gate-v4.md`) and `Layer-0 Closure Step 1 §2.1` (`06-layer0-gap-closures-v1.md`):

| Routing Lane | Core Outcome / Zone | Entry Criteria (Deterministic — All Must Hold) | Approval Surface (`Spec 4C`) | Post-Commit Check & Undo Path |
|---|---|---|---|---|
| **0. `WORKING_DRAFT`** | Mutable scratch zone outside `B1`/`T3` | Non-binding scratch work (`ActionSpec.history_mode == 'WORKING_DRAFT'`): CRM notes, contract redlines, A/S triage, unsubmitted draft journals. | **Zero approval cards** (`save_draft()` / `discard_draft()`, `Proposal` default auto-TTL `90d`). | Freely editable; zero `T3` lock churn; promotes to `submit()` only at a binding/decision milestone. |
| **1. `COMMIT_5A`** | `COMMIT` (`authority_basis = 'MANDATE_AUTO'`) | Matching `5D`-signed `b3a_blanket_mandate` + sliding-window `quota_counter` (`SLIDING_24H`/`7D`/`30D` + counterparty & exposure-group caps); `ActionSpec.is_binding_external_contract == false`; `oracle_class ∈ {EXTERNAL_ORACLE, INTERNAL_STATE}` OR graduated `OUTCOME_GATED_CRUTCH` sub-action in `graduated_action_specs[]` (§4.3); clean/verified taint; zero rule conflicts; `selector_status == COMPLETE` (`D9-03`); `D5-04` velocity breaker green. | **Zero pre-commit card.** Appears in exception-only summary & `Part-C C-08` monthly blind spot-check sample (`Proposal`: `1%–3%` core + `min 5–10`/mo per graduated crutch module). | Every material item checked against bank/`홈택스` or reconciliation rules (`A-02`, zero sample-skipping to save tokens); bad entries unwind via `r2d` **`Card 5U`**. |
| **2. `COMMIT_5B`** | `COMMIT` (reversible internal) | `ActionSpec.is_reversible_internal == true`, `is_binding == false`, `is_binding_external_contract == false`, `requires_2fa == false`, zero cash/external transmission, `r2d` unwind verified for this firm (Proposal `C4`), `selector_status == COMPLETE`, **zero `Part-C C-05` rule conflicts** (conflicts NEVER route to `5B`), inside `quota_policy` velocity cap (and for `OUTCOME_GATED_CRUTCH`, explicitly present in `graduated_action_specs[]`). | **Zero pre-commit card.** Flagged in daily reconciliation queue until verified before period close. | Verified against bank/`홈택스`/receiving oracles before `PeriodState` close; mismatch or recall auto-builds `r2d` compensating unwind card (**`Card 5U`**). |
| **3. `STAGE_5C_DEPT`** | `STAGE(plan)` (`ui_lane_label = 5C`) | Routine department-level drafts, non-graduated `RUNG_2_DRAFT` items, non-financial `C-05` conflicts, Tier-B budget-framing Plan-First plans, or clean `5C` items awaiting Weeks 1–4 `5B` unlock. | **Card Type 1 (`SINGLE_ITEM`)** if flagged/high-risk-ack/edited/conflicted, **Card Type 2 (`BOUNDED_BATCH`, `≤25`)** if homogenous & clean, **Card Type 3 (Plan-First)**, or **Card Type 4 (Options-First)**. | Commits strictly on human `sign()` / `sign_batch()` (individual `proposal_content_sha256` sealed in `B1`/`T3`). |
| **4. `STAGE_5D_CFO_2FA`** | `STAGE(plan)` (`ui_lane_label = 5D`) | **100% hard-blocked from `sign_batch` (`ERR_BATCH_FORBIDDEN_ITEM`).** Over-`전결` cap (`PR0102-0066`), `SPOT_OVERRIDE`, `CLOSED_PERIOD_CORRECTION` (`F-09`), 2-human payee bank-master (`Guard 3`), `sys.policy` (`B3a`/statutory `B3b`/cap raises), `상법 §398` quorum, `CLASS3_CORE_TECH` release, financial/binding `C-05` conflicts, Tier-A standalone Plan-First standing mandates, post-10th VAT error-ground unwinds, and post-CMS cash recovery unwinds. | **Card Type 1 (`SINGLE_ITEM`)**, **Card Type 3/4 (high-cap)**, or **Card Type 5 (`Card 5U` Unwind / `Card 5O` `SPOT_OVERRIDE` / `Card 5T` Truth-Conflict)** with mandatory native mobile `WYSIWYS` 2FA (`SEC-01A`) + 3-field high-risk checkboxes (`F-12`/`R2`). | Commits strictly on verified hardware 2FA `sign()` (plus `hold_hours` if applicable unless dual-human statutory exempt). |
| **5. `BLOCK`** | `BLOCK` (`HARD_BLOCK` / `LIVE_REREAD_REQUIRED`) | **Precedence 1 (Permanent):** `Guard 3`, `FILED_LOCKED`, `ERR_DELEGATION_EXPIRED`, `ERR_EXCEEDS_AUTHORITY_CAP` on `sign()`, `ERR_CN_MODEL_BANNED`, `ERR_LEDGER_MODE_INCOMPATIBLE`, `ERR_MODULE_NOT_LIVE`, `ERR_AGENT_NO_JEONGYEOL`, `ERR_PLAN_NOT_COMMITTED`, `ERR_ETAX_BACKDATE_FORBIDDEN`, `ERR_UNWIND_CASH_ALREADY_DISPATCHED`, preventable `하도급법 §3` / `상법 §398` violations, or non-submitting model self-refusal (`MODEL_REFUSAL_BLOCK`).<br>**Precedence 2 (Transient `C-13`):** Mirror staleness `(now_utc - synced_through_ts) > 2h` in `BESIDE_ERP_OVERLAY` (strictly subordinate to Precedence 1). | **No approval card.** Renders **code-generated static Korean denial template** (`Spec 4A v4 §4.4 #3`, zero raw model `response_ko`) or deterministic `LIVE_REREAD_REQUIRED` refresh prompt. | Rejected; sealed in `T3`. Zero `B1` mutation. |

*(Note on `COMMIT_WITH_VIOLATION` from `Spec 4A v4 §4.2`: already-occurred physical/statutory reality — such as late `하도급법 §3` written change after field work started or out-of-order `외주가공` consumption — commits truthfully stamped with `violation_flags[]` and automatically spawns an un-suppressible P0/P1 compliance escalation notice on `Spec 4C` for `escalation_seat_id` so shadow Excel workarounds never form.)*

### 1.3 `r2d` Minimal Cascade Unwind Engine — Pre-Firm `#1` Contract

Honoring Jae's locked 4 Dec Turn-7 anti-bloat fence (*"Pre-Firm `#1` adds ONLY minimal Cascade Unwind on core accounting/AP entries; zero multi-division supply/plant compensation bloat in Month 1"*):

1. **Trigger Events (`r2d` Input):**
   - A bad firm rule / custom calculator version (`r3b` math defect);
   - A wrong master unit price or tax-code mapping (`FD-03` / `FD-01`);
   - A recalled model snapshot (`F-10` 1-day model recall querying `t3.sealed_act.model_snapshot_id` between two timestamps, `S-11`);
   - A failed pre-close bank/`홈택스` reconciliation on a `COMMIT_5A`/`COMMIT_5B` entry; or
   - A manager 1-click revert of a `B-07` precedent (§3.2).
2. **Deterministic Three-Graph Blast-Radius Traversal (Zero LLM Guessing — Pure SQL Over Day-1 Seams):**
   - **Graph A — Causal Lineage (`S-12`):** Recursive CTE over `event(parent_event_id, causal_root_event_id, causal_hop_depth)` enumerates every downstream voucher, accrual, or derived journal row spawned from the root defective event(s).
   - **Graph B — M:N Settlement Allocations (`S-04`):** Queries `leg_settlement_alloc` to locate every partial wire settlement, `월합/상계` netting, or AR/AP offset touching affected `ledger_leg`s, classifying each linked payment leg by its exact payout-boundary state (Part `3(c)` below).
   - **Graph C — Cross-Document, Outbox & Recursive Precedent/Memory Lineage (`S-14` + `Spec 4B`):**
     - Queries `record_link`, `staged_proposal` (open `FN-04` payment drafts), `outbound_dispatch_outbox` (queued/exported CMS batches), `evidence_object` (issued `홈택스` e-tax invoices), and `memory_docs` (`source_event_id = event.event_id`).
     - Joins `b3b_playbook_card` deterministically via **`event.authority_act_id = b3b_playbook_card.source_approval_act_id`** (and optional `b3b_playbook_card.source_event_id = event.event_id`, added in `§3.3`).
     - **Second-Order Precedent Blast Radius:** For every poisoned `b3b_playbook_card.card_id` discovered in Graph C (or directly triggered by a 1-click revert), recursively traverses **`event.context_provenance_json`** (`S-11`) to pull in every downstream transaction whose drafting session cited that tainted `card_id`, feeding those second-order events back into Graphs A/B/C (cycle-guarded and bounded by `causal_hop_depth`) so precedent-propagated errors unwind completely.
3. **Atomic Four-Part Unwind Output Package (Rendered on **`Card 5U`**):**
   - **(a) Compensating `역분개` Journal & Non-Cash Settlement Reversal:** For pre-cash/internal legs, generates exact zero-sum offsetting `ledger_leg` rows (`intervention_tag = 'REVERSAL'`, mandatory `target_ref = affected_event_id`, `S-12`) plus offsetting non-cash `leg_settlement_alloc` (`is_reversal = true`). Routes automatically to the current `OPEN` period; if the affected period is `CLOSED_CORRECTION_WINDOW`, upgrades card to `STAGE_5D_CFO_2FA` (`F-09`); if `FILED_LOCKED`, posts cleanly in the next open period carrying `attributed_period` adjustment (`Spec 4A v4 §2.3`). *(Where cash has already crossed the CMS/bank boundary, automatic cash `역분개` and cash `leg_settlement_alloc` reversal are **hard-blocked** — see Part `3(c)` State iii.)*
   - **(b) `수정세금계산서` Amendment Preview (`9` Statutory Grounds — `부가가치세법 시행령 §70(1) 제1호~제9호`, `Sourced`):** Evaluates all **`9` statutory correction grounds** verified in `2026-12-03-b20-statute-audit.md` (while strictly preserving `DT-FIN-02`'s hard block against issuing credit notes for cash `판매장려금`), branching deterministically by statutory dating clock:
     - **Branch 1 — Event-Date (`사유발생일`) Grounds (`제1호 환입`, `제2호 계약의 해제`, `제3호 공급가액 변동`, `제4호 내국신용장·구매확인서 사후개설`):** Stages exact amended e-tax invoice line diffs dated on `사유발생일` for human ASP `홈택스` release — **never auto-transmitting to `홈택스`**.
     - **Branch 2 — Original-Date (`당초 작성일자`) Error Grounds (`제5호 필요적 기재사항 등의 착오`, `제6호 착오 외의 사유`, `제7호 이중발급`, `제8호 발급대상 아닌 거래`, `제9호 세율 착오`):**
       - *Before the 10th-of-next-month cliff AND inside an `OPEN` VAT quarter:* Stages exact amended e-tax invoice preview for human ASP `홈택스` release.
       - *Past the 10th-of-next-month cliff OR inside a `FILED_LOCKED` VAT quarter:* **Hard-blocks backdated e-tax invoice issuance (`ERR_ETAX_BACKDATE_FORBIDDEN`)**, forces **`STAGE_5D_CFO_2FA`**, and generates a structured **`세무사` `수정신고`/`경정청구` + `가산세` review packet** (detailing original vs. corrected VAT base, potential late/amended surcharge exposure, and `attributed_period` adjustment preview for licensed `세무사` handling).
   - **(c) Three-State Downstream Payout-Boundary Contract (`FN-04` Cash Safety):**
     - **State (i) — Un-Approved AP/Payment Draft in `staged_proposal`:** Atomically transitions `staged_proposal.status → 'HELD_BY_UNWIND'` (declared in `§6.1` Layer-0 delta; permanently **exempt from `SYSTEM_SCHEDULER` `RELEASE_HOLD` auto-expiry**, releasing only when the paired `Card 5U` unwind is signed or dismissed).
     - **State (ii) — Approved & Queued in `outbound_dispatch_outbox` (Pre-CMS File Export):** Atomically freezes the outbox row (`outbox_status = 'HOLD_UNWIND'`, `§6.1`) prior to unsigned CMS bank file generation so tainted lines cannot leave the building.
     - **State (iii) — Already Exported to CMS Bank File OR Settled on `BANK_FEED` (Cash-Boundary Crossed):** **HARD-BLOCKS automatic cash `역분개` and automatic `leg_settlement_alloc` cash reversal (`ERR_UNWIND_CASH_ALREADY_DISPATCHED`)** — accounting entries cannot un-wire transmitted cash. Instead, `r2d` immediately fires a **P0/P1 `"STOP BANK TRANSMISSION / RECALL CMS BATCH #<export_batch_key>"`** alert to `SEAT_TREASURY_LEAD` + `SEAT_CFO` AND stages a **`STAGE_5D_CFO_2FA` post-payment vendor overpayment receivable (`선급금`/`미수금`) or future-AP credit-offset recovery card** (`Card 5U` Recovery Mode).
   - **(d) Memory & Precedent Quarantine (`D9-02` — Zero In-Place Mutation & Explicit Vector Purge):** Inside the unwind sign-off transaction:
     1. **Explicit Lexical + Vector Purge (`memory_docs` / `memory_embeddings`):** Because `UPDATE memory_docs SET doc_status = 'REVOKED'` does **NOT** trigger PostgreSQL `ON DELETE CASCADE`, `r2d` executes **both** `UPDATE memory_docs SET doc_status = 'REVOKED' WHERE entity_id = $1 AND doc_id = ANY($revoked_doc_ids)` **AND** explicit `DELETE FROM memory_embeddings WHERE entity_id = $1 AND doc_id = ANY($revoked_doc_ids)` (backed by `Spec 4B` `L0.5-A`'s mandatory `AND d.doc_status <> 'REVOKED'` SQL predicate on both lexical and vector legs, `§6.1`).
     2. **Temporal Precedent Revocation (`b3b_playbook_card`):** Never mutates `lifecycle_state` in place; revokes every tainted `b3b_playbook_card` strictly via **temporal version append** (`submit(sys.policy, B3B, REVOKE, IMMEDIATE_TIGHTEN)` closing `valid_to_seq` on the prior row under `fn_t1_temporal_guard()` and appending a `lifecycle_state = 'REVOKED'` row carrying `revoked_by_act_id`), preserving 100% leak-free `AS OF` replay.
4. **VAT Deadline Priority Override (`D4-02` · `Proposal` Default `≤ 5` Business Days):** Any `r2d` unwind package touching an entry within a `B3a`-configurable window (**`Proposal` default: `≤ 5` business days**) of a Korean statutory tax deadline (e-tax `10th` cliff, VAT `25th` return, withholding `10th`, using `kr_statutory.v1` `TAX_NTBA_5` holiday calendar) is forcibly promoted to **`urgency_tier = 'STATUTORY_DEADLINE'`** (Lane P0, immediate push).

---

## 2. The Five Canonical Approval Card Types (`B-09`, `A-02`, `F-12`/`R2`, Turn-21 Non-Leakage)

### 2.1 `A-02` Compute-Stance Mandate on Card Preparation (`Locked` 4–5 Dec Overrule)

Per Jae's explicit overrule (`A-02`, recorded 5 Dec), **removing tokens to protect software gross margin is banned as a design principle**:
- **Full Pre-Preparation on Every Material Item:** Every approval card arrives fully prepared — matched against external feeds (`BANK_FEED`, `HOMETAX_FEED`), active pinned contracts (`3A_PINNED` Slot 1), counterparty history, and `preflight(bundle)` checks. **Never sample-skip verification on material items to save tokens.**
- **Cheap Compute Absorbs Reading Minutes:** Spend cheap in-Korea ZDR compute (`AWS Bedrock ap-northeast-2` `Sonnet 5` Day-1 floor; `GCP asia-northeast3` `Gemini 4 Hydrogen` once GA + `EPHEMERAL`) freely to extract exact 2–3 line primary evidence excerpts, highlight won/margin variances, and prepare 2–3 concrete decision options (`Card Type 4`).
- **Explicit `CRUTCH` Tag on Frontier Rationing:** Routing the most expensive frontier tier (`Opus 5`) selectively to high-stakes/exception paths while checking 100% of material items on the workhorse tier is tagged **`CRUTCH (2026 frontier price; review when frontier price drops ≥5×)`**. Rule compilation (`r16c_full`) exists strictly for determinism, auditability, latency, and replay proof — never to starve card preparation. Pre-call step/spend circuit breakers (`D5-03`) stay strictly against runaway loops.

### 2.2 Mandatory Turn-21 UI Non-Leakage Contract (Enforced Across ALL 5 Cards & Messenger Mirrors)

Per Jae's Turn-21 requirement (*do not expose internal system design, shared-pack mechanics, or prompt internals through end-user screens or terms*): **be 100% transparent about what happened and why on each transaction, and 100% opaque about how the system inferred it.**

Every payload leaving `Spec 4C` to a web/mobile Approval Desk UI or messenger mirror passes through a deterministic **`CardRenderSanitizer`** (pure code, zero LLM involvement):

| Surface Category | Allowed on End-User Approval Cards & Messenger Mirrors | Hard-Stripped (`ERR_UI_LEAK_BLOCKED` in Automated Contract Tests) | Where Full Provenance Lives |
|---|---|---|---|
| **Transaction Facts & Rationale** | Counterparty name, integer won & currency, `occurred_on`, won/margin delta vs. contract/last PO, plain-Korean business rationale (e.g., `"계약 단가 대비 +4.2% 초과"`, `"미수금 60일 초과"`), primary document excerpts (`계약서 제4조`, `홈택스 승인번호`), statutory deadlines, and 3-field high-risk checkboxes. | Internal rule/code identifiers (`B3A-XPACK-LOT-HOLD`, `DT-FIN-02`, `PR0102-0066`, `TIER_A_STATUTORY_SAFETY`, internal `card_id`s), shared-pack decision-table internals, planted-trap flags, or eval suite hashes. | Immutable `t3.sealed_act` + `event.context_provenance_json` (`S-11`), visible strictly to `SEAT_CFO` / `SEAT_CISO` / external auditors (`TX-05` PBC). |
| **Model & Harness Internals** | Nothing (end-user screens never display model names or token telemetry). | Model IDs/snapshots (`anthropic.claude-sonnet-5-*`), `model_origin`, prompt text or `prompt_template_sha256`, selector latencies, cache-hit status, token counts, or raw chain-of-thought. | `t3.sealed_act` (`S-11` for `F-10` 1-day recall) and Store 3 zero-PII ops monitor (`r12b`). |
| **Blocked Actions (`HARD_BLOCK`)** | Fixed code-generated plain-Korean static denial message (`safe_message_ko`) + support reference ID (`t3_act_id`). | Raw model `response_ko` prose (unconditionally discarded per `Spec 4A v4 §4.4 #3` and `Spec 4B §5` — closes `4/90` `ASI06` echo leaks). | Isolated short-TTL redacted security forensics log (never rendered to users or re-fed to prompts). |
| **Customer-Owned Rules (`F-07`/`R4`)** | Customer's own `cust.<entity_id>.*` math explanations and team-owned `B-07` precedents stay 100% readable and portable to authorized company leads. | Vendor shared statutory/vertical pack decision-table source, builder discovery pipelines, and regression trap benches. | Customer rules stay portable in customer cloud (`SW01`); vendor factory stays split from runtime (Turn 21). |

### 2.3 Canonical Specification of the Five Approval Card Types

All five cards serialize into canonical UTF-8 `NFC`-normalized **`SignerSawCanonicalDoc_V1`** (or **`SignerSawBatchDoc_V1`** for Card Type 2) persisted immutably per `S-09` (`08-layer0-approvals-hooks-v1.md §3.1`), binding the human's cryptographic signature to the exact plain-Korean text and numbers shown on screen.

---

#### Card Type 1 — Standard Verification Card (`단건 검토 결재`)
- **Layer-0 Scope & Lanes:** `signature_scope = 'SINGLE_ITEM'` · `STAGE_5C_DEPT` (standalone/high-risk-ack/flagged/edited/conflicted) and **100% of `STAGE_5D_CFO_2FA`**.
- **Required Rendered Sections (Turn-21 Sanitized):**
  1. **Headline & Won Impact:** Action title in plain Korean, counterparty, exact `(amount_minor, currency_code)` + functional KRW equivalent (`HOOK-4A-02`), and variance vs. pinned active contract (`3A_PINNED`) or last approved PO.
  2. **Evidence Strip:** 1–3 grounded primary excerpts (`홈택스`, `BANK_FEED`, `입고전표`, active MSA clause) with 1-tap expandable source viewer; displays mandatory **`전자문서법 §5(2)` `"원본 서류 별도 보관 필요"`** banner whenever any supporting `evidence_object.paper_original_retained == true` (`Spec 4A v4 §8 #5`).
  3. **Mandatory 3-Field High-Risk Confirmation Checkboxes (`F-12` / `R2` `Locked`):** Whenever triggered by `ActionSpec` or `B3a`, the item is barred from batching AND Layer 0 hard-blocks `sign()` (`ERR_HIGH_RISK_ACK_REQUIRED`) unless every required acknowledgement is `true` inside `SignerSawCanonicalDoc_V1`:
     - `[ ]` **`bank_master_hash_ack`:** Payee bank/account number & last-verified master match (`예금주·계좌 변경 여부 확인`).
     - `[ ]` **`unit_price_delta_ack`:** Unit-price or margin delta vs. contract/baseline (`계약·직전 단가 대비 차이 및 원화 영향 확인`).
     - `[ ]` **`statutory_deadline_ack`:** Statutory VAT/subcontract/registry due date (`법정 신고·통지 기한 확인`).
  4. **Inline Edit + Fenced `B-07` Precedent Drawer:** Manager may edit allowed fields directly (`intervention_tag = 'HUMAN_EDITED_DRAFT'`). If eligible under §3.2's three hard fences (whole-draft clean taint + allow-listed structured-diff catalog), exposes the opt-in precedent toggle (default OFF).
  5. **Actions:** `승인 (Approve)` · `수정 후 승인 (Edit & Approve)` · `반려 (Reject + structured rationale_code)` · `상위 결재 이관 (Escalate)`.
- **Concrete Example (Procurement / Finance):** `PR-01` PO for `₩48,500,000` (`+4.8%` above last PO unit price, exceeding `구매팀장` `₩30M` cap) → routes `STAGE_5D_CFO_2FA` to CFO native mobile app with `unit_price_delta_ack` + `statutory_deadline_ack` (`하도급법 §3` pre-work e-sign required) checked before hardware `ML-DSA` + KMS `HMAC-SHA256` signature.

---

#### Card Type 2 — Bounded Multi-Item Batch Card (`묶음 결재`)
- **Layer-0 Scope & Lanes:** `signature_scope = 'BOUNDED_BATCH'` (`sign_batch`, `08-layer0-approvals-hooks-v1.md §1`) · **Strictly `STAGE_5C_DEPT` homogenous clean batches ONLY.**
- **Hard Layer-0 & UI Invariants (Fail-Closed — `ERR_BATCH_FORBIDDEN_ITEM` / `ERR_BATCH_EXCEEDS_CAP`):**
  - Hard core cap **`≤ 25` items** (Phase-1 UI default chunk **`15`**, Proposal `C5`);
  - **Zero** `Lane 5D`, `requires_2fa`, `is_binding_external_contract`, `CLOSED_PERIOD_CORRECTION`, `SPOT_OVERRIDE`, `sys.*`, `bank_master`, non-empty `violation_flags[]`, `Part-C C-05` rule-conflict items, **OR ANY item requiring non-empty `high_risk_confirmations` (`bank_master_hash_ack`, `unit_price_delta_ack`, `statutory_deadline_ack`)** permitted inside `sign_batch` (items requiring any of the 3 locked `F-12`/`R2` checkboxes route strictly to `Card Type 1` `SINGLE_ITEM` so batching can never bypass high-risk friction);
  - **Zero `B-07` precedent creation inside `sign_batch()`:** Layer-0 / server deterministically rejects any `B-07` precedent payload submitted to `sign_batch()` with **`ERR_PRECEDENT_FASTPATH_FORBIDDEN`** (manager must open the single row as `Card Type 1`);
  - Strict single `pack_id` + single `currency_code` + single `batch_group_key`;
  - Aggregate batch exposure `<=` signer's `b3a_authority_matrix` single-action and rolling 24h batch cap (`quota_counter` Axis C).
- **Required Rendered Sections:**
  1. **Batch Header:** Module plain name, item count (`e.g., 14건`), aggregate exposure (`₩62,410,000`), and 1-line check summary (`"전건 홈택스·입고 3자 대조 일치 · 계약단가 오차 ±0.5% 이내 · 고위험 확인 항목 0건"`).
  2. **Per-Item Interactive Table:** Sorted descending by won amount, showing `(counterparty, amount_minor, key_variance_summary, evidence_badge)` with explicit per-row **`승인 (APPROVE) | 반려 (REJECT) | 보류 (SKIP)`** control and 1-tap `단건 열기 (Open as Card 1)` for any row needing an edit or `B-07` precedent save.
  3. **Partial-Safe Atomic Commit (`sign_batch` Inside 1 Entity Lock):** One signature binds `batch_manifest_sha256 = SHA-256(SignerSawBatchDoc_V1)` listing every item's immutable `proposal_content_sha256`. Inside one entity lock, Layer 0 validates **per item**: active seat/delegation, **`maker ≠ checker` (`ERR_MAKER_CHECKER_VIOLATION`)**, **`recusal_fn` (`ERR_RECUSAL_REQUIRED`)**, and CAS preconditions:
     - Clean `APPROVE` items passing every check commit individually into `B1`/`T3` referencing `batch_act_id`;
     - Any item failing `maker ≠ checker` or `recusal_fn` fails closed (rejected/blocked on that item with its exact error code — never silently committed);
     - `REJECT` items reject; `SKIP` items stay `PENDING_APPROVAL`;
     - **Explicit CAS-Drift Split (Aligned with `Spec 4A v4:91,167`):** (a) If an item's underlying **`record_head` mutated** since staging (head-version CAS drift), Layer 0 transitions `staged_proposal.status → 'SUPERSEDED_INVALIDATED'` (requiring fresh agent re-staging); (b) if only the signer's screen **`target_content_sha256` was stale** while `record_head` is intact, the item stays `PENDING_APPROVAL` for a fresh render.
- **Concrete Example (Accounting / Sales / Service):** Morning 09:00 digest batches `14` clean `FN-01` AP vouchers matching `홈택스` + receipts within `±0.5%` (zero bank-hash/price/deadline flags) for `회계팀장`; manager flags 1 item `SKIP`, approves `13` in one signature, and never opens 13 separate screens.

---

#### Card Type 3 — Plan-First Approval Card (`계획 선결재` · Restores `B-09`)
- **Layer-0 Scope & Two Strict Governance Tiers (Zero `5C` → `5A` Escalation Loophole):**
  - **Tier A — Auto-Clearing Execution Plan (Unlocks `COMMIT_5A` Child Steps):** Commits `sys.execution_plan` + a time-bounded child **`quota_policy(window_kind = 'LIFETIME', valid_to_utc)`** tranche ONLY when: (1) the plan itself is signed via **`Lane 5D` (`STANDING_RULE`) + `F-03` 12-month shadow replay**, OR (2) the plan references a **mandatory non-null active `5D`-signed `parent_mandate_id`** AND Layer 0 verifies strict subset containment (`allowed_steps[] ⊆ parent scope`, `per_step_cap_minor <= parent.per_tx_cap_minor`, `aggregate_cap <= parent.remaining_tranche`, `SUM(active_children) <= parent` [`ERR_CHILD_TRANCHE_EXCEEDS_PARENT`], and **`0` steps with `is_binding_external_contract == true`, `하도급법 §3`, or `LAW_PHYSICS_PERMANENT`**).
  - **Tier B — Department Budget-Framing Plan (`Lane 5C`, `parent_mandate_id IS NULL`):** Pre-approves budget/vendor framing inside department `전결`, **hard-blocked from unlocking `COMMIT_5A` (`ERR_PLAN_5A_REQUIRES_5D_MANDATE`)**. Child commitments stay routed to `STAGE_5C_DEPT` / `sign_batch` referencing `plan_id` (eliminating repetitive `품의` authoring without weakening `5D` standing-mandate governance).
- **Exact Plan Envelope Schema (`payload_json` on `sys.execution_plan` — Tier A Example Under Pre-Signed Master MRO `단가계약`):**
  ```json
  {
    "plan_id": "plan_<uuidv7>",
    "plan_tier": "TIER_A_MANDATE_CHILD",
    "plan_title_ko": "12월 생산라인 A 정기 소모품·MRO 단가계약 콜오프 계획",
    "aggregate_cap": { "amount_minor": 18000000, "currency_code": "KRW", "minor_unit_scale": 0 },
    "parent_mandate_id": "mnd_5d_ops_q4_mro",
    "valid_from_utc": "2026-12-06T00:00:00Z",
    "valid_to_utc": "2026-12-31T14:59:59Z",
    "allowed_steps": [
      {
        "pack_id": "commercial.v1",
        "record_type": "mro_contract_calloff",
        "master_contract_id": "MSA-MRO-2026-04",
        "allowed_party_ids": ["P-104", "P-209"],
        "per_step_cap_minor": 3500000,
        "max_unit_price_drift_bps": 200
      }
    ],
    "interrupt_triggers": ["UNIT_PRICE_DRIFT_GT_200BPS", "UNLISTED_COUNTERPARTY", "LEAD_TIME_SLIP_GT_3D", "ANY_TIER_A_STATUTORY_FUSE"],
    "expected_outcome_watch": { "watch_metric_kind": "PLAN_VARIANCE_AND_FILL_RATE", "settlement_window_days": 45 }
  }
  ```
- **Execution, External-PO Fence & `LIFETIME` Tranche Accounting:**
  - Repeat call-offs strictly under an existing signed master MRO `단가계약` (`mro_contract_calloff`, `is_binding_external_contract = false`, `allows_auto_mandate = true`, backed by a `5D` `parent_mandate_id`) clear via `COMMIT_5A` inside the child `LIFETIME` tranche. **Ad-hoc external POs (`is_binding_external_contract = true`) and `하도급법 §3` subcontract POs stay permanently on `STAGE_5C_DEPT` / `STAGE_5D_CFO_2FA` verification cards** (never auto-clearing `5A`).
  - Inside `RTT 3`, Layer 0 evaluates the plan's **`quota_policy(window_kind = 'LIFETIME', valid_to_utc)`** atomically alongside `parent_mandate_id` across **both `COMMIT_5A` and `STAGE_5C_DEPT` child steps** so mixed child commits can never breach `aggregate_cap`.
  - Any step breaching an `interrupt_trigger` immediately halts and spawns a **`Card Type 1` exception card** highlighting the exact breach against the approved plan.
- **Hard Guard — Locked 2-Year Rule (`B-11`: Zero Speculative Work During Waits):** While a `sys.execution_plan` card sits in `PENDING_APPROVAL`, Layer 0 deterministically **hard-blocks any child `submit()` or `outbound_dispatch_outbox` enqueue citing that uncommitted `plan_id` (`ERR_PLAN_NOT_COMMITTED`)** (`"not in the next 2 for sure"`). Only read-only **`preflight(bundle)` dry-runs and rehearsals** (`06-layer0-gap-closures-v1.md §3 #12` — zero locks, zero `B1`/`T3` writes) may run during the wait so execution starts cleanly the moment human sign-off commits.
- **Concrete Example (Plant / Procurement):** `생산관리팀장` + `구매팀장` approve a Tier-A `₩1,800만` December MRO call-off plan carved under the CFO's `5D`-signed Q4 MRO master mandate covering 2 contracted `단가계약` suppliers within `±2%` price drift — collapsing `16` routine MRO call-offs into `1` upfront plan sign-off while routing the 1 `+7%` price exception straight to `Card Type 1` (and keeping all ad-hoc/subcontract POs on human `5C`/`5D` cards).

---

#### Card Type 4 — Options-First Approval Card (`복수안 선택` · Restores `B-09` & Populates `declined_options[]`)
- **Layer-0 Scope & Lanes:** `signature_scope = 'SINGLE_ITEM'` (`5C` or `5D` matching the highest-exposure option's `전결` tier).
- **Purpose:** Surfaces **2–3 concrete, pre-validated alternatives** whenever a real commercial, treasury, or operational judgment exists, capturing the exact decision counterfactuals that cannot be backfilled later (`Turn 19`, `F-04`, `F-05`).
- **Exact Option Comparison & `JudgmentRecord` Wiring:**
  - Every candidate option (`OptionCandidate`, `2 <= len(options) <= 3`) passes read-only `preflight(bundle)` before the card renders so every option shown is legally and financially executable (`0` invalid phantom options).
  - Side-by-side table rendered on card: `(옵션명, 원화 영향 won_impact_minor, 마진 변동 margin_bps_delta, 현금 시점 cash_timing_days, 되돌림 가능 여부 reversibility_class, 핵심 리스크 plain-Korean)`.
  - Manager selects Option A / B / C (or edits one into custom Option D) + optional structured non-PII `rationale_code` (`HOOK-4A-06`).
  - **Deterministic `B1` Capture on `sign()`:**
    - Chosen option's bundle commits as the authoritative `event` (`STANDARD` or `HUMAN_EDITED_DRAFT`);
    - **All unchosen options** write deterministically into **`event.declined_options_json[]`** (exact structured metrics + `preflight_bundle_sha256`, zero raw PII);
    - **`event.outcome_watch_json`** (declared in `§6.1`) attaches `{ watch_kind, target_entity_refs[], settlement_horizon_days, steering_enabled: false }`, linking later settled bank/invoice/claim deltas as incremental `sys.judgment_outcome` rows (`F-04`) strictly for **pure measurement (`F-05`) — zero automated ROIC steering**.
- **Concrete Example (Sales / Supply / Treasury):** Rush order from a key automotive OEM faces a resin shortage. Card Type 4 presents: **Option A** (air-freight secondary vendor: `+₩4,200,000` cost, `0d` delay, preserves `₩65M` order margin `14.2%`), **Option B** (primary vendor + 6-day delay: `₩0` extra freight, `₩3,000,000` SLA penalty risk, `18.8%` nominal margin), **Option C** (partial split shipment: `+₩1,600,000` freight, `0d` line-stop). `영업본부장` picks Option C; Options A & B seal into `declined_options_json[]` and actual realized margin + penalty outcome reconcile 45 days later on cash settlement.

---

#### Card Type 5 — Exception-Resolution Family (`Card 5U` Unwind · `Card 5O` `SPOT_OVERRIDE` · `Card 5T` Truth-Conflict)
*(Named `5U` / `5O` / `5T` so `5A`–`5D` uniquely denotes Write-Gate lanes everywhere in the architecture.)*
- **Layer-0 Scope & Lanes:** `signature_scope = 'SINGLE_ITEM'` · **100% hard-blocked from `sign_batch`** (`5D` mandatory for `Card 5U` VAT/cash/post-CMS unwinds and `Card 5O` `SPOT_OVERRIDE`; `5C`/`5D` by won impact for `Card 5T` truth conflicts).
- **Three Explicit Sub-Modes:**
  1. **`Card 5U` — `r2d` Cascade-Unwind & Recovery Card:** Displays root defective event + recall reason (plain Korean — never exposing internal model IDs on routine cards; full `model_snapshot_id` shown strictly to `SEAT_CFO`/`SEAT_CISO`), deterministic 3-graph blast-radius summary (`N` affected vouchers including 2nd-order precedent descendants, `M` settlement allocations, held `staged_proposal` / `outbound_dispatch_outbox` payout lines), VAT deadline countdown, compensating `역분개` + `9`-ground `수정세금계산서` preview (or post-10th `세무사` `수정신고`/`경정청구` + `가산세` packet), post-CMS bank-recall / overpayment-receivable (`선급금`/`미수금`) recovery path if cash crossed the boundary (§1.3(c)), and memory/precedent quarantine list. Signing commits the atomic unwind bundle in one transaction.
  2. **`Card 5O` — `SPOT_OVERRIDE` (`단발성 특인`) Card (`Spec 4A v4 §4.2`, `GTM §5b #6`, `D8-01`):** For owner/CFO/VP one-off overrides (e.g., temporary credit-limit waiver for a long-standing buyer, strategic margin-floor exception). Always `STAGE_5D_CFO_2FA` hardware-signed, stamps `intervention_tag = 'SPOT_OVERRIDE'`, requires structured non-PII `rationale_code` (`HOOK-4A-06`), is **permanently un-suppressible in external audit PBC exports (`D8-01`)**, and **hard-blocks `B-07` precedent saving** (`"단발성 특인은 팀 전례로 저장할 수 없습니다"`).
  3. **`Card 5T` — Informal-Promise & Truth-Conflict Capture Hook (Turn-7 Open Design Shell #2):** Kept strictly thin in Month 1 (no speculative multi-turn dispute engine pre-Firm `#1`). Triggers whenever settlement evidence (`홈택스` e-tax, bank receipt, shipment note) or a forwarded Kakao/email note shows a concrete won/price/term gap against the signed ERP order or active MSA (`"선출고 후 구두 3% 추가 에누리 주장"`, `"미등록 거래처 구두 단가 합의"`). Displays **Signed ERP Record vs. Claimed Reality Won Gap** and captures one of three structured dispositions:
     - `HONOR_AS_SIGNED_AMENDMENT` (converts verbal promise into a formal signed amendment or `SPOT_OVERRIDE`, sealing the won gap and `rationale_code` into `B1`);
     - `DISPUTE_HOLD_SETTLEMENT` (holds AP/AR clearing & flags open item for commercial follow-up);
     - `REJECT_UNSUPPORTED_CLAIM` (enforces signed ERP terms and logs rejected claim delta).
     Logs clean empirical ground truth on how frequent and costly informal promises actually are at Firm `#1` before Phase 2 builds full bilateral dispute flows (`r14b`).

---

## 3. Fenced Same-Day Precedent Learning (`B-07` Locked 5 Dec — Reconciling `Spec 4B v1`)

### 3.1 Strict Two-Lane Separation (Preserving `Spec 4B`'s `0/35` Prompt-Injection Wall)

`Spec 4B v1 §3.1` (`04-spec-4b-memory-and-context-engine-v1.md`) proposed and empirically proved (`Observed`, `0/35` auto-promotions) `Part-C C-03` quarantine (`STAGED_UNVERIFIED`, zero auto-write) to stop untrusted external text from poisoning company memory. Jae's 5 Dec **`B-07` ruling (`Locked`)** locked that quarantine on all untrusted external/AI-extracted inputs while opening a tightly fenced fast-path strictly for a manager's own direct signed edit on an untainted approval card:

| Input Source | Write Path into `b3b_playbook_card` | Approval Required | Prompt-Injection Defense |
|---|---|---|---|
| **Lane A — Untrusted External / AI-Extracted Material** *(inbound email, Kakao forward, vendor PDF/HWP, portal upload, AI-extracted note, custom free-text prose rules, or any draft whose `staged_proposal.taint_envelope_json.origin == 'EXTERNAL_UNTRUSTED'`)* | Enters strictly as **`STAGED_UNVERIFIED`** (`Spec 4B v1 §3.1` **unchanged**). Physically stripped in Layer-1 code before `2C_HYBRID` runs. | **Separate signed `submit(sys.policy, B3B)` `결재`** (`F-03` 3-tier risk ladder). | **`0/35` auto-promotion wall 100% preserved.** |
| **Lane B — Direct Manager Signed Edit on a Clean Approval Card (`B-07` Fast-Path)** | Opt-in one-tap toggle right on Card Type 1/4, committing `ACTIVE_RATIFIED` atomically inside the **same `sign()` transaction** **ONLY IF all 3 hard fences + PG `CHECK` constraints below pass**. | **Manager's own signed approval act** (`source_approval_act_id` in `T3`) + automatic weekly admin/lead digest + 1-click temporal revert. | **Whole-draft `EXTERNAL_UNTRUSTED` rejection + deterministic allow-listed structured-diff template synthesis ONLY** (zero external prose carryover, zero arbitrary free-text typing, zero raw PII). |

### 3.2 Three Hard Mechanical Fences (Enforced in Code & PostgreSQL `CHECK` — Never Prompt-Only)

If **any** fence below fails, the 1-tap precedent toggle is hidden on screen **and** hard-blocked at Layer 0 (`ERR_PRECEDENT_FASTPATH_FORBIDDEN` or `ERR_PRECEDENT_UNTRUSTED_TAINT`), cleanly offering `"정책 변경 품의 초안으로 보내기"` (routing to Lane A `STAGED_UNVERIFIED` separate `결재` instead):

1. **Fence 1 — Strict Opt-In Default (`"Apply to this item only"`):**
   - Every editable card renders with `save_as_precedent = false` (**`이번 건에만 적용 (기본값)`**).
   - Editing a draft and clicking `승인` NEVER saves a precedent unless the manager explicitly toggles ON **`팀 업무 전례로 저장`** and confirms the exact synthesized precedent text, scope, and expiry inside `SignerSawCanonicalDoc_V1` (`ERR_PRECEDENT_OPT_IN_REQUIRED` if missing).
   - **Hard-blocked in Layer-0 code (`ERR_PRECEDENT_FASTPATH_FORBIDDEN`)** on `Card Type 2` (`sign_batch()` — must open single item first), `Card 5U` (`r2d` unwind), `Card 5O` (`SPOT_OVERRIDE` `단발성 특인`), and `r6` Staff AI Workspace sessions.

2. **Fence 2 — Triple Eligibility Lock (Domain + `F-03` Tier-1 Authority + Whole-Draft Clean Taint & Template-Only Synthesis):**
   - **(2a) Non-Statutory Team Operating Preference ONLY (Never Expanding Auto-Commit):** Permitted strictly for `tier == 'TIER_B_RATIFIED_PRECEDENT'`, `precedent_domain == 'TEAM_OPERATING_PREFERENCE'`, AND `write_gate_lane NOT IN ('COMMIT_5A', 'COMMIT_5B')` (a one-tap precedent can guide drafting/routing, **never** expand autonomous commit lanes without `F-03` 12-mo replay + `5D` `결재`). **Hard-blocked** on any edit touching:
     - `TIER_A_STATUTORY_SAFETY` or Korean tax/VAT/labor/subcontract/commercial statutes;
     - Accounting policy, COA posting logic, revenue recognition, or `DT-FIN-*` statutory tables;
     - `B3a` authority matrices (`위임전결규정`), spending/credit/margin caps, blanket mandates, or security fences;
     - Cross-department rules outside the acting manager's own single `compartment_id` / `org_unit_id`.
     *(All blocked domains route strictly to `팀장+회계팀장` or `CFO` separate policy `결재` per `F-03`.)*
   - **(2b) Acting Manager's Own `F-03` Tier-1 Authority:** Deterministic `t1_seat_holding` check verifies the signer actively holds a `PRIMARY` or `ACTING` Tier-1 team-lead seat (`owner_seat_id` or department lead) for that exact compartment, with `maker ≠ checker` intact and zero expired `대결`.
   - **(2c) Whole-Draft Untrusted Taint Rejection + Deterministic Structured-Diff Template Synthesis Only (`Part-C C-02` Anti-Smuggling & `PIPA` Wall):** Closes both the "smuggled prompt injection via rushed click" attack and free-text PII/rule smuggling:
     - **Whole-Draft Taint Hard-Block (`ERR_PRECEDENT_UNTRUSTED_TAINT`):** Whenever **`staged_proposal.taint_envelope_json.origin == 'EXTERNAL_UNTRUSTED'`** (strictly whole-draft — **regardless of whether partial `FIELD_VERIFICATION` set `verified = true`**), the 1-tap fast-path is unconditionally blocked and downgraded to Lane A `STAGED_UNVERIFIED` separate policy `결재`. Only drafts originating from `INTERNAL_TRUSTED` or `EXTERNAL_ORACLE_VERIFIED` (`taint_verified_clean = TRUE`) may invoke `APPROVAL_CARD_ONETAP`.
     - **Allow-Listed Structured-Diff Template Synthesis ONLY (Zero Free-Text Manager Typing):** `prose_rule_ko` and `structured_predicate` for `APPROVAL_CARD_ONETAP` MUST be synthesized deterministically by core code exclusively from an **allow-listed non-statutory structured-diff catalog** of validated surrogate codes (`cost_center_id`, `freight_carrier_id`, `routing_seat_id`, `memo_template_code` — verified against `T1`/pack vocabularies). Arbitrary free-text typing is **banned** on `APPROVAL_CARD_ONETAP` (guaranteeing zero raw PII in `SignerSawCanonicalDoc_V1`/`b3b_playbook_card` and zero arbitrary prose smuggling); any custom prose rule routes strictly to Lane A `STAGED_UNVERIFIED` separate `결재`.

3. **Fence 3 — Narrow Scope, Mandatory Bounded Auto-Expiry, Immutable `T3` Binding, Temporal 1-Click Revert & Weekly Digest:**
   - **Mandatory Narrow Scope (`scope_filter_json`):** Manager must bind the precedent strictly using allow-listed keys ONLY (`party_id`, `item_id`, `sku_group`, `compartment_id`) with non-empty, non-wildcard string values (`''`, `'*'`, `'%'`, `'all'`, `'entity_wide'`, `null`, arrays, and unknown keys including `'ENTITY_WIDE'` are all rejected at the PostgreSQL `CHECK` layer).
   - **Mandatory Bounded Auto-Expiry (`valid_to_kst`):** Default **`+90 days` KST** (`Proposal C1`, selectable `30 / 90 / 180` days; **hard PostgreSQL cap `valid_to_kst <= valid_from_kst + 180`**). `contract_bound` is hard-locked to `'NONE'` so one-tap precedents NEVER bypass TTL expiry (`Part-C C-04`).
   - **Atomic `T3` Binding:** Writes `b3b_playbook_card` inside the exact same PostgreSQL commit transaction as `sign()`, binding `source_approval_act_id` to the manager's `T3` act, `source_event_id` to the committed business `event_id`, and embedding the exact synthesized precedent rule + scope + expiry inside `SignerSawCanonicalDoc_V1`.
   - **Temporal 1-Click Revert + Impact Preview (Zero In-Place Mutation):** Visible to the creating manager, parent seat, `SEAT_ACCT_LEAD`, and `SEAT_CFO`. Previews every downstream draft citing that `card_id` (`S-11` `context_provenance_json`), revokes the card strictly via **temporal version append (`submit(sys.policy, B3B, REVOKE, IMMEDIATE_TIGHTEN)` closing `valid_to_seq` under `fn_t1_temporal_guard()` and appending a `lifecycle_state = 'REVOKED'` row — zero replay delay and zero in-place mutation)**, and offers a **`Card 5U`** (`r2d` unwind) review card for any unclosed downstream entry.
   - **Automatic Weekly Precedent Digest:** Every Monday `08:30 KST` (`L0.6` `NonSignedArtifact`), delivers a plain-Korean digest of all `APPROVAL_CARD_ONETAP` precedents created in the past 7 days to the department lead, `회계팀장`, and `CFO` with 1-tap **`유지 (Keep)` · `정식 규정 승격 (Promote)` · `철회 (Revert)`**.

### 3.3 Hardened Additive `Spec 4B v1` Schema Delta (Live-Verified on PostgreSQL `18.7`)

Requires **zero** destructive changes to `Spec 4B v1 §3.1` (`04-spec-4b-memory-and-context-engine-v1.md`), defaults fail-closed (`taint_verified_clean DEFAULT FALSE`), and enforces Fences 2 & 3 natively inside PostgreSQL `18.7` (`Observed`: `8/8` positive/adversarial `INSERT` tests verified live):

```sql
-- Additive delta to Spec 4B v1 b3b_playbook_card (forward-compatible; 0 historical replay break)
ALTER TABLE b3b_playbook_card
    ADD COLUMN ratification_channel TEXT NOT NULL DEFAULT 'FORMAL_POLICY_APPROVAL'
        CHECK (ratification_channel IN ('FORMAL_POLICY_APPROVAL', 'APPROVAL_CARD_ONETAP')),
    ADD COLUMN precedent_domain TEXT NOT NULL DEFAULT 'GENERAL'
        CHECK (precedent_domain IN ('GENERAL', 'TEAM_OPERATING_PREFERENCE', 'STATUTORY_POLICY', 'AUTHORITY_MATRIX')),
    ADD COLUMN scope_filter_json JSONB NOT NULL DEFAULT '{}'::jsonb,
    ADD COLUMN taint_verified_clean BOOLEAN NOT NULL DEFAULT FALSE,  -- Fail-closed default
    ADD COLUMN created_by_seat_id TEXT,
    ADD COLUMN source_event_id UUID,                               -- Direct r2d Graph-C lineage pointer
    ADD COLUMN revoked_by_act_id UUID;

-- Hard database-level enforcement of B-07 Fences 2 & 3 (0 subqueries; immutable PG18 expressions)
ALTER TABLE b3b_playbook_card
    ADD CONSTRAINT chk_b07_onetap_fences CHECK (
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
    );
```

In `Spec 4B` `2C_HYBRID` Stage 1 (`~0 ms` deterministic code filter), any `APPROVAL_CARD_ONETAP` card is shortlisted **strictly** when the current job matches its narrow `scope_filter_json` (`party_id`, `item_id`, `sku_group`, or `compartment_id`) AND `current_date_kst <= valid_to_kst` AND `lifecycle_state == 'ACTIVE_RATIFIED'` AND `valid_to_seq IS NULL`.

---

## 4. Exact `21`-Module Split & Outcome-Gated Autonomy Ladder (`A-04` Refining `F-11`)

### 4.1 Verified `21 / 21` MECE Classification of All `EXPERT_SAMPLED` Modules (`Observed` Directly from `Catalog v3`)

Deterministic audit of `2026-12-03-modular-catalog-v3-3layer-redline.md` confirms exactly **`21` `EXPERT_SAMPLED` modules** (`9` `ADD_ON_BRIDGE` + `8` `ADD_ON_STORE` + `4` `VERTICAL_PACK` = `21`; `0` in `FOUNDATION`; `0` in `CONNECTED_ERP_CORE`), split cleanly into **`5` `RUNG_1_READ`** + **`16` `RUNG_2_DRAFT`**. Applying Jae's 5 Dec **`A-04` ruling (`Locked`)** classifies all **`21 / 21`** modules with zero omissions and zero duplicates into **`15` permanent (`5 + 10`) + `6` temporary-crutch (`OUTCOME_GATED_CRUTCH`)**:

#### Bucket 1 — Permanently Read-Only Briefings (`RUNG_1_READ` · `5 / 21` Modules · `autonomy_policy_class = 'LAW_PHYSICS_PERMANENT'`)
*Publish grounded read-only reports/alerts (`NonSignedArtifact`, Guard 1 verified `cited_metrics[]`); zero ledger writes and `0` approval cards/day by nature.*

| # | Module ID | Layer (`Pack`) | Accountable Seat | CSV Rows | Why Permanently `RUNG_1_READ` |
|---:|---|---|---|---|---|
| 1 | **`FN-07`** | `ADD_ON_BRIDGE` (`stat_finance.v1`) | `SEAT_CFO` (`CFO`) | `#019, #020` | 13-week rolling cash forecast & debt-covenant watch — advisory read/alert output (`NSA`), never mutates GL/cash. |
| 2 | **`EX-01`** | `ADD_ON_BRIDGE` (`exec_workbench.v1`) | `SEAT_CFO` (`CFO`) | `#033, #218` | Monthly CEO `경영실적 보고서` & live owner scoreboard — pure measurement (`F-05` `Locked`), read-only report. |
| 3 | **`EX-02`** | `ADD_ON_STORE` (`exec_workbench.v1`) | `SEAT_COS_LEAD` (`경영지원팀장`) | `#214, #216, #217` | `사장님 지시`, meeting actions & Friday `주간보고` compiler — read-only `NSA` capture/roll-up. |
| 4 | **`EX-03`** | `ADD_ON_STORE` (`exec_workbench.v1`) | `SEAT_COS_LEAD` (`경영지원팀장`) | `#063` | 07:30 pre-meeting dossier & 24/7 counterparty risk watch — grounded read-only briefing/alert. |
| 5 | **`EX-04`** | `ADD_ON_STORE` (`exec_workbench.v1`) | `SEAT_FPA_LEAD` (`경영기획팀장`) | `#065` | ERP × External-World ad-hoc `보고서` & price-list studio — read-only synthesis & draft catalog output. |

#### Bucket 2 — Permanently Draft-Only by Law or Irreversible External Physics (`RUNG_2_DRAFT` · `10 / 21` Modules · `autonomy_policy_class = 'LAW_PHYSICS_PERMANENT'`)
*Cannot graduate to standing auto-execution regardless of sample size (`ERR_A04_LAW_PHYSICS_PERMANENT_LOCK`).*

| # | Module ID | Layer (`Pack`) | Accountable Seat | CSV Rows | Exact Korean Statutory or Irreversible External Physics Lock |
|---:|---|---|---|---|---|
| 6 | **`SL-01`** | `ADD_ON_BRIDGE` (`commercial.v1`) | `SEAT_SALES_LEAD` (`영업팀장`) | `#072, #073, #077` | **External binding offer (`민법 §527` `청약의 구속력`) + customer credit-limit commitment.** Explicitly placed in the permanently draft-only bucket by `A-04`. *(See exact `SL-01` boundary note below.)* |
| 7 | **`SL-05`** | `ADD_ON_BRIDGE` (`commercial.v1`) | `SEAT_VP_SALES` (`영업본부장`) | `#074, #087` | **Irreversible OEM price-down concessions & `부가가치세법` `에누리` vs. `판매장려금` boundary (`DT-FIN-02`).** Permanent tax/margin liability. |
| 8 | **`PR-04`** | `ADD_ON_BRIDGE` (`commercial.v1`) | `SEAT_PROC_LEAD` (`구매팀장`) | `#059, #060, #061` | **External vendor claims, debit memos & raw-indexation price renegotiations (`납품대금 연동제`).** Explicitly cited in `A-04` (`vendor claims`). |
| 9 | **`RD-01`** | `ADD_ON_BRIDGE` (`rd_eco.v1`) | `SEAT_RD_LEAD` (`연구소장/R&D팀장`) | `#094` | **Authoritative ECO/BOM spec change, `산업기술보호법` (`CLASS3_CORE_TECH`) & `하도급법 §3` tooling/spec change.** Irreversible physical/IP blast radius. |
| 10 | **`SL-07`** | `ADD_ON_STORE` (`commercial.v1`) | `SEAT_PROPOSAL_LEAD` (`영업/제안팀장`) | `#071` | **Legally binding `나라장터` public tenders (`국가계약법`) & formal B2B RFPs.** Explicitly cited in `A-04` (`나라장터 tenders`). |
| 11 | **`LG-01`** | `ADD_ON_STORE` (`legal_ehs.v1`) | `SEAT_LEGAL_LEAD` (`법무/총무팀장`) | `#079, #091, #198–#200` | **Binding contracts, NDAs, surety bonds & corporate seal (`인감`, `Locked` never held by agents).** Explicitly cited in `A-04` (`contracts`). |
| 12 | **`LG-04`** | `ADD_ON_STORE` (`legal_ehs.v1`) | `SEAT_SAFETY_MGR` (`안전관리자`) | `#174, #176–#178, #181–#182, #186–#187` | **Statutory CEO criminal-liability review (`중대재해처벌법 §4`).** Explicitly cited in `A-04`. |
| 13 | **`LG-06`** | `ADD_ON_STORE` (`legal_ehs.v1`) | `SEAT_LEGAL_LEAD` (`법무/총무팀장`) | `#194, #195, #202` | **Statutory court commercial registry (`상법` 2-week director-change filings), IP/patent filings & legal-change impact.** Irreversible statutory filings. |
| 14 | **`LG-07`** | `ADD_ON_STORE` (`legal_ehs.v1`) | `SEAT_IR_LEAD` (`IR팀장`) | `#206` | **Capital-markets disclosures (`자본시장법` `DART/KIND`) & board/PE investor packs.** Explicitly cited in `A-04`. |
| 15 | **`CN-01`** | `VERTICAL_PACK` V3 (`vert.epc_const.v1`) | `SEAT_SITE_PM` (`현장소장/PM`) | `#026, #027, #122–#123, #125–#126` | **EPC binding owner change orders, statutory `진행기준` revenue recognition (`K-IFRS 1115`), & `하도급법 §13` 15-day `기성` flow-down.** Irreversible statutory/external billing. |

#### Bucket 3 — Temporary Launch Crutch (`RUNG_2_DRAFT` Day 1 → Outcome-Gated Sub-Action Graduation Eligible · `6 / 21` Modules · `autonomy_policy_class = 'OUTCOME_GATED_CRUTCH'`)
*Launch strictly at `RUNG_2_DRAFT` under `F-11`'s Two-Layer Store Entry Gate; module-level `eval_rung` remains `'RUNG_2_DRAFT'` permanently while strictly **action-scoped** sub-actions graduate via `graduated_action_specs[]` inside pre-approved human caps + exact undo + automatic fallback (§4.3).*

| # | Module ID | Layer (`Pack`) | Accountable Seat | CSV Rows | Graduation-Eligible Bounded Sub-Actions (`graduated_action_specs[]`) | Sub-Actions That Stay Permanently Human-Signed (`LAW_PHYSICS_PERMANENT`) |
|---:|---|---|---|---|---|---|
| 16 | **`CRM-01`** | `ADD_ON_BRIDGE` (`crm.v1`) | `SEAT_SALES_LEAD` (`영업팀장`) | `#068, #070` | Internal lead/pipeline stage progression, verified activity logging, internal renewal follow-up scheduling (`WORKING_DRAFT` → bounded internal `BE`). | Any external binding offer/pricing commitment (stays in `SL-01`) or external customer communication without review. |
| 17 | **`TX-04`** | `ADD_ON_BRIDGE` (`stat_finance.v1`) | `SEAT_FPA_LEAD` (`경영기획팀장`) | `#034, #064, #211` | Routine within-budget pre-PO budget clearance & bounded intra-department budget reallocations strictly inside CFO-signed `quota_policy` caps. | Capital expenditure (`CAPEX`) `품의`, over-budget variances, or cross-department budget transfers (`STAGE_5C_DEPT` / `STAGE_5D_CFO_2FA`). |
| 18 | **`SV-01`** | `ADD_ON_BRIDGE` (`service_rma.v1`) | `SEAT_SERVICE_LEAD` (`CS/A/S팀장`) | `#138, #139` | Routine A/S ticket triage & standard in-warranty replacement/RMA staging strictly inside per-ticket & sliding-30d warranty `quota_policy` caps **with a mandatory pre-dispatch parts-release hold/cutoff window** (reversible only prior to physical dispatch; post-dispatch defects route strictly to `5C`/`5D` compensating return/credit workflows). | Out-of-warranty credits/cash refunds (`FN-04` cash-out), post-dispatch disputes, legal/liability claims, or safety recalls (`STAGE_5C_DEPT` / `STAGE_5D_CFO_2FA`). |
| 19 | **`MF-01`** | `VERTICAL_PACK` V1 (`vert.plant_qa.v1`) | `SEAT_PROD_PLAN_LEAD` (`생산관리팀장`) | `#096–#098, #100` | Routine internal production schedule & work-order re-sequencing strictly inside approved capacity, shift-hour (`주52시간`), and margin bounds. | External customer delivery-date changes, overtime labor-law exceptions, or rush subcontract POs (`STAGE_5C_DEPT` / `STAGE_5D_CFO_2FA`). |
| 20 | **`MF-03`** | `VERTICAL_PACK` V1 (`vert.plant_qa.v1`) | `SEAT_QA_LEAD` (`품질팀장`) | `#103, #104, #131, #133, #140` | **Internal containment ONLY:** `AVAILABLE → QUARANTINED` `Lane 5B` `INVENTORY_LOT` holds (`B3A-XPACK-LOT-HOLD`) & internal NCR/calibration routing (reversible pre-shipment). | External customer `8D`/`4M` formal submissions & physical `LotScrapDisposal` (`STAGE_5C_DEPT` / `STAGE_5D_CFO_2FA` permanently). |
| 21 | **`RT-02`** | `VERTICAL_PACK` V5 (`vert.retail_md.v1`) | `SEAT_MD_LEAD` (`MD/매장운영팀장`) | `#090, #112` | Within-par store POS replenishment orders strictly inside pre-approved SKU/store/sliding-30d `quota_policy` caps **with a mandatory pre-dispatch warehouse/DC pick-release cutoff window** (exact undo applies strictly pre-dispatch; post-dispatch mistakes route to `5C`/`5D` store-transfer/return workflows). | Seasonal MD assortment resets, new SKU/vendor listings, off-par bulk buys, and post-dispatch returns (`STAGE_5C_DEPT` / `STAGE_5D_CFO_2FA`). |

> **Honest Reconciliation — Exact `15 / 6` Count vs. `A-04`'s Approximate `~14 / ~7` (Explicit `SL-01` Disposition):**  
> Jae's 5 Dec `A-04` ruling used approximate counts (`~14/21` permanent vs. `~7/21` temporary crutch) while explicitly placing `민법 §527` quotes (`SL-01`) inside the permanently draft-only bucket and naming the exact 6 operational examples above (`RT-02`, `SV-01`, `MF-01`, `MF-03` internal quarantine, `CRM-01`, `TX-04`). At the whole-module level, the exact MECE count is therefore **`15` permanent (`5` Read-Only + `10` Law/Physics Draft-Only) and `6` temporary crutches (`5 + 10 + 6 = 21`)**. **`SL-01` stays locked in Bucket 2 today** — its internal zero-variance price-book / credit-check sub-actions do **not** silently graduate. Per `08-layer0-approvals-hooks-v1.md §4.3`, if live Firm `#1–#3` high-SKU wholesale volume (`V08`) later proves standard zero-variance price-book quotes saturate `sign_batch`, a separate founder-approved `entitlement_module` sub-action split can carve out an `INTERNAL_STATE` price-book sub-module (the `~7th` slice) without weakening `SL-01`'s permanent human lock on custom binding quotes.

---

### 4.2 Forward-Compatible Layer-0 `A-04` Delta to `08-layer0-approvals-hooks-v1.md` (Live-Verified on PostgreSQL `18.7`)

`08-layer0-approvals-hooks-v1.md` (`2026-12-04`) pre-dated the `2026-12-05` `A-04` ruling and therefore imposed a blanket `ERR_F11_STANDING_RULE_FORBIDDEN` across all `21` `oracle_class == 'EXPERT_SAMPLED'` modules. `Spec 4C` specifies the exact **fail-closed, additive Layer-0 delta** for `Spec 4A v5` (zero historical replay break; `Observed`: `7/7` positive/adversarial `INSERT` tests verified live on PostgreSQL `18.7`):

```sql
-- Additive delta to temporal entitlement_module (fail-closed DEFAULT; replaces blanket ERR_F11_STANDING_RULE_FORBIDDEN)
ALTER TABLE entitlement_module
    ADD COLUMN autonomy_policy_class TEXT NOT NULL DEFAULT 'LAW_PHYSICS_PERMANENT'
        CHECK (autonomy_policy_class IN ('ORACLE_ELIGIBLE', 'LAW_PHYSICS_PERMANENT', 'OUTCOME_GATED_CRUTCH')),
    ADD COLUMN graduated_action_specs TEXT[] NOT NULL DEFAULT '{}',
    ADD COLUMN graduation_evidence_json JSONB;  -- Per-ActionSpec settled_n, diversity, exposure_bands, window_days, replay_act_id

-- Hard database-level enforcement of F-11 + A-04 (EXPERT_SAMPLED NEVER holds RUNG_3_AUTO_STATUTORY)
ALTER TABLE entitlement_module
    ADD CONSTRAINT chk_a04_entitlement_fences CHECK (
        (oracle_class <> 'EXPERT_SAMPLED' OR autonomy_policy_class IN ('LAW_PHYSICS_PERMANENT', 'OUTCOME_GATED_CRUTCH'))
        AND (oracle_class <> 'EXPERT_SAMPLED' OR eval_rung IN ('RUNG_1_READ', 'RUNG_2_DRAFT'))
        AND (autonomy_policy_class <> 'LAW_PHYSICS_PERMANENT' OR (cardinality(graduated_action_specs) = 0 AND eval_rung IN ('RUNG_1_READ', 'RUNG_2_DRAFT')))
        AND (cardinality(graduated_action_specs) = 0 OR (autonomy_policy_class = 'OUTCOME_GATED_CRUTCH' AND graduation_evidence_json IS NOT NULL))
    );
```

*(Note: Because `autonomy_policy_class` defaults fail-closed to `'LAW_PHYSICS_PERMANENT'`, provisioning any of the `54` `EXTERNAL_ORACLE` / `INTERNAL_STATE` modules at `RUNG_3_AUTO_STATUTORY` explicitly sets `autonomy_policy_class = 'ORACLE_ELIGIBLE'`. Conversely, `EXPERT_SAMPLED` modules NEVER hold `RUNG_3_AUTO_STATUTORY` — sub-action graduation inside the `6` `OUTCOME_GATED_CRUTCH` modules operates strictly via `graduated_action_specs[]` + `b3a_blanket_mandate` while module-level `eval_rung` stays `'RUNG_2_DRAFT'`.)*

**Updated `WriteGate` Enforcement on `submit(sys.mandate)`, `submit(sys.policy, ENTITLEMENT)`, and `COMMIT_5A`/`COMMIT_5B`:**
1. **`autonomy_policy_class == 'LAW_PHYSICS_PERMANENT'` (`15` modules: Bucket 1 + Bucket 2):** Permanently **HARD-BLOCKS (`ERR_A04_LAW_PHYSICS_PERMANENT_LOCK`)** any standing mandate (`b3a_blanket_mandate`), `graduated_action_specs` addition, or `eval_rung` promotion above `RUNG_1_READ` / `RUNG_2_DRAFT`.
2. **`autonomy_policy_class == 'OUTCOME_GATED_CRUTCH'` (`6` modules: Bucket 3):** Launches strictly at `RUNG_2_DRAFT` with `graduated_action_specs = '{}'` on Day 1. Both `COMMIT_5A` and `COMMIT_5B` are **HARD-BLOCKED (`ERR_A04_GRADUATION_BAR_UNMET`)** unless: (a) the target `ActionSpec` is listed in `graduated_action_specs[]` AND satisfies **`ActionSpec.is_binding_external_contract == false` AND `ActionSpec.requires_2fa == false` AND (`(ActionSpec.is_reversible_internal == true AND ActionSpec.is_binding == false)` OR `ActionSpec.allows_auto_mandate == true`)**, AND (b) all **4 mandatory graduation gates** in §4.3 pass deterministically.

### 4.3 Four-Part Mandatory Graduation Bar & Deterministic Automatic Fallback (`A-04`, `F-03`, `F-04`)

No `OUTCOME_GATED_CRUTCH` sub-action can graduate on desk benchmarks or vendor claims. Every sub-action promotion inside a customer's cloud requires **all four gates simultaneously**:

| # | Mandatory Graduation Gate | Exact Deterministic Core Check |
|---:|---|---|
| **1** | **Pre-Approved Human Cap (`b3a_blanket_mandate` + `quota_policy`)** | Signed via `Lane 5D` `결재`, declaring explicit currency-tagged `(per_tx_cap_minor, sliding_24h/7d/30d cap_minor, currency_code, minor_unit_scale)` and counterparty/SKU allow-list — strictly `<=` the sponsoring seat's `b3a_authority_matrix` `전결` cap (`08-layer0-approvals-hooks-v1.md §2`). Never uncapped; never bypasses `전결`. |
| **2** | **Verified Exact Pre-Close / Pre-Dispatch Undo (`r2d`)** | Every `ActionSpec ∈ graduated_action_specs[]` holds a passing deterministic `r2d` pre-close compensation replay certificate (`S-04`/`S-12`/`S-14`). For physical-fulfillment crutches (**`SV-01`** parts dispatch and **`RT-02`** warehouse/DC pick-release), requires an enforced **pre-dispatch release hold/cutoff window** (`B3a`-configured cutoff schedule) during which `r2d` cancels cleanly pre-dispatch; post-dispatch errors hard-route to `5C`/`5D` compensating return/credit workflows. |
| **3** | **Per-ActionSpec Firm-Local Settled-Outcome Proof + Anti-Gaming Stratification (`F-04` + `R4`, Proposal `C3`)** | Strictly inside **that firm's own cloud** (zero cross-firm borrowing under `R4`) and **scoped per individual target `ActionSpec`** (never pooled across a whole module):<br>• **Sample Floor:** `≥ 200` settled outcomes (`≥ 300` for high-volume `RT-02`/`SV-01`) over `≥ 60` calendar days with **`0` material settled reversals** and **`< 0.5%` minor edit/reversal rate**.<br>• **Anti-Gaming Stratification (`Proposal`):** Excludes `₩0`/trivial no-op status pings; requires **`≥ 10` distinct counterparties/SKUs** (or `≥ 5` distinct stores for `RT-02`) AND **exposure-band coverage** spanning transactions up to `per_tx_cap_minor` (stopping tiny `₩1,000` test transactions from qualifying `₩5,000,000` authority).<br>• **Explicit Per-Module Settled-Outcome Definitions:** `CRM-01` (downstream `SL-01`/`SL-02` conversion or 60d clean stage audit); `TX-04` (closed-period actual-vs-budget reconciliation); `SV-01` (completed warranty closure with 0 re-open/dispute within 30d); `MF-01` (closed work order with 0 schedule-induced late delivery); `MF-03` (closed QA disposition confirming hold accuracy); `RT-02` (received store delivery + 14d sell-through with 0 emergency return).<br>• Plus current passing `F-11` automated `≥50`-trap floor (`100%`) and quarterly blind expert drift audit (`N = 15`). |
| **4** | **Explicit Signed Customer `결재` (`Lane 5D`)** | Dated, reversible promotion act (`submit(sys.policy, ENTITLEMENT, AUTONOMY_EXPAND)`) signed by `owner_seat_id` + `SEAT_CFO` after passing 12-month `AS OF` replay (`F-03`). |

**Deterministic Automatic Fallback (Self-Braking — Closes Both `5A` & `5B` Atomically at the DB Row Level):**  
A scheduled `L0.6` evaluator checks rolling 30-day settled `sys.judgment_outcome` and `REVERSAL` rows per `(entity_id, module_id, action_spec)`. If **ANY** of five triggers fires:
1. **`≥ 1` material settled reversal** (`Proposal` `B3a`-configurable default: `≥ ₩1,000,000` single item or any statutory/safety breach);
2. **Rolling 30-day cumulative reversal-won cap breach** (`Proposal` `B3a`-configurable default: `≥ ₩3,000,000` cumulative rolling 30d per `ActionSpec` — closing sub-threshold salami drift below the single-item materiality floor);
3. **Rolling 30-day minor reversal/defect rate `> 1.0%`** (`Proposal C3`);
4. **Quarterly `F-11` blind expert drift audit (`N = 15`) or monthly `Part-C C-08` per-module veteran spot-check fails or lapses**; OR
5. **A pack or model-snapshot upgrade deploys prior to passing 12-month replay (`F-03`)**;

then Layer 0 deterministically seals **`AUTO_FALLBACK_REVERSAL_BREACH`** in `T3`, **appends a new temporal `entitlement_module` row** (closing prior `valid_to_seq` under `fn_t1_temporal_guard()`, never mutating in place) setting **`graduated_action_specs = '{}'`** and **`graduation_evidence_json = NULL`** while keeping **`eval_rung = 'RUNG_2_DRAFT'`** (closing **both `COMMIT_5B` and `COMMIT_5A`** at the database row level!), suspends all active `b3a_blanket_mandate`s referencing those action specs, routes all subsequent proposals to human `STAGE_5C_DEPT`/`STAGE_5D_CFO_2FA` cards, and alerts `owner_seat_id` and `SEAT_CFO`. Re-graduating requires root-cause remediation, a fresh clean outcome window, replay verification, and a new signed `5D` `결재`.

### 4.4 Reconciled Workload Impact Check Under `A-04` (Inheriting `08-layer0-approvals-hooks-v1.md §4.2`)

*Illustrative timing figures below are explicitly labeled **`Assumption`** (never measured field data): `1.0 min` per `SINGLE_ITEM` review; `0.18 min` (`~11 sec`) effective review per homogenous item inside `BOUNDED_BATCH`; `WORKING_DRAFT` strips ~70% of CRM/A-S scratch noise before staging.*

| Stress Seat Flagged in `08-layer0-approvals-hooks-v1.md §4.2` | Day-1 Launch Posture (`RUNG_2_DRAFT` + `WORKING_DRAFT` + `sign_batch`, `F-11` Intact) | Post-Graduation Steady State Under `A-04` (`Assumption`) | Honest Residual Ceiling |
|---|---|---|---|
| **Standard 250-Staff Manufacturer (`회계`, `구매`, `영업`, `CS/A/S`, `생산`, `품질`, `법무`)** | Every seat stays at **`2–19 min/day`** (Finance `23–39 min/day` in M1–4 before non-`F-11` `5A` mandates earn trust, falling to **`8–19 min/day`** M6+). | `CRM-01`, `SV-01`, `TX-04`, `MF-01`, `MF-03` internal holds can graduate inside caps once per-action settled outcomes prove `<0.5%` reversals → drops exception review further to **`2–10 min/day`**. | Must be measured live on Firm `#1` (`D-04`). |
| **`V5` Multi-Store Retail MD Lead (`RT-02`, `50–120` store orders/day)** | **`9–22 min/day`** via `sign_batch` (Day 1 starts strictly at `RUNG_2_DRAFT`). | **Resolved under `A-04`:** Once `≥300` settled store-order cycles across `≥5` stores prove `<0.5%` reversals inside SKU/store/sliding-30d caps + pre-dispatch cutoff undo, within-par restocks graduate via `graduated_action_specs[]`, leaving only off-par exceptions (**`~2–6 min/day`**). | Seasonal MD resets, off-par buys & post-dispatch returns remain permanently human-signed. |
| **`V08` High-SKU Wholesale/Trading Sales Lead (`SL-01`, `60–150` custom quotes/day)** | **`19–52 min/day`** via `sign_batch` (`50–120` batched + `10–30` exceptions). | **Unchanged under `A-04` (`15/6` honest lock):** `SL-01` stays `LAW_PHYSICS_PERMANENT` (`민법 §527`). | Real volume ceiling at high-SKU wholesalers; only reopen via explicit founder sub-action split to `INTERNAL_STATE` price-book oracle if Firm `#1–#3` field evidence demands it. |

---

## 5. Attention Queue Hygiene, Anti-Bloat Phasing & Non-Surveillance Telemetry (`D4-02`, `Part-C C-07/C-08`, `F-12`, `R2`, `R1`)

### 5.1 Three-Lane Priority Isolation & Messenger Mirror (`D4-02`)

Consuming the ephemeral `staged_proposal` routing columns from `08-layer0-approvals-hooks-v1.md §3.2` (`urgency_tier`, `deadline_utc`, `batch_group_key`, `module_id`, `exposure_minor`, `currency_code` — strictly outside committed `B1`/`T3`), `Spec 4C` isolates queues structurally so routine alert storms (`400` concurrent `L0.6` alerts, `D4-02`) can **never** bury statutory deadlines:

| Priority Lane (`urgency_tier`) | Triggered Items | Delivery Cadence & UI Isolation | Batching / Digest Rule |
|---|---|---|---|
| **Lane P0 — `STATUTORY_DEADLINE`** | VAT `10th`/`25th` cliffs, `하도급법 §9` `+8d/+10d` inspection, `하도급법 §13` `15d` `기성`, `상법` 2-week director registry, `CLOSED_CORRECTION_WINDOW` expiry, post-CMS bank-recall alerts, and any `r2d` unwind within `≤5` business days (`Proposal` default) of a statutory filing date. | **Immediate push** to mobile/messenger mirror + **pinned top red strip** permanently separated from routine feed (`0` chance of being buried by routine volume). | Never delayed into digests; `SINGLE_ITEM` only for `5D`/unwinds. |
| **Lane P1 — `CASH_BLOCKING`** | `FN-04` weekly payment-run sign-offs, `r2d` held payout lines, `Card 5O` `SPOT_OVERRIDE` blocking live shipment/order, `EMERGENCY` internal containment post-hoc alerts, `C-05` financial rule conflicts. | **Immediate or 30-min grouped push** during KST business hours; dedicated high-priority tab below P0. | `SINGLE_ITEM` for all `5D`; never buried behind routine digests. |
| **Lane P2 — `ROUTINE`** | Clean `5C` verification items, `BOUNDED_BATCH` clusters, Plan-First proposals, routine Options-First cards, and `STAGED_UNVERIFIED` `B3b` policy candidates. | **Fixed daily digests (Proposal `C2`: `09:00` & `15:00 KST`, per-seat customizable)** — zero real-time notification pings. | Homogenous clean `5C` items (zero high-risk ack flags) auto-cluster into `BOUNDED_BATCH` chunks (`Proposal C5` default `15`, hard max `25`); `STAGED_UNVERIFIED` memory candidates hard-capped at **`≤ 3` cards per digest** (`Proposal` `B3a`-configurable default, `Part-C C-07`). |

- **Messenger Mirror Contract (`Locked` 26 Nov — Never Force a Messenger):** `Spec 4C` pushes a compact, Turn-21-sanitized notification card (plain Korean summary, won impact, deadline, deep-link) to the firm's existing Kakao Work / Slack / Teams / email channel. **Approvals NEVER execute inside chat replies or webhook buttons** — clicking the deep-link opens the authenticated Approval Desk displaying `SignerSawCanonicalDoc_V1` (and hardware 2FA on `5D`).

### 5.2 Phase-1 Anti-Bloat Timing Fence vs. Phase-2 Telemetry (`Turn-7`, `F-12`, `R2`, `B-10`, `Part-C C-08`)

Respecting Jae's Turn-7 anti-bloat fence and 4 Dec **`R2` ruling (`Locked`)**:

| Control / Telemetry Surface | Phase 1 (Pre-Firm `#1` & Side-by-Side / Full Cut-Over) | Phase 2 (Post-Live-Traffic + Labor/Privacy Counsel `C-03` Clearance) | Non-Surveillance / Legal Enforcement |
|---|---|---|---|
| **Queue Ranking & Throttling (`B-10`)** | **Static 3-lane isolation (`P0/P1/P2`) + fixed 09:00/15:00 digests.** Zero dynamic ML attention scheduler pre-Firm `#1`. | Dynamic attention-budget throttling & exception-budget auto-downgrades designed strictly from measured Firm `#1` card-load curves. | Turn-7 Empty Shell `#1` (`r5` / `r12b`). |
| **Anti-Rubber-Stamping & Quality Checks (`F-12`, `R2`, `C-08`)** | 1. **Mandatory 3-field high-risk UI checkboxes** (`bank_master_hash_ack`, `unit_price_delta_ack`, `statutory_deadline_ack`) enforced in Layer 0 (and excluded from `sign_batch`).<br>2. **Transaction-level settled reversal & human-edit rates** (`F-04`, measuring work/module quality, zero person IDs).<br>3. **Monthly Veteran Blind Spot-Check (`Part-C C-08` · `Proposal` Defaults):** (a) Random `1%–3%` sample (`min 10`, `max 25`/mo) of core un-escalated `5A`/`5B` inline items, **PLUS** (b) guaranteed **per-graduated-module sample (`min 5–10`/mo per active graduated `OUTCOME_GATED_CRUTCH` module, weighted to top-quartile won exposure)** routed blind to a senior lead or non-auditing CPA to catch silent drift. | 1. **`k ≥ 5` Aggregate Behavioral Card-Tuning Telemetry (`R2`):** Store-3-only module-level edit-rate drops and aggregate median-dwell warnings strictly requiring **`≥ 5` distinct `principal_key_id` approvers** per bucket (else rolled up firm-wide).<br>2. **Opt-In Blinded Control Drills (`F-12`):** For `외감`/ICFR firms explicitly opting in via signed `품의`, synthetic defect drills framed strictly as **auditing our AI**, reporting one firm-wide catch rate to CFO/Audit Committee with zero individual logs. | **Hard Layer-0 Ingress Denylist (`ERR_SURVEILLANCE_KEY_FORBIDDEN`, `D4-03`):** Blocks `dwell_ms`, `review_seconds`, `click_latency`, `scroll_pct`, `screen_time`, `keystroke_*` from `B1`/`T3` forever. Zero person IDs; zero single-incumbent seat dashboards (`근로자참여법 §20(1)14`, `PIPA`, `C-03`). |
| **Firm `#1` Daily Card-Load Telemetry (`r12b` Store 3)** | **Aggregate-only daily counter in Store 3:** `(entity_id, date_kst, module_id, urgency_tier, card_type, cards_created, cards_cleared, batch_compression_ratio)` — **zero `person_token_id`, zero single-incumbent `seat_id` breakdowns**. | Feeds Phase-2 attention-budget tuning and `SL-01` / `RT-02` workload audits. | Zero `PIPA` personal data; zero worker-monitoring trigger. |

### 5.3 Exact `R1` Staff AI Workspace (`r6`) ↔ Approval Desk (`r5`) Boundary (`Locked` 4 Dec)

Under Jae's 4 Dec **`R1` ruling (`Locked`)**, the post-cutover Staff AI Workspace (`Phase 2`, component `r6`) supports seat-scoped **read + draft/propose** strictly into registered, eval-gated workflows (`entitlement_module.activation_state == 'LIVE'`), enforcing acting `org_seat_id` SQL compartment walls and dual-hat intersection (`Spec 4B §2.2`). `Spec 4C` enforces a hard mechanical wall between `r6` chat and `r5` approvals:

1. **Permitted Calls From `r6` Staff AI Workspace:**
   - Read-only `read_m3_view()` / `preflight(bundle)` (zero locks, zero `B1`/`T3` writes);
   - `save_draft()` into the mutable `WORKING_DRAFT` scratch zone;
   - `submit(..., submission_mode = 'STAGE_DRAFT')` strictly targeting registered `LIVE` workflows, automatically stamping the workspace session's `agent_id` (bound to sponsoring seat `F-06`) and persisted `Part-C C-02` carried-forward taint watermark (`staged_proposal.taint_envelope_json`) onto `staged_proposal`.
2. **Hard-Blocked Inside `r6` Staff AI Workspace (Enforced Deterministically in Layer-0 Write-Gate):**
   - **Zero direct commits (`ERR_WORKSPACE_DIRECT_COMMIT_FORBIDDEN`):** `submission_mode = 'COMMIT'` is hard-rejected for any `r6` workspace-originated bundle (even on `5A`/`5B`-eligible types — workspace drafts always stage onto `Spec 4C` first).
   - **Zero approvals in chat (`ERR_WORKSPACE_SIGN_FORBIDDEN`):** `sign()` and `sign_batch()` reject any request originating from an `r6` chat session token; approvals happen strictly on the static dual-signed `r5` Approval Desk surface.
   - **Zero `B-07` one-tap precedent saves inside chat (`ERR_PRECEDENT_FASTPATH_FORBIDDEN`):** Precedent toggles appear strictly on the formal Approval Desk when a qualified Tier-1 manager signs a clean card.
   - **`maker ≠ checker` Continuity:** `staged_proposal.proposer_person_token_id` records the staff member who triggered the `r6` draft so Layer 0 deterministically prevents self-approval on multi-signer/binding acts (`Guard 3`).

---

## 6. Consolidated Layer-0 Delta & Cross-Spec Interface Contracts (`Spec 4A v5`, `Spec 4B`, `Spec 4D`)

### 6.1 Consolidated `Spec 4A v5` Additive Layer-0 Contract Delta Table

Every new Layer-0 column, record type, enum value, SQL constraint, and error code required by `Spec 4C` is consolidated here so `Spec 4A v5` freezes cleanly with zero undeclared dependencies:

| # | Target Table / Contract Surface | Exact Additive Change (`Spec 4A v5` Freeze Input) | Purpose / Owning Section |
|---:|---|---|---|
| **1** | **`event`** (`Spec 4A v4 §2.1`) | Add nullable `outcome_watch_json JSONB` (`{ watch_kind, target_entity_refs[], settlement_horizon_days, steering_enabled: false }`). | Captures `Card Type 3` & `Card Type 4` pure-measurement outcome watches (`F-04`/`F-05`, §2.3). |
| **2** | **`staged_proposal`** (`Spec 4A v4 §2.1` + `08-hooks §3.2`) | (a) Add `taint_envelope_json JSONB NOT NULL` (persisting whole-draft `Part-C C-02` taint watermark);<br>(b) Extend `status` enum with **`'HELD_BY_UNWIND'`** (permanently exempt from `SYSTEM_SCHEDULER` `RELEASE_HOLD` auto-expiry). | Enforces `B-07` whole-draft taint block (§3.2) and `r2d` State-(i) AP/payment hold (§1.3(c)). |
| **3** | **`outbound_dispatch_outbox`** (`06-gap-closures §3 #6`) | Extend `outbox_status` enum with **`'HOLD_UNWIND'`**. | Enforces `r2d` State-(ii) pre-CMS bank-file export freeze (§1.3(c)). |
| **4** | **`sys.execution_plan` & `quota_policy`** (`06-gap-closures §3 #10`) | (a) Register system record type **`sys.execution_plan`** (Tier-A `5D`/mandate-child vs. Tier-B `5C` framing);<br>(b) Extend `quota_policy.window_kind` enum with **`'LIFETIME'`** (paired with `valid_to_utc` expiry);<br>(c) Enforce **`ERR_PLAN_NOT_COMMITTED`** and **`ERR_PLAN_5A_REQUIRES_5D_MANDATE`** in `WriteGate`. | Plan-First `Card Type 3` governance, `LIFETIME` tranche conservation across `5A`+`5C` children, and locked 2-yr no-speculative-work guard (§2.3). |
| **5** | **`PackRegistrationContract.ActionSpec`** (`Spec 4A v4 §4.5`) | Explicitly declare **`history_mode TEXT NOT NULL`** (`'WORKING_DRAFT' \| 'SEALED_REVERSAL_ONLY' \| 'SEALED_EFFECTIVE_DATED'`, synced with `06-gap-closures §2.1`) and **`is_binding_external_contract BOOLEAN NOT NULL`** (synced with `08-hooks §1`). | Gates `WORKING_DRAFT`, `sign_batch`, `Plan-First`, and `A-04` sub-action graduation deterministically (§1.2, §2.3, §4.2). |
| **6** | **`b3b_playbook_card` & `Spec 4B` `L0.5-A`** (`Spec 4B v1 §2–§3`) | Apply `§3.3` additive DDL (`ratification_channel`, `precedent_domain`, `scope_filter_json`, `taint_verified_clean DEFAULT FALSE`, `created_by_seat_id`, `source_event_id`, `revoked_by_act_id` + `chk_b07_onetap_fences`); add mandatory `AND d.doc_status <> 'REVOKED'` to `Spec 4B` `L0.5-A` scans + explicit `DELETE FROM memory_embeddings` on revoke. | Enforces `B-07` 3-fence one-tap precedents and `r2d` lexical+vector quarantine (§1.3(d), §3.3). |
| **7** | **`entitlement_module`** (`Spec 4A v4 §4.6` + `08-hooks §4.3`) | Apply `§4.2` additive DDL (`autonomy_policy_class DEFAULT 'LAW_PHYSICS_PERMANENT'`, `graduated_action_specs TEXT[] DEFAULT '{}'`, `graduation_evidence_json JSONB` + `chk_a04_entitlement_fences`). | Replaces blanket `ERR_F11_STANDING_RULE_FORBIDDEN` with fail-closed `A-04` split & temporal `graduated_action_specs = '{}'` fallback (§4.2–§4.3). |
| **8** | **Canonical Write-Gate Error Registry (`Spec 4C` Additions)** | Register deterministic codes: `ERR_ETAX_BACKDATE_FORBIDDEN`, `ERR_UNWIND_CASH_ALREADY_DISPATCHED`, `ERR_MAKER_CHECKER_VIOLATION`, `ERR_RECUSAL_REQUIRED`, `ERR_PLAN_NOT_COMMITTED`, `ERR_PLAN_5A_REQUIRES_5D_MANDATE`, `ERR_PRECEDENT_OPT_IN_REQUIRED`, `ERR_PRECEDENT_FASTPATH_FORBIDDEN`, `ERR_PRECEDENT_UNTRUSTED_TAINT`, `ERR_A04_LAW_PHYSICS_PERMANENT_LOCK`, `ERR_A04_GRADUATION_BAR_UNMET`, `ERR_WORKSPACE_DIRECT_COMMIT_FORBIDDEN`, `ERR_WORKSPACE_SIGN_FORBIDDEN`, `ERR_UI_LEAK_BLOCKED`. | Fail-closed core & UI contract enforcement across `Spec 4A`/`4B`/`4C`/`4D`. |

### 6.2 Cross-Spec Interface Matrix (`Spec 4A`, `Spec 4B`, `Spec 4D`)

| Companion Spec | Exact Inbound / Outbound Contract With `Spec 4C` (`L2.2` / `r5`) | Key Hard Invariants |
|---|---|---|
| **`Spec 4A v4/v5` + `06-gap-closures` + `08-approvals-hooks` (Layer-0 Core)** | **Consumes:** `staged_proposal` (+ ephemeral routing columns & `taint_envelope_json`), `working_draft`, read-only `preflight(bundle)`, `submit()`, `sign()`, `sign_batch()`, multi-axis sliding/`LIFETIME` `quota_policy`/`quota_counter`, `t3.sealed_act`, persisted `SignerSawCanonicalDoc_V1`/`SignerSawBatchDoc_V1`, `r2d` lineage (`S-04`/`S-12`/`S-14`), `outbound_dispatch_outbox`, and `§6.1` deltas.<br>**Emits:** Signed `SINGLE_ITEM` / `BOUNDED_BATCH` / `STANDING_RULE` acts carrying `high_risk_confirmations`, `declined_options_json[]` + `outcome_watch_json`, `rationale_code`, `SPOT_OVERRIDE`, `sys.execution_plan`, and `r2d` `REVERSAL` / recovery bundles. | `ERR_BATCH_FORBIDDEN_ITEM`, `ERR_BATCH_EXCEEDS_CAP`, `ERR_HIGH_RISK_ACK_REQUIRED`, `ERR_SURVEILLANCE_KEY_FORBIDDEN`, `ERR_MAKER_CHECKER_VIOLATION`, `ERR_RECUSAL_REQUIRED`, `ERR_PLAN_NOT_COMMITTED`, `ERR_UNWIND_CASH_ALREADY_DISPATCHED`, `ERR_A04_*`, `ERR_WORKSPACE_*`. |
| **`Spec 4B v1` (Memory & Context Engine)** | **Consumes:** `STAGED_UNVERIFIED` external/AI-extracted rule candidates (`Part-C C-03`, `Proposal` cap `≤3`/digest), `3A_PINNED` active master-contract excerpts for card evidence, `Part-C C-02` whole-draft taint watermark, `Part-C C-05` rule conflicts (strictly `STAGE_5C_DEPT`/`STAGE_5D_CFO_2FA`, never `COMMIT_5B`), `Part-C C-13` `LIVE_REREAD_REQUIRED`, and `S-11` `context_provenance_json` for 2nd-order `r2d` blast radius & 1-click revert impact preview.<br>**Emits:** Fenced `B-07` `APPROVAL_CARD_ONETAP` `b3b_playbook_card` rows (§3.3), temporal `REVOKED` appends (`fn_t1_temporal_guard()`), explicit `memory_docs` `REVOKED` + `DELETE FROM memory_embeddings`, and `Part-C C-08` monthly spot-check triggers. | `ERR_PRECEDENT_OPT_IN_REQUIRED`, `ERR_PRECEDENT_FASTPATH_FORBIDDEN`, `ERR_PRECEDENT_UNTRUSTED_TAINT`, `chk_b07_onetap_fences`, `AND d.doc_status <> 'REVOKED'`. |
| **`Spec 4D` (`M.1`–`M.4` Intake, Output-Sanitizer & Seoul Cloud Router)** | **Consumes:** `A-02` 100%-prepared card summaries & options from Seoul-resident workhorse/frontier models (`Sonnet 5`/`Opus 5` AWS Bedrock `ap-northeast-2` Day-1 floor; `Gemini 4` Vertex `asia-northeast3` once GA + `EPHEMERAL`), Output-Sanitizer static denial templates on any `HARD_BLOCK`/`MODEL_REFUSAL_BLOCK`, `M.1` Room-2 OCR excerpts (`전자문서법 §5(2)` `"원본 서류 별도 보관 필요"` banner), and `D5-03` runaway-loop spend breakers.<br>**Emits:** Approved post-sign-off handoff events into `r14` (editable `.hwp`/`.xlsx`, unsigned CMS bank files via breaker-gated `outbound_dispatch_outbox`, ASP `홈택스`/`알림톡`, toggleable `AI 기본법 §31` tags — zero direct payment initiation). | `ERR_UI_LEAK_BLOCKED` (`CardRenderSanitizer` Turn-21 whitelist), zero raw blocked `response_ko` passthrough. |

---

## 7. Pre-Production Verification Gates & World-Bound Ceiling

### 7.1 Pre-Production Deterministic Oracle Gates (Executable Locally Before Firm `#1`)

Before `Spec 4C` (`r5`) enters live Side-by-Side at Firm `#1`, automated CI tests MUST prove **8 binary Pass/Fail gates (`100%` pass required, fail-closed)**:

1. **`sign_batch` Hard-Block, `recusal_fn` & CAS-Split Matrix:** Mixing even `1` `Lane 5D`, `SPOT_OVERRIDE`, `C-05` conflict, `violation_flags[]`, non-empty `high_risk_confirmations`, mixed-pack, mixed-currency, `>25`-item, or over-cap item into `sign_batch()` deterministically returns `ERR_BATCH_FORBIDDEN_ITEM` / `ERR_BATCH_EXCEEDS_CAP`; submitting a `B-07` precedent payload returns `ERR_PRECEDENT_FASTPATH_FORBIDDEN`; per-item `maker == checker` / `recusal_fn` fails closed (`ERR_MAKER_CHECKER_VIOLATION` / `ERR_RECUSAL_REQUIRED`); head-mutated CAS drift transitions `staged_proposal.status → SUPERSEDED_INVALIDATED` while stale-UI `target_content_sha256` stays `PENDING_APPROVAL`.
2. **3-Field High-Risk Ack & Surveillance Denylist:** Omitting any required `high_risk_confirmations` boolean fails with `ERR_HIGH_RISK_ACK_REQUIRED`; injecting `dwell_ms`, `click_latency`, or `scroll_pct` into `submit`/`sign`/`sign_batch` fails with `ERR_SURVEILLANCE_KEY_FORBIDDEN`.
3. **Turn-21 `CardRenderSanitizer` Non-Leakage Fuzz Test:** Across all 5 card types (`1–4`, `5U`/`5O`/`5T`), error states, and messenger mirrors, automated regex/AST scanning proves **`0` leaks** of internal rule IDs, `prompt_template_sha256`, model IDs/snapshots, planted-trap flags, shared-pack table names, or raw blocked `response_ko` prose.
4. **`B-07` Three-Fence, Whole-Draft Taint & PostgreSQL `CHECK` Test:** Proves (a) default `save_as_precedent == false` never creates a `B3b` card, (b) statutory/accounting/`B3a`/cross-dept/`Card 5O`/`sign_batch`/free-text edits return `ERR_PRECEDENT_FASTPATH_FORBIDDEN`, (c) ANY draft with `staged_proposal.taint_envelope_json.origin == 'EXTERNAL_UNTRUSTED'` (even if `verified = true`) fails with `ERR_PRECEDENT_UNTRUSTED_TAINT` and downgrades to `STAGED_UNVERIFIED`, (d) PostgreSQL `chk_b07_onetap_fences` rejects `DEFAULT FALSE` taint, `COMMIT_5A`/`COMMIT_5B`, `>180d` expiry, wildcards (`*`, `%`, `all`, `null`), and non-allow-listed keys (`ENTITY_WIDE`), and (e) valid allow-listed structured-diff edits seal atomically with `T3` link and revert strictly via temporal version append (`fn_t1_temporal_guard()`).
5. **`A-04` `21`-Module Split, Stratification & `5A`/`5B` Fallback Test:** Proves `chk_a04_entitlement_fences` blocks `EXPERT_SAMPLED` `RUNG_3_AUTO_STATUTORY` and `LAW_PHYSICS_PERMANENT` graduation (`ERR_A04_LAW_PHYSICS_PERMANENT_LOCK`); all `6` `OUTCOME_GATED_CRUTCH` modules block graduation until per-`ActionSpec` diversity/exposure-band stratification + pre-dispatch cutoff (`SV-01`/`RT-02`) + 4 gates pass (`ERR_A04_GRADUATION_BAR_UNMET`), block non-graduated sub-actions inside the same module (e.g., `MF-03` external 8D / scrap), and on `1` material settled reversal OR rolling 30d cumulative materiality breach OR `>1.0%` 30d reversals atomically append a temporal `entitlement_module` row with `graduated_action_specs = '{}'` closing both `COMMIT_5B` and `COMMIT_5A`.
6. **`r2d` Minimal Accounting/AP Cascade Unwind, `9`-Ground VAT & 3-State Payout Boundary Test:** Injecting a wrong master price across `5` AP vouchers + `2` `leg_settlement_alloc` nettings + `1` `staged_proposal` draft + `1` `outbound_dispatch_outbox` queued batch + `1` already-exported CMS payment + `1` poisoned `b3b_playbook_card` with `2` 2nd-order `context_provenance_json` descendants + `2` `memory_docs` proves: exact `₩0` pre-cash `역분개`, `9`-ground `부가가치세법 시행령 §70(1) 제1호~제9호` branching (forcing `STAGE_5D_CFO_2FA` + `세무사` `수정신고`/`경정청구` packet + `ERR_ETAX_BACKDATE_FORBIDDEN` on post-10th `제5~9호` errors), State-(i) `HELD_BY_UNWIND` (immune to `RELEASE_HOLD`), State-(ii) `HOLD_UNWIND`, State-(iii) `ERR_UNWIND_CASH_ALREADY_DISPATCHED` + bank-recall alert + `선급금`/`미수금` recovery card, explicit `DELETE FROM memory_embeddings` + `doc_status = 'REVOKED'`, temporal precedent revocation, and P0 `STATUTORY_DEADLINE` promotion.
7. **`B-09` Plan-First Governance & Options-First Integrity Test:** Proves Tier-B `5C` plans without a `5D` `parent_mandate_id` fail closed on `COMMIT_5A` (`ERR_PLAN_5A_REQUIRES_5D_MANDATE`), Tier-A plans enforce strict subset & `LIFETIME` tranche conservation across mixed `5A`+`5C` children, ad-hoc external/subcontract POs stay on `5C`/`5D`, uncommitted `plan_id` child calls fail with `ERR_PLAN_NOT_COMMITTED` (locked 2-yr rule), and Options-First populates exact `declined_options_json[]` + `outcome_watch_json` with `steering_enabled = false`.
8. **`R1` Workspace Isolation Test:** Proves `r6`-originated requests fail deterministically on `COMMIT` (`ERR_WORKSPACE_DIRECT_COMMIT_FORBIDDEN`), `sign()`/`sign_batch()` (`ERR_WORKSPACE_SIGN_FORBIDDEN`), `B-07` precedent creation (`ERR_PRECEDENT_FASTPATH_FORBIDDEN`), and self-approval (`maker ≠ checker`).

### 7.2 World-Bound Ceiling (What This Desk Specification Still Cannot Prove)

1. **Real Manager Review Ergonomics & Saturation (`D-04` / `Part-C C-07`):** All per-card timing numbers (`1.0 min` single / `0.18 min` batched) and optimal batch chunk size (`15` vs. `25`) remain desk **`Assumptions`** until real Firm `#1` daily card loads and team-lead review habits are observed live.
2. **Paid Korean Labor & Privacy Counsel Sign-Off (`Counsel C-03`):** Under `근로자참여법 §20(1)14` (Supreme Court `2018도1917` functional-effect test) and `PIPA`, paid Korean counsel must confirm that Phase-1 3-field high-risk UI checkboxes + Store-3 aggregate daily card-load counters trigger zero `노사협의회` worker-monitoring consultation, and clear Phase-2 `k ≥ 5` behavioral dwell telemetry + opt-in CFO/Audit Committee AI control drills before Phase 2 activates.
3. **Human Behavioral Adoption of `B-07` Precedents & `Card 5T` Truth-Conflict Capture:** Desk rules can mechanically fence `B-07` and `Card 5T`, but cannot prove whether real Korean team leads use the 1-tap precedent toggle responsibly (vs. over-tapping or ignoring it) or whether owners/sales managers actually record informal verbal discounts when settlement gaps surface.
4. **Live Firm-Local Outcome Cadence (`A-04`) & High-SKU Wholesale `SL-01` Field Pressure:** How many calendar months real mid-sized firms require to accumulate `200–300` per-`ActionSpec` stratified settled outcomes on the `6` `OUTCOME_GATED_CRUTCH` modules — and whether high-SKU wholesalers actually hit `sign_batch` saturation on `SL-01` price-book quotes — can only be established on Firms `#1–#3`.
5. **CPA & External Auditor Acceptance (`Counsel Q10–Q12`):** Paid non-auditing CPA and K-GAAS audit-partner review is required to validate `r2d`'s compensating `역분개` & `9`-ground `부가가치세법 시행령 §70(1) 제1호~제9호` (`사유발생일` vs. `당초 작성일자` + `세무사` `수정신고`/`경정청구`) tables and confirm external auditors accept `SignerSawBatchDoc_V1` (`sign_batch`) and `APPROVAL_CARD_ONETAP` `T3` audit trails under `외감법` / K-SOX.
