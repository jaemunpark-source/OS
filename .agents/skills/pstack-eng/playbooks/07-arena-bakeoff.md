# Playbook 07 — Competing Implementation Bake-Off (`arena` Pattern)

**Use for:** High-stakes, hard-to-reverse architectural or algorithmic seams where the first attempt risks locking in the wrong shape (e.g., concurrency/locking design, schema table folds, write-gate contracts, rule-factory compiler architecture, or Korean ERP/document parser pipelines).

**Do NOT use for:** Routine CRUD, trivial bug fixes, or single-file edits where one direct implementation is obvious.

*Adapted from `pstack` `arena`, `exhaust-the-design-space`, `separate-before-serializing-shared-state`, and `redesign-from-first-principles`, mapped to Antigravity `invoke_subagent` ($0 paid external API spend).*

## Steps

1. **Frame the shared contract and hidden rubric before spawning.**
   - Define the exact target interface, file/module scope, Korea stack invariants (`SKILL.md §3`), and a **frozen executable oracle** (real PostgreSQL 18 test suite, latency/contention script, or parser accuracy harness).
   - Write **3–6 concrete, gradeable selection criteria** (e.g., lock contention under 32 workers, zero-diff impact on offline `T3` verifier, net LOC/reader load, failure-recovery simplicity).
   - Keep the rubric **out** of the candidate prompts so candidates solve the engineering problem rather than gaming grading keywords.

2. **Fan out `2–3` isolated parallel candidates in one turn.**
   - Spawn `2–3` `self` subagents via `invoke_subagent` in parallel, each with a distinct `Role` (e.g., `Minimal Direct Builder`, `Lock-Free Partition Builder`, `Table-Fold Specialist`) and isolated workspace (`Workspace="branch"`, or disjoint scratch subdirectories under `work/spikes/<task>/cand-{a,b,c}/` so candidates never collide on shared state).
   - Keep `Model="inherit"` by default unless the user explicitly requested a different model ($0 extra API spend).
   - Give every candidate the exact same contract brief, pointer to the frozen oracle, and a distinct architectural angle (if exploring contrasting shapes), requiring: (a) working code, (b) verbatim local runtime oracle output, and (c) a short rationale of trade-offs and rejected alternatives.
   - If a candidate drops out or errors, proceed with surviving candidates and record the dropout.

3. **Run the identical executable oracle across all candidates.**
   - Execute the frozen local PostgreSQL 18 / runtime oracle against every candidate identically. Disqualify any candidate that breaks a hard invariant, weakens a test, or lacks real runtime proof.
   - For judgment-heavy architectural seams, optionally spawn one read-only blind reviewer (`research` subagent, zero builder history) given only sanitized candidate labels (`Candidate A`, `Candidate B`, `Candidate C`), the code diffs, oracle outputs, and the hidden rubric.

4. **Pick one base by criterion, never holistic feel.**
   - Read every surviving candidate end-to-end and score criterion-by-criterion.
   - Choose the base a future maintainer can extend without breaking invariants. On a close tie, prefer the smaller surface, fewer layers, and simpler failure recovery (`Laziness Protocol`).
   - **Convergence check:** If candidates independently converge on the same core shape, treat that as high-signal confirmation and ship without grafting. If they wildly diverge on fundamentals, the Phase 1 contract was underspecified — tighten the contract and re-run once rather than averaging incompatible designs.

5. **Graft selectively under one coherent mental model.**
   - Scan losing candidates once for at most **1–2 clearly superior ideas** (e.g., a sharper SQL constraint, a cleaner edge-case check, or a simpler state enum).
   - Fold each graft in cleanly by hand (`Redesign from First Principles`) so the final code reads as one unified design — never Frankenstein-paste mismatched abstractions.

6. **Verify the synthesized result and clean up.**
   - Re-run the full frozen runtime oracle + Pre-Handoff Diff Hygiene Gate (`SKILL.md §5`) on the final synthesized code.
   - Clean up temporary candidate subagents/branches only after the winning code is safely landed in the target path.
   - Record a concise synthesis note: winning base + why, oracle comparison table, each graft and its source candidate, rejected alternatives, and any World-Bound Ceiling.

## Exit Proof Required
- Side-by-side candidate oracle + rubric table (verbatim measured outputs).
- Synthesis note naming base, selective grafts, dropouts/rejections, and final runtime verification of the synthesized artifact.
