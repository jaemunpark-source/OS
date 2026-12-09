#!/usr/bin/env python3
"""Independent $0-API second-model PR reviewer & daytime Remote-Agent watcher.

Uses local flat-rate subscription CLIs (`codex exec --sandbox read-only
--ephemeral --ignore-user-config --ignore-rules --output-schema` in a
read-only worktree checkout, or `claude -p --safe-mode --restricted
--strict-mcp-config --setting-sources "" --tools Read,Glob,Grep`)
with metered API keys and controller secrets stripped from the subprocess
environment. Derives changed files and patch atomically from one pinned
`{base_sha}...{head_sha}` compare snapshot, supports incremental Round-2+
delta review with an Accepted Tradeoffs ledger, enforces `src/main/`-scoped
Red Line #2 and a narrow 4-class static security veto, disarms auto-merge
BEFORE posting status on any non-GREEN head, verifies GitHub Actions `check`,
`owner-label-guard`, and `second-model-review` before enabling auto-merge,
and escalates cleanly (`ESCALATE_AND_SPLIT`) when the 2-round cap is reached.
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import time
from typing import Any

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from zone_policy import (  # noqa: E402
    FileChange,
    ZoneDecision,
    classify_changes,
    detect_auth_failure,
    detect_rate_limit,
    parse_allowed_paths_marker_checked,
    parse_name_status_z,
    strip_controller_secrets,
    strip_metered_api_keys,
    validate_allowed_paths,
)

STATUS_CONTEXT = "second-model-review"
MAX_CHUNK_CHARS = 75_000
PENDING_EXPIRY_SECONDS = 900
WATCH_PATCH_PG_PORT = 55490
ALLOWED_PATCH_BRANCH_PREFIXES = ("feat/", "fix/", "chore/", "docs/")
SAFE_PATCH_BRANCH_RX = re.compile(r"^[A-Za-z0-9._/-]+$")
REVIEW_COMMENT_MARKER = "<!-- os-second-model-review -->"
BUILDER_FAMILY_MARKER_RX = re.compile(r"<!--\s*builder-family:\s*(google|openai|anthropic)\s*-->", re.IGNORECASE)
REVIEWED_BASE_RX = re.compile(r"<!--\s*reviewed-base:\s*([0-9a-f]{7,40})\s*-->", re.IGNORECASE)
REVIEWED_HEAD_RX = re.compile(r"<!--\s*reviewed-head:\s*([0-9a-f]{7,40})\s*-->", re.IGNORECASE)
REVIEW_ROUND_RX = re.compile(r"<!--\s*review-round:\s*(\d+)\s*-->", re.IGNORECASE)
ACCEPTED_TRADEOFFS_RX = re.compile(r"<!--\s*accepted-tradeoffs:(.*?)-->", re.IGNORECASE | re.DOTALL)

VERDICT_JSON_SCHEMA: dict[str, Any] = {
    "type": "object",
    "additionalProperties": False,
    "required": [
        "verdict",
        "blockers",
        "majors",
        "minors",
        "plain_english_summary",
        "behavior_changes",
    ],
    "properties": {
        "verdict": {"type": "string", "enum": ["PASS", "FAIL"]},
        "blockers": {"type": "array", "items": {"type": "string"}},
        "majors": {"type": "array", "items": {"type": "string"}},
        "minors": {"type": "array", "items": {"type": "string"}},
        "plain_english_summary": {"type": "string"},
        "behavior_changes": {"type": "array", "items": {"type": "string"}},
    },
}


@dataclass(frozen=True)
class PriorReviewContext:
    reviewed_base: str
    reviewed_head: str
    review_round: int
    prior_blockers: tuple[str, ...]
    prior_majors: tuple[str, ...]


@dataclass(frozen=True)
class ReviewVerdict:
    verdict: str  # "PASS" | "FAIL"
    blockers: tuple[str, ...]
    majors: tuple[str, ...]
    minors: tuple[str, ...]
    plain_english_summary: str
    behavior_changes: tuple[str, ...]
    reviewer_engine: str
    chunks_reviewed: int = 1
    raw_excerpt: str = ""
    review_mode: str = "full"  # "full" | "delta"
    review_round: int = 1


def run_cmd(
    cmd: list[str],
    *,
    cwd: Path | None = None,
    timeout: int = 300,
    stdin_text: str | None = None,
    env: dict[str, str] | None = None,
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        cmd,
        cwd=str(cwd) if cwd else None,
        input=stdin_text,
        capture_output=True,
        text=True,
        timeout=timeout,
        env=env,
    )


def resolve_repo_slug(explicit_repo: str | None, repo_root: Path) -> str:
    if explicit_repo:
        return explicit_repo
    proc = run_cmd(
        ["gh", "repo", "view", "--json", "nameWithOwner", "--jq", ".nameWithOwner"],
        cwd=repo_root,
        timeout=20,
    )
    if proc.returncode != 0 or not proc.stdout.strip():
        raise RuntimeError(f"Could not determine GitHub repo slug: {proc.stderr.strip()}")
    return proc.stdout.strip()


def find_agy_bin() -> str | None:
    env_bin = os.environ.get("OS_AGY_BIN")
    if env_bin and Path(env_bin).is_file():
        return env_bin
    in_path = shutil.which("agy")
    if in_path:
        return in_path
    mac_bundle = Path("/Applications/Gemini.app/Contents/Helpers/agy")
    if mac_bundle.is_file():
        return str(mac_bundle)
    return None


def pick_reviewer(requested: str, builder_family: str) -> str:
    """Choose a reviewer CLI from a different model family than the builder."""
    family_by_cli = {"codex": "openai", "claude": "anthropic"}
    if requested in ("codex", "claude"):
        if family_by_cli[requested] == builder_family:
            raise ValueError(
                f"Reviewer '{requested}' ({family_by_cli[requested]}) matches builder family "
                f"'{builder_family}'. Use a different model family for clean-room independence."
            )
        if not shutil.which(requested):
            raise RuntimeError(f"Requested reviewer CLI '{requested}' not found on PATH.")
        return requested

    candidates = [cli for cli in ("codex", "claude") if family_by_cli[cli] != builder_family]
    for cli in candidates:
        if shutil.which(cli):
            return cli
    raise RuntimeError(
        f"No independent reviewer CLI found for builder_family={builder_family}. "
        "Install/login `codex` or `claude`."
    )


def split_diff_into_chunks(diff_text: str, max_chars: int = MAX_CHUNK_CHARS) -> list[str]:
    """Split a unified git diff on file boundaries, carrying file/hunk headers into continuations."""
    if not diff_text:
        return [""]
    if len(diff_text) <= max_chars:
        return [diff_text]

    sections: list[str] = []
    current: list[str] = []
    for line in diff_text.splitlines(keepends=True):
        if line.startswith("diff --git ") and current:
            sections.append("".join(current))
            current = [line]
        else:
            current.append(line)
    if current:
        sections.append("".join(current))

    chunks: list[str] = []
    buf = ""
    for sec in sections:
        if len(sec) > max_chars:
            if buf:
                chunks.append(buf)
                buf = ""
            sec_lines = sec.splitlines(keepends=True)
            file_hdr = sec_lines[0] if sec_lines and sec_lines[0].startswith("diff --git ") else ""
            current_hunk = ""
            sub = ""
            for ln in sec_lines:
                if ln.startswith("@@ "):
                    current_hunk = ln
                # Handle single pathological lines exceeding max_chars cleanly
                if len(ln) > max_chars:
                    if sub:
                        chunks.append(sub)
                        sub = ""
                    prefix = f"{file_hdr}{current_hunk}" if file_hdr else ""
                    slice_size = max(1024, max_chars - len(prefix) - 64)
                    for pos in range(0, len(ln), slice_size):
                        chunks.append(f"{prefix}[LONG_LINE_PART]\n{ln[pos : pos + slice_size]}\n")
                    continue
                if len(sub) + len(ln) > max_chars and sub:
                    chunks.append(sub)
                    cont_prefix = f"{file_hdr}{current_hunk}" if (file_hdr and not ln.startswith("diff --git ")) else ""
                    sub = cont_prefix + ln
                else:
                    sub += ln
            if sub:
                chunks.append(sub)
        elif len(buf) + len(sec) > max_chars and buf:
            chunks.append(buf)
            buf = sec
        else:
            buf += sec
    if buf:
        chunks.append(buf)
    return chunks


def fetch_pr_context(repo: str, pr_number: int) -> dict[str, Any]:
    """Fetch PR metadata + atomic compare files/diff pinned to one exact base..head SHA pair."""
    view = run_cmd(["gh", "api", f"repos/{repo}/pulls/{pr_number}"], timeout=30)
    if view.returncode != 0:
        raise RuntimeError(f"Failed to fetch PR #{pr_number}: {view.stderr.strip()}")
    pr_data = json.loads(view.stdout)

    base_sha = str(pr_data["base"]["sha"])
    head_sha = str(pr_data["head"]["sha"])

    # Pin changed files and unified diff strictly to the exact base_sha...head_sha pair
    cmp_json_proc = run_cmd(
        ["gh", "api", f"repos/{repo}/compare/{base_sha}...{head_sha}"],
        timeout=45,
    )
    if cmp_json_proc.returncode != 0:
        raise RuntimeError(f"Failed to compare {base_sha[:8]}...{head_sha[:8]}: {cmp_json_proc.stderr.strip()}")
    cmp_data = json.loads(cmp_json_proc.stdout)
    files_raw = cmp_data.get("files") or []
    changed_files_expected = int(pr_data.get("changed_files", len(files_raw)))
    if len(files_raw) < changed_files_expected:
        # Compare API caps at 300 files; fall back to paginated PR files & verify head SHA unchanged
        files_proc = run_cmd(
            ["gh", "api", "--paginate", "--slurp", f"repos/{repo}/pulls/{pr_number}/files?per_page=100"],
            timeout=30,
        )
        if files_proc.returncode != 0:
            raise RuntimeError(f"Failed to fetch PR #{pr_number} files: {files_proc.stderr.strip()}")
        pages = json.loads(files_proc.stdout)
        files_raw = [item for page in pages for item in (page if isinstance(page, list) else [page])]

    diff_proc = run_cmd(
        [
            "gh",
            "api",
            f"repos/{repo}/compare/{base_sha}...{head_sha}",
            "-H",
            "Accept: application/vnd.github.v3.diff",
        ],
        timeout=60,
    )
    if diff_proc.returncode != 0:
        raise RuntimeError(
            f"Failed to fetch pinned diff {base_sha[:8]}...{head_sha[:8]}: {diff_proc.stderr.strip()}"
        )

    status_map = {
        "added": "A",
        "modified": "M",
        "removed": "D",
        "renamed": "R",
        "copied": "C",
        "changed": "M",
    }
    changes: list[FileChange] = []
    for entry in files_raw:
        st = status_map.get(str(entry.get("status", "modified")).lower(), "M")
        changes.append(FileChange(path=str(entry["filename"]), status=st))
        if st == "R" and entry.get("previous_filename"):
            changes.append(FileChange(path=str(entry["previous_filename"]), status="R"))

    # Re-verify PR head/base did not shift during fetch
    recheck = run_cmd(
        ["gh", "api", f"repos/{repo}/pulls/{pr_number}", "--jq", '{base: .base.sha, head: .head.sha}'],
        timeout=20,
    )
    if recheck.returncode == 0 and recheck.stdout.strip():
        live_pair = json.loads(recheck.stdout)
        if live_pair.get("head") != head_sha or live_pair.get("base") != base_sha:
            raise RuntimeError(
                f"PR #{pr_number} moved mid-fetch ({base_sha[:8]}..{head_sha[:8]} -> "
                f"{str(live_pair.get('base',''))[:8]}..{str(live_pair.get('head',''))[:8]})."
            )

    body = str(pr_data.get("body") or "")
    fam_match = BUILDER_FAMILY_MARKER_RX.search(body)
    declared_family = fam_match.group(1).lower() if fam_match else None
    declared_allowed_paths, allowed_paths_error = parse_allowed_paths_marker_checked(body)

    head_repo_obj = (pr_data.get("head") or {}).get("repo") or {}
    return {
        "number": int(pr_data["number"]),
        "title": str(pr_data.get("title") or ""),
        "body": body,
        "draft": bool(pr_data.get("draft", False)),
        "state": str(pr_data.get("state") or ""),
        "base_sha": base_sha,
        "head_sha": head_sha,
        "head_ref": str(pr_data["head"]["ref"]),
        "head_repo": str(head_repo_obj.get("full_name") or ""),
        "base_ref": str(pr_data["base"]["ref"]),
        "auto_merge": pr_data.get("auto_merge"),
        "labels": [str(lbl["name"]) for lbl in pr_data.get("labels", [])],
        "declared_builder_family": declared_family,
        "declared_allowed_paths": declared_allowed_paths,
        "allowed_paths_error": allowed_paths_error,
        "changes": changes,
        "diff": diff_proc.stdout,
    }


def _escape_html_comment_markers(text: str) -> str:
    return text.replace("<!--", "&lt;!--").replace("-->", "--&gt;")


def is_generated_review_comment(comment: dict[str, Any]) -> bool:
    """Return True for automated review or bot comments that cannot authorize owner tradeoffs."""
    user = comment.get("user") or {}
    user_type = str(user.get("type") or "").strip().lower()
    login = str(user.get("login") or "").strip().lower()
    body = str(comment.get("body") or "")
    if user_type == "bot" or login.endswith("[bot]"):
        return True
    lowered = body.lower()
    return (
        REVIEW_COMMENT_MARKER.lower() in lowered
        or bool(REVIEWED_BASE_RX.search(body))
        or bool(REVIEWED_HEAD_RX.search(body))
        or "<!-- reviewed-pair:" in lowered
    )


def parse_accepted_tradeoffs(text: str) -> tuple[str, ...]:
    """Extract founder-approved Accepted Tradeoffs ledger entries from dedicated owner comments."""
    if not text or REVIEW_COMMENT_MARKER.lower() in text.lower():
        return ()
    items: list[str] = []
    for match in ACCEPTED_TRADEOFFS_RX.finditer(text):
        raw = match.group(1)
        for line in raw.splitlines():
            cleaned = line.strip().lstrip("-*•").strip()
            if cleaned:
                items.append(cleaned)
    return tuple(dict.fromkeys(items))


def parse_prior_review_comment(comment_body: str) -> PriorReviewContext | None:
    """Parse structured state (base/head SHAs, round, unresolved blockers/majors) from prior review comment."""
    if not comment_body or REVIEW_COMMENT_MARKER not in comment_body:
        return None
    base_m = REVIEWED_BASE_RX.search(comment_body)
    head_m = REVIEWED_HEAD_RX.search(comment_body)
    if not base_m or not head_m:
        return None
    round_m = REVIEW_ROUND_RX.search(comment_body)
    review_round = int(round_m.group(1)) if round_m else 1
    blockers: list[str] = []
    majors: list[str] = []
    current_bucket: list[str] | None = None
    current_lines: list[str] = []
    in_fence = False

    def _flush() -> None:
        nonlocal current_bucket, current_lines, in_fence
        if current_bucket is None:
            return
        while current_lines and not current_lines[-1].strip():
            current_lines.pop()
        joined = "\n".join(current_lines).strip()
        if joined:
            current_bucket.append(joined)
        current_bucket = None
        current_lines = []
        in_fence = False

    for raw_line in comment_body.splitlines():
        s = raw_line.strip()
        if not in_fence and s.startswith("- **BLOCKER:**"):
            _flush()
            current_bucket = blockers
            current_lines = [s.removeprefix("- **BLOCKER:**").strip()]
        elif not in_fence and s.startswith("- **MAJOR:**"):
            _flush()
            current_bucket = majors
            current_lines = [s.removeprefix("- **MAJOR:**").strip()]
        elif current_bucket is not None:
            if s.startswith("```"):
                in_fence = not in_fence
                current_lines.append(raw_line.rstrip())
                continue
            is_top_level_bullet = not raw_line.startswith((" ", "\t")) and (
                s.startswith("- ") or s.startswith("* ")
            )
            if not in_fence and (s.startswith("#") or s.startswith("<!--") or is_top_level_bullet):
                _flush()
            else:
                current_lines.append(raw_line.rstrip())
    _flush()
    return PriorReviewContext(
        reviewed_base=base_m.group(1).lower(),
        reviewed_head=head_m.group(1).lower(),
        review_round=review_round,
        prior_blockers=tuple(blockers),
        prior_majors=tuple(majors),
    )


def resolve_authenticated_gh_login() -> str | None:
    proc = run_cmd(["gh", "api", "user", "--jq", ".login"], timeout=20)
    if proc.returncode != 0 or not proc.stdout.strip():
        return None
    return proc.stdout.strip().lower()


def fetch_prior_review_context(
    repo: str,
    pr_number: int,
    *,
    trusted_review_authors: frozenset[str] | None = None,
    trusted_tradeoff_authors: frozenset[str] | None = None,
) -> tuple[PriorReviewContext | None, tuple[str, ...]]:
    """Fetch authenticated prior review state + owner-authored Accepted Tradeoffs from PR comments.

    Never trusts PR-author body text or arbitrary commenters:
    - Prior review state requires comment author in `{repo_owner, authenticated_gh_login}` (or explicit `trusted_review_authors`).
    - Accepted Tradeoffs ledger entries require comment author == `repo_owner` (or explicit `trusted_tradeoff_authors`).
    """
    repo_owner = repo.split("/", 1)[0].strip().lower()
    if trusted_tradeoff_authors is None:
        trusted_tradeoff_authors = frozenset({repo_owner})
    if trusted_review_authors is None:
        actor = resolve_authenticated_gh_login()
        trusted_review_authors = frozenset({a for a in (repo_owner, actor) if a})

    list_proc = run_cmd(
        [
            "gh",
            "api",
            "--paginate",
            "--slurp",
            f"repos/{repo}/issues/{pr_number}/comments?per_page=100",
        ],
        timeout=30,
    )
    if list_proc.returncode != 0 or not list_proc.stdout.strip():
        return None, ()
    pages = json.loads(list_proc.stdout)
    comments = [c for page in pages for c in (page if isinstance(page, list) else [page])]
    prior_ctx: PriorReviewContext | None = None
    tradeoffs: list[str] = []
    for c in comments:
        author = str(((c.get("user") or {}).get("login")) or "").strip().lower()
        if author not in trusted_tradeoff_authors or is_generated_review_comment(c):
            continue
        body = str(c.get("body") or "")
        tradeoffs.extend(parse_accepted_tradeoffs(body))
    for c in reversed(comments):
        author = str(((c.get("user") or {}).get("login")) or "").strip().lower()
        if author not in trusted_review_authors:
            continue
        body = str(c.get("body") or "")
        parsed = parse_prior_review_comment(body)
        if parsed is not None:
            prior_ctx = parsed
            break
    return prior_ctx, tuple(dict.fromkeys(tradeoffs))


def fetch_incremental_delta_diff(repo: str, prior_head: str, head_sha: str) -> str | None:
    """Return incremental diff `prior_head...head_sha` ONLY when prior_head is a direct ancestor (status=='ahead')."""
    if not prior_head or not head_sha or prior_head.startswith(head_sha) or head_sha.startswith(prior_head):
        return None
    cmp_proc = run_cmd(["gh", "api", f"repos/{repo}/compare/{prior_head}...{head_sha}"], timeout=30)
    if cmp_proc.returncode != 0 or not cmp_proc.stdout.strip():
        return None
    cmp_meta = json.loads(cmp_proc.stdout)
    if str(cmp_meta.get("status") or "").lower() != "ahead":
        return None
    diff_proc = run_cmd(
        [
            "gh",
            "api",
            f"repos/{repo}/compare/{prior_head}...{head_sha}",
            "-H",
            "Accept: application/vnd.github.v3.diff",
        ],
        timeout=45,
    )
    if diff_proc.returncode != 0 or not diff_proc.stdout.strip():
        return None
    return diff_proc.stdout


def build_review_prompt(
    pr: dict[str, Any],
    zone: ZoneDecision,
    diff_chunk: str,
    chunk_index: int,
    total_chunks: int,
    *,
    review_mode: str = "full",
    review_round: int = 1,
    prior_findings: tuple[str, ...] = (),
    accepted_tradeoffs: tuple[str, ...] = (),
    sandbox_enabled: bool = False,
) -> str:
    file_lines = "\n".join(f"- [{c.status}] {c.path}" for c in pr["changes"])
    chunk_hdr = f"Chunk {chunk_index}/{total_chunks}"
    sandbox_note = (
        "You are running inside a READ-ONLY checkout of the PR head commit. Before filing a BLOCKER or MAJOR, "
        "verify the exact surrounding file context (and read-only checks/tests when feasible) rather than guessing."
        if sandbox_enabled
        else "Inspect ONLY the PR metadata, changed-file list, and unified git diff chunk below."
    )
    delta_block = ""
    if review_mode == "delta":
        prior_lines = "\n".join(f"- {f}" for f in prior_findings) if prior_findings else "- (none)"
        delta_block = f"""
### Incremental Delta Review Rules (Round {review_round})
This diff shows **ONLY the incremental commits pushed since the previous review round**.
1. Check whether each unresolved finding from the prior round below is actually closed cleanly in this delta:
{prior_lines}
2. Flag ONLY: (a) prior findings that remain unfixed, (b) new defects/regressions introduced by this delta, or (c) one of the 4 Narrow Static Security Veto classes below.
3. **DO NOT re-audit or newly flag untouched code from earlier commits** that is not modified in this delta (unless it is a verified 4-class static security veto).
"""
    tradeoffs_block = ""
    if accepted_tradeoffs:
        tr_lines = "\n".join(f"- {t}" for t in accepted_tradeoffs)
        tradeoffs_block = f"""
### Accepted Tradeoffs Ledger (Do NOT Re-Litigate)
{tr_lines}
"""
    return f"""You are a clean-room, adversarial, independent second-model code reviewer for a Korean Enterprise AI OS monorepo (Kotlin/JVM + PostgreSQL 18 + Gradle). You have ZERO prior history with the builder.

{sandbox_note} ({chunk_hdr}; mode={review_mode}, round={review_round}). Do NOT invent defects to sound tough, and do NOT flag GitHub's own CI/PR API URL (`api.github.com`) as a customer-data residency breach (customer data lives in Seoul RDS/S3, whereas GitHub hosts open-source CI metadata). Grade fail-closed on genuine security, correctness, test-weakening, wrong-refusal, and contract defects.

### Hard Non-Negotiable Red Lines (Any violation = BLOCKER -> FAIL)
1. **No floats on money, tax, rates, qty, or caps** (`Float`/`Double`/`BigDecimal` in money logic or `FLOAT`/`NUMERIC`/`DECIMAL` SQL columns; must use exact integer minor units).
2. **Single-writer core ledger & authority wall (`src/main/` ONLY):** Non-`:core-layer0` **production (`src/main/`)** code must never directly `INSERT`/`UPDATE`/`DELETE`/`TRUNCATE` core ledger/seal/`pii_vault` tables or bypass `WriteGate`. **Path scope:** Test fixtures under `*/src/test/**` seeding synthetic database setup rows (e.g., `t3.entity_chain_head`, `public.period`, `t1_*`) are **NOT** Red Line #2 violations unless they weaken assertions or modify locked tests.
3. **No weakened or vacuous tests / silent error swallowing:** No deleted assertions, no `@Disabled`/`@Ignore`, no tautological self-checking test oracles, no `|| true` or `continue-on-error: true` in CI/shell, no empty `catch` or unhandled `runCatching`.
4. **Security, custody & residency:** No payment initiation or cert/OTP custody; no Chinese/Upstage models; no US logging SaaS (`LangSmith`); no hardcoded non-Seoul live LLM/customer endpoints; no static cloud deploy keys (`AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`) in workflows; no local user paths, emails, or real customer data.
5. **Off-switches & Red-Zone boundaries:** Features marked `DISABLED_VERIFIED` must refuse at runtime (`0` DB writes, `0` LLM calls); `Store 3` telemetry admits ONLY fixed enums, durations, and `5` token buckets.
6. **Correctness, concurrency & wrong refusals:** Catch real logic bugs, SQL injection, path traversal, missing entity/tenant isolation (`entity_id` / RLS), TOCTOU races, broken contracts, and **wrong-refusal regressions** (overly broad filters rejecting valid clean inputs such as `.00` amounts, month-crossing files, or substring collisions like `예비품`/`지급여부`).

### Four-Class Static Security Veto (Always BLOCKER With Exact `file:line`)
Even without a standalone failing unit test, always file a BLOCKER with exact `file:line` for any verified instance of:
- **`AUTH_LESS_WRITE`**: a write/mutation endpoint or service call reachable without authentication/authorization.
- **`CROSS_TENANT_READ`**: a query, view, or endpoint that can return another entity/tenant's rows.
- **`UNKEYED_PII_OR_SECRET_LEAK`**: personal data or a secret stored, exported, or hashed without a secret key.
- **`CORE_WRITE_BYPASS_IN_MAIN`**: a ledger, seal, or `pii_vault` write in `src/main/` bypassing `WriteGate`.

### Severity Discipline (Defect vs. Polish)
- **`blockers`**: Verifiable security, safety, red-line, or 4-class static veto defects with exact `file:line` and concrete failure mechanism.
- **`majors`**: Real functional, statutory, test-oracle, or wrong-refusal bugs that break behavior (never put style, naming, or optional refactoring here).
- **`minors`**: Non-defect style, refactoring, or optional hardening suggestions. **`minors` NEVER fail a `0B / 0M` PR.**
{delta_block}{tradeoffs_block}
### PR Context
- **PR #{pr['number']}:** {pr['title']} ({chunk_hdr})
- **Branch:** `{pr['head_ref']}` -> `{pr['base_ref']}` (`{pr['base_sha'][:10]}..{pr['head_sha'][:10]}`)
- **Zone Classification:** `{zone.zone}` (reasons: {', '.join(zone.reasons) if zone.reasons else 'none'})
- **Changed Files ({len(pr['changes'])}):**
{file_lines}

### Unified Diff ({chunk_hdr}, mode={review_mode})
```diff
{diff_chunk}
```

### Required Output Format
Respond with **ONLY** one valid JSON object matching the schema (no markdown fences, no extra prose):
{{
  "verdict": "PASS" or "FAIL",
  "blockers": ["exact file:line — concrete failure mechanism and required fix"],
  "majors": ["exact file:line — concrete functional/oracle/wrong-refusal bug and required fix"],
  "minors": ["exact file:line — optional non-blocking polish"],
  "plain_english_summary": "2-3 plain-English sentences for a non-engineer founder explaining what this change does and why it passed or failed.",
  "behavior_changes": ["1-line plain-English bullet of observable user/system behavior changed"]
}}

Rule: Set `"verdict": "FAIL"` if `blockers` OR `majors` is non-empty. Set `"verdict": "PASS"` ONLY when `blockers == []` AND `majors == []` (non-empty `minors` still gets `"PASS"`).
"""


def parse_verdict_json(raw_output: str, reviewer_engine: str) -> ReviewVerdict:
    """Strictly parse reviewer JSON; fail closed on malformed, blank, or prose-wrapped output."""
    text = raw_output.strip()
    if text.startswith("```"):
        lines = text.splitlines()
        if len(lines) >= 3 and lines[-1].strip() == "```":
            text = "\n".join(lines[1:-1]).strip()

    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        return ReviewVerdict(
            verdict="FAIL",
            blockers=(f"REVIEWER_JSON_DECODE_ERROR: {exc}",),
            majors=(),
            minors=(),
            plain_english_summary="Automated second-AI review emitted malformed JSON; failing closed.",
            behavior_changes=(),
            reviewer_engine=reviewer_engine,
            raw_excerpt=text[-400:],
        )

    if not isinstance(data, dict):
        return ReviewVerdict(
            verdict="FAIL",
            blockers=("REVIEWER_SCHEMA_ERROR: Top-level JSON was not an object.",),
            majors=(),
            minors=(),
            plain_english_summary="Automated second-AI review returned unexpected schema; failing closed.",
            behavior_changes=(),
            reviewer_engine=reviewer_engine,
        )

    required_keys = (
        "verdict",
        "blockers",
        "majors",
        "minors",
        "plain_english_summary",
        "behavior_changes",
    )
    missing = [k for k in required_keys if k not in data]
    if missing:
        return ReviewVerdict(
            verdict="FAIL",
            blockers=(f"REVIEWER_SCHEMA_ERROR: Missing required keys: {', '.join(missing)}",),
            majors=(),
            minors=(),
            plain_english_summary="Automated second-AI review omitted required fields; failing closed.",
            behavior_changes=(),
            reviewer_engine=reviewer_engine,
        )

    def _validate_str_list(key: str) -> tuple[str, ...] | None:
        val = data[key]
        if not isinstance(val, list):
            return None
        out: list[str] = []
        for item in val:
            if not isinstance(item, str) or not item.strip():
                return None
            out.append(item.strip())
        return tuple(out)

    blockers = _validate_str_list("blockers")
    majors = _validate_str_list("majors")
    minors = _validate_str_list("minors")
    behaviors = _validate_str_list("behavior_changes")
    summary = data["plain_english_summary"]
    raw_verdict = data["verdict"]

    if (
        blockers is None
        or majors is None
        or minors is None
        or behaviors is None
        or not isinstance(summary, str)
        or not summary.strip()
        or not isinstance(raw_verdict, str)
        or raw_verdict.strip().upper() not in ("PASS", "FAIL")
    ):
        return ReviewVerdict(
            verdict="FAIL",
            blockers=("REVIEWER_SCHEMA_ERROR: Blank/non-string items or invalid verdict enum.",),
            majors=(),
            minors=(),
            plain_english_summary="Automated second-AI review emitted invalid schema values; failing closed.",
            behavior_changes=(),
            reviewer_engine=reviewer_engine,
        )

    final_verdict = "PASS" if (raw_verdict.strip().upper() == "PASS" and not blockers and not majors) else "FAIL"
    return ReviewVerdict(
        verdict=final_verdict,
        blockers=blockers,
        majors=majors,
        minors=minors,
        plain_english_summary=summary.strip(),
        behavior_changes=behaviors,
        reviewer_engine=reviewer_engine,
    )


def merge_chunk_verdicts(
    verdicts: list[ReviewVerdict],
    reviewer_engine: str,
    *,
    review_mode: str = "full",
    review_round: int = 1,
) -> ReviewVerdict:
    if not verdicts:
        return ReviewVerdict(
            verdict="FAIL",
            blockers=("REVIEWER_NO_CHUNKS_REVIEWED",),
            majors=(),
            minors=(),
            plain_english_summary="No diff chunks were reviewed; failing closed.",
            behavior_changes=(),
            reviewer_engine=reviewer_engine,
            chunks_reviewed=0,
            review_mode=review_mode,
            review_round=review_round,
        )
    if len(verdicts) == 1:
        v = verdicts[0]
        return ReviewVerdict(
            verdict=v.verdict,
            blockers=v.blockers,
            majors=v.majors,
            minors=v.minors,
            plain_english_summary=v.plain_english_summary,
            behavior_changes=v.behavior_changes,
            reviewer_engine=v.reviewer_engine,
            chunks_reviewed=1,
            raw_excerpt=v.raw_excerpt,
            review_mode=review_mode,
            review_round=review_round,
        )

    blockers = tuple(dict.fromkeys(b for v in verdicts for b in v.blockers))
    majors = tuple(dict.fromkeys(m for v in verdicts for m in v.majors))
    minors = tuple(dict.fromkeys(mi for v in verdicts for mi in v.minors))
    behaviors = tuple(dict.fromkeys(bh for v in verdicts for bh in v.behavior_changes))
    all_pass = all(v.verdict == "PASS" for v in verdicts) and not blockers and not majors

    # Prioritize failing chunk summaries first when composing a FAIL headline
    ordered = sorted(verdicts, key=lambda v: 0 if v.verdict != "PASS" else 1)
    summaries = list(dict.fromkeys(v.plain_english_summary for v in ordered if v.plain_english_summary))
    combined_summary = " ".join(summaries[:2]) if summaries else "No summary provided."
    return ReviewVerdict(
        verdict="PASS" if all_pass else "FAIL",
        blockers=blockers,
        majors=majors,
        minors=minors,
        plain_english_summary=combined_summary,
        behavior_changes=behaviors,
        reviewer_engine=reviewer_engine,
        chunks_reviewed=len(verdicts),
        review_mode=review_mode,
        review_round=review_round,
    )


def invoke_reviewer_cli(
    reviewer: str,
    prompt: str,
    timeout: int = 300,
    *,
    workdir: Path | None = None,
) -> tuple[ReviewVerdict, str]:
    """Run clean-room subscription CLI in a read-only repo checkout (or toolless temp dir) with secrets stripped."""
    clean_env = strip_controller_secrets(os.environ.copy())
    with tempfile.TemporaryDirectory(prefix="os_cleanroom_review_") as tmpdir:
        tmp_path = Path(tmpdir)
        sandbox_enabled = workdir is not None and workdir.is_dir()
        run_cwd = (workdir if sandbox_enabled else tmp_path).resolve()
        if reviewer == "codex":
            out_file = tmp_path / "review_out.json"
            schema_file = tmp_path / "verdict_schema.json"
            schema_file.write_text(json.dumps(VERDICT_JSON_SCHEMA), encoding="utf-8")
            codex_which = shutil.which("codex")
            codex_real = Path(codex_which).resolve() if codex_which else None
            codex_bin = str(codex_real) if codex_real is not None else "codex"
            # Codex `--sandbox read-only` allows host-wide reads (`$HOME`, `~/.config/gh`, etc.),
            # so confine shell reads via Codex's native OS sandbox permission profile (`:minimal` + exact checkout).
            fs_entries: dict[str, str] = {":minimal": "read"}
            if sandbox_enabled:
                fs_entries[str(run_cwd)] = "read"
            if codex_real is not None:
                fs_entries[str(codex_real)] = "read"
            fs_toml = "{" + ", ".join(f"{json.dumps(k)}={json.dumps(v)}" for k, v in fs_entries.items()) + "}"
            cmd = [
                codex_bin,
                "exec",
                "--strict-config",
                "--ephemeral",
                "--ignore-user-config",
                "--ignore-rules",
                "--skip-git-repo-check",
                "-C",
                str(run_cwd),
                "-c",
                'default_permissions="cleanroom"',
                "-c",
                f"permissions.cleanroom.filesystem={fs_toml}",
                "-c",
                "permissions.cleanroom.network={enabled=false}",
                "-c",
                "project_doc_max_bytes=0",
                "-c",
                'web_search="disabled"',
                "--disable",
                "apps",
                "--disable",
                "browser_use",
                "--disable",
                "computer_use",
                "--disable",
                "view_image",
                "--disable",
                "skill_mcp_dependency_install",
            ]
            if not sandbox_enabled:
                cmd.extend(["--disable", "shell_tool", "--disable", "unified_exec"])
            cmd.extend(
                [
                    "-c",
                    'model_reasoning_effort="high"',
                    "--output-schema",
                    str(schema_file),
                    "-o",
                    str(out_file),
                    "-",
                ]
            )
            proc = run_cmd(cmd, cwd=run_cwd, timeout=timeout, stdin_text=prompt, env=clean_env)
            combined = f"{proc.stdout}\n{proc.stderr}"
            if proc.returncode != 0:
                if detect_rate_limit(combined):
                    raise RuntimeError(f"RATE_LIMIT: codex quota/rate-limit hit: {combined[-300:]}")
                if detect_auth_failure(combined):
                    raise RuntimeError(f"AUTH_ERROR: codex login required: {combined[-300:]}")
                raise RuntimeError(f"codex exited {proc.returncode}: {proc.stderr[-400:]}")
            raw_answer = out_file.read_text(encoding="utf-8") if out_file.is_file() else proc.stdout
            return parse_verdict_json(raw_answer, "codex"), combined

        if reviewer == "claude":
            # Use --safe-mode + --restricted + --strict-mcp-config + --setting-sources "" instead of --bare:
            # Claude Code's --bare disables OAuth/keychain auth and requires ANTHROPIC_API_KEY, breaking $0 subscription mode.
            cmd = [
                "claude",
                "-p",
                "--output-format",
                "text",
                "--safe-mode",
                "--restricted",
                "--strict-mcp-config",
                "--setting-sources",
                "",
                "--disable-slash-commands",
                "--no-session-persistence",
                "--permission-prompts",
                "none",
                "--tools",
                "Read,Glob,Grep" if sandbox_enabled else "",
            ]
            proc = run_cmd(cmd, cwd=run_cwd, timeout=timeout, stdin_text=prompt, env=clean_env)
            combined = f"{proc.stdout}\n{proc.stderr}"
            if proc.returncode != 0:
                if detect_rate_limit(combined):
                    raise RuntimeError(f"RATE_LIMIT: claude quota/rate-limit hit: {combined[-300:]}")
                if detect_auth_failure(combined):
                    raise RuntimeError(f"AUTH_ERROR: claude login required (`claude login`): {combined[-300:]}")
                raise RuntimeError(f"claude exited {proc.returncode}: {combined[-400:]}")
            return parse_verdict_json(proc.stdout, "claude"), combined

        raise ValueError(f"Unsupported reviewer: {reviewer}")


def disarm_auto_merge_if_armed(repo: str, pr_number: int) -> None:
    """Explicitly cancel queued GitHub auto-merge before publishing status on any non-GREEN (RED/ARENA) head."""
    proc = run_cmd(["gh", "pr", "merge", str(pr_number), "--repo", repo, "--disable-auto"], timeout=30)
    if proc.returncode != 0 and "not enabled" not in proc.stderr.lower():
        raise RuntimeError(f"Failed to disarm auto-merge on non-GREEN PR #{pr_number}: {proc.stderr.strip()}")


def post_commit_status(
    repo: str,
    sha: str,
    state: str,
    description: str,
) -> None:
    desc = description[:138]
    proc = run_cmd(
        [
            "gh",
            "api",
            f"repos/{repo}/statuses/{sha}",
            "-X",
            "POST",
            "-f",
            f"state={state}",
            "-f",
            f"context={STATUS_CONTEXT}",
            "-f",
            f"description={desc}",
        ],
        timeout=30,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"Failed to post GitHub status on {sha[:8]}: {proc.stderr.strip()}")


def verify_required_checks_passed_for_sha(repo: str, sha: str) -> bool:
    """Verify GitHub Actions `check`, `owner-label-guard` (fail-closed on API/lookup error), AND `second-model-review` succeeded."""
    for check_name, required_present in (("check", True), ("owner-label-guard", True)):
        ci_proc = run_cmd(
            [
                "gh",
                "api",
                f"repos/{repo}/commits/{sha}/check-runs?check_name={check_name}&per_page=100",
                "--jq",
                '[.check_runs[] | select(.app.slug == "github-actions") | {id, status, conclusion}]',
            ],
            timeout=20,
        )
        if ci_proc.returncode != 0 or not ci_proc.stdout.strip():
            return False
        ci_runs = json.loads(ci_proc.stdout)
        if not ci_runs:
            if required_present:
                return False
            continue
        latest_ci = max(ci_runs, key=lambda r: int(r["id"]))
        if latest_ci.get("status") != "completed" or latest_ci.get("conclusion") != "success":
            return False

    st_proc = run_cmd(
        [
            "gh",
            "api",
            f"repos/{repo}/commits/{sha}/statuses",
            "--jq",
            f'[.[] | select(.context == "{STATUS_CONTEXT}")][0].state // ""',
        ],
        timeout=20,
    )
    return st_proc.returncode == 0 and st_proc.stdout.strip() == "success"


def format_pr_comment(
    pr: dict[str, Any],
    zone: ZoneDecision,
    verdict: ReviewVerdict,
    *,
    escalation_note: str = "",
) -> str:
    pair_tag = f"{pr['base_sha'][:10]}..{pr['head_sha'][:10]}"
    lines = [
        REVIEW_COMMENT_MARKER,
        f"<!-- reviewed-pair: {pair_tag} -->",
        f"<!-- reviewed-base: {pr['base_sha']} -->",
        f"<!-- reviewed-head: {pr['head_sha']} -->",
        f"<!-- review-round: {verdict.review_round} -->",
        f"<!-- review-mode: {verdict.review_mode} -->",
        f"## Second-Model Clean-Room Review: **`{verdict.verdict}`** (`{len(verdict.blockers)}B / {len(verdict.majors)}M / {len(verdict.minors)}m`)",
        f"- **Pinned Range:** `{pair_tag}` · **Reviewer:** `{verdict.reviewer_engine}` (`{verdict.chunks_reviewed}` diff chunk(s), mode=`{verdict.review_mode}`, round=`{verdict.review_round}`) · **Zone:** `{zone.zone}`",
        f"- **Plain-English Summary:** {_escape_html_comment_markers(verdict.plain_english_summary)}",
    ]
    if escalation_note:
        lines.append(f"- **ESCALATE_AND_SPLIT:** {_escape_html_comment_markers(escalation_note)}")
    safe_reasons = ", ".join(_escape_html_comment_markers(r) for r in zone.reasons[:6])
    if zone.zone == "RED":
        lines.append(
            f"- **Red-Zone Gate:** Manual founder review/merge required (`{safe_reasons}`)."
        )
    elif zone.zone == "ARENA":
        lines.append(
            "- **Frontier Arena Gate:** Auto-merge blocked — must win a `bakeoff_runner.py` tournament "
            f"strictly beating the naive baseline and passing stub-swap (`{safe_reasons}`)."
        )
    if verdict.behavior_changes:
        lines.append("\n### Observable Behavior Changes")
        for b in verdict.behavior_changes:
            lines.append(f"- {_escape_html_comment_markers(b)}")
    if verdict.blockers:
        lines.append("\n### Blockers (Must Fix Before Merge)")
        for b in verdict.blockers:
            lines.append(f"- **BLOCKER:** {_escape_html_comment_markers(b)}")
    if verdict.majors:
        lines.append("\n### Majors (Must Fix Before Merge)")
        for m in verdict.majors:
            lines.append(f"- **MAJOR:** {_escape_html_comment_markers(m)}")
    if verdict.minors:
        lines.append("\n### Minors (Optional — Non-Blocking Polish)")
        for mi in verdict.minors:
            lines.append(f"- {_escape_html_comment_markers(mi)}")
    return "\n".join(lines)


def post_pr_comment(repo: str, pr_number: int, body: str) -> None:
    """Update existing review comment in place if present, else create a new one."""
    list_proc = run_cmd(
        [
            "gh",
            "api",
            "--paginate",
            "--slurp",
            f"repos/{repo}/issues/{pr_number}/comments?per_page=100",
        ],
        timeout=30,
    )
    existing_id: int | None = None
    if list_proc.returncode == 0 and list_proc.stdout.strip():
        pages = json.loads(list_proc.stdout)
        comments = [c for page in pages for c in (page if isinstance(page, list) else [page])]
        for c in reversed(comments):
            if REVIEW_COMMENT_MARKER in str(c.get("body") or ""):
                existing_id = int(c["id"])
                break

    if existing_id is not None:
        proc = run_cmd(
            [
                "gh",
                "api",
                f"repos/{repo}/issues/comments/{existing_id}",
                "-X",
                "PATCH",
                "-f",
                f"body={body}",
            ],
            timeout=30,
        )
    else:
        proc = run_cmd(
            ["gh", "pr", "comment", str(pr_number), "--repo", repo, "--body", body],
            timeout=30,
        )
    if proc.returncode != 0:
        raise RuntimeError(f"Failed to post/update comment on PR #{pr_number}: {proc.stderr.strip()}")


def enable_auto_merge_if_green(repo: str, pr: dict[str, Any], zone: ZoneDecision) -> bool:
    """Enable squash auto-merge pinned to exact reviewed head SHA ONLY after both CI & review pass."""
    if not zone.auto_merge_allowed or pr["draft"] or pr.get("base_ref") != "main":
        return False
    if not verify_required_checks_passed_for_sha(repo, str(pr["head_sha"])):
        return False
    if pr.get("auto_merge") is not None:
        return True
    proc = run_cmd(
        [
            "gh",
            "pr",
            "merge",
            str(pr["number"]),
            "--repo",
            repo,
            "--auto",
            "--squash",
            "--match-head-commit",
            str(pr["head_sha"]),
        ],
        timeout=30,
    )
    return proc.returncode == 0


def update_behind_pr_if_needed(repo: str, pr_number: int, head_sha: str, base_ref: str = "main") -> bool:
    """Update a behind-base PR branch using authenticated user `gh` token (triggers CI)."""
    cmp_proc = run_cmd(
        ["gh", "api", f"repos/{repo}/compare/{head_sha}...{base_ref}", "--jq", ".ahead_by"],
        timeout=20,
    )
    if cmp_proc.returncode != 0:
        raise RuntimeError(f"Compare failed for PR #{pr_number} vs {base_ref}: {cmp_proc.stderr.strip()}")
    behind_by = int(cmp_proc.stdout.strip() or "0")
    if behind_by <= 0:
        return False

    upd = run_cmd(
        [
            "gh",
            "api",
            f"repos/{repo}/pulls/{pr_number}/update-branch",
            "-X",
            "PUT",
            "-f",
            f"expected_head_sha={head_sha}",
        ],
        timeout=30,
    )
    return upd.returncode == 0


def _checkout_readonly_review_worktree(
    repo_root: Path | None,
    head_sha: str,
    head_ref: str = "",
) -> tuple[tempfile.TemporaryDirectory[str] | None, Path | None]:
    """Create a temporary detached git worktree at exact `head_sha` for read-only sandbox verification."""
    if repo_root is None or not (repo_root / ".git").exists():
        return None, None
    has_commit = run_cmd(["git", "cat-file", "-e", f"{head_sha}^{{commit}}"], cwd=repo_root, timeout=15)
    if has_commit.returncode != 0:
        fetch_target = head_ref if head_ref else head_sha
        run_cmd(["git", "fetch", "origin", fetch_target, "--quiet"], cwd=repo_root, timeout=60)
        has_commit = run_cmd(["git", "cat-file", "-e", f"{head_sha}^{{commit}}"], cwd=repo_root, timeout=15)
        if has_commit.returncode != 0:
            return None, None
    tmp_parent = tempfile.TemporaryDirectory(prefix="os_ro_review_wt_")
    wt_path = Path(tmp_parent.name) / "checkout"
    add = run_cmd(
        ["git", "worktree", "add", "--detach", str(wt_path), head_sha],
        cwd=repo_root,
        timeout=60,
    )
    if add.returncode != 0:
        tmp_parent.cleanup()
        return None, None
    return tmp_parent, wt_path


def _cleanup_readonly_review_worktree(
    repo_root: Path | None,
    tmp_parent: tempfile.TemporaryDirectory[str] | None,
    wt_path: Path | None,
) -> None:
    if repo_root is not None and wt_path is not None and wt_path.exists():
        run_cmd(["git", "worktree", "remove", "--force", str(wt_path)], cwd=repo_root, timeout=30)
    if tmp_parent is not None:
        tmp_parent.cleanup()


def review_pr(
    *,
    repo: str,
    pr_number: int,
    reviewer: str,
    builder_family: str,
    post_status: bool,
    post_comment: bool,
    auto_merge_green: bool,
    timeout: int,
    repo_root: Path | None = None,
    use_sandbox: bool = True,
) -> tuple[ReviewVerdict, ZoneDecision, dict[str, Any]]:
    pr = fetch_pr_context(repo, pr_number)
    declared = pr.get("declared_builder_family")
    if declared and declared != builder_family:
        raise RuntimeError(
            f"PR #{pr_number} declared builder family '{declared}' conflicts with operator "
            f"--builder-family '{builder_family}'; resolve explicitly before reviewing."
        )
    chosen_cli = pick_reviewer(reviewer, builder_family)
    zone = classify_changes(pr["changes"])
    pair_tag = f"{pr['base_sha'][:10]}..{pr['head_sha'][:10]}"

    # Disarm auto-merge BEFORE posting any status if the PR is not strictly GREEN (RED or ARENA)
    if not zone.auto_merge_allowed and pr.get("auto_merge") is not None:
        disarm_auto_merge_if_armed(repo, pr_number)

    allowed_err = pr.get("allowed_paths_error")
    if allowed_err:
        if pr.get("auto_merge") is not None:
            disarm_auto_merge_if_armed(repo, pr_number)
        verdict = ReviewVerdict(
            verdict="FAIL",
            blockers=(f"ALLOWED_PATHS_MARKER_INVALID: {allowed_err}",),
            majors=(),
            minors=(),
            plain_english_summary=(
                "PR body contains an invalid, empty, or duplicated allowed-paths marker; failing closed without merging."
            ),
            behavior_changes=(),
            reviewer_engine="policy-guard",
            chunks_reviewed=0,
        )
        if post_comment:
            post_pr_comment(repo, pr_number, format_pr_comment(pr, zone, verdict))
        if post_status:
            post_commit_status(
                repo,
                pr["head_sha"],
                "failure",
                f"FAIL (invalid allowed-paths marker) [{zone.zone}] [{pair_tag}]",
            )
        return verdict, zone, pr

    declared_allowed = tuple(pr.get("declared_allowed_paths") or ())
    if declared_allowed:
        scope_violations = validate_allowed_paths(pr["changes"], declared_allowed)
        if scope_violations:
            if pr.get("auto_merge") is not None:
                disarm_auto_merge_if_armed(repo, pr_number)
            verdict = ReviewVerdict(
                verdict="FAIL",
                blockers=tuple(
                    f"ALLOWED_PATHS_VIOLATION:{p} (declared: {', '.join(declared_allowed)})"
                    for p in scope_violations
                ),
                majors=(),
                minors=(),
                plain_english_summary=(
                    f"PR modified {len(scope_violations)} file(s) outside its declared disjoint "
                    "allowed_paths lock; failing closed without merging."
                ),
                behavior_changes=(),
                reviewer_engine="policy-guard",
                chunks_reviewed=0,
            )
            if post_comment:
                post_pr_comment(repo, pr_number, format_pr_comment(pr, zone, verdict))
            if post_status:
                post_commit_status(
                    repo,
                    pr["head_sha"],
                    "failure",
                    f"FAIL (allowed_paths violation: {len(scope_violations)} files) [{zone.zone}] [{pair_tag}]",
                )
            return verdict, zone, pr

    prior_ctx, accepted_tradeoffs = fetch_prior_review_context(repo, pr_number)
    review_mode = "full"
    review_round = 1
    prior_findings: tuple[str, ...] = ()
    effective_diff = pr["diff"]
    if (
        prior_ctx is not None
        and pr["base_sha"].lower().startswith(prior_ctx.reviewed_base)
        and not pr["head_sha"].lower().startswith(prior_ctx.reviewed_head)
    ):
        delta_diff = fetch_incremental_delta_diff(repo, prior_ctx.reviewed_head, pr["head_sha"])
        if delta_diff:
            review_mode = "delta"
            review_round = prior_ctx.review_round + 1
            prior_findings = tuple(
                [f"PRIOR BLOCKER: {b}" for b in prior_ctx.prior_blockers]
                + [f"PRIOR MAJOR: {m}" for m in prior_ctx.prior_majors]
            )
            effective_diff = delta_diff

    if post_status:
        post_commit_status(
            repo,
            pr["head_sha"],
            "pending",
            f"Clean-room {chosen_cli} review running ({zone.zone}, {review_mode} R{review_round}) [{pair_tag}]",
        )

    tmp_parent: tempfile.TemporaryDirectory[str] | None = None
    wt_path: Path | None = None
    if use_sandbox:
        tmp_parent, wt_path = _checkout_readonly_review_worktree(repo_root, pr["head_sha"], pr["head_ref"])

    chunks = split_diff_into_chunks(effective_diff)
    chunk_verdicts: list[ReviewVerdict] = []
    try:
        for idx, chunk in enumerate(chunks, 1):
            prompt = build_review_prompt(
                pr,
                zone,
                chunk,
                idx,
                len(chunks),
                review_mode=review_mode,
                review_round=review_round,
                prior_findings=prior_findings,
                accepted_tradeoffs=accepted_tradeoffs,
                sandbox_enabled=(wt_path is not None),
            )
            v, _ = invoke_reviewer_cli(chosen_cli, prompt, timeout=timeout, workdir=wt_path)
            chunk_verdicts.append(v)
    except (RuntimeError, subprocess.TimeoutExpired) as exc:
        if post_status:
            post_commit_status(
                repo,
                pr["head_sha"],
                "error",
                f"Review interrupted ({type(exc).__name__}); retryable [{pair_tag}]",
            )
        raise
    finally:
        _cleanup_readonly_review_worktree(repo_root, tmp_parent, wt_path)

    verdict = merge_chunk_verdicts(
        chunk_verdicts,
        chosen_cli,
        review_mode=review_mode,
        review_round=review_round,
    )

    # Re-verify PR head & base stayed identical before publishing status or comment
    live_check = run_cmd(
        ["gh", "api", f"repos/{repo}/pulls/{pr_number}", "--jq", '{base: .base.sha, head: .head.sha, auto_merge: (.auto_merge != null)}'],
        timeout=20,
    )
    if live_check.returncode == 0 and live_check.stdout.strip():
        live_info = json.loads(live_check.stdout)
        if live_info.get("head") != pr["head_sha"] or live_info.get("base") != pr["base_sha"]:
            raise RuntimeError(f"PR #{pr_number} changed during review; discarding stale verdict.")
        if not zone.auto_merge_allowed and live_info.get("auto_merge"):
            disarm_auto_merge_if_armed(repo, pr_number)

    if post_comment:
        post_pr_comment(repo, pr_number, format_pr_comment(pr, zone, verdict))

    if post_status:
        gh_state = "success" if verdict.verdict == "PASS" else "failure"
        desc = (
            f"{verdict.verdict} ({len(verdict.blockers)}B/{len(verdict.majors)}M/{len(verdict.minors)}m) "
            f"[{zone.zone}] [{pair_tag}] via {chosen_cli}"
        )
        post_commit_status(repo, pr["head_sha"], gh_state, desc)

    if auto_merge_green and verdict.verdict == "PASS" and zone.auto_merge_allowed:
        if not enable_auto_merge_if_green(repo, pr, zone):
            print(
                f"[review] Auto-merge deferred on PR #{pr_number}: waiting for CI/check + status confirmation",
                file=sys.stderr,
            )

    return verdict, zone, pr


def get_existing_review_record(repo: str, sha: str) -> dict[str, str] | None:
    proc = run_cmd(
        [
            "gh",
            "api",
            f"repos/{repo}/commits/{sha}/statuses",
            "--jq",
            f'[.[] | select(.context == "{STATUS_CONTEXT}")][0] | {{state, description, updated_at}}',
        ],
        timeout=20,
    )
    if proc.returncode != 0 or not proc.stdout.strip():
        return None
    rec = json.loads(proc.stdout)
    if not rec or not rec.get("state"):
        return None
    return {k: str(v or "") for k, v in rec.items()}


def is_review_current_for_pair(record: dict[str, str] | None, base_sha: str, head_sha: str) -> bool:
    if not record:
        return False
    pair_tag = f"[{base_sha[:10]}..{head_sha[:10]}]"
    if pair_tag not in record.get("description", ""):
        return False
    state = record.get("state", "")
    if state in ("success", "failure"):
        return True
    if state == "pending":
        updated_raw = record.get("updated_at", "")
        if updated_raw:
            try:
                upd_dt = datetime.fromisoformat(updated_raw.replace("Z", "+00:00"))
                age_sec = (datetime.now(timezone.utc) - upd_dt).total_seconds()
                return age_sec < PENDING_EXPIRY_SECONDS
            except ValueError:
                return False
    return False


def _load_watch_patch_state(state_file: Path) -> dict[str, Any]:
    if state_file.is_file():
        return json.loads(state_file.read_text(encoding="utf-8"))
    return {"prs": {}}


def _save_watch_patch_state(state_file: Path, data: dict[str, Any]) -> None:
    state_file.parent.mkdir(parents=True, exist_ok=True)
    tmp = state_file.with_suffix(".json.tmp")
    tmp.write_text(json.dumps(data, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    os.replace(tmp, state_file)


def verify_patch_diff_stays_green(
    worktree_dir: Path,
    declared_allowed_paths: tuple[str, ...],
) -> tuple[bool, str]:
    """Fail-closed pre-push guard: daytime Green patcher may NEVER drift into RED/ARENA or out-of-scope."""
    diff_z = subprocess.run(
        ["git", "-c", "core.quotepath=false", "diff", "-z", "--no-renames", "--name-status", "origin/main...HEAD"],
        cwd=str(worktree_dir),
        capture_output=True,
        timeout=30,
    )
    if diff_z.returncode != 0:
        return False, f"DIFF_CHECK_FAILED:{diff_z.stderr.decode(errors='replace').strip()}"
    changes = parse_name_status_z(diff_z.stdout)
    new_zone = classify_changes(changes)
    if not new_zone.auto_merge_allowed:
        return False, f"ZONE_ESCALATED_TO_{new_zone.zone}:{','.join(new_zone.reasons[:4])}"
    if declared_allowed_paths:
        violations = validate_allowed_paths(changes, declared_allowed_paths)
        if violations:
            return False, f"ALLOWED_PATHS_VIOLATION:{','.join(violations[:4])}"
    return True, "GREEN_CLEAN"


def _is_safe_watch_child(parent: Path, child: Path) -> bool:
    if child.is_symlink():
        return False
    parent_res = parent.resolve()
    child_res = child.resolve()
    return child_res != parent_res and parent_res in child_res.parents


def _stop_watch_pg18(worktree_dir: Path, pg_port: int) -> None:
    stop_script = worktree_dir / "scripts" / "pg18_local.sh"
    if not stop_script.is_file():
        return
    stop_env = strip_controller_secrets(os.environ.copy())
    stop_env["OS_PG_PORT"] = str(pg_port)
    proc = run_cmd(["bash", str(stop_script), "stop"], cwd=worktree_dir, timeout=30, env=stop_env)
    if proc.returncode != 0:
        raise RuntimeError(f"Failed to stop PG18 in {worktree_dir.name}: {proc.stderr.strip()}")


def attempt_green_pr_autopatch(
    *,
    repo: str,
    repo_root: Path,
    pr: dict[str, Any],
    zone: ZoneDecision,
    verdict: ReviewVerdict,
    max_patch_rounds: int,
    state_dir: Path,
    worktrees_root: Path,
    timeout: int,
) -> tuple[bool, str]:
    """Bounded daytime Green-Zone auto-patcher (max 0..2 rounds) for failed Remote-Agent PRs."""
    if max_patch_rounds < 0 or max_patch_rounds > 2:
        raise ValueError(f"max_patch_rounds must be in 0..2, got {max_patch_rounds}")
    if max_patch_rounds == 0:
        return False, "PATCH_ROUNDS_ZERO"
    if not zone.auto_merge_allowed or pr.get("draft") or pr.get("base_ref") != "main":
        return False, f"SKIP_NON_GREEN_OR_DRAFT:{zone.zone}"
    if pr.get("allowed_paths_error"):
        return False, f"SKIP_INVALID_ALLOWED_PATHS_MARKER:{pr['allowed_paths_error']}"
    head_repo = str(pr.get("head_repo") or "").strip()
    if not head_repo or head_repo.lower() != repo.lower():
        return False, f"SKIP_FORK_OR_MISSING_HEAD_REPO:{head_repo or 'empty'}"
    head_ref = str(pr.get("head_ref") or "").strip()
    if (
        not head_ref
        or head_ref in ("main", "master", "HEAD")
        or head_ref.startswith(("refs/", "-"))
        or ".." in head_ref
        or not head_ref.startswith(ALLOWED_PATCH_BRANCH_PREFIXES)
        or not SAFE_PATCH_BRANCH_RX.fullmatch(head_ref)
    ):
        return False, f"SKIP_UNSAFE_BRANCH:{head_ref}"

    pr_key = str(pr["number"])
    head_sha = str(pr["head_sha"])
    state_file = state_dir / "watch_patch_state.json"
    st = _load_watch_patch_state(state_file)
    rec = st.setdefault("prs", {}).setdefault(pr_key, {"rounds_used": 0, "patched_shas": []})
    if head_sha in rec.get("patched_shas", []):
        return False, "ALREADY_PATCHED_THIS_SHA"
    if int(rec.get("rounds_used", 0)) >= max_patch_rounds:
        return False, f"PATCH_ROUND_CAP_REACHED:{rec['rounds_used']}/{max_patch_rounds}"

    agy_bin = find_agy_bin()
    if not agy_bin:
        return False, "AGY_BIN_MISSING"

    rec["rounds_used"] = int(rec.get("rounds_used", 0)) + 1
    rec.setdefault("patched_shas", []).append(head_sha)
    rec["updated_at"] = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    _save_watch_patch_state(state_file, st)

    worktrees_root.mkdir(parents=True, exist_ok=True)
    wt_dir = worktrees_root / f"watch-patch-pr-{pr['number']}"
    if not _is_safe_watch_child(worktrees_root, wt_dir):
        return False, f"UNSAFE_WORKTREE_PATH:{wt_dir}"
    if wt_dir.exists():
        _stop_watch_pg18(wt_dir, WATCH_PATCH_PG_PORT)
        rm_stale = run_cmd(["git", "worktree", "remove", "--force", str(wt_dir)], cwd=repo_root, timeout=30)
        if rm_stale.returncode != 0:
            return False, f"STALE_WORKTREE_REMOVE_FAILED:{rm_stale.stderr.strip()[:160]}"

    fetch = run_cmd(["git", "fetch", "origin", "main", head_ref, "--quiet"], cwd=repo_root, timeout=60)
    if fetch.returncode != 0:
        return False, f"GIT_FETCH_FAILED:{fetch.stderr.strip()[:160]}"

    add = run_cmd(
        ["git", "worktree", "add", "--detach", str(wt_dir), f"origin/{head_ref}"],
        cwd=repo_root,
        timeout=60,
    )
    if add.returncode != 0:
        return False, f"WORKTREE_ADD_FAILED:{add.stderr.strip()[:160]}"

    declared_allowed = tuple(pr.get("declared_allowed_paths") or ())
    try:
        before_sha = run_cmd(["git", "rev-parse", "HEAD"], cwd=wt_dir, timeout=15).stdout.strip()
        if before_sha != head_sha:
            return False, f"HEAD_MOVED_BEFORE_PATCH:{before_sha[:10]}!={head_sha[:10]}"
        scope_note = (
            f"- STRICT `allowed_paths` LOCK (touch ONLY): {', '.join(declared_allowed)}\n"
            if declared_allowed
            else ""
        )
        defects = "\n".join(
            [f"- BLOCKER: {b}" for b in verdict.blockers] + [f"- MAJOR: {m}" for m in verdict.majors]
        )
        patch_prompt = (
            f"ROLE: Bounded Daytime Green-Zone Auto-Patcher for PR #{pr['number']} (round {rec['rounds_used']}/{max_patch_rounds}).\n"
            "- Stay STRICTLY inside GREEN-zone leaf paths. NEVER edit `core-layer0/`, `docs/specs/`, `.github/`, "
            "`contracts/`, `**/build.gradle.kts`, `scripts/factory/`, `bakeoffs/`, ARENA paths (`memory-engine/src/main/`, "
            "unseen-schema induction, bundle reconcile), or any existing file under `*/src/test/**`.\n"
            f"{scope_note}"
            "- Do NOT push to GitHub (controller verifies zone and pushes).\n"
            f"- Use `OS_PG_PORT={WATCH_PATCH_PG_PORT}` if starting local PG18, run `./gradlew check --build-cache`, "
            "stop local PG18 (`./scripts/pg18_local.sh stop`), commit cleanly on HEAD, and exit.\n\n"
            f"### Independent Second-Model Review Defects to Fix\n{defects}\n"
        )
        worker_env = strip_controller_secrets(os.environ.copy())
        worker_env["OS_PG_PORT"] = str(WATCH_PATCH_PG_PORT)
        proc = run_cmd(
            [
                agy_bin,
                "--output-format",
                "json",
                "--mode",
                "auto",
                "--dangerously-skip-permissions",
                f"--print={patch_prompt}",
            ],
            cwd=wt_dir,
            timeout=max(timeout, 600),
            env=worker_env,
        )
        if proc.returncode != 0:
            return False, f"AGY_PATCH_FAILED:exit={proc.returncode}"

        dirty = run_cmd(["git", "status", "--porcelain"], cwd=wt_dir, timeout=15)
        if dirty.returncode != 0 or dirty.stdout.strip():
            return False, "DIRTY_WORKTREE_AFTER_PATCH"

        after_sha = run_cmd(["git", "rev-parse", "HEAD"], cwd=wt_dir, timeout=15).stdout.strip()
        if not after_sha or after_sha == head_sha:
            return False, "NO_COMMIT_PRODUCED"

        anc = run_cmd(["git", "merge-base", "--is-ancestor", head_sha, after_sha], cwd=wt_dir, timeout=15)
        if anc.returncode != 0:
            return False, f"PATCH_ABORTED_HISTORY_REWRITE:{head_sha[:10]}..{after_sha[:10]}"

        ok_green, reason = verify_patch_diff_stays_green(wt_dir, declared_allowed)
        if not ok_green:
            return False, f"PATCH_ABORTED_PRE_PUSH:{reason}"

        push = run_cmd(
            ["git", "push", "origin", f"HEAD:refs/heads/{head_ref}", f"--force-with-lease=refs/heads/{head_ref}:{head_sha}"],
            cwd=wt_dir,
            timeout=60,
        )
        if push.returncode != 0:
            return False, f"GIT_PUSH_FAILED:{push.stderr.strip()[:160]}"
        return True, f"PATCHED_ROUND_{rec['rounds_used']}:{after_sha[:10]}"
    finally:
        if wt_dir.exists() and _is_safe_watch_child(worktrees_root, wt_dir):
            try:
                _stop_watch_pg18(wt_dir, WATCH_PATCH_PG_PORT)
            except RuntimeError as exc:
                print(f"[watch] PG18 cleanup warning for PR #{pr['number']}: {exc}", file=sys.stderr)
            run_cmd(["git", "worktree", "remove", "--force", str(wt_dir)], cwd=repo_root, timeout=30)


def run_watch_loop(args: argparse.Namespace, repo: str, repo_root: Path) -> int:
    if args.max_patch_rounds < 0 or args.max_patch_rounds > 2:
        raise ValueError(f"--max-patch-rounds must be in 0..2, got {args.max_patch_rounds}")
    patch_state_dir = (
        Path(args.patch_state_dir)
        if args.patch_state_dir
        else (repo_root.parent / ".os-factory-state" / "watch-patcher")
    )
    patch_worktrees_dir = (
        Path(args.patch_worktrees_dir)
        if args.patch_worktrees_dir
        else (repo_root.parent / ".os-factory-worktrees" / "watch-patcher")
    )
    print(
        f"[watch] Monitoring open non-draft PRs targeting main on {repo} every {args.interval}s "
        f"(reviewer={args.reviewer}, auto_patch_green={args.auto_patch_green}, max_patch_rounds={args.max_patch_rounds})"
    )
    while True:
        proc = run_cmd(
            [
                "gh",
                "pr",
                "list",
                "--repo",
                repo,
                "--base",
                "main",
                "--state",
                "open",
                "--limit",
                "100",
                "--json",
                "number,isDraft,headRefOid,baseRefName,title,autoMergeRequest,labels",
            ],
            timeout=30,
        )
        if proc.returncode != 0:
            print(f"[watch] gh pr list error: {proc.stderr.strip()}", file=sys.stderr)
        else:
            prs = [p for p in json.loads(proc.stdout) if not p.get("isDraft")]
            prs.sort(key=lambda p: (0 if p.get("autoMergeRequest") is not None else 1, int(p["number"])))

            # Only update explicitly queued behind-main PRs (auto_merge armed OR auto-update label)
            updated_prs: set[int] = set()
            for item in prs:
                labels = {str(l.get("name", "")) for l in (item.get("labels") or [])}
                is_queued = (item.get("autoMergeRequest") is not None) or ("auto-update" in labels)
                if not is_queued:
                    continue
                num = int(item["number"])
                sha = str(item["headRefOid"])
                try:
                    if update_behind_pr_if_needed(repo, num, sha, base_ref="main"):
                        updated_prs.add(num)
                        print(f"[watch] Updated queued behind-main PR #{num} via user gh token (triggers CI)")
                        break
                except RuntimeError as exc:
                    print(f"[watch] Update check failed for PR #{num}: {exc}", file=sys.stderr)

            for item in prs:
                num = int(item["number"])
                if num in updated_prs:
                    continue
                sha = str(item["headRefOid"])
                base_proc = run_cmd(["gh", "api", f"repos/{repo}/pulls/{num}", "--jq", ".base.sha"], timeout=20)
                if base_proc.returncode != 0 or not base_proc.stdout.strip():
                    continue
                base_sha = base_proc.stdout.strip()

                existing = get_existing_review_record(repo, sha)
                if is_review_current_for_pair(existing, base_sha, sha):
                    # Independently retry auto-merge if review passed earlier and CI just turned green
                    if (
                        args.auto_merge_green
                        and existing
                        and existing.get("state") == "success"
                        and item.get("autoMergeRequest") is None
                    ):
                        try:
                            pr_ctx = fetch_pr_context(repo, num)
                            z = classify_changes(pr_ctx["changes"])
                            declared_allowed = tuple(pr_ctx.get("declared_allowed_paths") or ())
                            scope_ok = not pr_ctx.get("allowed_paths_error") and (
                                not declared_allowed or not validate_allowed_paths(pr_ctx["changes"], declared_allowed)
                            )
                            if z.auto_merge_allowed and scope_ok and enable_auto_merge_if_green(repo, pr_ctx, z):
                                print(f"[watch] Enabled auto-merge on green PR #{num}")
                        except (RuntimeError, ValueError, subprocess.TimeoutExpired) as exc:
                            print(f"[watch] Auto-merge retry skipped for PR #{num}: {exc}", file=sys.stderr)
                    continue

                print(f"[watch] Reviewing PR #{num} ({base_sha[:8]}..{sha[:8]}): {item.get('title', '')[:70]}")
                try:
                    verdict, zone, pr_ctx = review_pr(
                        repo=repo,
                        pr_number=num,
                        reviewer=args.reviewer,
                        builder_family=args.builder_family,
                        post_status=True,
                        post_comment=True,
                        auto_merge_green=args.auto_merge_green,
                        timeout=args.timeout,
                        repo_root=repo_root,
                        use_sandbox=not args.no_sandbox,
                    )
                    print(
                        f"[watch] PR #{num} -> {verdict.verdict} "
                        f"({len(verdict.blockers)}B/{len(verdict.majors)}M, {verdict.chunks_reviewed} chunks, "
                        f"mode={verdict.review_mode} R{verdict.review_round}) zone={zone.zone}"
                    )
                    if args.auto_patch_green and verdict.verdict == "FAIL" and zone.auto_merge_allowed:
                        patched, patch_detail = attempt_green_pr_autopatch(
                            repo=repo,
                            repo_root=repo_root,
                            pr=pr_ctx,
                            zone=zone,
                            verdict=verdict,
                            max_patch_rounds=args.max_patch_rounds,
                            state_dir=patch_state_dir,
                            worktrees_root=patch_worktrees_dir,
                            timeout=args.timeout,
                        )
                        print(f"[watch] PR #{num} daytime green auto-patch -> ok={patched} ({patch_detail})")
                        if not patched and patch_detail.startswith("PATCH_ROUND_CAP_REACHED:"):
                            esc_note = (
                                f"2-round patch cap reached ({patch_detail}); halting auto-patch without merging. "
                                "Split this PR into smaller single-behavior changes or triage manually."
                            )
                            post_pr_comment(
                                repo,
                                num,
                                format_pr_comment(pr_ctx, zone, verdict, escalation_note=esc_note),
                            )
                            pair_tag = f"{pr_ctx['base_sha'][:10]}..{pr_ctx['head_sha'][:10]}"
                            post_commit_status(
                                repo,
                                pr_ctx["head_sha"],
                                "failure",
                                f"ESCALATE_AND_SPLIT ({len(verdict.blockers)}B/{len(verdict.majors)}M) [{zone.zone}] [{pair_tag}]",
                            )
                except (RuntimeError, ValueError, subprocess.TimeoutExpired) as exc:
                    print(f"[watch] PR #{num} deferred: {exc}", file=sys.stderr)
                    if "RATE_LIMIT" in str(exc):
                        time.sleep(max(args.interval, 300))
                        break
        if args.once:
            return 0
        time.sleep(args.interval)


def review_local_diff(
    *,
    repo_root: Path,
    base_ref: str,
    head_ref: str,
    reviewer: str,
    builder_family: str,
    title: str = "Local Replay Guard Review",
    pr_number: int = 0,
    prior_head_ref: str | None = None,
    prior_findings: tuple[str, ...] = (),
    accepted_tradeoffs: tuple[str, ...] = (),
    timeout: int = 300,
    use_sandbox: bool = True,
) -> tuple[ReviewVerdict, ZoneDecision]:
    """Run the exact reviewer pipeline offline against local git refs (for replay guard & local audits)."""
    base_sha = run_cmd(["git", "rev-parse", base_ref], cwd=repo_root, timeout=15).stdout.strip()
    head_sha = run_cmd(["git", "rev-parse", head_ref], cwd=repo_root, timeout=15).stdout.strip()
    if not base_sha or not head_sha:
        raise RuntimeError(f"Could not resolve git refs {base_ref!r}..{head_ref!r} in {repo_root}")

    ns_proc = subprocess.run(
        ["git", "-c", "core.quotepath=false", "diff", "-z", "--no-renames", "--name-status", f"{base_sha}...{head_sha}"],
        cwd=str(repo_root),
        capture_output=True,
        timeout=30,
    )
    if ns_proc.returncode != 0:
        raise RuntimeError(f"git diff --name-status failed: {ns_proc.stderr.decode(errors='replace')}")
    changes = parse_name_status_z(ns_proc.stdout)
    zone = classify_changes(changes)

    review_mode = "full"
    review_round = 1
    diff_range = f"{base_sha}...{head_sha}"
    if prior_head_ref:
        prior_proc = run_cmd(["git", "rev-parse", "--verify", f"{prior_head_ref}^{{commit}}"], cwd=repo_root, timeout=15)
        prior_sha = prior_proc.stdout.strip() if prior_proc.returncode == 0 else ""
        if prior_sha and prior_sha != head_sha:
            anc = run_cmd(["git", "merge-base", "--is-ancestor", prior_sha, head_sha], cwd=repo_root, timeout=15)
            if anc.returncode == 0:
                review_mode = "delta"
                review_round = 2
                diff_range = f"{prior_sha}..{head_sha}"

    diff_proc = run_cmd(
        ["git", "-c", "core.quotepath=false", "diff", "--no-renames", diff_range],
        cwd=repo_root,
        timeout=45,
    )
    if diff_proc.returncode != 0:
        raise RuntimeError(f"git diff failed for {diff_range}: {diff_proc.stderr.strip()}")

    chosen_cli = pick_reviewer(reviewer, builder_family)
    pr_stub: dict[str, Any] = {
        "number": pr_number,
        "title": title,
        "body": "",
        "head_ref": head_ref,
        "base_ref": base_ref,
        "base_sha": base_sha,
        "head_sha": head_sha,
        "changes": changes,
        "diff": diff_proc.stdout,
    }
    tmp_parent: tempfile.TemporaryDirectory[str] | None = None
    wt_path: Path | None = None
    if use_sandbox:
        tmp_parent, wt_path = _checkout_readonly_review_worktree(repo_root, head_sha)
    try:
        chunks = split_diff_into_chunks(diff_proc.stdout)
        chunk_verdicts: list[ReviewVerdict] = []
        for idx, chunk in enumerate(chunks, 1):
            prompt = build_review_prompt(
                pr_stub,
                zone,
                chunk,
                idx,
                len(chunks),
                review_mode=review_mode,
                review_round=review_round,
                prior_findings=prior_findings,
                accepted_tradeoffs=accepted_tradeoffs,
                sandbox_enabled=(wt_path is not None),
            )
            v, _ = invoke_reviewer_cli(chosen_cli, prompt, timeout=timeout, workdir=wt_path)
            chunk_verdicts.append(v)
    finally:
        _cleanup_readonly_review_worktree(repo_root, tmp_parent, wt_path)

    verdict = merge_chunk_verdicts(
        chunk_verdicts,
        chosen_cli,
        review_mode=review_mode,
        review_round=review_round,
    )
    return verdict, zone


def run_doctor(repo_root: Path) -> int:
    checks: list[tuple[str, str]] = []
    gh_ok = run_cmd(["gh", "auth", "status"], cwd=repo_root, timeout=15)
    checks.append(("gh", "READY" if gh_ok.returncode == 0 else f"NOT_READY ({gh_ok.stderr.strip()[:80]})"))

    agy = find_agy_bin()
    if agy:
        v = run_cmd([agy, "--version"], timeout=15)
        checks.append(("agy", f"READY (v{v.stdout.strip()})" if v.returncode == 0 else "ERROR"))
    else:
        checks.append(("agy", "MISSING"))

    for cli, probe in (
        ("codex", ["codex", "--version"]),
        ("claude", ["claude", "--version"]),
    ):
        if shutil.which(cli):
            r = run_cmd(probe, timeout=15)
            checks.append((cli, f"INSTALLED ({r.stdout.strip()})" if r.returncode == 0 else "ERROR"))
        else:
            checks.append((cli, "MISSING"))

    print("FACTORY_DOCTOR:")
    for name, status in checks:
        print(f"  - {name}: {status}")
    return 0


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Clean-room $0-API 2nd-model PR reviewer")
    parser.add_argument("--repo", default=None, help="GitHub owner/repo (default: infer from cwd)")
    sub = parser.add_subparsers(dest="command", required=True)

    rev = sub.add_parser("review", help="Review one PR")
    rev.add_argument("--pr", type=int, required=True)
    rev.add_argument("--reviewer", choices=("auto", "codex", "claude"), default="auto")
    rev.add_argument("--builder-family", choices=("google", "openai", "anthropic"), default="google")
    rev.add_argument("--post-status", action="store_true")
    rev.add_argument("--comment", action="store_true")
    rev.add_argument("--auto-merge-green", action="store_true")
    rev.add_argument("--no-sandbox", action="store_true", help="Disable read-only repo checkout sandbox")
    rev.add_argument("--timeout", type=int, default=300)
    rev.add_argument("--json-out", default=None, help="Optional file path to write structured JSON verdict")

    watch = sub.add_parser("watch", help="Continuously review & update queued open PRs targeting main")
    watch.add_argument("--reviewer", choices=("auto", "codex", "claude"), default="auto")
    watch.add_argument("--builder-family", choices=("google", "openai", "anthropic"), default="google")
    watch.add_argument("--interval", type=int, default=60)
    watch.add_argument("--timeout", type=int, default=300)
    watch.add_argument("--auto-merge-green", action="store_true")
    watch.add_argument("--auto-patch-green", action="store_true", help="Run bounded local agy auto-patch (max 2 rounds) on failed Green-Zone PRs")
    watch.add_argument("--max-patch-rounds", type=int, default=2, help="Hard cap 0..2 patch rounds per failed Green-Zone PR")
    watch.add_argument("--no-sandbox", action="store_true", help="Disable read-only repo checkout sandbox")
    watch.add_argument("--patch-state-dir", default=None)
    watch.add_argument("--patch-worktrees-dir", default=None)
    watch.add_argument("--once", action="store_true")

    rep = sub.add_parser("replay", help="Run offline clean-room review against local git refs (Replay Guard)")
    rep.add_argument("--base", required=True)
    rep.add_argument("--head", required=True)
    rep.add_argument("--prior-head", default=None, help="Optional prior reviewed head ref to run incremental delta mode")
    rep.add_argument("--prior-finding", action="append", default=[], help="Repeatable unresolved finding from prior round")
    rep.add_argument("--accepted-tradeoff", action="append", default=[], help="Repeatable Accepted Tradeoffs entry")
    rep.add_argument("--title", default="Local Replay Guard Review")
    rep.add_argument("--pr-number", type=int, default=0)
    rep.add_argument("--reviewer", choices=("auto", "codex", "claude"), default="auto")
    rep.add_argument("--builder-family", choices=("google", "openai", "anthropic"), default="google")
    rep.add_argument("--no-sandbox", action="store_true")
    rep.add_argument("--timeout", type=int, default=300)
    rep.add_argument("--json-out", default=None)

    sub.add_parser("doctor", help="Check local gh/agy/codex/claude availability")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)
    repo_root = Path(__file__).resolve().parents[2]

    if args.command == "doctor":
        return run_doctor(repo_root)

    if args.command == "replay":
        verdict, zone = review_local_diff(
            repo_root=repo_root,
            base_ref=args.base,
            head_ref=args.head,
            reviewer=args.reviewer,
            builder_family=args.builder_family,
            title=args.title,
            pr_number=args.pr_number,
            prior_head_ref=args.prior_head,
            prior_findings=tuple(args.prior_finding),
            accepted_tradeoffs=tuple(args.accepted_tradeoff),
            timeout=args.timeout,
            use_sandbox=not args.no_sandbox,
        )
        payload = {
            "base": args.base,
            "head": args.head,
            "prior_head": args.prior_head,
            "zone": zone.zone,
            "zone_reasons": list(zone.reasons),
            "verdict": verdict.verdict,
            "review_mode": verdict.review_mode,
            "review_round": verdict.review_round,
            "chunks_reviewed": verdict.chunks_reviewed,
            "blockers": list(verdict.blockers),
            "majors": list(verdict.majors),
            "minors": list(verdict.minors),
            "plain_english_summary": verdict.plain_english_summary,
            "behavior_changes": list(verdict.behavior_changes),
            "reviewer_engine": verdict.reviewer_engine,
        }
        if args.json_out:
            Path(args.json_out).write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")
        print(json.dumps(payload, indent=2, ensure_ascii=False))
        return 0 if verdict.verdict == "PASS" else 1

    repo = resolve_repo_slug(args.repo, repo_root)
    if args.command == "watch":
        return run_watch_loop(args, repo, repo_root)

    verdict, zone, pr = review_pr(
        repo=repo,
        pr_number=args.pr,
        reviewer=args.reviewer,
        builder_family=args.builder_family,
        post_status=args.post_status,
        post_comment=args.comment,
        auto_merge_green=args.auto_merge_green,
        timeout=args.timeout,
        repo_root=repo_root,
        use_sandbox=not args.no_sandbox,
    )
    payload = {
        "pr": pr["number"],
        "base_sha": pr["base_sha"],
        "head_sha": pr["head_sha"],
        "zone": zone.zone,
        "zone_reasons": list(zone.reasons),
        "verdict": verdict.verdict,
        "chunks_reviewed": verdict.chunks_reviewed,
        "blockers": list(verdict.blockers),
        "majors": list(verdict.majors),
        "minors": list(verdict.minors),
        "plain_english_summary": verdict.plain_english_summary,
        "behavior_changes": list(verdict.behavior_changes),
        "reviewer_engine": verdict.reviewer_engine,
    }
    if args.json_out:
        Path(args.json_out).write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")
    print(json.dumps(payload, indent=2, ensure_ascii=False))
    return 0 if verdict.verdict == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
