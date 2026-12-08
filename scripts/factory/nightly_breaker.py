#!/usr/bin/env python3
"""Layer 3 + Layer 4 Nightly Behavior Digest & Adversarial Breaker ($0 API).

Runs an independent model family (`codex exec --sandbox read-only --ephemeral
--ignore-user-config --ignore-rules` or `claude -p --permission-mode plan
--tools Read,Grep,Glob`) against a detached worktree pinned strictly to the
captured `origin/main` SHA, pre-injecting `git log -n 10 --stat` history,
stripping metered API keys, strictly validating every finding's schema, and
emitting timestamped regression cards outside the repo working tree.
"""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import re
import sys
import tempfile

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from second_model_review import pick_reviewer, run_cmd  # noqa: E402
from zone_policy import (  # noqa: E402
    detect_auth_failure,
    detect_rate_limit,
    strip_metered_api_keys,
)

VALID_SEVERITIES = frozenset({"BLOCKER", "MAJOR", "MINOR"})
VALID_ATTACK_CLASSES = frozenset(
    {"authority", "accounting", "isolation", "off_switch", "contract", "acceptance_gap"}
)


def build_breaker_prompt(commit_sha: str, recent_git_log: str) -> str:
    return f"""You are a clean-room Adversarial Breaker auditing this Korean Enterprise AI OS repository pinned at commit `{commit_sha}`.
Your ONLY job is to actively hunt cross-module breaks, bypasses, and silent regressions that PR-by-PR checks miss.
You are in read-only mode: do NOT modify files. Inspect the codebase, contracts, SQL schemas, and tests.

### Recent Commit History at `{commit_sha[:10]}`
```text
{recent_git_log}
```

Focus on these 6 high-impact attack classes:
1. **Authority & Approval Bypasses (`authority`):** Can any non-core module bypass `WriteGate`, skip `전결` hard blocks, evade `24h-30d` split-approval caps, or write core tables?
2. **Closed-Period & Accounting Drift (`accounting`):** Can closed months be mutated instead of reversed in the next open period? Are any floats/BigDecimals leaking into money/tax/rate paths?
3. **Tenant / Auditor Isolation (`isolation`):** Any query missing `entity_id` scoping, missing `FORCE ROW LEVEL SECURITY`, or exposing PII to `l0_auditor_readonly` / `Store 3`?
4. **Off-Switch Leaks (`off_switch`):** Can any `DISABLED_VERIFIED` capability still write DB rows or invoke models at runtime?
5. **Cross-Module Contract Drift (`contract`):** Do `contracts/module_registry.json`, `contracts/unwind_manifest.json`, `contracts/release_profiles_60.json`, and SQL schemas disagree with live Kotlin code?
6. **Locked Acceptance Spec Gaps (`acceptance_gap`):** Are any rows in `tasks/acceptance_specs.md` missing locked automated tests (`*AcceptanceLockedTest.kt`)?

Respond with ONLY one valid JSON object:
{{
  "headline": "1-sentence plain-English health summary for a non-engineer founder",
  "recent_behavior_summary": ["plain-English summary of what changed in recent commits"],
  "findings": [
    {{
      "severity": "BLOCKER" | "MAJOR" | "MINOR",
      "attack_class": "authority | accounting | isolation | off_switch | contract | acceptance_gap",
      "location": "path:line",
      "plain_english_risk": "What breaks for a customer or auditor in plain English",
      "repro_proof": "Exact code path or failing invariant observed",
      "proposed_task_title": "Short single-purpose fix task title"
    }}
  ]
}}
"""


def parse_breaker_json(raw: str) -> dict:
    text = raw.strip()
    if text.startswith("```"):
        lines = text.splitlines()
        if len(lines) >= 3 and lines[-1].strip() == "```":
            text = "\n".join(lines[1:-1]).strip()
    try:
        parsed = json.loads(text)
    except json.JSONDecodeError as exc:
        raise RuntimeError(f"Breaker emitted malformed JSON: {exc}") from exc

    if not isinstance(parsed, dict):
        raise RuntimeError("Breaker JSON top-level must be an object.")
    if not isinstance(parsed.get("headline"), str) or not parsed["headline"].strip():
        raise RuntimeError("Breaker JSON missing non-empty 'headline'.")
    if not isinstance(parsed.get("recent_behavior_summary"), list):
        raise RuntimeError("Breaker JSON missing 'recent_behavior_summary' list.")
    findings = parsed.get("findings")
    if not isinstance(findings, list):
        raise RuntimeError("Breaker JSON missing required 'findings' list.")

    req_fields = (
        "severity",
        "attack_class",
        "location",
        "plain_english_risk",
        "repro_proof",
        "proposed_task_title",
    )
    for idx, f in enumerate(findings):
        if not isinstance(f, dict):
            raise RuntimeError(f"Breaker finding #{idx} is not an object.")
        for key in req_fields:
            val = f.get(key)
            if not isinstance(val, str) or not val.strip():
                raise RuntimeError(f"Breaker finding #{idx} missing non-empty field '{key}'.")
        sev_norm = f["severity"].strip().upper()
        cls_norm = f["attack_class"].strip().lower()
        if sev_norm not in VALID_SEVERITIES:
            raise RuntimeError(f"Breaker finding #{idx} has invalid severity '{f['severity']}'.")
        if cls_norm not in VALID_ATTACK_CLASSES:
            raise RuntimeError(f"Breaker finding #{idx} has invalid attack_class '{f['attack_class']}'.")
        f["severity"] = sev_norm
        f["attack_class"] = cls_norm
    return parsed


def run_breaker(repo_root: Path, reviewer: str, timeout: int) -> tuple[dict, str, str]:
    cli = pick_reviewer(reviewer, builder_family="google")
    clean_env = strip_metered_api_keys(os.environ.copy())

    fetch = run_cmd(["git", "fetch", "origin", "main", "--quiet"], cwd=repo_root, timeout=60)
    if fetch.returncode != 0:
        raise RuntimeError(f"git fetch origin main failed: {fetch.stderr.strip()}")
    sha_proc = run_cmd(["git", "rev-parse", "origin/main"], cwd=repo_root, timeout=15)
    sha = sha_proc.stdout.strip()
    if sha_proc.returncode != 0 or not sha:
        raise RuntimeError(f"git rev-parse origin/main failed: {sha_proc.stderr.strip()}")

    log_proc = run_cmd(["git", "log", "-n", "10", "--stat", sha], cwd=repo_root, timeout=30)
    if log_proc.returncode != 0:
        raise RuntimeError(f"git log failed at {sha[:10]}: {log_proc.stderr.strip()}")
    prompt = build_breaker_prompt(sha, log_proc.stdout[-12_000:])

    with tempfile.TemporaryDirectory(prefix="os_nightly_breaker_") as tmpdir:
        tmp_path = Path(tmpdir)
        wt_dir = tmp_path / "main-ro"
        add = run_cmd(["git", "worktree", "add", "--detach", str(wt_dir), sha], cwd=repo_root, timeout=60)
        if add.returncode != 0:
            raise RuntimeError(f"Failed to create detached worktree at {sha[:10]}: {add.stderr.strip()}")

        primary_error: Exception | None = None
        raw = ""
        try:
            if cli == "codex":
                out_path = tmp_path / "breaker_out.json"
                cmd = [
                    "codex",
                    "exec",
                    "--sandbox",
                    "read-only",
                    "--ephemeral",
                    "--ignore-user-config",
                    "--ignore-rules",
                    "-c",
                    'model_reasoning_effort="high"',
                    "-o",
                    str(out_path),
                    "-",
                ]
                proc = run_cmd(cmd, cwd=wt_dir, timeout=timeout, stdin_text=prompt, env=clean_env)
                combined = f"{proc.stdout}\n{proc.stderr}"
                if proc.returncode != 0:
                    if detect_rate_limit(combined):
                        raise RuntimeError(f"RATE_LIMIT: {combined[-300:]}")
                    if detect_auth_failure(combined):
                        raise RuntimeError(f"AUTH_ERROR: {combined[-300:]}")
                    raise RuntimeError(f"codex exited {proc.returncode}: {combined[-400:]}")
                raw = out_path.read_text(encoding="utf-8") if out_path.is_file() else proc.stdout
            else:
                cmd = [
                    "claude",
                    "-p",
                    "--output-format",
                    "text",
                    "--permission-mode",
                    "plan",
                    "--tools",
                    "Read,Grep,Glob",
                ]
                proc = run_cmd(cmd, cwd=wt_dir, timeout=timeout, stdin_text=prompt, env=clean_env)
                combined = f"{proc.stdout}\n{proc.stderr}"
                if proc.returncode != 0:
                    if detect_rate_limit(combined):
                        raise RuntimeError(f"RATE_LIMIT: {combined[-300:]}")
                    if detect_auth_failure(combined):
                        raise RuntimeError(f"AUTH_ERROR: {combined[-300:]}")
                    raise RuntimeError(f"claude exited {proc.returncode}: {combined[-400:]}")
                raw = proc.stdout
        except Exception as exc:
            primary_error = exc
            raise
        finally:
            rm = run_cmd(["git", "worktree", "remove", "--force", str(wt_dir)], cwd=repo_root, timeout=30)
            if rm.returncode != 0 and primary_error is None:
                raise RuntimeError(f"Failed to remove detached breaker worktree: {rm.stderr.strip()}")

    return parse_breaker_json(raw), sha, cli


def emit_proposed_cards(findings: list[dict], out_dir: Path, run_stamp: str) -> list[Path]:
    run_dir = out_dir / run_stamp
    run_dir.mkdir(parents=True, exist_ok=True)
    written: list[Path] = []
    for idx, f in enumerate(findings, 1):
        sev = str(f.get("severity", "")).upper()
        if sev not in ("BLOCKER", "MAJOR"):
            continue
        slug = re.sub(r"[^a-z0-9]+", "-", str(f.get("attack_class", "fix")).lower()).strip("-") or "fix"
        card_path = run_dir / f"breaker-{idx:02d}-{slug}.md"
        card_body = (
            f"# Proposed Regression Fix Card (`{sev}`)\n\n"
            f"- **Attack Class:** `{f.get('attack_class', 'unknown')}`\n"
            f"- **Location:** `{f.get('location', 'unknown')}`\n"
            f"- **Title:** {f.get('proposed_task_title', 'Fix adversarial breaker finding')}\n\n"
            f"## Plain-English Risk\n{f.get('plain_english_risk', '')}\n\n"
            f"## Reproduction Proof\n{f.get('repro_proof', '')}\n\n"
            "## Must-Pass Checks\n"
            "1. Add a brand-new failing-then-passing `*Test.kt` / `*AcceptanceLockedTest.kt` reproducing this issue.\n"
            "2. Run `./gradlew check --no-daemon --stacktrace --build-cache` and stop local PG18.\n"
        )
        card_path.write_text(card_body, encoding="utf-8")
        written.append(card_path)
    return written


def render_breaker_report(data: dict, commit_sha: str, reviewer_cli: str, cards: list[Path]) -> str:
    now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    findings = data.get("findings") or []
    b_cnt = sum(1 for f in findings if str(f.get("severity")).upper() == "BLOCKER")
    m_cnt = sum(1 for f in findings if str(f.get("severity")).upper() == "MAJOR")
    mi_cnt = sum(1 for f in findings if str(f.get("severity")).upper() == "MINOR")

    lines = [
        "# Nightly Behavior Digest & Adversarial Breaker Report",
        "",
        f"- **Run (UTC):** `{now}` · **Pinned Commit:** `{commit_sha[:10]}` · **Breaker:** `{reviewer_cli}`",
        f"- **Findings:** `{b_cnt}` Blockers · `{m_cnt}` Majors · `{mi_cnt}` Minors (`{len(cards)}` regression cards emitted)",
        f"- **Headline:** {data.get('headline', 'No headline')}",
        "",
        "## Recent Behavior Changes",
    ]
    for item in data.get("recent_behavior_summary") or ["None reported."]:
        lines.append(f"- {item}")

    lines.append("\n## Adversarial Findings")
    if not findings:
        lines.append("- `0` cross-module findings detected.")
    else:
        for idx, f in enumerate(findings, 1):
            lines.append(
                f"{idx}. **`{f.get('severity')}`** (`{f.get('attack_class')}` · `{f.get('location')}`): "
                f"{f.get('plain_english_risk')}\n"
                f"   - *Proof:* {f.get('repro_proof')}\n"
                f"   - *Proposed fix task:* {f.get('proposed_task_title')}"
            )
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Nightly cross-module adversarial breaker ($0 API)")
    parser.add_argument("--reviewer", choices=("auto", "codex", "claude"), default="auto")
    parser.add_argument("--state-dir", default=None, help="External state dir (default: ../.os-factory-state)")
    parser.add_argument("--timeout", type=int, default=420)
    parser.add_argument("--dry-run", action="store_true")
    args = parser.parse_args(argv)

    repo_root = Path(__file__).resolve().parents[2]
    cli = pick_reviewer(args.reviewer, builder_family="google")
    if args.dry_run:
        sha_proc = run_cmd(["git", "rev-parse", "origin/main"], cwd=repo_root, timeout=15)
        sha = sha_proc.stdout.strip()
        if sha_proc.returncode != 0 or not sha:
            print(f"ERROR: git rev-parse origin/main failed: {sha_proc.stderr.strip()}", file=sys.stderr)
            return 1
        print(f"BREAKER_DRY_RUN_OK origin_main={sha[:10]} reviewer={cli}")
        return 0

    result, sha, used_cli = run_breaker(repo_root, args.reviewer, args.timeout)
    state_dir = Path(args.state_dir) if args.state_dir else (repo_root.parent / ".os-factory-state")
    run_stamp = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
    cards = emit_proposed_cards(result.get("findings") or [], state_dir / "proposed_tasks", run_stamp)
    report_path = state_dir / "nightly_breaker_report.md"
    report_path.parent.mkdir(parents=True, exist_ok=True)
    report_path.write_text(render_breaker_report(result, sha, used_cli, cards), encoding="utf-8")
    print(
        f"BREAKER_REPORT_WRITTEN path={report_path} findings={len(result.get('findings') or [])} "
        f"proposed_cards={len(cards)}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
