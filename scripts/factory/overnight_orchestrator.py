#!/usr/bin/env python3
"""Unattended $0-API overnight multi-step build orchestrator.

Executes an ordered plain-English task queue (`tasks/queue.json`) using:
- Exclusive process lockfile (`fcntl.flock`) + repo/queue namespaced state dir
  outside `repo_root` so concurrent invocations never clobber workers.
- Credential-isolated flat-rate Antigravity CLI (`agy --output-format json
  --mode auto`) inside isolated git worktrees with per-slot PG18 ports.
- Optional Layer-1 Test-Writer-First pass that locks brand-new non-empty
  `*/src/test/kotlin/**AcceptanceLockedTest.kt` files (verifying tracked Git
  blobs on the exact pushed `head_sha` across all pre-existing + new locks).
- Independent $0-API second-model review (`codex` or `claude`) strictly from a
  different model family than `task.builder_model`.
- Fail-closed Red-Zone wall: disarms auto-merge before publishing status on any
  RED head, reconciles founder-merged Red-Zone PRs automatically to unlock
  downstream tasks, and persists consumed fix rounds across retries.
"""

from __future__ import annotations

import argparse
from concurrent.futures import Future, ThreadPoolExecutor
from dataclasses import dataclass
from datetime import datetime, timezone
import fcntl
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import shutil
import subprocess
import sys
import threading
import time
from typing import Any

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from second_model_review import (  # noqa: E402
    ReviewVerdict,
    disarm_auto_merge_if_armed,
    enable_auto_merge_if_green,
    find_agy_bin,
    resolve_repo_slug,
    review_pr,
    run_cmd,
    update_behind_pr_if_needed,
)
from zone_policy import (  # noqa: E402
    classify_changes,
    detect_auth_failure,
    detect_rate_limit,
    find_concurrent_path_overlaps,
    infer_builder_family,
    normalize_allowed_pattern,
    parse_name_status_z,
    strip_controller_secrets,
    validate_allowed_paths,
)

STATE_LOCK = threading.Lock()
GIT_LOCK = threading.Lock()
RATE_LIMIT_BACKOFF_SECONDS = (900, 1800, 3600)
BASE_WORKER_PG_PORT = 55460
ALLOWED_BRANCH_PREFIXES = ("feat/", "fix/", "chore/", "docs/")
ASSERTION_TOKEN_RX = re.compile(
    r"\b(?:assert[A-Za-z0-9_]*|require|check|fail|expect|verify|should[A-Za-z0-9_]*)\s*\("
)


@dataclass(frozen=True)
class TaskSpec:
    id: str
    title: str
    card_path: str
    branch: str
    depends_on: tuple[str, ...]
    expected_zone: str  # "GREEN" | "ARENA" | "RED"
    acceptance_ids: tuple[str, ...]
    max_fix_rounds: int
    builder_runner: str  # "agy-local" or "agy-remote"
    builder_model: str | None
    builder_effort: str | None
    timeout_minutes: int
    allowed_paths: tuple[str, ...] = ()


def combine_zones(*zones: str) -> str:
    """Precedence: RED > ARENA > GREEN."""
    norm = [z.strip().upper() for z in zones if z]
    if "RED" in norm:
        return "RED"
    if "ARENA" in norm:
        return "ARENA"
    return "GREEN"


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    return sha256_bytes(path.read_bytes())


def atomic_write_json(path: Path, data: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(json.dumps(data, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    os.replace(tmp, path)


def atomic_write_text(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(text, encoding="utf-8")
    os.replace(tmp, path)


def is_safe_child_path(parent: Path, child: Path) -> bool:
    parent_res = parent.resolve()
    child_res = child.resolve()
    return child_res != parent_res and parent_res in child_res.parents


def validate_branch_name(branch: str) -> None:
    if (
        not branch
        or branch in ("main", "master", "HEAD")
        or branch.startswith("refs/")
        or ".." in branch
        or not branch.startswith(ALLOWED_BRANCH_PREFIXES)
        or not re.fullmatch(r"[A-Za-z0-9._/-]+", branch)
    ):
        raise ValueError(
            f"Unsafe or invalid task branch '{branch}': must start with {ALLOWED_BRANCH_PREFIXES} "
            "and never target main/master/HEAD."
        )


def extract_acceptance_rows(repo_root: Path, acceptance_ids: tuple[str, ...]) -> str:
    """Resolve every requested ACC-* ID from `tasks/acceptance_specs.md`; fail on any missing ID."""
    if not acceptance_ids:
        return ""
    specs_file = repo_root / "tasks" / "acceptance_specs.md"
    if not specs_file.is_file():
        raise ValueError(f"Acceptance specs file missing: {specs_file}")
    lines = specs_file.read_text(encoding="utf-8").splitlines()
    matched: list[str] = []
    missing: list[str] = []
    for aid in acceptance_ids:
        hits = [ln for ln in lines if f"`{aid}`" in ln or f"| {aid} |" in ln]
        if not hits:
            missing.append(aid)
        else:
            for h in hits:
                if h not in matched:
                    matched.append(h)
    if missing:
        raise ValueError(
            f"Unknown acceptance IDs not found in tasks/acceptance_specs.md: {', '.join(missing)}"
        )
    return "\n".join(matched)


def load_and_validate_queue(queue_path: Path, repo_root: Path) -> list[TaskSpec]:
    raw = json.loads(queue_path.read_text(encoding="utf-8"))
    if not isinstance(raw, dict) or not isinstance(raw.get("tasks"), list):
        raise ValueError(f"Queue {queue_path} must be a JSON object with a 'tasks' array.")

    default_runner = str(raw.get("default_builder", "agy-local"))
    default_fix_rounds = int(raw.get("default_max_fix_rounds", 2))
    default_timeout = int(raw.get("default_timeout_minutes", 45))
    authorized_cards_dir = (repo_root / "tasks").resolve()

    tasks: list[TaskSpec] = []
    seen_ids: set[str] = set()
    for item in raw["tasks"]:
        tid = str(item["id"]).strip()
        if (
            not tid
            or tid in (".", "..")
            or ".." in tid
            or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]*", tid)
        ):
            raise ValueError(f"Invalid task id: {tid!r}")
        if tid in seen_ids:
            raise ValueError(f"Duplicate task id in queue: {tid}")
        seen_ids.add(tid)

        card_rel = str(item["card"]).strip()
        card_path_obj = Path(card_rel)
        if card_path_obj.is_absolute():
            raise ValueError(f"Task '{tid}' card path must be relative inside tasks/: {card_rel}")
        card_abs = (repo_root / card_rel).resolve()
        if not card_abs.is_file() or not is_safe_child_path(authorized_cards_dir, card_abs):
            raise ValueError(
                f"Task '{tid}' card path must be an existing file inside tasks/: {card_rel}"
            )

        zone = str(item.get("expected_zone", "GREEN")).strip().upper()
        if zone not in ("GREEN", "ARENA", "RED"):
            raise ValueError(f"Task '{tid}' invalid expected_zone: {zone} (must be GREEN, ARENA, or RED)")

        raw_allowed = item.get("allowed_paths") or []
        if not isinstance(raw_allowed, list):
            raise ValueError(f"Task '{tid}' allowed_paths must be a list of repo-relative path patterns.")
        allowed_paths = tuple(normalize_allowed_pattern(str(p)) for p in raw_allowed if str(p).strip())

        branch = str(item.get("branch") or f"feat/factory-{tid}").strip()
        validate_branch_name(branch)

        fix_rounds = int(item.get("max_fix_rounds", default_fix_rounds))
        if fix_rounds < 0 or fix_rounds > 2:
            raise ValueError(f"Task '{tid}' max_fix_rounds must be in 0..2, got {fix_rounds}")

        timeout_min = int(item.get("timeout_minutes", default_timeout))
        if timeout_min < 1 or timeout_min > 240:
            raise ValueError(f"Task '{tid}' timeout_minutes must be in 1..240, got {timeout_min}")

        deps = tuple(str(d).strip() for d in (item.get("depends_on") or []) if str(d).strip())
        acc_ids = tuple(str(a).strip() for a in (item.get("acceptance_ids") or []) if str(a).strip())
        if acc_ids:
            extract_acceptance_rows(repo_root, acc_ids)

        runner = str(item.get("builder", default_runner)).strip()
        if runner != "agy-local":
            raise ValueError(
                f"Task '{tid}' builder '{runner}' is not executable yet "
                "(agy --remote-agent does not support --print in v1.5.25); use 'agy-local'."
            )

        tasks.append(
            TaskSpec(
                id=tid,
                title=str(item["title"]).strip(),
                card_path=card_rel,
                branch=branch,
                depends_on=deps,
                expected_zone=zone,
                acceptance_ids=acc_ids,
                max_fix_rounds=fix_rounds,
                builder_runner=runner,
                builder_model=item.get("model"),
                builder_effort=item.get("effort"),
                timeout_minutes=timeout_min,
                allowed_paths=allowed_paths,
            )
        )

    by_id = {t.id: t for t in tasks}
    for t in tasks:
        for dep in t.depends_on:
            if dep not in by_id:
                raise ValueError(f"Task '{t.id}' depends on unknown task '{dep}'.")

    visiting: set[str] = set()
    visited: set[str] = set()

    def dfs(node: str) -> None:
        if node in visiting:
            raise ValueError(f"Cycle detected in task queue involving '{node}'.")
        if node in visited:
            return
        visiting.add(node)
        for dep in by_id[node].depends_on:
            dfs(dep)
        visiting.remove(node)
        visited.add(node)

    for t in tasks:
        dfs(t.id)

    overlaps = find_concurrent_path_overlaps(
        [(t.id, t.depends_on, t.allowed_paths) for t in tasks]
    )
    if overlaps:
        raise ValueError(
            "Concurrent queue tasks declare overlapping allowed_paths (add depends_on or split paths): "
            + "; ".join(overlaps)
        )

    return tasks


def load_state(state_path: Path, tasks: list[TaskSpec]) -> dict[str, Any]:
    if state_path.is_file():
        state = json.loads(state_path.read_text(encoding="utf-8"))
    else:
        state = {"created_at": utc_now_iso(), "tasks": {}}

    task_map = state.setdefault("tasks", {})
    for t in tasks:
        if t.id not in task_map:
            task_map[t.id] = {
                "status": "PENDING",
                "pr_number": None,
                "conversation_id": None,
                "locked_test_hashes": {},
                "fix_rounds_used": 0,
                "rate_limit_hits": 0,
                "next_retry_epoch": 0,
                "zone": None,
                "summary": "",
                "updated_at": utc_now_iso(),
            }
        else:
            if task_map[t.id].get("status") == "RUNNING":
                task_map[t.id]["status"] = "PENDING"
                task_map[t.id]["summary"] = "Recovered from interrupted run; resuming"
                task_map[t.id]["updated_at"] = utc_now_iso()
            task_map[t.id].setdefault("locked_test_hashes", {})
            task_map[t.id].setdefault("fix_rounds_used", 0)
    return state


def render_morning_briefing(tasks: list[TaskSpec], state: dict[str, Any]) -> str:
    by_status: dict[str, list[tuple[TaskSpec, dict[str, Any]]]] = {}
    for t in tasks:
        st = state["tasks"][t.id]
        by_status.setdefault(st["status"], []).append((t, st))

    merged = by_status.get("MERGED", [])
    red_wait = by_status.get("WAITING_FOUNDER_RED_ZONE", [])
    arena_wait = by_status.get("WAITING_FOUNDER_ARENA_GATE", [])
    failed = by_status.get("FAILED", [])
    rate_lim = by_status.get("RATE_LIMITED", [])
    running = by_status.get("RUNNING", [])
    pending = by_status.get("PENDING", [])

    lines = [
        "# Morning Build Briefing",
        "",
        f"- **Updated (UTC):** `{utc_now_iso()}`",
        f"- **Totals:** `{len(merged)}` merged · `{len(red_wait)}` awaiting founder Red-Zone click · "
        f"`{len(arena_wait)}` awaiting Arena gate · "
        f"`{len(failed)}` blocked/escalated · `{len(rate_lim)}` rate-limited · "
        f"`{len(running)}` running · `{len(pending)}` queued",
        "",
    ]

    if red_wait:
        lines.append("## Needs Your Approval (Red Zone — Safety Wall Held)")
        for t, st in red_wait:
            lines.append(f"- **PR #{st['pr_number']} — {t.title}** (`{t.id}`): {st['summary']}")
        lines.append("")

    if arena_wait:
        lines.append("## Needs Arena Tournament / Founder Gate (Arena Zone)")
        for t, st in arena_wait:
            lines.append(f"- **PR #{st['pr_number']} — {t.title}** (`{t.id}`): {st['summary']}")
        lines.append("")

    if failed:
        lines.append("## Blocked / Escalated (Stopped After Retries)")
        for t, st in failed:
            pr_ref = f"PR #{st['pr_number']} — " if st.get("pr_number") else ""
            lines.append(f"- **{pr_ref}{t.title}** (`{t.id}`): {st['summary']}")
        lines.append("")

    if merged:
        lines.append("## Merged Automatically Overnight (Green Zone)")
        for t, st in merged:
            lines.append(f"- **PR #{st['pr_number']} — {t.title}** (`{t.id}`): {st['summary']}")
        lines.append("")

    if rate_lim or pending or running:
        lines.append("## Still Queued / Active")
        for t, st in running + rate_lim + pending:
            lines.append(f"- `{st['status']}` — **{t.title}** (`{t.id}`): {st.get('summary') or 'waiting'}")
        lines.append("")

    return "\n".join(lines)


def save_state_and_briefing(
    state_path: Path,
    briefing_path: Path,
    tasks: list[TaskSpec],
    state: dict[str, Any],
) -> None:
    with STATE_LOCK:
        atomic_write_json(state_path, state)
        atomic_write_text(briefing_path, render_morning_briefing(tasks, state))


def invoke_agy(
    *,
    agy_bin: str,
    workdir: Path,
    prompt: str,
    runner: str,
    conversation_id: str | None,
    model: str | None,
    effort: str | None,
    timeout_seconds: int,
    worker_env: dict[str, str],
) -> tuple[str | None, str]:
    if runner == "agy-remote":
        raise RuntimeError(
            "agy --remote-agent does not support non-interactive --print yet in CLI v1.5.25; "
            "switch task builder to 'agy-local' until Antigravity enables remote --print."
        )

    cmd = [
        agy_bin,
        "--output-format",
        "json",
        "--mode",
        "auto",
        "--dangerously-skip-permissions",
    ]
    if conversation_id:
        cmd.extend(["--conversation", conversation_id])
    if model:
        cmd.extend(["--model", model])
    if effort:
        cmd.extend(["--effort", effort])
    cmd.append(f"--print={prompt}")

    proc = run_cmd(cmd, cwd=workdir, timeout=timeout_seconds, env=worker_env)
    combined = f"{proc.stdout}\n{proc.stderr}"
    if proc.returncode != 0:
        if detect_rate_limit(combined):
            raise RuntimeError(f"RATE_LIMIT: agy quota/rate-limit hit: {combined[-300:]}")
        if detect_auth_failure(combined):
            raise RuntimeError(f"AUTH_ERROR: agy authentication error: {combined[-300:]}")
        raise RuntimeError(f"agy exited {proc.returncode}: {combined[-500:]}")

    try:
        parsed = json.loads(proc.stdout.strip())
        conv_id = parsed.get("conversation_id")
        response = str(parsed.get("response") or "")
        return (str(conv_id) if conv_id else conversation_id), response
    except json.JSONDecodeError:
        return conversation_id, proc.stdout.strip()


def stop_worktree_pg18(worktree_dir: Path, pg_port: int) -> None:
    """Stop local PG18 for a worktree; fail loudly if shutdown fails so live clusters aren't corrupted."""
    stop_script = worktree_dir / "scripts" / "pg18_local.sh"
    if not stop_script.is_file():
        return
    env = strip_controller_secrets(os.environ.copy())
    env["OS_PG_PORT"] = str(pg_port)
    proc = run_cmd(["bash", str(stop_script), "stop"], cwd=worktree_dir, timeout=30, env=env)
    if proc.returncode != 0:
        raise RuntimeError(
            f"Failed to confirm PG18 shutdown in {worktree_dir.name} (port {pg_port}): {proc.stderr.strip()}"
        )


def prepare_worktree(
    repo_root: Path,
    worktrees_root: Path,
    worktree_dir: Path,
    branch: str,
    pg_port: int,
    *,
    resume_existing: bool,
) -> None:
    if not is_safe_child_path(worktrees_root, worktree_dir):
        raise RuntimeError(f"Refusing to operate on worktree path outside root: {worktree_dir}")

    with GIT_LOCK:
        fetch = run_cmd(["git", "fetch", "origin", "main", "--quiet"], cwd=repo_root, timeout=60)
        if fetch.returncode != 0:
            raise RuntimeError(f"git fetch origin main failed: {fetch.stderr.strip()}")

        if resume_existing and worktree_dir.is_dir() and (worktree_dir / ".git").exists():
            stop_worktree_pg18(worktree_dir, pg_port)
            pgdata = worktree_dir / ".pgdata"
            if pgdata.exists():
                shutil.rmtree(pgdata)
            pglog = worktree_dir / ".pg18.log"
            if pglog.exists():
                pglog.unlink()
            return

        if worktree_dir.exists():
            rm = run_cmd(["git", "worktree", "remove", "--force", str(worktree_dir)], cwd=repo_root, timeout=30)
            if rm.returncode != 0:
                raise RuntimeError(
                    f"Refusing recursive delete after git worktree remove failed for {worktree_dir}: {rm.stderr.strip()}"
                )

        worktrees_root.mkdir(parents=True, exist_ok=True)
        add = run_cmd(
            ["git", "worktree", "add", "-B", branch, str(worktree_dir), "origin/main"],
            cwd=repo_root,
            timeout=60,
        )
        if add.returncode != 0:
            raise RuntimeError(f"git worktree add failed for {branch}: {add.stderr.strip()}")


def cleanup_worktree(repo_root: Path, worktrees_root: Path, worktree_dir: Path, pg_port: int) -> None:
    if not is_safe_child_path(worktrees_root, worktree_dir):
        raise RuntimeError(f"Refusing cleanup outside worktrees root: {worktree_dir}")
    stop_worktree_pg18(worktree_dir, pg_port)
    with GIT_LOCK:
        if worktree_dir.exists():
            rm = run_cmd(["git", "worktree", "remove", "--force", str(worktree_dir)], cwd=repo_root, timeout=30)
            if rm.returncode != 0:
                raise RuntimeError(f"git worktree remove failed for {worktree_dir}: {rm.stderr.strip()}")


def snapshot_locked_acceptance_tests(worktree_dir: Path) -> dict[str, str]:
    hashes: dict[str, str] = {}
    for f in worktree_dir.rglob("*AcceptanceLockedTest.kt"):
        if ".gradle" in f.parts or "build" in f.parts:
            continue
        rel = f.relative_to(worktree_dir).as_posix()
        hashes[rel] = sha256_file(f)
    return hashes


def strip_kotlin_comments(src: str) -> str:
    no_block = re.sub(r"/\*.*?\*/", "", src, flags=re.DOTALL)
    return re.sub(r"//[^\n]*", "", no_block)


def has_executable_test_assertion(kotlin_source: str) -> bool:
    """Verify `@Test` exists outside comments AND has a non-empty body containing an assertion."""
    cleaned = strip_kotlin_comments(kotlin_source)
    for match in re.finditer(r"@Test\b[\s\S]{0,200}?\bfun\s+[A-Za-z0-9_`]+\s*\([^)]*\)\s*\{", cleaned):
        open_idx = match.end() - 1
        depth = 0
        close_idx = -1
        for i in range(open_idx, len(cleaned)):
            ch = cleaned[i]
            if ch == "{":
                depth += 1
            elif ch == "}":
                depth -= 1
                if depth == 0:
                    close_idx = i
                    break
        if close_idx > open_idx:
            body = cleaned[open_idx + 1 : close_idx].strip()
            if body and ASSERTION_TOKEN_RX.search(body):
                return True
    return False


ASSERTION_FAILURE_TYPES = frozenset(
    {
        "java.lang.AssertionError",
        "org.opentest4j.AssertionFailedError",
        "org.opentest4j.MultipleFailuresError",
        "junit.framework.AssertionFailedError",
        "junit.framework.ComparisonFailure",
        "org.junit.ComparisonFailure",
    }
)
ASSERTION_FAILURE_SIMPLE_NAMES = frozenset(
    {
        "AssertionError",
        "AssertionFailedError",
        "MultipleFailuresError",
        "ComparisonFailure",
    }
)
TOP_LEVEL_CLASS_RX = re.compile(
    r"(?:^|[\n;])[ \t]*"
    r"(?:(?:public|private|internal|protected|open|final|abstract|sealed|data|value|expect|actual)[ \t\n]+)*"
    r"class[ \t]+([A-Za-z_][A-Za-z0-9_]*)\b"
)
TOP_LEVEL_TYPE_DECL_RX = re.compile(
    r"(?:^|[\n;])[ \t]*"
    r"((?:(?:public|private|internal|protected|open|final|abstract|sealed|data|value|enum|annotation|fun|expect|actual)[ \t\n]+)*)"
    r"(class|object|interface)[ \t]+([A-Za-z_][A-Za-z0-9_]*)\b"
)
NESTED_TYPE_DECL_RX = re.compile(
    r"\b(?:(?:public|private|internal|protected|open|final|abstract|sealed|data|value|enum|annotation|fun|inner)[ \t\n]+)*"
    r"(class|object|interface)[ \t]+([A-Za-z_][A-Za-z0-9_]*)\b"
)
TEST_ANNOTATION_RX = re.compile(
    r"@(?:[A-Za-z0-9_.]+\.)?(?:Test|ParameterizedTest|RepeatedTest|TestFactory|TestTemplate)\b"
)
NESTED_ANNOTATION_RX = re.compile(r"@(?:[A-Za-z0-9_.]+\.)?Nested\b")
LIFECYCLE_TESTCASE_NAMES = frozenset({"classMethod", "initializationError", "executionError"})
SETUP_STACK_MARKERS = (
    # TestNG configuration lifecycle (@Before*/@After*)
    "ConfigInvoker.invokeConfigurationMethod",
    "Invoker.invokeConfigurationMethod",
    "org.testng.internal.ConfigurationMethod",
    # JUnit 5 Jupiter lifecycle (@BeforeEach/@BeforeAll/@AfterEach/@AfterAll + extensions)
    "BeforeEachMethodAdapter",
    "AfterEachMethodAdapter",
    "BeforeEachCallback",
    "AfterEachCallback",
    "BeforeAllCallback",
    "AfterAllCallback",
    "invokeBeforeEachMethods",
    "invokeBeforeEachCallbacks",
    "invokeBeforeMethodsOrCallbacksUntilExceptionOccurs",
    "invokeBeforeAllMethods",
    "invokeBeforeAllCallbacks",
    "invokeAfterEachMethods",
    "invokeAfterEachCallbacks",
    "invokeAfterAllMethods",
    "invokeAfterAllCallbacks",
    "ClassBasedTestDescriptor.before",
    "ClassBasedTestDescriptor.after",
    "ClassBasedTestDescriptor.instantiateTestClass",
    "TestMethodTestDescriptor.prepare",
    "NodeTestTask.prepare",
)


def mask_kotlin_comments_and_strings(src: str) -> str:
    """Replace Kotlin comments, strings (incl. raw strings), and char literals with spaces while preserving newlines."""
    out: list[str] = []
    n = len(src)
    i = 0
    template_stack: list[tuple[str, int]] = []
    mode = "CODE"
    block_depth = 0

    while i < n:
        ch = src[i]
        nxt = src[i + 1] if i + 1 < n else ""

        if mode == "CODE":
            if ch == "/" and nxt == "/":
                mode = "LINE_COMMENT"
                out.append("  ")
                i += 2
                continue
            if ch == "/" and nxt == "*":
                mode = "BLOCK_COMMENT"
                block_depth = 1
                out.append("  ")
                i += 2
                continue
            if src.startswith('"""', i):
                mode = "RAW_STRING"
                out.append("   ")
                i += 3
                continue
            if ch == '"':
                mode = "STRING"
                out.append(" ")
                i += 1
                continue
            if ch == "'":
                mode = "CHAR"
                out.append(" ")
                i += 1
                continue
            if template_stack:
                if ch == "{":
                    parent_mode, depth = template_stack[-1]
                    template_stack[-1] = (parent_mode, depth + 1)
                    out.append(" ")
                    i += 1
                    continue
                if ch == "}":
                    parent_mode, depth = template_stack[-1]
                    if depth == 0:
                        template_stack.pop()
                        mode = parent_mode
                    else:
                        template_stack[-1] = (parent_mode, depth - 1)
                    out.append(" ")
                    i += 1
                    continue
                out.append("\n" if ch == "\n" else " ")
                i += 1
                continue
            out.append(ch)
            i += 1
        elif mode == "LINE_COMMENT":
            if ch == "\n":
                out.append("\n")
                mode = "CODE"
            else:
                out.append(" ")
            i += 1
        elif mode == "BLOCK_COMMENT":
            if ch == "/" and nxt == "*":
                block_depth += 1
                out.append("  ")
                i += 2
            elif ch == "*" and nxt == "/":
                block_depth -= 1
                out.append("  ")
                i += 2
                if block_depth == 0:
                    mode = "CODE"
            else:
                out.append("\n" if ch == "\n" else " ")
                i += 1
        elif mode == "STRING":
            if ch == "\\" and i + 1 < n:
                out.append(" ")
                out.append("\n" if nxt == "\n" else " ")
                i += 2
            elif ch == "$" and nxt == "{":
                template_stack.append(("STRING", 0))
                mode = "CODE"
                out.append("  ")
                i += 2
            elif ch == '"':
                out.append(" ")
                mode = "CODE"
                i += 1
            else:
                out.append("\n" if ch == "\n" else " ")
                i += 1
        elif mode == "RAW_STRING":
            if ch == "$" and nxt == "{":
                template_stack.append(("RAW_STRING", 0))
                mode = "CODE"
                out.append("  ")
                i += 2
            elif src.startswith('"""', i):
                j = i
                while j < n and src[j] == '"':
                    j += 1
                out.append(" " * (j - i))
                i = j
                mode = "CODE"
            else:
                out.append("\n" if ch == "\n" else " ")
                i += 1
        elif mode == "CHAR":
            if ch == "\\" and i + 1 < n:
                out.append(" ")
                out.append("\n" if nxt == "\n" else " ")
                i += 2
            elif ch == "'" or ch == "\n":
                out.append("\n" if ch == "\n" else " ")
                mode = "CODE"
                i += 1
            else:
                out.append(" ")
                i += 1

    return "".join(out)


def mask_kotlin_brace_bodies(masked: str) -> str:
    """Replace `{ ... }` blocks with spaces (preserving newlines) so only top-level declarations remain."""
    out: list[str] = []
    depth = 0
    for ch in masked:
        if ch == "{":
            depth += 1
            out.append(" ")
        elif ch == "}":
            if depth > 0:
                depth -= 1
            out.append(" ")
        elif depth > 0:
            out.append("\n" if ch == "\n" else " ")
        else:
            out.append(ch)
    return "".join(out)


def _strip_top_level_annotations(top_level: str) -> str:
    """Mask top-level `@Annotation(...)` tokens with spaces (preserving newlines) for anchored class matching."""
    out: list[str] = []
    n = len(top_level)
    i = 0
    while i < n:
        if top_level[i] == "@" and i + 1 < n and (top_level[i + 1].isalpha() or top_level[i + 1] == "_"):
            j = i + 1
            while j < n and (top_level[j].isalnum() or top_level[j] in "_.:"):
                j += 1
            if j < n and top_level[j] == "(":
                pdepth = 1
                j += 1
                while j < n and pdepth > 0:
                    if top_level[j] == "(":
                        pdepth += 1
                    elif top_level[j] == ")":
                        pdepth -= 1
                    j += 1
            for k in range(i, j):
                out.append("\n" if top_level[k] == "\n" else " ")
            i = j
            continue
        out.append(top_level[i])
        i += 1
    return "".join(out)


def extract_top_level_kotlin_classes(top_level: str) -> list[str]:
    """Return top-level Kotlin class declaration names in declaration order."""
    cleaned = _strip_top_level_annotations(top_level)
    return TOP_LEVEL_CLASS_RX.findall(cleaned)


def _extract_brace_body_after(masked: str, start_idx: int, limit_idx: int) -> tuple[str, int]:
    """Return `(body_text, end_idx)` for the `{ ... }` body of a declaration starting before `limit_idx`, if any."""
    pdepth = 0
    adepth = 0
    i = start_idx
    while i < limit_idx:
        ch = masked[i]
        if ch == "(":
            pdepth += 1
        elif ch == ")" and pdepth > 0:
            pdepth -= 1
        elif ch == "<":
            adepth += 1
        elif ch == ">" and adepth > 0:
            adepth -= 1
        elif ch == "{" and pdepth == 0 and adepth == 0:
            bdepth = 1
            j = i + 1
            n = len(masked)
            while j < n and bdepth > 0:
                if masked[j] == "{":
                    bdepth += 1
                elif masked[j] == "}":
                    bdepth -= 1
                j += 1
            return masked[i + 1 : j - 1], j
        elif pdepth == 0 and adepth == 0 and ch == ";":
            return "", start_idx
        elif pdepth == 0 and adepth == 0 and (i == start_idx or not (masked[i - 1].isalnum() or masked[i - 1] == "_")):
            kw = re.match(r"(?:fun|val|var|interface|typealias|class|object|package|import)\b", masked[i:limit_idx])
            if kw:
                return "", start_idx
        i += 1
    return "", start_idx


def _assert_no_nested_test_classes(kotlin_name: str, body: str) -> None:
    """Fail closed if a test class body declares `@Nested` or nested/inner classes/objects with test annotations."""
    if NESTED_ANNOTATION_RX.search(body):
        raise RuntimeError(
            f"RED_BEFORE_GREEN_NESTED_TEST_CLASS:{kotlin_name} uses @Nested; "
            "flatten all acceptance tests into top-level classes."
        )
    nested_matches = list(NESTED_TYPE_DECL_RX.finditer(body))
    for idx, m in enumerate(nested_matches):
        nested_name = m.group(2)
        next_limit = nested_matches[idx + 1].start() if idx + 1 < len(nested_matches) else len(body)
        nested_body, _ = _extract_brace_body_after(body, m.end(), next_limit)
        last_delim = max(body.rfind("}", 0, m.start()), body.rfind(";", 0, m.start()))
        raw_prefix = body[last_delim + 1 : m.start()]
        decl_header = re.split(r"\b(?:fun|val|var)\b", raw_prefix)[-1]
        if TEST_ANNOTATION_RX.search(nested_body) or TEST_ANNOTATION_RX.search(decl_header):
            raise RuntimeError(
                f"RED_BEFORE_GREEN_NESTED_TEST_CLASS:{kotlin_name} defines nested/inner test class '{nested_name}'; "
                "flatten all acceptance tests into top-level classes."
            )


def extract_kotlin_test_fqcns(kotlin_path: Path) -> list[str]:
    """Resolve all top-level Kotlin test class FQCNs in `kotlin_path`, failing closed on nested/top-level test bypasses."""
    src = kotlin_path.read_text(encoding="utf-8")
    masked = mask_kotlin_comments_and_strings(src)
    top_level = mask_kotlin_brace_bodies(masked)
    pkg_m = re.search(r"^\s*package\s+([A-Za-z0-9_.]+)", top_level, re.MULTILINE)
    pkg = pkg_m.group(1) if pkg_m else ""

    if re.search(
        r"@(?:[A-Za-z0-9_.]+\.)?(?:Test|ParameterizedTest|RepeatedTest|TestFactory|TestTemplate)\b"
        r"(?:(?!\b(?:class|object|interface)\b|;)[\s\S]){0,200}?"
        r"\bfun\b(?!\s+interface\b)",
        top_level,
    ):
        raise RuntimeError(
            f"RED_BEFORE_GREEN_UNSUPPORTED_TOP_LEVEL_TEST:{kotlin_path.name} defines a top-level @Test function outside a class."
        )

    cleaned = _strip_top_level_annotations(top_level)
    known_top_classes = set(extract_top_level_kotlin_classes(top_level))
    decl_matches = list(TOP_LEVEL_TYPE_DECL_RX.finditer(cleaned))
    test_classes: list[str] = []
    prev_end = 0
    for idx, m in enumerate(decl_matches):
        modifiers = set(m.group(1).split())
        kind = m.group(2)
        cls_name = m.group(3)
        next_limit = decl_matches[idx + 1].start() if idx + 1 < len(decl_matches) else len(masked)
        body, body_end = _extract_brace_body_after(masked, m.end(), next_limit)
        header_region = top_level[prev_end : m.start()]
        prev_end = max(m.end(), body_end)

        _assert_no_nested_test_classes(kotlin_path.name, body)
        has_test_ann = bool(TEST_ANNOTATION_RX.search(header_region) or TEST_ANNOTATION_RX.search(body))

        if kind == "interface":
            continue
        if kind == "object":
            if has_test_ann:
                test_classes.append(cls_name)
            continue

        # Skip pure non-test helper fixtures (`private data class`, `enum class`, `abstract`/`sealed`/`annotation`)
        # unless they explicitly carry test annotations.
        if modifiers & {"enum", "annotation", "abstract", "sealed"} and not has_test_ann:
            continue
        if modifiers & {"data", "value"} and not has_test_ann:
            continue
        if cls_name in known_top_classes or has_test_ann:
            test_classes.append(cls_name)

    if not test_classes:
        raise RuntimeError(
            f"Could not unambiguously resolve acceptance test class for {kotlin_path.name} "
            f"(expected class '{kotlin_path.stem}')"
        )
    return [f"{pkg}.{cls}" if pkg else cls for cls in dict.fromkeys(test_classes)]


def extract_kotlin_fqcn(kotlin_path: Path) -> str:
    """Resolve package + top-level test class matching `kotlin_path.stem`, preserving single-class fallback."""
    src = kotlin_path.read_text(encoding="utf-8")
    top_level = mask_kotlin_brace_bodies(mask_kotlin_comments_and_strings(src))
    pkg_m = re.search(r"^\s*package\s+([A-Za-z0-9_.]+)", top_level, re.MULTILINE)
    top_classes = extract_top_level_kotlin_classes(top_level)
    stem = kotlin_path.stem
    if stem in top_classes:
        cls_name = stem
    else:
        acc_matches = [c for c in top_classes if c.endswith("AcceptanceLockedTest")]
        if len(acc_matches) == 1:
            cls_name = acc_matches[0]
        else:
            raise RuntimeError(
                f"Could not unambiguously resolve acceptance test class for {kotlin_path.name} "
                f"(expected class '{stem}')"
            )
    return f"{pkg_m.group(1)}.{cls_name}" if pkg_m else cls_name


def _extract_testcase_method_base(testcase_name: str) -> str:
    """Strip JUnit/TestNG parameter and invocation suffixes (`()`, `[0]`) to recover the JVM test method name."""
    name = testcase_name.strip()
    while True:
        updated = re.sub(r"\([^()]*\)$", "", name).strip()
        updated = re.sub(r"\[[^\[\]]*\]$", "", updated).strip()
        if updated == name:
            break
        name = updated
    return name


def is_assertion_failure(
    failure_type: str,
    failure_message: str = "",
    failure_body: str = "",
    *,
    testcase_name: str = "",
    testcase_classname: str = "",
) -> bool:
    """Return True only when Gradle JUnit/TestNG XML `<failure>` records a behavioral assertion inside the test method."""
    tc_name = testcase_name.strip()
    if tc_name in LIFECYCLE_TESTCASE_NAMES:
        return False
    if any(marker in failure_body for marker in SETUP_STACK_MARKERS):
        return False

    ftype = failure_type.strip()
    type_is_assertion = False
    if ftype:
        simple = ftype.rsplit(".", 1)[-1]
        type_is_assertion = ftype in ASSERTION_FAILURE_TYPES or simple in ASSERTION_FAILURE_SIMPLE_NAMES
    else:
        for text in (failure_message.strip(), failure_body.strip()):
            if any(text == t or text.startswith(f"{t}:") for t in ASSERTION_FAILURE_TYPES):
                type_is_assertion = True
                break
    if not type_is_assertion:
        return False

    if tc_name:
        method_base = _extract_testcase_method_base(tc_name)
        if not method_base or method_base in ("<init>", "<clinit>") or not failure_body.strip():
            return False
        escaped_method = re.escape(method_base)
        tc_cls = testcase_classname.strip()
        if tc_cls:
            escaped_cls = re.escape(tc_cls)
            method_frame_rx = re.compile(
                rf"\bat\s+{escaped_cls}(?:\$[^.(\s]+)*\.{escaped_method}(?:\$[A-Za-z0-9_$]+)?\s*\("
            )
            lambda_frame_rx = re.compile(
                rf"\bat\s+{escaped_cls}\${escaped_method}\$[A-Za-z0-9_$.]+\s*\("
            )
            matched_method = bool(method_frame_rx.search(failure_body) or lambda_frame_rx.search(failure_body))
        else:
            method_frame_rx = re.compile(
                rf"\bat\s+[A-Za-z0-9_$.]+\.{escaped_method}(?:\$[A-Za-z0-9_$]+)?\s*\("
            )
            matched_method = bool(method_frame_rx.search(failure_body))
        if not matched_method:
            return False
    return True


def parse_junit_xml_cases(xml_path: Path) -> tuple[tuple[int, int, int, int], list[dict[str, Any]]]:
    """Return `((tests, failures, errors, skipped), per_testcase_outcomes)` from a Gradle JUnit XML file."""
    import xml.etree.ElementTree as ET

    root = ET.parse(xml_path).getroot()
    counts = (
        int(root.attrib.get("tests", "0")),
        int(root.attrib.get("failures", "0")),
        int(root.attrib.get("errors", "0")),
        int(root.attrib.get("skipped", "0")),
    )
    cases: list[dict[str, Any]] = []
    for tc in root.findall("testcase"):
        failure_el = tc.find("failure")
        cases.append(
            {
                "name": str(tc.attrib.get("name") or ""),
                "classname": str(tc.attrib.get("classname") or ""),
                "failed": failure_el is not None,
                "failure_type": str(failure_el.attrib.get("type") or "") if failure_el is not None else "",
                "failure_message": str(failure_el.attrib.get("message") or "") if failure_el is not None else "",
                "failure_body": str(failure_el.text or "") if failure_el is not None else "",
                "errored": tc.find("error") is not None,
                "skipped": tc.find("skipped") is not None,
            }
        )
    return counts, cases


def parse_junit_xml_counts(xml_path: Path) -> tuple[int, int, int, int]:
    """Return `(tests, failures, errors, skipped)` from a Gradle JUnit XML file."""
    counts, _ = parse_junit_xml_cases(xml_path)
    return counts


def verify_acceptance_test_fails_red_before_green(
    worktree_dir: Path,
    new_test_paths: Iterable[str],
    *,
    worker_env: dict[str, str],
    timeout: int = 300,
) -> dict[str, dict[str, int]]:
    """Fail-closed Red-Before-Green mutant check: every new acceptance test case MUST compile, execute, and FAIL on baseline."""
    results: dict[str, dict[str, int]] = {}
    for rel in sorted(new_test_paths):
        module_name = rel.split("/", 1)[0]
        abs_path = worktree_dir / rel
        fqcns = extract_kotlin_test_fqcns(abs_path)
        xml_dir = worktree_dir / module_name / "build" / "test-results" / "test"
        xml_paths = [xml_dir / f"TEST-{fqcn}.xml" for fqcn in fqcns]
        for xml_path in xml_paths:
            if xml_path.exists():
                xml_path.unlink()
        gradle_cmd = ["./gradlew", f":{module_name}:test"]
        for fqcn in fqcns:
            gradle_cmd.extend(["--tests", fqcn])
        gradle_cmd.extend(["--rerun-tasks", "--no-daemon", "--console=plain"])
        proc = run_cmd(
            gradle_cmd,
            cwd=worktree_dir,
            timeout=timeout,
            env=worker_env,
        )
        total_tests = 0
        total_failures = 0
        total_errors = 0
        total_skipped = 0
        for fqcn, xml_path in zip(fqcns, xml_paths):
            if not xml_path.is_file():
                raise RuntimeError(
                    f"RED_BEFORE_GREEN_COMPILE_OR_MISSING_XML:{rel} ({fqcn}; exit={proc.returncode}; "
                    f"expected JUnit XML at {xml_path.relative_to(worktree_dir)})"
                )
            (tests, failures, errors, skipped), cases = parse_junit_xml_cases(xml_path)
            total_tests += tests
            total_failures += failures
            total_errors += errors
            total_skipped += skipped
            if tests <= 0 or not cases:
                raise RuntimeError(
                    f"RED_BEFORE_GREEN_NO_CASES_EXECUTED:{rel} ({fqcn}; tests={tests}, cases={len(cases)})"
                )
            if errors > 0 or any(c["errored"] for c in cases):
                raise RuntimeError(
                    f"RED_BEFORE_GREEN_SETUP_OR_RUNTIME_ERROR:{rel} ({fqcn}; errors={errors}); "
                    "setup/runtime errors cannot prove behavioral failure."
                )
            non_assertion = [
                f"{c['name']}({c['failure_type'] or 'missing-type'})"
                for c in cases
                if c["failed"]
                and not is_assertion_failure(
                    c["failure_type"],
                    c["failure_message"],
                    c["failure_body"],
                    testcase_name=c["name"],
                    testcase_classname=c["classname"],
                )
            ]
            if non_assertion:
                raise RuntimeError(
                    f"RED_BEFORE_GREEN_SETUP_OR_RUNTIME_ERROR:{rel} ({fqcn}) had non-assertion or setup <failure> case(s): "
                    f"{', '.join(non_assertion)}; setup/runtime exceptions cannot prove behavioral failure."
                )
            if skipped > 0 or any(c["skipped"] for c in cases):
                raise RuntimeError(
                    f"RED_BEFORE_GREEN_SKIPPED_CASES:{rel} ({fqcn}; skipped={skipped}); "
                    "skipped tests cannot prove red-before-green."
                )
            non_failing = [c["name"] for c in cases if not c["failed"]]
            if non_failing or failures != len(cases):
                raise RuntimeError(
                    f"RED_BEFORE_GREEN_VACUOUS_PASS:{rel} ({fqcn}) had non-failing test case(s) on unpatched baseline: "
                    f"{', '.join(non_failing) or f'failures={failures}!=tests={len(cases)}'}; "
                    "every acceptance test case must fail red before locking."
                )
        results[rel] = {
            "tests": total_tests,
            "failures": total_failures,
            "errors": total_errors,
            "skipped": total_skipped,
        }
    return results


def validate_test_writer_outputs(
    worktree_dir: Path,
    pre_hashes: dict[str, str],
    allowed_paths: tuple[str, ...] = (),
) -> dict[str, str]:
    """Ensure Test-Writer created >=1 NEW executable AcceptanceLockedTest with assertions and touched nothing else."""
    changed_proc = run_cmd(
        ["git", "-c", "core.quotepath=false", "status", "--porcelain", "--untracked-files=all"],
        cwd=worktree_dir,
        timeout=20,
    )
    if changed_proc.returncode != 0:
        raise RuntimeError(f"git status failed after Test-Writer: {changed_proc.stderr.strip()}")

    touched_paths: list[str] = []
    for line in changed_proc.stdout.splitlines():
        if not line.strip():
            continue
        raw = line[3:].strip()
        if " -> " in raw:
            old_p, new_p = raw.split(" -> ", 1)
            for side in (old_p.strip().strip('"'), new_p.strip().strip('"')):
                if side and side not in touched_paths:
                    touched_paths.append(side)
        else:
            clean_p = raw.strip('"')
            if clean_p and clean_p not in touched_paths:
                touched_paths.append(clean_p)

    diff_proc = run_cmd(
        ["git", "-c", "core.quotepath=false", "diff", "--no-renames", "--name-only", "origin/main...HEAD"],
        cwd=worktree_dir,
        timeout=20,
    )
    if diff_proc.returncode != 0:
        raise RuntimeError(f"git diff failed after Test-Writer: {diff_proc.stderr.strip()}")
    for line in diff_proc.stdout.splitlines():
        clean = line.strip()
        if clean and clean not in touched_paths:
            touched_paths.append(clean)

    bad_files = [
        p
        for p in touched_paths
        if p in pre_hashes
        or not (p.endswith("AcceptanceLockedTest.kt") and "/src/test/kotlin/" in f"/{p}")
    ]
    if bad_files:
        raise RuntimeError(
            f"Test-Writer modified non-acceptance-test or pre-existing files (forbidden): {', '.join(bad_files)}"
        )

    if allowed_paths:
        from zone_policy import FileChange  # local import keeps module top clean

        tw_scope_violations = validate_allowed_paths(
            [FileChange(path=p, status="A") for p in touched_paths],
            allowed_paths,
        )
        if tw_scope_violations:
            raise RuntimeError(
                f"Test-Writer wrote locked tests outside allowed_paths ({', '.join(allowed_paths)}): "
                f"{', '.join(tw_scope_violations)}"
            )

    post_hashes = snapshot_locked_acceptance_tests(worktree_dir)
    for rel, old_sha in pre_hashes.items():
        if rel not in post_hashes or post_hashes[rel] != old_sha:
            raise RuntimeError(f"Test-Writer modified or deleted pre-existing locked test: {rel}")

    new_hashes = {
        rel: digest
        for rel, digest in post_hashes.items()
        if rel not in pre_hashes and "/src/test/kotlin/" in f"/{rel}"
    }
    if not new_hashes:
        raise RuntimeError(
            "Test-Writer created zero NEW `*AcceptanceLockedTest.kt` files under `*/src/test/kotlin/**`."
        )

    for rel in new_hashes:
        content = (worktree_dir / rel).read_text(encoding="utf-8")
        if not has_executable_test_assertion(content):
            raise RuntimeError(
                f"Locked acceptance test lacks an executable `@Test` body with assertions: {rel}"
            )

    # Return ALL applicable locked hashes (pre-existing + newly locked) so Builder cannot tamper with any
    return {**pre_hashes, **new_hashes}


def verify_locked_tests_untouched(worktree_dir: Path, expected_hashes: dict[str, str]) -> list[str]:
    violations: list[str] = []
    for rel, expected_sha in expected_hashes.items():
        path = worktree_dir / rel
        if not path.is_file():
            violations.append(f"LOCKED_TEST_DELETED:{rel}")
        else:
            actual_sha = sha256_file(path)
            if actual_sha != expected_sha:
                violations.append(f"LOCKED_TEST_MODIFIED:{rel}")
    return violations


def verify_locked_blobs_at_commit(worktree_dir: Path, commit_sha: str, expected_hashes: dict[str, str]) -> list[str]:
    """Verify exact tracked Git blob SHA-256 of every locked acceptance test at `commit_sha`."""
    violations: list[str] = []
    for rel, expected_sha in expected_hashes.items():
        proc = subprocess.run(
            ["git", "show", f"{commit_sha}:{rel}"],
            cwd=str(worktree_dir),
            capture_output=True,
            timeout=20,
        )
        if proc.returncode != 0:
            violations.append(f"LOCKED_BLOB_MISSING_AT_HEAD:{rel}")
        elif sha256_bytes(proc.stdout) != expected_sha:
            violations.append(f"LOCKED_BLOB_MODIFIED_AT_HEAD:{rel}")
    return violations


def ensure_pushed_and_pr(
    repo: str,
    worktree_dir: Path,
    task: TaskSpec,
    builder_family: str,
    locked_test_hashes: dict[str, str],
) -> tuple[int, str]:
    validate_branch_name(task.branch)
    cur_branch = run_cmd(["git", "rev-parse", "--abbrev-ref", "HEAD"], cwd=worktree_dir, timeout=15)
    if cur_branch.returncode != 0 or cur_branch.stdout.strip() != task.branch:
        raise RuntimeError(
            f"Checked-out branch mismatch: expected '{task.branch}', observed '{cur_branch.stdout.strip()}'"
        )

    status = run_cmd(["git", "status", "--porcelain"], cwd=worktree_dir, timeout=20)
    if status.returncode != 0:
        raise RuntimeError(f"git status failed: {status.stderr.strip()}")
    if status.stdout.strip():
        add_proc = run_cmd(["git", "add", "-A"], cwd=worktree_dir, timeout=20)
        if add_proc.returncode != 0:
            raise RuntimeError(f"git add failed: {add_proc.stderr.strip()}")
        commit = run_cmd(
            ["git", "commit", "-m", f"feat({task.id}): {task.title}"],
            cwd=worktree_dir,
            timeout=30,
        )
        if commit.returncode != 0:
            raise RuntimeError(f"Auto-commit failed: {commit.stderr.strip()}")

    ahead = run_cmd(["git", "rev-list", "--count", "origin/main..HEAD"], cwd=worktree_dir, timeout=20)
    if ahead.returncode != 0 or int(ahead.stdout.strip() or "0") == 0:
        raise RuntimeError("Builder made zero commits on branch.")

    with GIT_LOCK:
        run_cmd(["git", "fetch", "origin", task.branch, "--quiet"], cwd=worktree_dir, timeout=40)
        has_remote = run_cmd(
            ["git", "rev-parse", "--verify", f"origin/{task.branch}"],
            cwd=worktree_dir,
            timeout=15,
        ).returncode == 0
        if has_remote:
            merge_base = run_cmd(
                ["git", "merge-base", "--is-ancestor", f"origin/{task.branch}", "HEAD"],
                cwd=worktree_dir,
                timeout=15,
            )
            if merge_base.returncode != 0:
                reb = run_cmd(["git", "rebase", f"origin/{task.branch}"], cwd=worktree_dir, timeout=60)
                if reb.returncode != 0:
                    run_cmd(["git", "rebase", "--abort"], cwd=worktree_dir, timeout=15)
                    raise RuntimeError(f"Rebase onto updated origin/{task.branch} failed: {reb.stderr.strip()}")

    head_proc = run_cmd(["git", "rev-parse", "HEAD"], cwd=worktree_dir, timeout=15)
    head_sha = head_proc.stdout.strip()
    if head_proc.returncode != 0 or not head_sha:
        raise RuntimeError(f"git rev-parse HEAD failed: {head_proc.stderr.strip()}")

    # Verify locked acceptance test blobs on the EXACT commit about to be pushed (post-commit & post-rebase!)
    if locked_test_hashes:
        blob_violations = verify_locked_blobs_at_commit(worktree_dir, head_sha, locked_test_hashes)
        if blob_violations:
            raise RuntimeError(f"Locked acceptance test tampered at push head {head_sha[:8]}: {blob_violations}")

    # Enforce exclusive allowed_paths lock on the EXACT committed & rebased tree strictly BEFORE git push
    if task.allowed_paths:
        diff_z = subprocess.run(
            ["git", "-c", "core.quotepath=false", "diff", "-z", "--no-renames", "--name-status", f"origin/main...{head_sha}"],
            cwd=str(worktree_dir),
            capture_output=True,
            timeout=20,
        )
        if diff_z.returncode != 0:
            raise RuntimeError(f"Post-commit allowed_paths diff failed: {diff_z.stderr.decode(errors='replace').strip()}")
        scope_violations = validate_allowed_paths(parse_name_status_z(diff_z.stdout), task.allowed_paths)
        if scope_violations:
            raise RuntimeError(
                f"Builder committed files outside exclusive allowed_paths lock ({', '.join(task.allowed_paths)}): "
                f"{list(scope_violations)}"
            )

    push = run_cmd(["git", "push", "-u", "origin", task.branch, "--force-with-lease"], cwd=worktree_dir, timeout=60)
    if push.returncode != 0:
        raise RuntimeError(f"git push failed: {push.stderr.strip()}")

    allowed_marker = (
        f"<!-- allowed-paths: {', '.join(task.allowed_paths)} -->\n"
        if task.allowed_paths
        else ""
    )

    existing = run_cmd(
        [
            "gh",
            "pr",
            "list",
            "--repo",
            repo,
            "--base",
            "main",
            "--head",
            task.branch,
            "--state",
            "open",
            "--json",
            "number,isDraft,headRefName,baseRefName,body",
        ],
        cwd=worktree_dir,
        timeout=30,
    )
    prs = json.loads(existing.stdout) if existing.returncode == 0 and existing.stdout.strip() else []
    matching = [p for p in prs if p.get("headRefName") == task.branch and p.get("baseRefName") == "main"]
    if matching:
        pr_num = int(matching[0]["number"])
        if matching[0].get("isDraft"):
            run_cmd(["gh", "pr", "ready", str(pr_num), "--repo", repo], cwd=worktree_dir, timeout=30)
        if allowed_marker:
            from zone_policy import ALLOWED_PATHS_MARKER_RX

            cur_body = str(matching[0].get("body") or "")
            existing_markers = ALLOWED_PATHS_MARKER_RX.findall(cur_body)
            if len(existing_markers) != 1 or allowed_marker.strip() not in cur_body:
                cleaned_body = ALLOWED_PATHS_MARKER_RX.sub("", cur_body).lstrip()
                new_body = allowed_marker + cleaned_body
                edit_rc = run_cmd(
                    ["gh", "pr", "edit", str(pr_num), "--repo", repo, "--body", new_body],
                    cwd=worktree_dir,
                    timeout=30,
                )
                if edit_rc.returncode != 0:
                    raise RuntimeError(
                        f"Failed to sync allowed-paths marker on existing PR #{pr_num}: {edit_rc.stderr.strip()}"
                    )
        return pr_num, head_sha

    body = (
        f"<!-- builder-family: {builder_family} -->\n"
        f"{allowed_marker}"
        f"Automated build-factory PR for task `{task.id}` (`{task.card_path}`).\n\n"
        f"- Expected zone: `{task.expected_zone}`\n"
        f"- Allowed paths lock: `{', '.join(task.allowed_paths) or 'module-default'}`\n"
        f"- Acceptance specs: `{', '.join(task.acceptance_ids) or 'none'}`\n"
    )
    created = run_cmd(
        [
            "gh",
            "pr",
            "create",
            "--repo",
            repo,
            "--base",
            "main",
            "--head",
            task.branch,
            "--title",
            f"feat({task.id}): {task.title}",
            "--body",
            body,
        ],
        cwd=worktree_dir,
        timeout=30,
    )
    if created.returncode != 0:
        raise RuntimeError(f"gh pr create failed: {created.stderr.strip()}")
    match = re.search(r"/pull/(\d+)", created.stdout)
    if not match:
        raise RuntimeError(f"Could not parse PR number from gh output: {created.stdout}")
    return int(match.group(1)), head_sha


def wait_for_ci_check(repo: str, pr_number: int, head_sha: str, timeout_seconds: int = 900) -> tuple[bool, str]:
    """Wait until the newest GitHub Actions `check` run completes for `head_sha`."""
    deadline = time.time() + timeout_seconds
    while time.time() < deadline:
        proc = run_cmd(
            [
                "gh",
                "api",
                f"repos/{repo}/commits/{head_sha}/check-runs?check_name=check&per_page=100",
                "--jq",
                '[.check_runs[] | select(.app.slug == "github-actions") | {id, status, conclusion}]',
            ],
            timeout=30,
        )
        if proc.returncode == 0 and proc.stdout.strip():
            runs = json.loads(proc.stdout)
            if runs:
                latest = max(runs, key=lambda r: int(r["id"]))
                if latest["status"] == "completed":
                    ok = latest["conclusion"] == "success"
                    if ok:
                        return True, "CI check passed"
                    log_proc = run_cmd(
                        ["gh", "pr", "checks", str(pr_number), "--repo", repo],
                        timeout=30,
                    )
                    return False, f"CI check conclusion={latest['conclusion']}:\n{log_proc.stdout[-1500:]}"
        time.sleep(15)
    return False, f"Timed out waiting for CI check on PR #{pr_number} ({head_sha[:8]})"


def wait_for_pr_merged(
    repo: str,
    pr_number: int,
    expected_sha: str,
    timeout_seconds: int = 900,
) -> tuple[str, str]:
    """Wait for PR merge into `main`. Returns (status, detail): MERGED | HEAD_UPDATED | FAILED."""
    deadline = time.time() + timeout_seconds
    while time.time() < deadline:
        proc = run_cmd(
            [
                "gh",
                "pr",
                "view",
                str(pr_number),
                "--repo",
                repo,
                "--json",
                "state,mergeStateStatus,headRefOid,baseRefName",
            ],
            timeout=20,
        )
        if proc.returncode == 0 and proc.stdout.strip():
            info = json.loads(proc.stdout)
            live_sha = str(info.get("headRefOid") or "")
            if info.get("baseRefName") != "main":
                return "FAILED", f"PR #{pr_number} retargeted away from main ({info.get('baseRefName')})"
            if info.get("state") == "MERGED":
                if live_sha and live_sha != expected_sha:
                    return "FAILED", f"PR #{pr_number} merged unexpected SHA {live_sha[:8]} != {expected_sha[:8]}"
                return "MERGED", "Merged into main"
            if info.get("state") == "CLOSED":
                return "FAILED", "PR was closed without merging"
            if info.get("mergeStateStatus") == "DIRTY":
                return "FAILED", "Merge conflict (DIRTY) requires manual resolution or rebase"
            if live_sha and live_sha != expected_sha:
                return "HEAD_UPDATED", live_sha
            if info.get("mergeStateStatus") == "BEHIND" and live_sha:
                update_behind_pr_if_needed(repo, pr_number, live_sha, base_ref="main")
        time.sleep(15)
    return "FAILED", f"Timed out waiting for auto-merge on PR #{pr_number}"


def reconcile_waiting_red_prs(
    repo: str,
    repo_root: Path,
    worktrees_root: Path,
    tasks: list[TaskSpec],
    state: dict[str, Any],
) -> bool:
    """Promote WAITING_FOUNDER_RED_ZONE tasks to MERGED once founder merges them into `main`."""
    changed = False
    for t in tasks:
        with STATE_LOCK:
            st = state["tasks"][t.id]
            status = st["status"]
            pr_num = st.get("pr_number")
        if status not in ("WAITING_FOUNDER_RED_ZONE", "WAITING_FOUNDER_ARENA_GATE") or not pr_num:
            continue
        proc = run_cmd(
            ["gh", "pr", "view", str(pr_num), "--repo", repo, "--json", "state,baseRefName"],
            timeout=20,
        )
        if proc.returncode == 0 and proc.stdout.strip():
            info = json.loads(proc.stdout)
            if info.get("state") == "MERGED" and info.get("baseRefName") == "main":
                wt = worktrees_root / t.id
                if wt.exists() and is_safe_child_path(worktrees_root, wt):
                    with GIT_LOCK:
                        run_cmd(["git", "worktree", "remove", "--force", str(wt)], cwd=repo_root, timeout=30)
                with STATE_LOCK:
                    gate_label = "Arena-Zone" if status == "WAITING_FOUNDER_ARENA_GATE" else "Red-Zone"
                    state["tasks"][t.id]["status"] = "MERGED"
                    state["tasks"][t.id]["summary"] = f"Founder merged {gate_label} PR #{pr_num} into main"
                    state["tasks"][t.id]["updated_at"] = utc_now_iso()
                changed = True
    return changed


def execute_task(
    *,
    task: TaskSpec,
    slot: int,
    repo: str,
    repo_root: Path,
    worktrees_root: Path,
    agy_bin: str,
    reviewer: str,
    state: dict[str, Any],
    state_path: Path,
    briefing_path: Path,
    all_tasks: list[TaskSpec],
) -> None:
    worktree_dir = worktrees_root / task.id
    pg_port = BASE_WORKER_PG_PORT + slot
    # Strip controller GitHub/cloud/API credentials from builder subprocess environment
    worker_env = strip_controller_secrets(os.environ.copy())
    worker_env["OS_PG_PORT"] = str(pg_port)
    card_text = (repo_root / task.card_path).read_text(encoding="utf-8")
    timeout_sec = task.timeout_minutes * 60
    builder_family = infer_builder_family(task.builder_model)

    def update_task_state(**kwargs: Any) -> None:
        with STATE_LOCK:
            state["tasks"][task.id].update(kwargs)
            state["tasks"][task.id]["updated_at"] = utc_now_iso()
        save_state_and_briefing(state_path, briefing_path, all_tasks, state)

    with STATE_LOCK:
        prior_conv_id = state["tasks"][task.id].get("conversation_id")
        prior_locked = dict(state["tasks"][task.id].get("locked_test_hashes") or {})
        prior_rounds = int(state["tasks"][task.id].get("fix_rounds_used") or 0)
        resume_existing = bool(prior_conv_id or prior_locked)

    update_task_state(status="RUNNING", summary=f"Starting isolated worktree (PG port {pg_port})")
    try:
        prepare_worktree(
            repo_root,
            worktrees_root,
            worktree_dir,
            task.branch,
            pg_port,
            resume_existing=resume_existing,
        )
        locked_test_hashes: dict[str, str] = dict(prior_locked)

        # Layer 1 (Optional): Separate Test-Writer pass locks NEW acceptance tests BEFORE Builder runs
        if task.acceptance_ids and not locked_test_hashes:
            acc_rows = extract_acceptance_rows(repo_root, task.acceptance_ids)
            pre_hashes = snapshot_locked_acceptance_tests(worktree_dir)
            update_task_state(summary="Layer 1 Test-Writer locking plain-English acceptance tests")
            tw_allowed = (
                f"Create new test files STRICTLY inside `allowed_paths`: {', '.join(task.allowed_paths)}.\n"
                if task.allowed_paths
                else ""
            )
            tw_prompt = (
                "ROLE: Clean-Room Test-Writer (Layer 1). You write ONLY brand-new locked behavioral tests "
                "named `*AcceptanceLockedTest.kt` under `<module>/src/test/kotlin/...` implementing the "
                "plain-English acceptance rows below with real assertions (never empty `@Test` bodies). "
                "Do NOT implement production code. Do NOT edit any other file.\n"
                f"{tw_allowed}\n"
                f"### Task Card ({task.card_path})\n{card_text}\n\n"
                f"### Locked Plain-English Acceptance Rows\n{acc_rows}\n\n"
                "Create the new `*AcceptanceLockedTest.kt` file(s) with executable `@Test` assertions and exit."
            )
            invoke_agy(
                agy_bin=agy_bin,
                workdir=worktree_dir,
                prompt=tw_prompt,
                runner=task.builder_runner,
                conversation_id=None,
                model=task.builder_model,
                effort=task.builder_effort,
                timeout_seconds=timeout_sec,
                worker_env=worker_env,
            )
            locked_test_hashes = validate_test_writer_outputs(
                worktree_dir,
                pre_hashes,
                allowed_paths=task.allowed_paths,
            )
            new_locked_paths = [p for p in locked_test_hashes if p not in pre_hashes]
            if new_locked_paths:
                update_task_state(summary="Verifying new acceptance exams fail red before green")
                start_pg = run_cmd(
                    ["bash", "scripts/pg18_local.sh", "start"],
                    cwd=worktree_dir,
                    timeout=90,
                    env=worker_env,
                )
                if start_pg.returncode != 0:
                    raise RuntimeError(f"PG18 start failed before red-before-green check: {start_pg.stderr.strip()}")
                try:
                    verify_acceptance_test_fails_red_before_green(
                        worktree_dir,
                        new_locked_paths,
                        worker_env=worker_env,
                        timeout=min(timeout_sec, 300),
                    )
                finally:
                    stop_worktree_pg18(worktree_dir, pg_port)
            tw_status = run_cmd(["git", "status", "--porcelain"], cwd=worktree_dir, timeout=20)
            if tw_status.returncode != 0:
                raise RuntimeError(f"git status failed before committing locked tests: {tw_status.stderr.strip()}")
            if tw_status.stdout.strip():
                add_rc = run_cmd(["git", "add", "-A"], cwd=worktree_dir, timeout=20)
                if add_rc.returncode != 0:
                    raise RuntimeError(f"git add failed for locked tests: {add_rc.stderr.strip()}")
                cmt_rc = run_cmd(
                    ["git", "commit", "-m", f"test({task.id}): lock acceptance tests ({', '.join(task.acceptance_ids)})"],
                    cwd=worktree_dir,
                    timeout=30,
                )
                if cmt_rc.returncode != 0:
                    raise RuntimeError(f"git commit failed for locked tests: {cmt_rc.stderr.strip()}")
            update_task_state(locked_test_hashes=locked_test_hashes)

        # Builder pass (or resume interrupted session)
        conv_id: str | None = prior_conv_id
        update_task_state(summary="Builder agent implementing task in isolated worktree")
        allowed_rule = (
            f"- EXCLUSIVE `allowed_paths` LOCK (touch ONLY): {', '.join(task.allowed_paths)}\n"
            if task.allowed_paths
            else ""
        )
        if conv_id:
            builder_prompt = (
                f"Resume task `{task.id}` ({task.title}) in this worktree.\n"
                f"{allowed_rule}"
                "Finish any remaining implementation/tests, run local verification using env `OS_PG_PORT`, "
                "stop local PG18 via `./scripts/pg18_local.sh stop`, commit cleanly, and exit."
            )
        else:
            builder_prompt = (
                f"ROLE: Build-Factory Engineer executing task `{task.id}` ({task.title}) in an isolated worktree.\n"
                "Follow `AGENTS.md` and `.agents/skills/pstack-eng/SKILL.md` strictly.\n"
                "- NEVER edit existing test files, `**/build.gradle.kts`, `gradlew*`, `bakeoffs/`, or any `*AcceptanceLockedTest.kt` file.\n"
                f"{allowed_rule}"
                "- Do NOT push to GitHub (controller handles git push and PR lifecycle).\n"
                "- Keep changes tightly scoped to this task card.\n"
                f"- Use `OS_PG_PORT={pg_port}` (already set in env) if starting local PG18, run `./gradlew check --build-cache`, "
                "stop local PG18 via `./scripts/pg18_local.sh stop`, commit cleanly on this branch, and exit.\n\n"
                f"### Task Card ({task.card_path})\n{card_text}\n"
            )
        conv_id, _ = invoke_agy(
            agy_bin=agy_bin,
            workdir=worktree_dir,
            prompt=builder_prompt,
            runner=task.builder_runner,
            conversation_id=conv_id,
            model=task.builder_model,
            effort=task.builder_effort,
            timeout_seconds=timeout_sec,
            worker_env=worker_env,
        )
        update_task_state(conversation_id=conv_id)

        for attempt in range(prior_rounds, task.max_fix_rounds + 1):
            if locked_test_hashes:
                lock_violations = verify_locked_tests_untouched(worktree_dir, locked_test_hashes)
                if lock_violations:
                    raise RuntimeError(f"Builder tampered with locked acceptance tests: {lock_violations}")

            pr_num, head_sha = ensure_pushed_and_pr(
                repo, worktree_dir, task, builder_family, locked_test_hashes
            )
            diff_z = subprocess.run(
                ["git", "-c", "core.quotepath=false", "diff", "-z", "--no-renames", "--name-status", "origin/main...HEAD"],
                cwd=str(worktree_dir),
                capture_output=True,
                timeout=20,
            )
            if diff_z.returncode != 0:
                raise RuntimeError(f"Local zone diff failed: {diff_z.stderr.decode(errors='replace').strip()}")
            local_zone = classify_changes(parse_name_status_z(diff_z.stdout))
            effective_zone = combine_zones(task.expected_zone, local_zone.zone)
            update_task_state(
                pr_number=pr_num,
                zone=effective_zone,
                fix_rounds_used=attempt,
                summary=f"PR #{pr_num} pushed ({effective_zone} zone); waiting on CI + 2nd-model review",
            )

            ci_ok, ci_msg = wait_for_ci_check(repo, pr_num, head_sha)
            # Disarm auto-merge BEFORE posting review status whenever task or local diff is RED or ARENA
            if effective_zone != "GREEN" or not local_zone.auto_merge_allowed:
                disarm_auto_merge_if_armed(repo, pr_num)

            verdict: ReviewVerdict
            verdict, pr_zone, pr_ctx = review_pr(
                repo=repo,
                pr_number=pr_num,
                reviewer=reviewer,
                builder_family=builder_family,
                post_status=True,
                post_comment=True,
                auto_merge_green=False,
                timeout=300,
            )
            if pr_ctx["head_sha"] != head_sha:
                raise RuntimeError(
                    f"PR #{pr_num} head SHA changed mid-verification ({head_sha[:8]} -> {pr_ctx['head_sha'][:8]})."
                )

            if ci_ok and verdict.verdict == "PASS":
                final_zone = combine_zones(task.expected_zone, local_zone.zone, pr_zone.zone)
                if final_zone != "GREEN" or not local_zone.auto_merge_allowed or not pr_zone.auto_merge_allowed:
                    if pr_ctx.get("auto_merge") is not None:
                        disarm_auto_merge_if_armed(repo, pr_num)
                    hold_reasons = list(dict.fromkeys(list(local_zone.reasons) + list(pr_zone.reasons)))
                    if task.expected_zone in ("RED", "ARENA"):
                        hold_reasons.insert(0, f"EXPLICIT_TASK_{task.expected_zone}_ZONE")
                    wait_status = (
                        "WAITING_FOUNDER_ARENA_GATE" if final_zone == "ARENA" else "WAITING_FOUNDER_RED_ZONE"
                    )
                    gate_text = (
                        "paused for Arena tournament / founder approval"
                        if final_zone == "ARENA"
                        else "paused for founder approval"
                    )
                    update_task_state(
                        status=wait_status,
                        zone=final_zone,
                        summary=(
                            f"CI + 2nd-model review PASSED; {gate_text} "
                            f"({', '.join(hold_reasons[:4])}). {verdict.plain_english_summary}"
                        ),
                    )
                    return

                merged_enabled = enable_auto_merge_if_green(repo, pr_ctx, pr_zone)
                if not merged_enabled:
                    raise RuntimeError(f"Could not enable GitHub auto-merge on Green-Zone PR #{pr_num}")

                update_task_state(
                    summary=f"PR #{pr_num} green (CI + {verdict.reviewer_engine}); waiting for auto-merge"
                )
                current_sha = head_sha
                final_summary = verdict.plain_english_summary
                for sync_round in range(4):
                    m_status, m_detail = wait_for_pr_merged(repo, pr_num, current_sha)
                    if m_status == "MERGED":
                        cleanup_worktree(repo_root, worktrees_root, worktree_dir, pg_port)
                        update_task_state(
                            status="MERGED",
                            zone="GREEN",
                            summary=final_summary,
                        )
                        return
                    if m_status != "HEAD_UPDATED" or sync_round >= 3:
                        raise RuntimeError(f"PR #{pr_num} auto-merge did not complete: {m_detail}")

                    # Disarm auto-merge BEFORE re-reviewing a moved head so a RED update can never release
                    disarm_auto_merge_if_armed(repo, pr_num)
                    current_sha = m_detail
                    # Re-verify locked acceptance test blobs on the replacement commit SHA
                    if locked_test_hashes:
                        with GIT_LOCK:
                            run_cmd(["git", "fetch", "origin", task.branch, "--quiet"], cwd=worktree_dir, timeout=40)
                        re_lock_errs = verify_locked_blobs_at_commit(worktree_dir, current_sha, locked_test_hashes)
                        if re_lock_errs:
                            raise RuntimeError(
                                f"Replacement commit {current_sha[:8]} tampered with locked tests: {re_lock_errs}"
                            )
                    update_task_state(
                        summary=f"PR #{pr_num} updated to {current_sha[:8]} behind main; re-verifying CI + review"
                    )
                    re_ci_ok, re_ci_msg = wait_for_ci_check(repo, pr_num, current_sha)
                    re_verdict, re_zone, re_ctx = review_pr(
                        repo=repo,
                        pr_number=pr_num,
                        reviewer=reviewer,
                        builder_family=builder_family,
                        post_status=True,
                        post_comment=True,
                        auto_merge_green=False,
                        timeout=300,
                    )
                    if re_ctx["head_sha"] != current_sha:
                        current_sha = re_ctx["head_sha"]
                        continue
                    if not re_ci_ok or re_verdict.verdict != "PASS":
                        raise RuntimeError(
                            f"PR #{pr_num} failed re-verification after behind-main update "
                            f"(ci_ok={re_ci_ok}, review={re_verdict.verdict}): {re_ci_msg[:180]}"
                        )
                    re_final_zone = combine_zones(task.expected_zone, re_zone.zone)
                    if re_final_zone != "GREEN" or not re_zone.auto_merge_allowed:
                        wait_status = (
                            "WAITING_FOUNDER_ARENA_GATE" if re_final_zone == "ARENA" else "WAITING_FOUNDER_RED_ZONE"
                        )
                        update_task_state(
                            status=wait_status,
                            zone=re_final_zone,
                            summary=f"Post-update diff entered {re_final_zone} Zone; auto-merge disarmed for founder approval.",
                        )
                        return
                    if not enable_auto_merge_if_green(repo, re_ctx, re_zone):
                        raise RuntimeError(f"Could not re-enable auto-merge on PR #{pr_num} ({current_sha[:8]})")
                    final_summary = re_verdict.plain_english_summary

            if attempt >= task.max_fix_rounds:
                reasons = []
                if not ci_ok:
                    reasons.append(f"CI failed ({ci_msg[:220]})")
                if verdict.verdict != "PASS":
                    reasons.append(
                        f"2nd-model review failed ({len(verdict.blockers)}B/{len(verdict.majors)}M): "
                        f"{verdict.plain_english_summary}"
                    )
                update_task_state(
                    status="FAILED",
                    summary=f"Stopped after {attempt} auto-fix rounds — " + "; ".join(reasons),
                )
                return

            next_round = attempt + 1
            update_task_state(
                fix_rounds_used=next_round,
                summary=f"Auto-fixing PR #{pr_num} (round {next_round}/{task.max_fix_rounds})",
            )
            fix_lines = [f"Auto-fix round {next_round}/{task.max_fix_rounds} for PR #{pr_num}:"]
            if not ci_ok:
                fix_lines.append(f"\n### GitHub CI Failure\n{ci_msg}")
            if verdict.verdict != "PASS":
                fix_lines.append(
                    "\n### Independent Second-Model Review Defects (Must Fix All Blockers & Majors)\n"
                    + "\n".join(f"- BLOCKER: {b}" for b in verdict.blockers)
                    + ("\n" if verdict.blockers and verdict.majors else "")
                    + "\n".join(f"- MAJOR: {m}" for m in verdict.majors)
                )
            fix_lines.append(
                "\nFix every defect above without weakening tests or touching locked `*AcceptanceLockedTest.kt` files. "
                + (f"Stay strictly inside `allowed_paths`: {', '.join(task.allowed_paths)}. " if task.allowed_paths else "")
                + "Re-verify locally, stop local PG18, commit on this branch, and exit."
            )
            conv_id, _ = invoke_agy(
                agy_bin=agy_bin,
                workdir=worktree_dir,
                prompt="\n".join(fix_lines),
                runner=task.builder_runner,
                conversation_id=conv_id,
                model=task.builder_model,
                effort=task.builder_effort,
                timeout_seconds=timeout_sec,
                worker_env=worker_env,
            )
            update_task_state(conversation_id=conv_id)

    except (RuntimeError, subprocess.TimeoutExpired) as exc:
        msg = str(exc)
        if "RATE_LIMIT" in msg:
            hits = int(state["tasks"][task.id].get("rate_limit_hits", 0))
            backoff = RATE_LIMIT_BACKOFF_SECONDS[min(hits, len(RATE_LIMIT_BACKOFF_SECONDS) - 1)]
            update_task_state(
                status="RATE_LIMITED",
                rate_limit_hits=hits + 1,
                next_retry_epoch=int(time.time()) + backoff,
                summary=f"Subscription rate limit hit; retrying automatically in {backoff // 60}m",
            )
            return
        update_task_state(status="FAILED", summary=msg[:400])
    finally:
        if worktree_dir.is_dir():
            try:
                stop_worktree_pg18(worktree_dir, pg_port)
            except RuntimeError as stop_exc:
                print(f"[orchestrator] PG18 stop warning ({task.id}): {stop_exc}", file=sys.stderr)


def start_caffeinate_if_macos(enabled: bool) -> subprocess.Popen[bytes] | None:
    if not enabled or platform.system() != "Darwin" or not shutil.which("caffeinate"):
        return None
    return subprocess.Popen(["caffeinate", "-i", "-m", "-s", "-w", str(os.getpid())])


def run_orchestrator(args: argparse.Namespace) -> int:
    repo_root = Path(__file__).resolve().parents[2]
    queue_path = Path(args.queue)
    if not queue_path.is_absolute():
        queue_path = repo_root / queue_path

    tasks = load_and_validate_queue(queue_path, repo_root)
    if args.dry_run:
        print(f"QUEUE_VALID tasks={len(tasks)} file={queue_path.name}")
        for t in tasks:
            deps = ",".join(t.depends_on) if t.depends_on else "none"
            acc = ",".join(t.acceptance_ids) if t.acceptance_ids else "none"
            paths = ",".join(t.allowed_paths) if t.allowed_paths else "module-default"
            fam = infer_builder_family(t.builder_model)
            print(
                f"  - {t.id} [{t.expected_zone}] runner={t.builder_runner} family={fam} "
                f"deps={deps} acc={acc} paths={paths} :: {t.title}"
            )
        return 0

    agy_bin = find_agy_bin()
    if not agy_bin:
        print("ERROR: Antigravity CLI (`agy`) not found. Set OS_AGY_BIN or install agy.", file=sys.stderr)
        return 1

    repo = resolve_repo_slug(args.repo, repo_root)
    repo_safe = re.sub(r"[^A-Za-z0-9._-]+", "_", repo)
    queue_hash = sha256_file(queue_path)[:8]
    ns = f"{repo_safe}-{queue_hash}"

    state_dir = Path(args.state_dir) if args.state_dir else (repo_root.parent / ".os-factory-state" / ns)
    worktrees_root = Path(args.worktrees_dir) if args.worktrees_dir else (repo_root.parent / ".os-factory-worktrees" / ns)
    state_dir.mkdir(parents=True, exist_ok=True)
    worktrees_root.mkdir(parents=True, exist_ok=True)

    # Acquire exclusive non-blocking process lock so a second invocation cannot clobber live workers
    lock_file = (state_dir / ".orchestrator.lock").open("w", encoding="utf-8")
    try:
        fcntl.flock(lock_file.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        print(f"ERROR: Another orchestrator instance already holds {state_dir / '.orchestrator.lock'}", file=sys.stderr)
        return 1

    state_path = state_dir / "state.json"
    briefing_path = state_dir / "morning_briefing.md"
    state = load_state(state_path, tasks)
    save_state_and_briefing(state_path, briefing_path, tasks, state)

    caff = start_caffeinate_if_macos(not args.no_caffeinate)
    print(
        f"[orchestrator] Started on {repo} with {len(tasks)} tasks "
        f"(max_parallel={args.max_parallel}, reviewer={args.reviewer}, "
        f"state={state_dir}, worktrees={worktrees_root}, caffeinate={'ON' if caff else 'OFF'})"
    )

    free_slots = list(range(args.max_parallel))
    active_slots: dict[str, int] = {}

    try:
        with ThreadPoolExecutor(max_workers=args.max_parallel) as pool:
            active: dict[str, Future[None]] = {}
            while True:
                done_ids = [tid for tid, fut in active.items() if fut.done()]
                for tid in done_ids:
                    fut = active.pop(tid)
                    slot = active_slots.pop(tid)
                    free_slots.append(slot)
                    free_slots.sort()
                    exc = fut.exception()
                    if exc is not None:
                        with STATE_LOCK:
                            state["tasks"][tid]["status"] = "FAILED"
                            state["tasks"][tid]["summary"] = f"Unhandled worker exception: {exc}"
                            state["tasks"][tid]["updated_at"] = utc_now_iso()
                        save_state_and_briefing(state_path, briefing_path, tasks, state)

                if reconcile_waiting_red_prs(repo, repo_root, worktrees_root, tasks, state):
                    save_state_and_briefing(state_path, briefing_path, tasks, state)

                now = int(time.time())
                with STATE_LOCK:
                    ready_tasks: list[TaskSpec] = []
                    for t in tasks:
                        if t.id in active:
                            continue
                        st = state["tasks"][t.id]
                        if st["status"] == "RATE_LIMITED" and now >= int(st.get("next_retry_epoch", 0)):
                            st["status"] = "PENDING"
                        if st["status"] != "PENDING":
                            continue
                        deps_met = all(state["tasks"][d]["status"] == "MERGED" for d in t.depends_on)
                        deps_blocked = any(
                            state["tasks"][d]["status"]
                            in ("FAILED", "WAITING_FOUNDER_RED_ZONE", "WAITING_FOUNDER_ARENA_GATE")
                            for d in t.depends_on
                        )
                        if deps_blocked:
                            st["summary"] = "Paused: waiting on blocked, Red-Zone, or Arena-Zone upstream task"
                            continue
                        if deps_met:
                            ready_tasks.append(t)

                for t in ready_tasks:
                    if not free_slots:
                        break
                    slot = free_slots.pop(0)
                    active_slots[t.id] = slot
                    print(f"[orchestrator] Launching task `{t.id}` (slot={slot}, pg_port={BASE_WORKER_PG_PORT + slot}): {t.title}")
                    active[t.id] = pool.submit(
                        execute_task,
                        task=t,
                        slot=slot,
                        repo=repo,
                        repo_root=repo_root,
                        worktrees_root=worktrees_root,
                        agy_bin=agy_bin,
                        reviewer=args.reviewer,
                        state=state,
                        state_path=state_path,
                        briefing_path=briefing_path,
                        all_tasks=tasks,
                    )

                with STATE_LOCK:
                    still_waiting_rate = any(state["tasks"][t.id]["status"] == "RATE_LIMITED" for t in tasks)
                    any_runnable = bool(ready_tasks)

                if not active and not any_runnable and not still_waiting_rate:
                    save_state_and_briefing(state_path, briefing_path, tasks, state)
                    print(f"[orchestrator] Queue quiescent. Morning briefing written to {briefing_path}")
                    break

                time.sleep(args.poll_seconds)
    finally:
        if caff is not None:
            caff.terminate()
        fcntl.flock(lock_file.fileno(), fcntl.LOCK_UN)
        lock_file.close()

    return 0


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Unattended $0-API overnight multi-step build orchestrator")
    parser.add_argument("--queue", default="tasks/queue.json", help="Path to ordered JSON task queue")
    parser.add_argument("--repo", default=None, help="GitHub owner/repo (default: infer from cwd)")
    parser.add_argument("--reviewer", choices=("auto", "codex", "claude"), default="auto")
    parser.add_argument("--max-parallel", type=int, default=2)
    parser.add_argument("--poll-seconds", type=int, default=15)
    parser.add_argument("--state-dir", default=None, help="External runtime state dir (default: ../.os-factory-state/<ns>)")
    parser.add_argument("--worktrees-dir", default=None, help="External worktrees dir (default: ../.os-factory-worktrees/<ns>)")
    parser.add_argument("--no-caffeinate", action="store_true")
    parser.add_argument("--dry-run", action="store_true", help="Validate DAG, cards, and acceptance IDs without launching")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)
    return run_orchestrator(args)


if __name__ == "__main__":
    raise SystemExit(main())
