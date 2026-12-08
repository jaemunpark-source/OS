#!/usr/bin/env python3
"""Vertical Frontier Arena Tournament Runner (`bakeoff_runner.py`).

Evaluates 3–5 competing architecture branches (`bakeoff/<arena>/<design>`) built
simultaneously across isolated accounts against ONE frozen Kotlin contract and
ONE shared hostile benchmark (`OS-sealed-evals` Pool 1 + naive baseline).

Canon Sync #9.4 Scientific & Security Guarantees:
- Two-stage screening before full metered gate: internal Arena competitors with
  metered API budgets MUST first clear a stratified `$5–$15` screening slice
  (`screen_command` / `screen_budget_usd`) before advancing to the full `$35`
  gate (`benchmark_command` / `metered_api_budget_usd`). `$0` flat-rate CLIs
  (`codex`/`claude`, strictly outside `src/main`) are commercial counterfactual
  baselines only, never internal Arena eliminators.
- Test-only Pool 1 boundary: `OS-sealed-evals` Pool 1 dataset paths are resolved
  strictly for test/offline harness subprocesses (`OS_BAKEOFF_POOL1_DIR`) and
  rejected fail-closed if missing on metered runs or located inside `src/main/`.
- Default-stripped metered API keys: metered LLM/embedding keys are stripped
  unless the operator explicitly passes `--allow-metered-api` AND the manifest
  declares a positive budget ceiling (passed via env). Controller secrets
  (`GH_TOKEN`, `AWS_*`) are ALWAYS stripped from workers.
- Fail-closed Disqualification BEFORE running code: any competitor touching
  `frozen_interface_paths`, any `RED`-zone path, any existing test file, or
  any file outside `allowed_paths` is immediately `DISQUALIFIED`.
- Fail-closed Hard Gates & Finite Numbers: `NaN`/`±Inf`, missing/wrong-typed
  metrics, timeouts, corrupt JSON, or tie/loss against the naive baseline
  (`strict_beat_naive != true`) force `FAIL` (never eligible to win).
- Only the #1 passing winner from a full-gate run may be promoted
  (`--promote-winner`) into a single unmerged PR targeting `main` after
  verifying `origin/{branch} == winner.head_sha`.
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass
from datetime import datetime, timezone
import json
import math
import os
from pathlib import Path
import re
import shlex
import subprocess
import sys
from typing import Any

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from zone_policy import (  # noqa: E402
    CONTROLLER_SECRET_ENV_VARS,
    METERED_API_ENV_VARS,
    classify_changes,
    normalize_allowed_pattern,
    parse_name_status_z,
    path_matches_allowed_pattern,
    patterns_may_overlap,
    validate_allowed_paths,
)

BASE_BAKEOFF_PG_PORT = 55520
MIN_ARENA_COMPETITORS = 3
MIN_SCREEN_BUDGET_USD = 5.0
MAX_SCREEN_BUDGET_USD = 15.0
ALLOWED_OPERATORS = ("==", "<=", ">=", "<", ">")
ARENA_ID_RX = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*$")
BRANCH_SAFE_RX = re.compile(r"^[A-Za-z0-9._/-]+$")
POOL1_ENV_NAME_RX = re.compile(r"^OS_POOL1_[A-Z0-9_]+$")


@dataclass(frozen=True)
class HardGate:
    metric: str
    op: str
    value: float | int | bool


@dataclass(frozen=True)
class RankingKey:
    metric: str
    direction: str  # "desc" | "asc"


@dataclass(frozen=True)
class CompetitorSpec:
    id: str
    label: str
    branch: str
    architecture_summary: str
    account_note: str = ""


@dataclass(frozen=True)
class BakeoffManifest:
    arena_id: str
    problem_name: str
    base_ref: str
    frozen_interface_paths: tuple[str, ...]
    allowed_paths: tuple[str, ...]
    contract_command: tuple[str, ...]
    benchmark_command: tuple[str, ...]
    require_strict_beat_naive: bool
    hard_gates: tuple[HardGate, ...]
    ranking_keys: tuple[RankingKey, ...]
    metered_api_budget_usd: float
    timeout_seconds: int
    competitors: tuple[CompetitorSpec, ...]
    screen_command: tuple[str, ...] | None = None
    screen_budget_usd: float = 0.0
    screen_hard_gates: tuple[HardGate, ...] = ()
    pool1_dataset_env: str = ""
    require_pool1_dataset: bool = False


@dataclass(frozen=True)
class CompetitorOutcome:
    competitor_id: str
    label: str
    branch: str
    head_sha: str
    status: str  # "PASS" | "FAIL" | "DISQUALIFIED"
    disqualify_reasons: tuple[str, ...]
    failed_gates: tuple[str, ...]
    metrics: dict[str, Any]
    net_main_loc_delta: int
    changed_files: tuple[str, ...]
    contract_exit_code: int | None
    benchmark_exit_code: int | None
    architecture_summary: str


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def utc_stamp() -> str:
    return datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")


def _reject_non_finite_constant(token: str) -> Any:
    raise ValueError(f"Non-finite JSON constant forbidden in bakeoff data: {token!r}")


def _parse_finite_float(raw: str) -> float:
    val = float(raw)
    if not math.isfinite(val):
        raise ValueError(f"Non-finite float overflow in bakeoff JSON: {raw!r}")
    return val


def strict_json_loads(raw_text: str) -> Any:
    return json.loads(
        raw_text,
        parse_constant=_reject_non_finite_constant,
        parse_float=_parse_finite_float,
    )


def _is_finite_number(val: Any) -> bool:
    if isinstance(val, bool) or not isinstance(val, (int, float)):
        return False
    try:
        return math.isfinite(val)
    except OverflowError:
        return False


def is_safe_child_path(parent: Path, child: Path) -> bool:
    if child.is_symlink():
        return False
    parent_res = parent.resolve()
    child_res = child.resolve()
    return child_res != parent_res and parent_res in child_res.parents


def _parse_cmd(raw: Any, field: str) -> tuple[str, ...]:
    if isinstance(raw, list) and raw and all(isinstance(x, str) and x.strip() for x in raw):
        return tuple(raw)
    if isinstance(raw, str) and raw.strip():
        parts = tuple(shlex.split(raw.strip()))
        if parts:
            return parts
    raise ValueError(f"Manifest field '{field}' must be a non-empty command string or argv list.")


def _validate_bakeoff_branch(branch: str, comp_id: str) -> str:
    b = branch.strip()
    if (
        not b
        or b in ("main", "master", "HEAD")
        or b.startswith(("refs/", "-"))
        or ".." in b
        or not b.startswith("bakeoff/")
        or not BRANCH_SAFE_RX.fullmatch(b)
    ):
        raise ValueError(
            f"Competitor '{comp_id}' branch '{branch}' must start with 'bakeoff/' "
            "and use safe branch characters."
        )
    return b


def load_and_validate_manifest(manifest_path: Path) -> BakeoffManifest:
    raw = strict_json_loads(manifest_path.read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        raise ValueError(f"Bakeoff manifest {manifest_path} must be a JSON object.")

    arena_id = str(raw.get("arena_id") or "").strip()
    if not arena_id or arena_id in (".", "..") or ".." in arena_id or not ARENA_ID_RX.fullmatch(arena_id):
        raise ValueError(f"Invalid arena_id: {arena_id!r}")

    problem_name = str(raw.get("problem_name") or "").strip()
    if not problem_name:
        raise ValueError("Manifest requires non-empty 'problem_name'.")

    base_ref = str(raw.get("base_ref") or "origin/main").strip()
    if (
        not base_ref
        or base_ref.startswith("-")
        or ".." in base_ref
        or not BRANCH_SAFE_RX.fullmatch(base_ref)
    ):
        raise ValueError(f"Invalid base_ref: {base_ref!r}")

    raw_frozen = raw.get("frozen_interface_paths")
    raw_allowed = raw.get("allowed_paths")
    if not isinstance(raw_frozen, list) or not raw_frozen:
        raise ValueError("Manifest requires non-empty 'frozen_interface_paths'.")
    if not isinstance(raw_allowed, list) or not raw_allowed:
        raise ValueError("Manifest requires non-empty 'allowed_paths'.")
    frozen = tuple(normalize_allowed_pattern(str(p)) for p in raw_frozen)
    allowed = tuple(normalize_allowed_pattern(str(p)) for p in raw_allowed)

    for fp in frozen:
        for ap in allowed:
            if patterns_may_overlap(fp, ap):
                raise ValueError(
                    f"frozen_interface_paths '{fp}' overlaps allowed_paths '{ap}'; "
                    "keep frozen contract files strictly disjoint from editable competitor paths."
                )

    contract_cmd = _parse_cmd(raw.get("contract_command"), "contract_command")
    benchmark_cmd = _parse_cmd(raw.get("benchmark_command"), "benchmark_command")

    raw_strict_beat = raw.get("require_strict_beat_naive", True)
    if not isinstance(raw_strict_beat, bool):
        raise ValueError(f"require_strict_beat_naive must be boolean, got {raw_strict_beat!r}.")
    require_strict_beat = raw_strict_beat

    raw_gates = raw.get("hard_gates")
    if not isinstance(raw_gates, list) or not raw_gates:
        raise ValueError("Manifest requires at least one hard gate in 'hard_gates'.")
    gates: list[HardGate] = []
    for idx, g in enumerate(raw_gates):
        if not isinstance(g, dict):
            raise ValueError(f"hard_gates[{idx}] must be an object.")
        metric = str(g.get("metric") or "").strip()
        op = str(g.get("op") or "").strip()
        if not metric or op not in ALLOWED_OPERATORS or "value" not in g:
            raise ValueError(f"hard_gates[{idx}] requires valid metric, op in {ALLOWED_OPERATORS}, and value.")
        val = g["value"]
        if not isinstance(val, bool) and not _is_finite_number(val):
            raise ValueError(f"hard_gates[{idx}].value must be bool or finite int/float.")
        gates.append(HardGate(metric=metric, op=op, value=val))

    raw_rank = raw.get("ranking_keys")
    if not isinstance(raw_rank, list) or not raw_rank:
        raise ValueError("Manifest requires non-empty 'ranking_keys'.")
    ranking: list[RankingKey] = []
    for idx, rk in enumerate(raw_rank):
        if not isinstance(rk, dict):
            raise ValueError(f"ranking_keys[{idx}] must be an object.")
        metric = str(rk.get("metric") or "").strip()
        direction = str(rk.get("direction") or "desc").strip().lower()
        if not metric or direction not in ("desc", "asc"):
            raise ValueError(f"ranking_keys[{idx}] requires metric and direction ('desc'|'asc').")
        ranking.append(RankingKey(metric=metric, direction=direction))

    raw_budget = raw.get("metered_api_budget_usd", 0.0)
    if not _is_finite_number(raw_budget):
        raise ValueError(f"metered_api_budget_usd must be a finite number (not bool), got {raw_budget!r}.")
    budget = float(raw_budget)
    if budget < 0.0 or budget > 500.0:
        raise ValueError(f"metered_api_budget_usd must be in 0..500, got {budget}.")

    raw_screen_cmd = raw.get("screen_command")
    screen_cmd = _parse_cmd(raw_screen_cmd, "screen_command") if raw_screen_cmd is not None else None
    raw_screen_budget = raw.get("screen_budget_usd", 0.0)
    if not _is_finite_number(raw_screen_budget):
        raise ValueError(f"screen_budget_usd must be a finite number (not bool), got {raw_screen_budget!r}.")
    screen_budget = float(raw_screen_budget)
    if screen_budget < 0.0 or screen_budget > MAX_SCREEN_BUDGET_USD:
        raise ValueError(f"screen_budget_usd must be in 0..{MAX_SCREEN_BUDGET_USD:g}, got {screen_budget}.")
    if screen_budget > budget:
        raise ValueError(
            f"screen_budget_usd ({screen_budget}) must not exceed metered_api_budget_usd ({budget})."
        )
    if budget > 0.0:
        if screen_cmd is None:
            raise ValueError(
                "Manifest with metered_api_budget_usd > 0 requires 'screen_command' "
                "(Canon Sync #9.4: $5-$15 screening slice before full gate)."
            )
        if screen_budget < MIN_SCREEN_BUDGET_USD or screen_budget > MAX_SCREEN_BUDGET_USD:
            raise ValueError(
                f"Manifest with metered_api_budget_usd > 0 requires screen_budget_usd in "
                f"{MIN_SCREEN_BUDGET_USD:g}..{MAX_SCREEN_BUDGET_USD:g}, got {screen_budget}."
            )
    elif screen_budget > 0.0:
        raise ValueError("screen_budget_usd > 0 requires positive metered_api_budget_usd.")

    raw_screen_gates = raw.get("screen_hard_gates")
    if raw_screen_gates is None:
        screen_gates = tuple(gates)
    else:
        if not isinstance(raw_screen_gates, list) or not raw_screen_gates:
            raise ValueError("'screen_hard_gates' must be a non-empty list when provided.")
        parsed_sg: list[HardGate] = []
        for idx, g in enumerate(raw_screen_gates):
            if not isinstance(g, dict):
                raise ValueError(f"screen_hard_gates[{idx}] must be an object.")
            metric = str(g.get("metric") or "").strip()
            op = str(g.get("op") or "").strip()
            if not metric or op not in ALLOWED_OPERATORS or "value" not in g:
                raise ValueError(f"screen_hard_gates[{idx}] requires valid metric, op in {ALLOWED_OPERATORS}, and value.")
            val = g["value"]
            if not isinstance(val, bool) and not _is_finite_number(val):
                raise ValueError(f"screen_hard_gates[{idx}].value must be bool or finite int/float.")
            parsed_sg.append(HardGate(metric=metric, op=op, value=val))
        screen_gates = tuple(parsed_sg)

    raw_req_pool1 = raw.get("require_pool1_dataset", budget > 0.0)
    if not isinstance(raw_req_pool1, bool):
        raise ValueError(f"require_pool1_dataset must be boolean, got {raw_req_pool1!r}.")
    if budget > 0.0 and not raw_req_pool1:
        raise ValueError(
            "Manifest with metered_api_budget_usd > 0 must set require_pool1_dataset=true "
            "(Canon Sync #9.4: live metered Arena runs require external test-only Pool 1 dataset)."
        )
    pool1_env = str(raw.get("pool1_dataset_env") or "").strip()
    if raw_req_pool1:
        if (
            not pool1_env
            or not POOL1_ENV_NAME_RX.fullmatch(pool1_env)
            or pool1_env in CONTROLLER_SECRET_ENV_VARS
            or pool1_env.startswith("OS_BAKEOFF_")
        ):
            raise ValueError(
                "Manifest with require_pool1_dataset=true requires 'pool1_dataset_env' matching "
                "'^OS_POOL1_[A-Z0-9_]+$' (e.g. 'OS_POOL1_MEMORY_DIR')."
            )
    elif pool1_env and (
        not POOL1_ENV_NAME_RX.fullmatch(pool1_env)
        or pool1_env in CONTROLLER_SECRET_ENV_VARS
        or pool1_env.startswith("OS_BAKEOFF_")
    ):
        raise ValueError(f"Invalid pool1_dataset_env: {pool1_env!r} (must match '^OS_POOL1_[A-Z0-9_]+$')")

    raw_timeout = raw.get("timeout_seconds", 1800)
    if isinstance(raw_timeout, bool) or not isinstance(raw_timeout, int):
        raise ValueError(f"timeout_seconds must be an integer (not bool), got {raw_timeout!r}.")
    if raw_timeout < 10 or raw_timeout > 14400:
        raise ValueError(f"timeout_seconds must be in 10..14400, got {raw_timeout}.")

    raw_comps = raw.get("competitors")
    if not isinstance(raw_comps, list) or len(raw_comps) < MIN_ARENA_COMPETITORS:
        raise ValueError(
            f"Manifest requires at least {MIN_ARENA_COMPETITORS} competitors (3-5x) for a parallel Arena bake-off."
        )
    comps: list[CompetitorSpec] = []
    seen_ids: set[str] = set()
    seen_branches: set[str] = set()
    for idx, c in enumerate(raw_comps):
        if not isinstance(c, dict):
            raise ValueError(f"competitors[{idx}] must be an object.")
        cid = str(c.get("id") or "").strip()
        if not cid or cid in (".", "..") or ".." in cid or not ARENA_ID_RX.fullmatch(cid):
            raise ValueError(f"Invalid competitor id at index {idx}: {cid!r}")
        if cid in seen_ids:
            raise ValueError(f"Duplicate competitor id: {cid}")
        seen_ids.add(cid)
        branch = _validate_bakeoff_branch(str(c.get("branch") or ""), cid)
        if branch in seen_branches:
            raise ValueError(f"Duplicate competitor branch: {branch}")
        seen_branches.add(branch)
        label = str(c.get("label") or cid).strip()
        summary = str(c.get("architecture_summary") or "").strip()
        if not summary:
            raise ValueError(f"Competitor '{cid}' requires non-empty 'architecture_summary'.")
        comps.append(
            CompetitorSpec(
                id=cid,
                label=label,
                branch=branch,
                architecture_summary=summary,
                account_note=str(c.get("account_note") or "").strip(),
            )
        )

    return BakeoffManifest(
        arena_id=arena_id,
        problem_name=problem_name,
        base_ref=base_ref,
        frozen_interface_paths=frozen,
        allowed_paths=allowed,
        contract_command=contract_cmd,
        benchmark_command=benchmark_cmd,
        require_strict_beat_naive=require_strict_beat,
        hard_gates=tuple(gates),
        ranking_keys=tuple(ranking),
        metered_api_budget_usd=budget,
        timeout_seconds=raw_timeout,
        competitors=tuple(comps),
        screen_command=screen_cmd,
        screen_budget_usd=screen_budget,
        screen_hard_gates=screen_gates,
        pool1_dataset_env=pool1_env,
        require_pool1_dataset=raw_req_pool1,
    )


def _contains_src_main_segment(path_obj: Path) -> bool:
    parts = [p.lower() for p in path_obj.as_posix().split("/") if p]
    for i in range(len(parts) - 1):
        if parts[i] == "src" and parts[i + 1] == "main":
            return True
    return False


def resolve_pool1_dataset_path(
    manifest: BakeoffManifest,
    base_env: dict[str, str],
    repo_root: Path,
    *,
    allow_metered_api: bool,
    pool1_dir_override: Path | None = None,
) -> Path | None:
    """Resolve and validate test-only Pool 1 dataset directory; fail closed on missing or src/main paths."""
    raw_path: str | None = None
    if pool1_dir_override is not None:
        raw_path = str(pool1_dir_override)
    elif manifest.pool1_dataset_env and base_env.get(manifest.pool1_dataset_env):
        raw_path = base_env[manifest.pool1_dataset_env].strip()
    elif base_env.get("OS_BAKEOFF_POOL1_DIR"):
        raw_path = base_env["OS_BAKEOFF_POOL1_DIR"].strip()

    if not raw_path:
        if allow_metered_api and (manifest.require_pool1_dataset or manifest.metered_api_budget_usd > 0.0):
            raise RuntimeError(
                f"Live metered Arena run requires Pool 1 dataset path via --pool1-dir or "
                f"{manifest.pool1_dataset_env or 'OS_BAKEOFF_POOL1_DIR'} (Canon Sync #9.4)."
            )
        return None

    expanded = Path(raw_path).expanduser()
    lexical = Path(os.path.normpath(os.path.abspath(str(expanded))))
    if _contains_src_main_segment(lexical):
        raise RuntimeError(
            f"Pool 1 dataset path must stay strictly outside src/main/ (test/offline harness only): {lexical}"
        )

    resolved = expanded.resolve()
    if not resolved.exists() or not resolved.is_dir():
        raise RuntimeError(f"Pool 1 dataset path must be an existing directory: {resolved}")

    if _contains_src_main_segment(resolved):
        raise RuntimeError(
            f"Pool 1 dataset path must stay strictly outside src/main/ (test/offline harness only): {resolved}"
        )
    repo_resolved = repo_root.resolve()
    for candidate in (lexical, resolved):
        try:
            rel = candidate.relative_to(repo_resolved)
            if _contains_src_main_segment(rel):
                raise RuntimeError(
                    f"Pool 1 dataset path must stay strictly outside src/main/ (test/offline harness only): {candidate}"
                )
        except ValueError:
            pass
    return resolved


def build_bakeoff_env(
    base_env: dict[str, str],
    *,
    allow_metered_api: bool,
    budget_usd: float,
    pg_port: int,
    results_json_path: Path,
    stage: str = "full",
    pool1_path: Path | None = None,
    pool1_env_name: str = "",
) -> dict[str, str]:
    """Always strip controller secrets; preserve metered API keys ONLY on explicit opt-in + budget."""
    keep_metered = allow_metered_api and _is_finite_number(budget_usd) and budget_usd > 0.0
    if keep_metered:
        secret_vars = CONTROLLER_SECRET_ENV_VARS - METERED_API_ENV_VARS
    else:
        secret_vars = CONTROLLER_SECRET_ENV_VARS
    env = {k: v for k, v in base_env.items() if k not in secret_vars}
    env["OS_PG_PORT"] = str(pg_port)
    env["OS_BAKEOFF_RESULTS_JSON"] = str(results_json_path)
    env["OS_BAKEOFF_STAGE"] = stage
    env["OS_BAKEOFF_MAX_BUDGET_USD"] = f"{budget_usd:.2f}" if keep_metered else "0.00"
    env["OS_BAKEOFF_ALLOW_METERED_API"] = "true" if keep_metered else "false"
    if pool1_path is not None:
        env["OS_BAKEOFF_POOL1_DIR"] = str(pool1_path)
        if pool1_env_name:
            if (
                not POOL1_ENV_NAME_RX.fullmatch(pool1_env_name)
                or pool1_env_name in CONTROLLER_SECRET_ENV_VARS
                or pool1_env_name.startswith("OS_BAKEOFF_")
            ):
                raise ValueError(f"Refusing unsafe pool1_env_name: {pool1_env_name!r}")
            env[pool1_env_name] = str(pool1_path)
    return env


def _compare(actual: Any, op: str, expected: float | int | bool) -> bool:
    if isinstance(expected, bool):
        if not isinstance(actual, bool):
            return False
        return (actual == expected) if op == "==" else False
    if not _is_finite_number(actual) or not _is_finite_number(expected):
        return False
    if op == "==":
        return actual == expected
    if op == "<=":
        return actual <= expected
    if op == ">=":
        return actual >= expected
    if op == "<":
        return actual < expected
    if op == ">":
        return actual > expected
    return False


def evaluate_gates(
    metrics: dict[str, Any],
    hard_gates: tuple[HardGate, ...],
    *,
    require_strict_beat_naive: bool,
) -> tuple[str, ...]:
    """Fail-closed hard gate evaluator: missing, non-finite, or wrong-typed metrics always fail."""
    failures: list[str] = []
    if require_strict_beat_naive:
        beat = metrics.get("strict_beat_naive")
        if beat is not True:
            failures.append(f"NAIVE_TIE_OR_LOSS: strict_beat_naive={beat!r} (must be true)")
    for gate in hard_gates:
        if gate.metric not in metrics:
            failures.append(f"MISSING_METRIC:{gate.metric} (required {gate.op} {gate.value})")
            continue
        actual = metrics[gate.metric]
        if not _compare(actual, gate.op, gate.value):
            failures.append(f"GATE_FAILED:{gate.metric}={actual!r} (required {gate.op} {gate.value})")
    return tuple(failures)


def rank_outcomes(
    outcomes: list[CompetitorOutcome],
    ranking_keys: tuple[RankingKey, ...],
) -> tuple[CompetitorOutcome | None, list[CompetitorOutcome]]:
    """Rank passing competitors deterministically; DISQUALIFIED and FAIL can never win.

    Missing or non-finite (`NaN`/`±Inf`) ranking values sort strictly last via `(1, 0.0)`.
    """
    passing = [o for o in outcomes if o.status == "PASS"]
    non_passing = [o for o in outcomes if o.status != "PASS"]

    def sort_key(o: CompetitorOutcome) -> tuple[Any, ...]:
        parts: list[Any] = []
        for rk in ranking_keys:
            val = o.metrics.get(rk.metric)
            if not _is_finite_number(val):
                parts.append((1, 0.0))
            else:
                parts.append((0, -float(val) if rk.direction == "desc" else float(val)))
        parts.append(o.net_main_loc_delta)
        parts.append(o.competitor_id)
        return tuple(parts)

    passing_sorted = sorted(passing, key=sort_key)
    non_passing_sorted = sorted(
        non_passing,
        key=lambda o: (0 if o.status == "FAIL" else 1, o.competitor_id),
    )
    winner = passing_sorted[0] if passing_sorted else None
    return winner, passing_sorted + non_passing_sorted


def compute_net_main_loc_delta(worktree_dir: Path, base_ref: str) -> int:
    proc = subprocess.run(
        ["git", "-c", "core.quotepath=false", "diff", "--numstat", f"{base_ref}...HEAD"],
        cwd=str(worktree_dir),
        capture_output=True,
        text=True,
        timeout=30,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"git diff --numstat failed: {proc.stderr.strip()}")
    net = 0
    for line in proc.stdout.splitlines():
        parts = line.split("\t")
        if len(parts) < 3:
            continue
        add_s, del_s, path = parts[0], parts[1], parts[2]
        if "/src/main/" not in path and not path.startswith("src/main/"):
            continue
        if add_s.isdigit() and del_s.isdigit():
            net += int(add_s) - int(del_s)
    return net


def check_competitor_scope(
    worktree_dir: Path,
    manifest: BakeoffManifest,
) -> tuple[tuple[str, ...], tuple[str, ...]]:
    """Verify competitor touched non-empty, non-RED, non-frozen, strictly allowed paths."""
    diff_z = subprocess.run(
        ["git", "-c", "core.quotepath=false", "diff", "-z", "--no-renames", "--name-status", f"{manifest.base_ref}...HEAD"],
        cwd=str(worktree_dir),
        capture_output=True,
        timeout=30,
    )
    if diff_z.returncode != 0:
        raise RuntimeError(f"git diff -z failed: {diff_z.stderr.decode(errors='replace').strip()}")
    changes = parse_name_status_z(diff_z.stdout)
    changed_paths = tuple(c.path for c in changes)
    reasons: list[str] = []
    if not changes:
        return ("EMPTY_DIFF_DISQUALIFIED",), ()

    for c in changes:
        for fp in manifest.frozen_interface_paths:
            if path_matches_allowed_pattern(c.path, fp):
                reasons.append(f"FROZEN_INTERFACE_TAMPERED:{c.path}")

    zone = classify_changes(changes)
    if zone.zone == "RED":
        for r in zone.reasons:
            reasons.append(f"RED_ZONE_VIOLATION:{r}")

    out_of_scope = validate_allowed_paths(changes, manifest.allowed_paths)
    for bad in out_of_scope:
        reasons.append(f"OUT_OF_ALLOWED_PATHS:{bad}")

    return tuple(dict.fromkeys(reasons)), changed_paths


def resolve_branch_ref(repo_root: Path, branch: str) -> str:
    for candidate in (branch, f"origin/{branch}"):
        proc = subprocess.run(
            ["git", "rev-parse", "--verify", "--quiet", candidate],
            cwd=str(repo_root),
            capture_output=True,
            text=True,
            timeout=15,
        )
        if proc.returncode == 0 and proc.stdout.strip():
            return proc.stdout.strip()
    raise RuntimeError(f"Competitor branch '{branch}' not found locally or on origin.")


def stop_worktree_pg18_if_present(worktree_dir: Path, pg_port: int) -> None:
    stop_script = worktree_dir / "scripts" / "pg18_local.sh"
    if not stop_script.is_file():
        return
    env = {k: v for k, v in os.environ.items() if k not in CONTROLLER_SECRET_ENV_VARS}
    env["OS_PG_PORT"] = str(pg_port)
    proc = subprocess.run(
        ["bash", str(stop_script), "stop"],
        cwd=str(worktree_dir),
        env=env,
        capture_output=True,
        text=True,
        timeout=30,
    )
    if proc.returncode != 0:
        raise RuntimeError(
            f"Failed to stop PG18 in {worktree_dir.name} (port {pg_port}): {proc.stderr.strip()}"
        )


def remove_worktree_safely(repo_root: Path, worktrees_root: Path, wt_dir: Path, pg_port: int) -> None:
    if not wt_dir.exists() and not wt_dir.is_symlink():
        return
    if not is_safe_child_path(worktrees_root, wt_dir):
        raise RuntimeError(f"Refusing to remove unsafe or out-of-root worktree path: {wt_dir}")
    stop_worktree_pg18_if_present(wt_dir, pg_port)
    rm = subprocess.run(
        ["git", "worktree", "remove", "--force", str(wt_dir)],
        cwd=str(repo_root),
        capture_output=True,
        text=True,
        timeout=30,
    )
    if rm.returncode != 0:
        raise RuntimeError(
            f"Refusing recursive delete after git worktree remove failed for {wt_dir}: {rm.stderr.strip()}"
        )


def verify_remote_winner_sha(repo_root: Path, branch: str, expected_sha: str) -> None:
    """Fail-closed check ensuring `origin/{branch}` matches the exact evaluated `expected_sha`."""
    fetch = subprocess.run(
        ["git", "fetch", "origin", branch, "--quiet"],
        cwd=str(repo_root),
        capture_output=True,
        text=True,
        timeout=60,
    )
    if fetch.returncode != 0:
        raise RuntimeError(f"Cannot verify origin/{branch} before promotion: {fetch.stderr.strip()}")
    rev = subprocess.run(
        ["git", "rev-parse", "--verify", "--quiet", f"origin/{branch}"],
        cwd=str(repo_root),
        capture_output=True,
        text=True,
        timeout=15,
    )
    remote_sha = rev.stdout.strip()
    if rev.returncode != 0 or remote_sha != expected_sha:
        raise RuntimeError(
            f"Refusing to promote winner '{branch}': origin/{branch} ({remote_sha[:10] or 'missing'}) "
            f"!= evaluated SHA ({expected_sha[:10]}). Push exact evaluated commit first."
        )


def render_scoreboard_markdown(
    manifest: BakeoffManifest,
    winner: CompetitorOutcome | None,
    ranked: list[CompetitorOutcome],
    *,
    allow_metered_api: bool,
    stage: str = "full",
) -> str:
    if stage == "screen":
        pass_ids = [o.competitor_id for o in ranked if o.status == "PASS"]
        verdict_line = (
            f"**`SCREEN_ONLY_PASS ({len(pass_ids)} advancing: {', '.join(pass_ids)})`** (not a full Arena winner — run two-stage/full gate)"
            if pass_ids
            else "**`SCREEN_ONLY_ALL_FAILED`** (zero competitors cleared screening slice)"
        )
    else:
        verdict_line = (
            f"**`#1 WINNER: {winner.competitor_id}`** (`{winner.branch}` @ `{winner.head_sha[:10]}`)"
            if winner
            else "**`NO_WINNER_ALL_FAILED`** (no competitor cleared all hard gates and strictly beat the naive baseline)"
        )
    key_cols = [rk.metric for rk in manifest.ranking_keys]
    hdr_metrics = " | ".join(f"`{k}`" for k in key_cols)
    sep_metrics = " | ".join("---:" for _ in key_cols)
    active_budget = manifest.screen_budget_usd if stage == "screen" else manifest.metered_api_budget_usd
    if allow_metered_api and active_budget > 0:
        if stage == "two-stage" and manifest.screen_command is not None:
            budget_label = f"ENABLED (two-stage: ${manifest.screen_budget_usd:.2f} screen -> ${manifest.metered_api_budget_usd:.2f} full)"
        elif stage == "screen":
            budget_label = f"ENABLED (screen-only cap ${manifest.screen_budget_usd:.2f})"
        else:
            budget_label = f"ENABLED (full cap ${manifest.metered_api_budget_usd:.2f})"
    else:
        budget_label = "$0-API STRIPPED"

    lines = [
        f"# Frontier Arena Bake-Off Scoreboard — {manifest.problem_name}",
        "",
        f"- **Arena ID:** `{manifest.arena_id}` · **Base Ref:** `{manifest.base_ref}` · **Stage:** `{stage}` · **Timestamp (UTC):** `{utc_now_iso()}`",
        f"- **Tournament Verdict:** {verdict_line}",
        f"- **Metered API Mode:** `{budget_label}` · **Pool 1 Env:** `{manifest.pool1_dataset_env or 'local-synthetic'}`",
        "- **Scientific Boundary (`Canon Sync #9.4`):** `$0` flat-rate CLIs (`codex`/`claude`, strictly outside `src/main`) serve only as commercial counterfactual baselines, never to eliminate internal Arena architectures.",
        "",
        f"| Rank | Competitor | Branch | Status | {hdr_metrics} | Net Main LOC | Failure / Disqualification Notes |",
        f"| :---: | :--- | :--- | :---: | {sep_metrics} | ---: | :--- |",
    ]
    for idx, o in enumerate(ranked, 1):
        rank_str = f"#{idx}" if o.status == "PASS" else "-"
        vals = " | ".join(f"`{o.metrics.get(k, 'n/a')}`" for k in key_cols)
        notes = "; ".join(list(o.disqualify_reasons) + list(o.failed_gates)) or "All hard gates passed & beat naive"
        lines.append(
            f"| {rank_str} | **{o.label}** (`{o.competitor_id}`) | `{o.branch}` | `{o.status}` | "
            f"{vals} | `{o.net_main_loc_delta:+d}` | {notes} |"
        )
    lines.append("")
    if winner:
        losers = [o.branch for o in ranked if o.competitor_id != winner.competitor_id]
        lines.append("## Promotion & Loser Cleanup")
        lines.append(f"- **Winner PR Candidate:** `{winner.branch}` (auto-merge disarmed; founder 1-click go after Arena review)")
        if losers:
            lines.append("- **Losing Branches (manual cleanup commands):**")
            for lb in losers:
                lines.append(f"  - `git branch -D {lb}`")
        lines.append("")
    return "\n".join(lines)


def _run_scored_command(
    cmd: tuple[str, ...],
    *,
    wt_dir: Path,
    env: dict[str, str],
    res_file: Path,
    timeout_seconds: int,
    hard_gates: tuple[HardGate, ...],
    require_strict_beat_naive: bool,
    label_prefix: str,
) -> tuple[int | None, dict[str, Any], tuple[str, ...]]:
    """Run one screen or full benchmark command and fail closed on timeout, missing/bad JSON, or failed gates."""
    res_file.unlink(missing_ok=True)
    try:
        proc = subprocess.run(
            list(cmd),
            cwd=str(wt_dir),
            env=env,
            capture_output=True,
            text=True,
            timeout=timeout_seconds,
        )
    except subprocess.TimeoutExpired:
        return None, {}, (f"{label_prefix}_TIMEOUT:{timeout_seconds}s",)

    if proc.returncode != 0 or not res_file.is_file():
        return proc.returncode, {}, (f"{label_prefix}_FAILED:exit={proc.returncode},metrics_file={res_file.is_file()}",)

    try:
        raw_metrics = strict_json_loads(res_file.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, ValueError) as exc:
        return 0, {}, (f"{label_prefix}_METRICS_PARSE_ERROR:{exc}",)

    if not isinstance(raw_metrics, dict):
        return 0, {}, (f"{label_prefix}_METRICS_NOT_JSON_OBJECT",)

    gate_fails = evaluate_gates(
        raw_metrics,
        hard_gates,
        require_strict_beat_naive=require_strict_beat_naive,
    )
    if label_prefix == "SCREEN" and gate_fails:
        gate_fails = tuple(f"SCREEN_FAILED:{f}" for f in gate_fails)
    return 0, raw_metrics, gate_fails


def run_bakeoff(
    manifest: BakeoffManifest,
    repo_root: Path,
    *,
    out_dir: Path,
    worktrees_root: Path,
    allow_metered_api: bool,
    promote_winner: bool,
    repo_slug: str | None = None,
    stage: str = "two-stage",
    pool1_dir: Path | None = None,
) -> tuple[CompetitorOutcome | None, list[CompetitorOutcome]]:
    if stage not in ("two-stage", "screen", "full"):
        raise ValueError(f"Invalid stage {stage!r}; expected 'two-stage', 'screen', or 'full'.")
    if stage == "screen" and manifest.screen_command is None:
        raise ValueError("Cannot run --stage screen when manifest omits 'screen_command'.")
    if stage == "full" and manifest.screen_command is not None and (allow_metered_api or manifest.metered_api_budget_usd > 0.0):
        raise ValueError(
            "Refusing --stage full bypass on metered Arena manifest with screen_command; "
            "use --stage two-stage so the $5-$15 screening slice runs before the full gate (Canon Sync #9.4)."
        )
    if promote_winner and stage == "screen":
        raise ValueError("Refusing --promote-winner on screen-only run; promotion requires full Arena gate.")

    effective_stage = "two-stage" if (stage == "two-stage" and manifest.screen_command is not None) else ("screen" if stage == "screen" else "full")
    pool1_path = resolve_pool1_dataset_path(
        manifest,
        os.environ,
        repo_root,
        allow_metered_api=allow_metered_api,
        pool1_dir_override=pool1_dir,
    )

    out_dir.mkdir(parents=True, exist_ok=True)
    worktrees_root.mkdir(parents=True, exist_ok=True)

    outcomes: list[CompetitorOutcome] = []
    for idx, comp in enumerate(manifest.competitors):
        pg_port = BASE_BAKEOFF_PG_PORT + idx
        wt_dir = worktrees_root / f"{manifest.arena_id}-{comp.id}"
        screen_res_file = out_dir / f"{comp.id}_screen_metrics.json"
        res_file = out_dir / f"{comp.id}_metrics.json"
        head_sha = resolve_branch_ref(repo_root, comp.branch)

        if not is_safe_child_path(worktrees_root, wt_dir):
            raise RuntimeError(f"Unsafe bakeoff worktree path: {wt_dir}")
        remove_worktree_safely(repo_root, worktrees_root, wt_dir, pg_port)

        add_proc = subprocess.run(
            ["git", "worktree", "add", "--detach", str(wt_dir), head_sha],
            cwd=str(repo_root),
            capture_output=True,
            text=True,
            timeout=60,
        )
        if add_proc.returncode != 0:
            raise RuntimeError(f"git worktree add failed for {comp.id}: {add_proc.stderr.strip()}")

        try:
            disq_reasons, changed_paths = check_competitor_scope(wt_dir, manifest)
            net_loc = compute_net_main_loc_delta(wt_dir, manifest.base_ref)
            if disq_reasons:
                outcomes.append(
                    CompetitorOutcome(
                        competitor_id=comp.id,
                        label=comp.label,
                        branch=comp.branch,
                        head_sha=head_sha,
                        status="DISQUALIFIED",
                        disqualify_reasons=disq_reasons,
                        failed_gates=(),
                        metrics={},
                        net_main_loc_delta=net_loc,
                        changed_files=changed_paths,
                        contract_exit_code=None,
                        benchmark_exit_code=None,
                        architecture_summary=comp.architecture_summary,
                    )
                )
                continue

            contract_env = build_bakeoff_env(
                os.environ.copy(),
                allow_metered_api=False,
                budget_usd=0.0,
                pg_port=pg_port,
                results_json_path=res_file,
                stage="contract",
                pool1_path=pool1_path,
                pool1_env_name=manifest.pool1_dataset_env,
            )

            try:
                contract_proc = subprocess.run(
                    list(manifest.contract_command),
                    cwd=str(wt_dir),
                    env=contract_env,
                    capture_output=True,
                    text=True,
                    timeout=manifest.timeout_seconds,
                )
            except subprocess.TimeoutExpired:
                outcomes.append(
                    CompetitorOutcome(
                        competitor_id=comp.id,
                        label=comp.label,
                        branch=comp.branch,
                        head_sha=head_sha,
                        status="FAIL",
                        disqualify_reasons=(),
                        failed_gates=(f"CONTRACT_COMMAND_TIMEOUT:{manifest.timeout_seconds}s",),
                        metrics={},
                        net_main_loc_delta=net_loc,
                        changed_files=changed_paths,
                        contract_exit_code=None,
                        benchmark_exit_code=None,
                        architecture_summary=comp.architecture_summary,
                    )
                )
                continue

            if contract_proc.returncode != 0:
                outcomes.append(
                    CompetitorOutcome(
                        competitor_id=comp.id,
                        label=comp.label,
                        branch=comp.branch,
                        head_sha=head_sha,
                        status="FAIL",
                        disqualify_reasons=(),
                        failed_gates=(f"CONTRACT_COMMAND_FAILED:exit={contract_proc.returncode}",),
                        metrics={},
                        net_main_loc_delta=net_loc,
                        changed_files=changed_paths,
                        contract_exit_code=contract_proc.returncode,
                        benchmark_exit_code=None,
                        architecture_summary=comp.architecture_summary,
                    )
                )
                continue

            if effective_stage in ("two-stage", "screen") and manifest.screen_command is not None:
                screen_env = build_bakeoff_env(
                    os.environ.copy(),
                    allow_metered_api=allow_metered_api,
                    budget_usd=manifest.screen_budget_usd,
                    pg_port=pg_port,
                    results_json_path=screen_res_file,
                    stage="screen",
                    pool1_path=pool1_path,
                    pool1_env_name=manifest.pool1_dataset_env,
                )
                sc_exit, sc_metrics, sc_fails = _run_scored_command(
                    manifest.screen_command,
                    wt_dir=wt_dir,
                    env=screen_env,
                    res_file=screen_res_file,
                    timeout_seconds=manifest.timeout_seconds,
                    hard_gates=manifest.screen_hard_gates,
                    require_strict_beat_naive=manifest.require_strict_beat_naive,
                    label_prefix="SCREEN",
                )
                if sc_fails or effective_stage == "screen":
                    outcomes.append(
                        CompetitorOutcome(
                            competitor_id=comp.id,
                            label=comp.label,
                            branch=comp.branch,
                            head_sha=head_sha,
                            status="PASS" if not sc_fails else "FAIL",
                            disqualify_reasons=(),
                            failed_gates=sc_fails,
                            metrics=sc_metrics,
                            net_main_loc_delta=net_loc,
                            changed_files=changed_paths,
                            contract_exit_code=0,
                            benchmark_exit_code=sc_exit,
                            architecture_summary=comp.architecture_summary,
                        )
                    )
                    continue

            full_env = build_bakeoff_env(
                os.environ.copy(),
                allow_metered_api=allow_metered_api,
                budget_usd=manifest.metered_api_budget_usd,
                pg_port=pg_port,
                results_json_path=res_file,
                stage="full",
                pool1_path=pool1_path,
                pool1_env_name=manifest.pool1_dataset_env,
            )
            bench_exit, metrics_obj, failed_gates = _run_scored_command(
                manifest.benchmark_command,
                wt_dir=wt_dir,
                env=full_env,
                res_file=res_file,
                timeout_seconds=manifest.timeout_seconds,
                hard_gates=manifest.hard_gates,
                require_strict_beat_naive=manifest.require_strict_beat_naive,
                label_prefix="BENCHMARK_COMMAND",
            )
            outcomes.append(
                CompetitorOutcome(
                    competitor_id=comp.id,
                    label=comp.label,
                    branch=comp.branch,
                    head_sha=head_sha,
                    status="PASS" if not failed_gates else "FAIL",
                    disqualify_reasons=(),
                    failed_gates=failed_gates,
                    metrics=metrics_obj,
                    net_main_loc_delta=net_loc,
                    changed_files=changed_paths,
                    contract_exit_code=0,
                    benchmark_exit_code=bench_exit,
                    architecture_summary=comp.architecture_summary,
                )
            )
        finally:
            remove_worktree_safely(repo_root, worktrees_root, wt_dir, pg_port)

    winner, ranked = rank_outcomes(outcomes, manifest.ranking_keys)
    full_winner = None if effective_stage == "screen" else winner
    screen_pass_ids = [o.competitor_id for o in ranked if o.status == "PASS"] if effective_stage == "screen" else []
    scoreboard_md = render_scoreboard_markdown(
        manifest,
        full_winner,
        ranked,
        allow_metered_api=allow_metered_api,
        stage=effective_stage,
    )
    scoreboard_json = {
        "arena_id": manifest.arena_id,
        "problem_name": manifest.problem_name,
        "base_ref": manifest.base_ref,
        "stage": effective_stage,
        "timestamp_utc": utc_now_iso(),
        "winner_id": full_winner.competitor_id if full_winner else None,
        "winner_branch": full_winner.branch if full_winner else None,
        "winner_sha": full_winner.head_sha if full_winner else None,
        "screen_pass_ids": screen_pass_ids,
        "outcomes": [
            {
                "competitor_id": o.competitor_id,
                "label": o.label,
                "branch": o.branch,
                "head_sha": o.head_sha,
                "status": o.status,
                "disqualify_reasons": list(o.disqualify_reasons),
                "failed_gates": list(o.failed_gates),
                "metrics": o.metrics,
                "net_main_loc_delta": o.net_main_loc_delta,
                "changed_files": list(o.changed_files),
            }
            for o in ranked
        ],
    }
    (out_dir / "scoreboard.json").write_text(
        json.dumps(scoreboard_json, indent=2, allow_nan=False) + "\n",
        encoding="utf-8",
    )
    (out_dir / "scoreboard.md").write_text(scoreboard_md, encoding="utf-8")

    if promote_winner and full_winner:
        verify_remote_winner_sha(repo_root, full_winner.branch, full_winner.head_sha)
        target_repo = repo_slug
        if not target_repo:
            rp = subprocess.run(
                ["gh", "repo", "view", "--json", "nameWithOwner", "--jq", ".nameWithOwner"],
                cwd=str(repo_root),
                capture_output=True,
                text=True,
                timeout=20,
            )
            if rp.returncode != 0 or not rp.stdout.strip():
                raise RuntimeError(f"Could not determine GitHub repo for winner promotion: {rp.stderr.strip()}")
            target_repo = rp.stdout.strip()
        allowed_tag = f"<!-- allowed-paths: {', '.join(manifest.allowed_paths)} -->\n"
        body = allowed_tag + scoreboard_md
        pr_proc = subprocess.run(
            [
                "gh",
                "pr",
                "create",
                "--repo",
                target_repo,
                "--base",
                "main",
                "--head",
                full_winner.branch,
                "--title",
                f"arena({manifest.arena_id}): promote winner {full_winner.competitor_id} ({full_winner.label})",
                "--body",
                body,
            ],
            cwd=str(repo_root),
            capture_output=True,
            text=True,
            timeout=30,
        )
        if pr_proc.returncode != 0:
            raise RuntimeError(f"Failed to promote winner PR for {full_winner.branch}: {pr_proc.stderr.strip()}")

    return full_winner, ranked


def score_captured_results(
    manifest: BakeoffManifest,
    results_dir: Path,
) -> tuple[CompetitorOutcome | None, list[CompetitorOutcome]]:
    """Pure deterministic offline scoring over pre-captured `<competitor_id>_metrics.json` files."""
    outcomes: list[CompetitorOutcome] = []
    for comp in manifest.competitors:
        path = results_dir / f"{comp.id}_metrics.json"
        if not path.is_file():
            outcomes.append(
                CompetitorOutcome(
                    competitor_id=comp.id,
                    label=comp.label,
                    branch=comp.branch,
                    head_sha="captured-offline",
                    status="FAIL",
                    disqualify_reasons=(),
                    failed_gates=(f"MISSING_RESULTS_FILE:{path.name}",),
                    metrics={},
                    net_main_loc_delta=0,
                    changed_files=(),
                    contract_exit_code=None,
                    benchmark_exit_code=None,
                    architecture_summary=comp.architecture_summary,
                )
            )
            continue
        try:
            metrics = strict_json_loads(path.read_text(encoding="utf-8"))
        except (json.JSONDecodeError, ValueError) as exc:
            outcomes.append(
                CompetitorOutcome(
                    competitor_id=comp.id,
                    label=comp.label,
                    branch=comp.branch,
                    head_sha="captured-offline",
                    status="FAIL",
                    disqualify_reasons=(),
                    failed_gates=(f"METRICS_JSON_PARSE_ERROR:{exc}",),
                    metrics={},
                    net_main_loc_delta=0,
                    changed_files=(),
                    contract_exit_code=None,
                    benchmark_exit_code=None,
                    architecture_summary=comp.architecture_summary,
                )
            )
            continue
        if not isinstance(metrics, dict):
            outcomes.append(
                CompetitorOutcome(
                    competitor_id=comp.id,
                    label=comp.label,
                    branch=comp.branch,
                    head_sha="captured-offline",
                    status="FAIL",
                    disqualify_reasons=(),
                    failed_gates=("METRICS_NOT_JSON_OBJECT",),
                    metrics={},
                    net_main_loc_delta=0,
                    changed_files=(),
                    contract_exit_code=None,
                    benchmark_exit_code=None,
                    architecture_summary=comp.architecture_summary,
                )
            )
            continue
        raw_loc = metrics.get("net_main_loc_delta", 0)
        net_loc = raw_loc if (not isinstance(raw_loc, bool) and isinstance(raw_loc, int)) else 0
        failed_gates = evaluate_gates(
            metrics,
            manifest.hard_gates,
            require_strict_beat_naive=manifest.require_strict_beat_naive,
        )
        outcomes.append(
            CompetitorOutcome(
                competitor_id=comp.id,
                label=comp.label,
                branch=comp.branch,
                head_sha=str(metrics.get("head_sha") or "captured-offline"),
                status="PASS" if not failed_gates else "FAIL",
                disqualify_reasons=(),
                failed_gates=failed_gates,
                metrics=metrics,
                net_main_loc_delta=net_loc,
                changed_files=(),
                contract_exit_code=0,
                benchmark_exit_code=0,
                architecture_summary=comp.architecture_summary,
            )
        )
    return rank_outcomes(outcomes, manifest.ranking_keys)


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Frontier Arena vertical tournament runner")
    sub = parser.add_subparsers(dest="command", required=True)

    val = sub.add_parser("validate", help="Validate a bakeoff manifest without executing")
    val.add_argument("--manifest", required=True)

    run_p = sub.add_parser("run", help="Run isolated worktree tournament across all competitors")
    run_p.add_argument("--manifest", required=True)
    run_p.add_argument("--out-dir", default=None)
    run_p.add_argument("--worktrees-dir", default=None)
    run_p.add_argument("--stage", choices=("two-stage", "screen", "full"), default="two-stage")
    run_p.add_argument("--pool1-dir", default=None, help="Test-only external Pool 1 dataset directory (never src/main)")
    run_p.add_argument("--allow-metered-api", action="store_true")
    run_p.add_argument("--promote-winner", action="store_true")
    run_p.add_argument("--repo", default=None)

    score_p = sub.add_parser("score", help="Deterministically score pre-captured competitor metrics")
    score_p.add_argument("--manifest", required=True)
    score_p.add_argument("--results-dir", required=True)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)
    repo_root = Path(__file__).resolve().parents[2]
    manifest_path = Path(args.manifest)
    if not manifest_path.is_absolute():
        manifest_path = repo_root / manifest_path

    manifest = load_and_validate_manifest(manifest_path)

    if args.command == "validate":
        print(
            f"BAKEOFF_MANIFEST_VALID arena_id={manifest.arena_id} competitors={len(manifest.competitors)} "
            f"hard_gates={len(manifest.hard_gates)} screen_budget_usd={manifest.screen_budget_usd:.2f} "
            f"budget_usd={manifest.metered_api_budget_usd:.2f} pool1_required={manifest.require_pool1_dataset}"
        )
        return 0

    if args.command == "score":
        winner, ranked = score_captured_results(manifest, Path(args.results_dir))
        print(render_scoreboard_markdown(manifest, winner, ranked, allow_metered_api=False, stage="score"))
        return 0 if winner else 1

    out_dir = (
        Path(args.out_dir)
        if args.out_dir
        else repo_root.parent / ".os-factory-state" / "bakeoffs" / manifest.arena_id / utc_stamp()
    )
    wt_root = (
        Path(args.worktrees_dir)
        if args.worktrees_dir
        else repo_root.parent / ".os-factory-worktrees" / "bakeoffs" / manifest.arena_id
    )
    winner, ranked = run_bakeoff(
        manifest,
        repo_root,
        out_dir=out_dir,
        worktrees_root=wt_root,
        allow_metered_api=args.allow_metered_api,
        promote_winner=args.promote_winner,
        repo_slug=args.repo,
        stage=args.stage,
        pool1_dir=Path(args.pool1_dir) if args.pool1_dir else None,
    )
    print((out_dir / "scoreboard.md").read_text(encoding="utf-8"))
    print(f"Scoreboard artifacts written to: {out_dir}")
    return 0 if winner else 1


if __name__ == "__main__":
    raise SystemExit(main())
