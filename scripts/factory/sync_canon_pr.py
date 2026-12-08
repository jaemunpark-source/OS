#!/usr/bin/env python3
"""Decoupled standalone PR helper for `docs/ENG_CANON.md` updates (#5).

Verifies that `origin` matches the target `--repo`, compares `--source` strictly
against `origin/main:docs/ENG_CANON.md` in raw bytes, opens an isolated
Green-Zone `docs/ENG_CANON.md`-only PR using an external temporary worktree,
and reports any cleanup errors without hiding the PR result.
"""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from second_model_review import (  # noqa: E402
    resolve_repo_slug,
    run_cmd,
    verify_required_checks_passed_for_sha,
)


def extract_github_slug_from_remote(remote_url: str) -> str | None:
    m = re.search(r"github\.com[:/]([A-Za-z0-9._-]+/[A-Za-z0-9._-]+?)(?:\.git)?$", remote_url.strip())
    return m.group(1) if m else None


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Open standalone docs/ENG_CANON.md sync PR")
    parser.add_argument("--source", required=True, help="Path to scrubbed ENG_CANON.md export")
    parser.add_argument("--repo", default=None, help="GitHub owner/repo (default: infer)")
    parser.add_argument("--auto-merge", action="store_true", help="Enable GitHub squash auto-merge once checks pass")
    parser.add_argument("--dry-run", action="store_true", help="Compare against origin/main without pushing")
    args = parser.parse_args(argv)

    repo_root = Path(__file__).resolve().parents[2]
    src = Path(args.source).resolve()
    if not src.is_file():
        print(f"ERROR: source file not found: {src}", file=sys.stderr)
        return 1

    repo = resolve_repo_slug(args.repo, repo_root)
    remote_proc = run_cmd(["git", "remote", "get-url", "origin"], cwd=repo_root, timeout=15)
    if remote_proc.returncode != 0:
        print(f"ERROR: could not read origin URL: {remote_proc.stderr.strip()}", file=sys.stderr)
        return 1
    origin_slug = extract_github_slug_from_remote(remote_proc.stdout)
    if not origin_slug or origin_slug.lower() != repo.lower():
        print(
            f"ERROR: origin remote ({origin_slug}) does not match target --repo ({repo}); refusing to push.",
            file=sys.stderr,
        )
        return 1

    fetch = run_cmd(["git", "fetch", "origin", "main", "--quiet"], cwd=repo_root, timeout=60)
    if fetch.returncode != 0:
        print(f"ERROR: git fetch origin main failed: {fetch.stderr.strip()}", file=sys.stderr)
        return 1

    origin_canon = subprocess.run(
        ["git", "show", "origin/main:docs/ENG_CANON.md"],
        cwd=str(repo_root),
        capture_output=True,
        timeout=20,
    )
    src_bytes = src.read_bytes()
    if origin_canon.returncode == 0 and origin_canon.stdout == src_bytes:
        print("CANON_SYNC_NOOP: origin/main docs/ENG_CANON.md is already identical to source.")
        return 0

    if args.dry_run:
        print(f"CANON_SYNC_DRY_RUN: would update origin/main docs/ENG_CANON.md ({len(src_bytes)} bytes)")
        return 0

    stamp = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
    branch = f"docs/canon-sync-{stamp}-{os.getpid()}"
    wt_dir = repo_root.parent / ".os-factory-worktrees" / f"canon-sync-{stamp}-{os.getpid()}"
    wt_dir.parent.mkdir(parents=True, exist_ok=True)

    add = run_cmd(["git", "worktree", "add", "-b", branch, str(wt_dir), "origin/main"], cwd=repo_root, timeout=60)
    if add.returncode != 0:
        print(f"ERROR: git worktree add failed: {add.stderr.strip()}", file=sys.stderr)
        return 1

    exit_code = 0
    try:
        shutil.copyfile(src, wt_dir / "docs" / "ENG_CANON.md")
        stage = run_cmd(["git", "add", "docs/ENG_CANON.md"], cwd=wt_dir, timeout=20)
        if stage.returncode != 0:
            print(f"ERROR: git add failed: {stage.stderr.strip()}", file=sys.stderr)
            return 1
        c = run_cmd(
            ["git", "commit", "-m", f"docs(canon): standalone ENG_CANON sync ({stamp})"],
            cwd=wt_dir,
            timeout=30,
        )
        if c.returncode != 0:
            print(f"ERROR: git commit failed: {c.stderr.strip()}", file=sys.stderr)
            return 1
        p = run_cmd(["git", "push", "-u", "origin", branch], cwd=wt_dir, timeout=60)
        if p.returncode != 0:
            print(f"ERROR: git push failed: {p.stderr.strip()}", file=sys.stderr)
            return 1
        head_proc = run_cmd(["git", "rev-parse", "HEAD"], cwd=wt_dir, timeout=15)
        head_sha = head_proc.stdout.strip()
        if head_proc.returncode != 0 or not head_sha:
            print(f"ERROR: git rev-parse HEAD failed: {head_proc.stderr.strip()}", file=sys.stderr)
            return 1
        pr = run_cmd(
            [
                "gh",
                "pr",
                "create",
                "--repo",
                repo,
                "--base",
                "main",
                "--head",
                branch,
                "--title",
                f"docs(canon): standalone ENG_CANON sync ({stamp})",
                "--body",
                "<!-- builder-family: google -->\nStandalone Green-Zone canon text sync decoupled from engineering PRs.",
            ],
            cwd=wt_dir,
            timeout=30,
        )
        if pr.returncode != 0:
            print(f"ERROR: gh pr create failed: {pr.stderr.strip()}", file=sys.stderr)
            return 1
        url = pr.stdout.strip()
        print(f"CANON_SYNC_PR_OPENED: {url}")
        if args.auto_merge:
            if verify_required_checks_passed_for_sha(repo, head_sha):
                am = run_cmd(
                    [
                        "gh",
                        "pr",
                        "merge",
                        url,
                        "--repo",
                        repo,
                        "--auto",
                        "--squash",
                        "--match-head-commit",
                        head_sha,
                    ],
                    cwd=wt_dir,
                    timeout=30,
                )
                if am.returncode != 0:
                    print(f"ERROR: gh pr merge --auto failed: {am.stderr.strip()}", file=sys.stderr)
                    exit_code = 1
            else:
                print(
                    "CANON_SYNC_AUTO_MERGE_DEFERRED: Run `second_model_review.py watch --auto-merge-green` "
                    "so both CI `check` and `second-model-review` pass before merge."
                )
    finally:
        cleanup_errs: list[str] = []
        rm_wt = run_cmd(["git", "worktree", "remove", "--force", str(wt_dir)], cwd=repo_root, timeout=30)
        if rm_wt.returncode != 0:
            cleanup_errs.append(f"worktree remove: {rm_wt.stderr.strip()}")
        rm_br = run_cmd(["git", "branch", "-D", branch], cwd=repo_root, timeout=20)
        if rm_br.returncode != 0:
            cleanup_errs.append(f"branch delete: {rm_br.stderr.strip()}")
        if cleanup_errs:
            print(f"CLEANUP_WARNING: {'; '.join(cleanup_errs)}", file=sys.stderr)
            if exit_code == 0:
                exit_code = 1

    return exit_code


if __name__ == "__main__":
    raise SystemExit(main())
