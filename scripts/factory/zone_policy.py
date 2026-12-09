"""Deterministic 3-Zone Classifier (Default-RED: RED > ARENA > GREEN) & Factory Guards.

Mirrors `.github/workflows/ci.yml` and `.github/CODEOWNERS` byte-for-byte.
- RED (Default fail-closed): core floor, specs, CI/build/factory/bakeoff governance,
  existing test edits, and any unrecognized path -> manual founder gate.
- ARENA (Unsolved Frontier): production paths for active/deferred frontier bake-off
  subsystems -> NEVER auto-merges on unit tests alone; requires tournament victory
  via `bakeoff_runner.py` strictly beating the naive baseline + passing stub-swap.
- GREEN (Explicit Leaf Allowlist): isolated leaf modules behind off-switches,
  non-executable docs/cards/queues, and brand-new (`status = A`) tests -> eligible
  for hands-free auto-merge after CI + independent 2nd-model review pass.
"""

from __future__ import annotations

from dataclasses import dataclass
from fnmatch import fnmatch
import posixpath
import re
from typing import Iterable


RED_PATH_PREFIXES: tuple[str, ...] = (
    "core-layer0/",
    "cpa-verifier/",
    "docs/specs/",
    ".github/",
    "contracts/",
    "gradle/",
    "docker/",
    "scripts/factory/",
    "bakeoffs/",
)

RED_EXACT_FILES: frozenset[str] = frozenset(
    {
        "build.gradle.kts",
        "settings.gradle.kts",
        "gradle.properties",
        "gradlew",
        "gradlew.bat",
        "AGENTS.md",
        "tasks/acceptance_specs.md",
    }
)

# Active Stage-2 Arenas (#1 Memory/30d Context, #2 Unseen-Schema Induction,
# #3 Messy Bundle Reconciliation) + Deferred Arenas (#4 Rule Factory, #5 OCR).
# Only production `src/main/` paths classify ARENA; existing test edits remain RED.
ARENA_PATH_PREFIXES: tuple[str, ...] = (
    "memory-engine/src/main/",
    "onboarding-sbs-ingest/src/main/kotlin/kr/ai/os/onboarding/schema/",
    "onboarding-sbs-ingest/src/main/kotlin/kr/ai/os/onboarding/induction/",
    "adapter-kr-docs/src/main/kotlin/kr/ai/os/ingest/reconcile/",
    "layer1-accounting/src/main/kotlin/kr/ai/os/accounting/reconcile/",
    "rule-factory-l15/src/main/",
    "adapter-kr-docs/src/main/kotlin/kr/ai/os/ingest/ocr/",
)

ARENA_EXACT_FILES: frozenset[str] = frozenset(
    {
        "onboarding-sbs-ingest/src/main/kotlin/kr/ai/os/onboarding/Sw00ErpNormalizer.kt",
        "onboarding-sbs-ingest/src/main/kotlin/kr/ai/os/onboarding/Sw00FreeScanEngine.kt",
    }
)

ARENA_PATH_GLOBS: tuple[str, ...] = (
    "onboarding-sbs-ingest/src/main/*UnseenSchema*.kt",
    "onboarding-sbs-ingest/src/main/*SchemaInduction*.kt",
    "onboarding-sbs-ingest/src/main/*SchemaMapper*.kt",
    "adapter-kr-docs/src/main/*BundleReconcil*.kt",
    "adapter-kr-docs/src/main/*P2pReconcil*.kt",
    "layer1-accounting/src/main/*BundleReconcil*.kt",
    "layer1-accounting/src/main/*P2pReconcil*.kt",
    "adapter-kr-docs/src/main/*OcrExtract*.kt",
)

GREEN_MODULE_PREFIXES: tuple[str, ...] = (
    "adapter-kr-docs/",
    "approval-desk/",
    "layer1-accounting/",
    "memory-engine/",
    "model-gateway-harness/",
    "onboarding-sbs-ingest/",
    "vertical-slice/",
    "web-workbench/",
    "dark-packs/",
)

PROTECTED_TEST_GLOBS: tuple[str, ...] = (
    "*IntegrationTest.kt",
    "*AdversarialSuiteTest.kt",
    "CoreLayer0Test.kt",
    "AdapterKrDocsTest.kt",
    "*Golden*",
    "Wave1Pr12CoreRedTests.kt",
    "*RedTest.kt",
    "*RedTests.kt",
    "*CoreRedTests.kt",
    "*AcceptanceLockedTest.kt",
)

METERED_API_ENV_VARS: frozenset[str] = frozenset(
    {
        "OPENAI_API_KEY",
        "ANTHROPIC_API_KEY",
        "GEMINI_API_KEY",
        "GOOGLE_API_KEY",
    }
)

CONTROLLER_SECRET_ENV_VARS: frozenset[str] = METERED_API_ENV_VARS | frozenset(
    {
        "GH_TOKEN",
        "GITHUB_TOKEN",
        "PR_CONVEYOR_TOKEN",
        "AWS_ACCESS_KEY_ID",
        "AWS_SECRET_ACCESS_KEY",
        "AWS_SESSION_TOKEN",
    }
)

RATE_LIMIT_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"\b429\b", re.IGNORECASE),
    re.compile(r"rate[\s_-]?limit", re.IGNORECASE),
    re.compile(r"quota[\s_-]?exceeded", re.IGNORECASE),
    re.compile(r"usage[\s_-]?limit", re.IGNORECASE),
    re.compile(r"too many requests", re.IGNORECASE),
    re.compile(r"try again (?:in|after)\b", re.IGNORECASE),
    re.compile(r"capacity exhausted", re.IGNORECASE),
)

AUTH_FAILURE_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"failed to authenticate", re.IGNORECASE),
    re.compile(r"oauth session expired", re.IGNORECASE),
    re.compile(r"not logged in", re.IGNORECASE),
    re.compile(r"authentication required", re.IGNORECASE),
    re.compile(r"\b401\b", re.IGNORECASE),
)

ALLOWED_PATHS_MARKER_RX = re.compile(r"<!--\s*allowed-paths:(.*?)-->", re.IGNORECASE | re.DOTALL)
_GLOB_META_RX = re.compile(r"[*?\[]")


@dataclass(frozen=True)
class FileChange:
    """Single git file change with normalized status: A, M, D, R, C, T."""

    path: str
    status: str


@dataclass(frozen=True)
class ZoneDecision:
    zone: str  # "RED" | "ARENA" | "GREEN"
    fast_scope: bool
    reasons: tuple[str, ...]
    required_labels: tuple[str, ...]

    @property
    def auto_merge_allowed(self) -> bool:
        return self.zone == "GREEN"


def _normalize_path(raw_path: str) -> str:
    """Canonicalize repo-relative POSIX paths; preserve leading `..` so callers fail closed."""
    path = raw_path.replace("\\", "/")
    while path.startswith(("/", "./")):
        if path.startswith("/"):
            path = path[1:]
        elif path.startswith("./"):
            path = path[2:]
    if not path:
        return ""
    norm = posixpath.normpath(path)
    return "" if norm == "." else norm


def _has_parent_traversal(path: str) -> bool:
    return not path or ".." in path.split("/")


def _normalize_status(status: str) -> str:
    code = status.strip().upper()
    if not code:
        return "M"
    return code[0]


def _is_protected_test_file(path: str) -> bool:
    name = path.rsplit("/", 1)[-1]
    return any(fnmatch(name, pat) or fnmatch(path, pat) for pat in PROTECTED_TEST_GLOBS)


def _is_test_tree_file(path: str) -> bool:
    return "/src/test/" in path or path.startswith("src/test/")


def _is_arena_path(path: str) -> bool:
    if path in ARENA_EXACT_FILES:
        return True
    if any(path.startswith(p) for p in ARENA_PATH_PREFIXES):
        return True
    return any(fnmatch(path, glob) for glob in ARENA_PATH_GLOBS)


def _is_fast_scope_path(path: str) -> bool:
    """Only non-executable Markdown docs and JSON task queues qualify for fast hygiene-only CI."""
    if path.startswith("tasks/cards/") and path.endswith(".md"):
        return True
    if fnmatch(path, "tasks/queue*.json"):
        return True
    if path.startswith("docs/") and not path.startswith("docs/specs/") and path.endswith(".md"):
        return True
    return False


def _is_explicit_green_path(path: str) -> bool:
    if _is_fast_scope_path(path):
        return True
    if path.startswith("tasks/cards/") or (path.startswith("docs/") and not path.startswith("docs/specs/")):
        return True
    return any(path.startswith(p) for p in GREEN_MODULE_PREFIXES)


def classify_changes(changes: Iterable[FileChange]) -> ZoneDecision:
    """Default-RED 3-zone classifier (`RED > ARENA > GREEN`) matching `ci.yml` & `CODEOWNERS`.

    Any empty diff, path traversal, unrecognized path, root script/launcher, `**/build.gradle.kts`,
    Red-Zone directory (incl. `bakeoffs/`), or `M`/`R`/`D`/`T` change to an existing
    test file forces RED. Unsolved frontier production paths force ARENA (never auto-merged).
    Brand-new (`status == 'A'`) tests inside allowlisted Green modules stay GREEN.
    """
    change_list = list(changes)
    if not change_list:
        return ZoneDecision(
            zone="RED",
            fast_scope=False,
            reasons=("EMPTY_DIFF_FAIL_CLOSED",),
            required_labels=(),
        )

    red_reasons: list[str] = []
    arena_reasons: list[str] = []
    labels: set[str] = set()
    fast_scope = True

    for item in change_list:
        path = _normalize_path(item.path)
        st = _normalize_status(item.status)
        explicit_red = False

        if _has_parent_traversal(path):
            red_reasons.append(f"INVALID_OR_TRAVERSAL_PATH:{item.path}")
            explicit_red = True
            fast_scope = False
            continue

        if path.startswith("core-layer0/"):
            red_reasons.append(f"CORE_LAYER0:{path}")
            labels.add("allow-core-layer0")
            explicit_red = True

        if path.startswith("docs/specs/"):
            red_reasons.append(f"IMMUTABLE_SPECS:{path}")
            labels.add("allow-spec-edit")
            explicit_red = True

        if path.startswith("cpa-verifier/"):
            red_reasons.append(f"AUDITOR_SURFACE:{path}")
            explicit_red = True

        if (
            path in RED_EXACT_FILES
            or path.endswith("/build.gradle.kts")
            or any(
                path.startswith(p)
                for p in RED_PATH_PREFIXES
                if p not in ("core-layer0/", "cpa-verifier/", "docs/specs/")
            )
        ):
            red_reasons.append(f"GOVERNANCE_OR_FACTORY:{path}")
            explicit_red = True

        if _is_test_tree_file(path) and st in ("M", "R", "D", "T"):
            red_reasons.append(f"EXISTING_TEST_MODIFIED:{path}")
            labels.add("allow-test-refactor")
            explicit_red = True
        elif _is_protected_test_file(path) and st in ("M", "R", "D", "T"):
            red_reasons.append(f"FROZEN_TEST_MODIFIED:{path}")
            labels.add("allow-test-refactor")
            explicit_red = True

        if not explicit_red and _is_arena_path(path):
            arena_reasons.append(f"FRONTIER_ARENA:{path}")
            fast_scope = False
        elif not explicit_red and not _is_explicit_green_path(path):
            red_reasons.append(f"UNALLOWLISTED_DEFAULT_RED:{path}")
            explicit_red = True

        if explicit_red or not _is_fast_scope_path(path):
            fast_scope = False

    if red_reasons:
        zone = "RED"
        reasons = tuple(dict.fromkeys(red_reasons + arena_reasons))
    elif arena_reasons:
        zone = "ARENA"
        reasons = tuple(dict.fromkeys(arena_reasons))
    else:
        zone = "GREEN"
        reasons = ()

    return ZoneDecision(
        zone=zone,
        fast_scope=fast_scope and zone == "GREEN",
        reasons=reasons,
        required_labels=tuple(sorted(labels)),
    )


def normalize_allowed_pattern(raw_pattern: str) -> str:
    """Validate and normalize a repo-relative exclusive `allowed_paths` pattern.

    Rejects empty strings, absolute paths, backslashes, `//`, `.`/`..` segments,
    and any glob metacharacter inside the first path segment (e.g. `*/*`, `a*`).
    """
    pat = raw_pattern.strip()
    while pat.startswith("./"):
        pat = pat[2:]
    if (
        not pat
        or pat.startswith("/")
        or "\\" in pat
        or "//" in pat
        or any(seg in ("", ".", "..") for seg in pat.rstrip("/").split("/"))
    ):
        raise ValueError(
            f"Invalid allowed_paths pattern {raw_pattern!r}: must be normalized repo-relative without '..' or empty segments."
        )
    first_seg = pat.split("/", 1)[0]
    if _GLOB_META_RX.search(first_seg):
        raise ValueError(
            f"Overly broad allowed_paths pattern {raw_pattern!r}: first path segment '{first_seg}' must be concrete (no wildcards)."
        )
    return pat


def path_matches_allowed_pattern(raw_path: str, raw_pattern: str) -> bool:
    """Match a repo-relative file path against a normalized prefix or glob pattern."""
    path = _normalize_path(raw_path)
    if _has_parent_traversal(path):
        return False
    pat = normalize_allowed_pattern(raw_pattern)
    if pat.endswith("/**"):
        prefix = pat[:-3].rstrip("/")
        return path == prefix or path.startswith(prefix + "/")
    if pat.endswith("/"):
        return path.startswith(pat)
    if _GLOB_META_RX.search(pat):
        return fnmatch(path, pat)
    return path == pat or path.startswith(pat + "/")


def validate_allowed_paths(changes: Iterable[FileChange], allowed_patterns: Iterable[str]) -> tuple[str, ...]:
    """Return sorted repo-relative paths that violate the declared `allowed_paths` lock."""
    patterns = tuple(normalize_allowed_pattern(p) for p in allowed_patterns)
    if not patterns:
        return ()
    violations: list[str] = []
    for item in changes:
        path = _normalize_path(item.path)
        if _has_parent_traversal(path) or not any(path_matches_allowed_pattern(path, pat) for pat in patterns):
            violations.append(path or item.path)
    return tuple(sorted(dict.fromkeys(violations)))


def _pattern_static_root(pattern: str) -> str:
    """Return the longest complete non-glob directory prefix for conservative overlap detection."""
    pat = normalize_allowed_pattern(pattern)
    m = _GLOB_META_RX.search(pat)
    if not m:
        return pat.rstrip("/")
    head = pat[: m.start()]
    if "/" not in head:
        return ""
    return head.rsplit("/", 1)[0].rstrip("/")


def patterns_may_overlap(raw_a: str, raw_b: str) -> bool:
    """Fail-closed conservative overlap check between two `allowed_paths` patterns."""
    a = normalize_allowed_pattern(raw_a)
    b = normalize_allowed_pattern(raw_b)
    if a == b:
        return True
    if not _GLOB_META_RX.search(a) and not _GLOB_META_RX.search(b):
        a_clean = a.rstrip("/")
        b_clean = b.rstrip("/")
        return (
            a_clean == b_clean
            or a_clean.startswith(b_clean + "/")
            or b_clean.startswith(a_clean + "/")
        )
    root_a = _pattern_static_root(a)
    root_b = _pattern_static_root(b)
    if not root_a or not root_b:
        return True
    if root_a == root_b:
        return True
    return root_a.startswith(root_b + "/") or root_b.startswith(root_a + "/")


def find_concurrent_path_overlaps(
    tasks: Iterable[tuple[str, tuple[str, ...], tuple[str, ...]]],
) -> list[str]:
    """Detect overlapping `allowed_paths` among tasks NOT ordered by `depends_on`.

    Each input tuple is `(task_id, depends_on_ids, allowed_paths)`.
    """
    task_list = list(tasks)
    deps_map = {tid: set(deps) for tid, deps, _ in task_list}

    ancestors: dict[str, set[str]] = {}

    def get_ancestors(tid: str) -> set[str]:
        if tid in ancestors:
            return ancestors[tid]
        acc: set[str] = set()
        for dep in deps_map.get(tid, ()):
            acc.add(dep)
            acc.update(get_ancestors(dep))
        ancestors[tid] = acc
        return acc

    for tid, _, _ in task_list:
        get_ancestors(tid)

    overlaps: list[str] = []
    for i in range(len(task_list)):
        id_a, _, paths_a = task_list[i]
        if not paths_a:
            continue
        for j in range(i + 1, len(task_list)):
            id_b, _, paths_b = task_list[j]
            if not paths_b:
                continue
            if id_a in ancestors[id_b] or id_b in ancestors[id_a]:
                continue
            for pa in paths_a:
                for pb in paths_b:
                    if patterns_may_overlap(pa, pb):
                        overlaps.append(f"{id_a}({pa}) <-> {id_b}({pb})")
    return overlaps


def parse_allowed_paths_marker_checked(pr_body: str) -> tuple[tuple[str, ...], str | None]:
    """Parse `<!-- allowed-paths: pat1, pat2 -->` fail-closed without raising.

    Returns `(patterns, error_message)`:
    - Zero markers -> `((), None)`
    - Multiple markers -> `((), "MULTIPLE_ALLOWED_PATHS_MARKERS:...")`
    - Empty/blank marker -> `((), "EMPTY_ALLOWED_PATHS_MARKER:...")`
    - Malformed pattern -> `((), "INVALID_ALLOWED_PATHS_MARKER:...")`
    """
    if not pr_body:
        return (), None
    matches = ALLOWED_PATHS_MARKER_RX.findall(pr_body)
    if not matches:
        return (), None
    if len(matches) > 1:
        return (
            (),
            f"MULTIPLE_ALLOWED_PATHS_MARKERS: Found {len(matches)} allowed-paths markers in PR body; keep exactly one.",
        )
    raw_items = [tok.strip() for tok in matches[0].split(",") if tok.strip()]
    if not raw_items:
        return (), "EMPTY_ALLOWED_PATHS_MARKER: allowed-paths marker is present but lists zero paths."
    normalized: list[str] = []
    for tok in raw_items:
        try:
            normalized.append(normalize_allowed_pattern(tok))
        except ValueError as exc:
            return (), f"INVALID_ALLOWED_PATHS_MARKER: {exc}"
    return tuple(dict.fromkeys(normalized)), None


def parse_allowed_paths_marker(pr_body: str) -> tuple[str, ...]:
    """Strict wrapper returning patterns or raising ValueError on malformed/empty/duplicate marker."""
    patterns, err = parse_allowed_paths_marker_checked(pr_body)
    if err:
        raise ValueError(err)
    return patterns


def infer_builder_family(model: str | None) -> str:
    """Infer model vendor family; fail closed on unknown non-empty model strings."""
    if not model or not model.strip():
        return "google"
    low = model.strip().lower()
    if "gemini" in low or "google" in low or "neon" in low or low in ("flash", "flash_lite", "pro"):
        return "google"
    if "claude" in low or "anthropic" in low:
        return "anthropic"
    if any(tok in low for tok in ("gpt", "openai", "codex", "o1", "o3", "o4")):
        return "openai"
    raise ValueError(f"Unknown model vendor family for '{model}'; add explicit mapping before running.")


def strip_metered_api_keys(base_env: dict[str, str]) -> dict[str, str]:
    """Enforce $0-API flat-rate subscription billing by stripping API key env vars."""
    return {k: v for k, v in base_env.items() if k not in METERED_API_ENV_VARS}


def strip_controller_secrets(base_env: dict[str, str]) -> dict[str, str]:
    """Isolate builder workers from controller GitHub/cloud/API credentials."""
    return {k: v for k, v in base_env.items() if k not in CONTROLLER_SECRET_ENV_VARS}


def detect_rate_limit(output: str) -> bool:
    return any(p.search(output) for p in RATE_LIMIT_PATTERNS)


def detect_auth_failure(output: str) -> bool:
    return any(p.search(output) for p in AUTH_FAILURE_PATTERNS)


def parse_name_status_z(raw: bytes) -> list[FileChange]:
    """Parse NUL-delimited `git -c core.quotepath=false diff -z --no-renames --name-status`.

    Handles UTF-8/Korean paths cleanly with zero C-style octal quoting.
    """
    tokens = [t.decode("utf-8", errors="surrogateescape") for t in raw.split(b"\x00") if t]
    result: list[FileChange] = []
    i = 0
    while i < len(tokens):
        status = tokens[i]
        if status.startswith(("R", "C")) and i + 2 < len(tokens):
            result.append(FileChange(path=tokens[i + 1], status="R"))
            result.append(FileChange(path=tokens[i + 2], status="R"))
            i += 3
        elif i + 1 < len(tokens):
            result.append(FileChange(path=tokens[i + 1], status=status))
            i += 2
        else:
            break
    return result


def parse_name_status(raw: str) -> list[FileChange]:
    """Parse newline-delimited `git -c core.quotepath=false diff --name-status` output."""
    result: list[FileChange] = []
    for line in raw.splitlines():
        stripped = line.strip()
        if not stripped:
            continue
        parts = stripped.split("\t")
        status = parts[0]
        if status.startswith(("R", "C")) and len(parts) >= 3:
            result.append(FileChange(path=parts[1], status="R"))
            result.append(FileChange(path=parts[2], status="R"))
        elif len(parts) >= 2:
            result.append(FileChange(path=parts[1], status=status))
    return result
