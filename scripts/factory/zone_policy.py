"""Deterministic Default-RED Zone Classifier and Factory Security Helpers.

Mirrors `.github/workflows/ci.yml` and `.github/CODEOWNERS` byte-for-byte.
Only explicitly allowlisted non-core product/doc/task paths can classify GREEN;
every unrecognized path (including root launchers like `gradlew`) defaults RED.
"""

from __future__ import annotations

from dataclasses import dataclass
from fnmatch import fnmatch
import re
from typing import Iterable


RED_PATH_PREFIXES: tuple[str, ...] = (
    "core-layer0/",
    "docs/specs/",
    ".github/",
    "contracts/",
    "gradle/",
    "docker/",
    "scripts/factory/",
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

GREEN_MODULE_PREFIXES: tuple[str, ...] = (
    "adapter-kr-docs/",
    "approval-desk/",
    "cpa-verifier/",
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


@dataclass(frozen=True)
class FileChange:
    """Single git file change with normalized status: A, M, D, R, C, T."""

    path: str
    status: str


@dataclass(frozen=True)
class ZoneDecision:
    zone: str  # "RED" or "GREEN"
    fast_scope: bool
    reasons: tuple[str, ...]
    required_labels: tuple[str, ...]

    @property
    def auto_merge_allowed(self) -> bool:
        return self.zone == "GREEN"


def _normalize_path(raw_path: str) -> str:
    path = raw_path
    while path.startswith("./"):
        path = path[2:]
    return path.lstrip("/")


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
    """Default-RED classifier matching `ci.yml` and `CODEOWNERS`.

    Any empty diff, unrecognized path, root script/launcher, `**/build.gradle.kts`,
    Red-Zone directory, or `M`/`R`/`D`/`T` change to an existing test file forces RED.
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

    reasons: list[str] = []
    labels: set[str] = set()
    fast_scope = True

    for item in change_list:
        path = _normalize_path(item.path)
        st = _normalize_status(item.status)
        explicit_red = False

        if path.startswith("core-layer0/"):
            reasons.append(f"CORE_LAYER0:{path}")
            labels.add("allow-core-layer0")
            explicit_red = True

        if path.startswith("docs/specs/"):
            reasons.append(f"IMMUTABLE_SPECS:{path}")
            labels.add("allow-spec-edit")
            explicit_red = True

        if (
            path in RED_EXACT_FILES
            or path.endswith("/build.gradle.kts")
            or any(
                path.startswith(p)
                for p in RED_PATH_PREFIXES
                if p not in ("core-layer0/", "docs/specs/")
            )
        ):
            reasons.append(f"GOVERNANCE_OR_FACTORY:{path}")
            explicit_red = True

        if _is_test_tree_file(path) and st in ("M", "R", "D", "T"):
            reasons.append(f"EXISTING_TEST_MODIFIED:{path}")
            labels.add("allow-test-refactor")
            explicit_red = True
        elif _is_protected_test_file(path) and st in ("M", "R", "D", "T"):
            reasons.append(f"FROZEN_TEST_MODIFIED:{path}")
            labels.add("allow-test-refactor")
            explicit_red = True

        if not explicit_red and not _is_explicit_green_path(path):
            reasons.append(f"UNALLOWLISTED_DEFAULT_RED:{path}")

        if explicit_red or not _is_fast_scope_path(path):
            fast_scope = False

    zone = "RED" if reasons else "GREEN"
    return ZoneDecision(
        zone=zone,
        fast_scope=fast_scope and zone == "GREEN",
        reasons=tuple(dict.fromkeys(reasons)),
        required_labels=tuple(sorted(labels)),
    )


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
