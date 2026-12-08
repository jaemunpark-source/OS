#!/usr/bin/env python3
"""Executable test suite for the $0-API build factory tooling."""

from __future__ import annotations

import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

FACTORY_DIR = Path(__file__).resolve().parent
if str(FACTORY_DIR) not in sys.path:
    sys.path.insert(0, str(FACTORY_DIR))

from nightly_breaker import emit_proposed_cards, parse_breaker_json  # noqa: E402
from overnight_orchestrator import (  # noqa: E402
    TaskSpec,
    extract_acceptance_rows,
    has_executable_test_assertion,
    load_and_validate_queue,
    load_state,
    render_morning_briefing,
    snapshot_locked_acceptance_tests,
    validate_branch_name,
    validate_test_writer_outputs,
    verify_locked_blobs_at_commit,
    verify_locked_tests_untouched,
)
from second_model_review import (  # noqa: E402
    ReviewVerdict,
    merge_chunk_verdicts,
    parse_verdict_json,
    pick_reviewer,
    split_diff_into_chunks,
)
from sync_canon_pr import extract_github_slug_from_remote  # noqa: E402
from zone_policy import (  # noqa: E402
    FileChange,
    classify_changes,
    detect_auth_failure,
    detect_rate_limit,
    infer_builder_family,
    parse_name_status_z,
    strip_controller_secrets,
    strip_metered_api_keys,
)


class ZonePolicyTests(unittest.TestCase):
    def test_new_integration_and_acceptance_tests_stay_green(self) -> None:
        changes = [
            FileChange("web-workbench/src/main/kotlin/kr/ai/os/workbench/App.kt", "A"),
            FileChange("web-workbench/src/test/kotlin/kr/ai/os/workbench/WebWorkbenchIntegrationTest.kt", "A"),
            FileChange("web-workbench/src/test/kotlin/kr/ai/os/workbench/ShadowAcceptanceLockedTest.kt", "A"),
        ]
        decision = classify_changes(changes)
        self.assertEqual(decision.zone, "GREEN")
        self.assertTrue(decision.auto_merge_allowed)
        self.assertFalse(decision.fast_scope)
        self.assertEqual(decision.required_labels, ())

    def test_any_existing_test_or_seeder_modification_forces_red(self) -> None:
        for path in (
            "layer1-accounting/src/test/kotlin/kr/ai/os/accounting/Layer1AccountingIntegrationTest.kt",
            "cpa-verifier/src/test/kotlin/kr/ai/os/cpa/CpaSyntheticLedgerSeeder.kt",
            "approval-desk/src/test/kotlin/kr/ai/os/approval/ApprovalDeskStubTest.kt",
            "approval-desk/src/test/kotlin/kr/ai/os/approval/SplitCapAcceptanceLockedTest.kt",
        ):
            decision = classify_changes([FileChange(path, "M")])
            self.assertEqual(decision.zone, "RED", f"Expected RED for modified {path}")
            self.assertFalse(decision.auto_merge_allowed)
            self.assertIn("allow-test-refactor", decision.required_labels)

    def test_core_test_edit_requires_both_labels(self) -> None:
        decision = classify_changes(
            [FileChange("core-layer0/src/test/kotlin/kr/ai/os/core/CoreLayer0Test.kt", "M")]
        )
        self.assertEqual(decision.zone, "RED")
        self.assertEqual(decision.required_labels, ("allow-core-layer0", "allow-test-refactor"))

    def test_red_paths_gradlew_and_unknown_root_files_default_red(self) -> None:
        for red_path in (
            "gradlew",
            "gradlew.bat",
            "unknown_root_script.sh",
            "scripts/factory/second_model_review.py",
            "tasks/acceptance_specs.md",
            "core-layer0/src/main/kotlin/kr/ai/os/core/WriteGate.kt",
            "docs/specs/02-spec-4a-layer0-and-write-gate-v5.2.md",
            ".github/workflows/ci.yml",
            "./.github/workflows/ci.yml",
            "docker/pg18-extensions/Dockerfile",
            "approval-desk/build.gradle.kts",
            "dark-packs/build.gradle.kts",
            "contracts/정책.json",
        ):
            decision = classify_changes([FileChange(red_path, "M")])
            self.assertEqual(decision.zone, "RED", f"Expected RED for {red_path}")
            self.assertFalse(decision.auto_merge_allowed)
            self.assertFalse(decision.fast_scope)

    def test_dark_packs_code_is_green_but_not_fast_scope(self) -> None:
        d = classify_changes([FileChange("dark-packs/price-linkage/src/Main.kt", "A")])
        self.assertEqual(d.zone, "GREEN")
        self.assertFalse(d.fast_scope)

    def test_non_executable_docs_and_task_cards_are_green_fast_scope(self) -> None:
        for p in (
            FileChange("docs/ENG_CANON.md", "M"),
            FileChange("tasks/cards/001-parser.md", "A"),
            FileChange("tasks/queue.example.json", "M"),
        ):
            d = classify_changes([p])
            self.assertEqual(d.zone, "GREEN", f"Expected GREEN for {p.path}")
            self.assertTrue(d.fast_scope, f"Expected fast_scope for {p.path}")

    def test_empty_diff_fails_closed_red(self) -> None:
        decision = classify_changes([])
        self.assertEqual(decision.zone, "RED")
        self.assertFalse(decision.auto_merge_allowed)

    def test_nul_delimited_korean_protected_path_caught(self) -> None:
        raw = b"A\x00contracts/\xec\xa0\x95\xec\xb1\x85.json\x00"
        parsed = parse_name_status_z(raw)
        self.assertEqual(len(parsed), 1)
        self.assertEqual(parsed[0].path, "contracts/정책.json")
        decision = classify_changes(parsed)
        self.assertEqual(decision.zone, "RED")

    def test_env_secret_stripping(self) -> None:
        env = {
            "PATH": "/usr/bin",
            "OPENAI_API_KEY": "secret1",
            "ANTHROPIC_API_KEY": "secret2",
            "GH_TOKEN": "tok",
        }
        rev_env = strip_metered_api_keys(env)
        self.assertNotIn("OPENAI_API_KEY", rev_env)
        self.assertNotIn("ANTHROPIC_API_KEY", rev_env)
        self.assertIn("GH_TOKEN", rev_env)

        worker_env = strip_controller_secrets(env)
        self.assertNotIn("GH_TOKEN", worker_env)
        self.assertNotIn("OPENAI_API_KEY", worker_env)
        self.assertIn("PATH", worker_env)

    def test_builder_family_and_detectors(self) -> None:
        self.assertEqual(infer_builder_family(None), "google")
        self.assertEqual(infer_builder_family("claude-opus-5-5-high"), "anthropic")
        self.assertEqual(infer_builder_family("gpt-6.2-astra"), "openai")
        self.assertEqual(infer_builder_family("o1"), "openai")
        with self.assertRaises(ValueError):
            infer_builder_family("mystery-vendor-9")
        self.assertTrue(detect_rate_limit("HTTP 429 Too Many Requests: usage limit reached"))
        self.assertFalse(detect_rate_limit("BUILD SUCCESSFUL in 12s"))
        self.assertTrue(detect_auth_failure("Failed to authenticate: OAuth session expired"))


class ReviewerParsingTests(unittest.TestCase):
    def test_fail_closed_on_malformed_blank_or_prose_wrapped_json(self) -> None:
        for bad in (
            "not json at all",
            'Here is JSON: {"verdict":"PASS","blockers":[],"majors":[],"minors":[],"plain_english_summary":"ok","behavior_changes":[]}',
            '{"verdict":"PASS","blockers":["   "],"majors":[],"minors":[],"plain_english_summary":"ok","behavior_changes":[]}',
            '{"verdict":"PASS","blockers":123,"majors":[],"minors":[],"plain_english_summary":"ok","behavior_changes":[]}',
            '{"verdict":"PASS","blockers":[],"majors":[],"minors":[],"plain_english_summary":"  ","behavior_changes":[]}',
            '{"verdict":"PASS"}',
        ):
            v = parse_verdict_json(bad, "codex")
            self.assertEqual(v.verdict, "FAIL", f"Expected FAIL for {bad}")
            self.assertTrue(v.blockers)

    def test_fail_closed_when_model_says_pass_with_major(self) -> None:
        raw = json.dumps(
            {
                "verdict": "PASS",
                "blockers": [],
                "majors": ["foo.kt:12 missing entity_id filter"],
                "minors": [],
                "plain_english_summary": "Looks okay except one issue.",
                "behavior_changes": ["Added endpoint"],
            }
        )
        v = parse_verdict_json(raw, "codex")
        self.assertEqual(v.verdict, "FAIL")
        self.assertEqual(len(v.majors), 1)

    def test_clean_pass_with_minors_only(self) -> None:
        raw = json.dumps(
            {
                "verdict": "PASS",
                "blockers": [],
                "majors": [],
                "minors": ["typo in docstring"],
                "plain_english_summary": "Clean green-zone parser hardening.",
                "behavior_changes": ["Rejects malformed HWP headers cleanly"],
            }
        )
        v = parse_verdict_json(raw, "codex")
        self.assertEqual(v.verdict, "PASS")
        self.assertEqual(v.minors, ("typo in docstring",))

    def test_diff_chunking_carries_headers_and_prioritizes_failing_summary(self) -> None:
        part_a = "diff --git a/a.kt b/a.kt\n@@ -1,2 +1,20 @@\n" + ("+lineA\n" * 25)
        part_b = "diff --git a/b.kt b/b.kt\n@@ -1,2 +1,20 @@\n" + ("+lineB\n" * 25)
        chunks = split_diff_into_chunks(part_a + part_b, max_chars=180)
        self.assertGreaterEqual(len(chunks), 3)
        for ch in chunks:
            self.assertIn("diff --git ", ch)

        merged = merge_chunk_verdicts(
            [
                ReviewVerdict("PASS", (), (), (), "Chunk 1 ok.", ("A",), "codex"),
                ReviewVerdict("PASS", (), (), (), "Chunk 2 ok.", ("B",), "codex"),
                ReviewVerdict("FAIL", ("c.kt:5 sql injection",), (), (), "Chunk 3 failed security.", ("C",), "codex"),
            ],
            "codex",
        )
        self.assertEqual(merged.verdict, "FAIL")
        self.assertTrue(merged.plain_english_summary.startswith("Chunk 3 failed security."))

    def test_same_family_reviewer_rejected(self) -> None:
        with self.assertRaises(ValueError):
            pick_reviewer("codex", builder_family="openai")


class OrchestratorAndBreakerTests(unittest.TestCase):
    def test_example_queue_validates_including_acceptance_ids(self) -> None:
        repo_root = FACTORY_DIR.parents[1]
        tasks = load_and_validate_queue(repo_root / "tasks" / "queue.example.json", repo_root)
        self.assertEqual(len(tasks), 1)
        self.assertEqual(tasks[0].id, "example-001-template")

    def test_queue_rejects_dot_ids_main_branch_outside_card_and_bad_fix_rounds(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            card = root / "tasks" / "cards" / "c.md"
            card.parent.mkdir(parents=True)
            card.write_text("# card\n", encoding="utf-8")
            outside = root / "secret.md"
            outside.write_text("secret\n", encoding="utf-8")
            q = root / "tasks" / "q.json"

            for bad_task in (
                {"id": "..", "title": "Dot", "card": "tasks/cards/c.md"},
                {"id": "ok1", "title": "Main", "card": "tasks/cards/c.md", "branch": "main"},
                {"id": "ok2", "title": "Escape", "card": "secret.md"},
                {"id": "ok3", "title": "NegFix", "card": "tasks/cards/c.md", "max_fix_rounds": -1},
                {"id": "ok4", "title": "HighFix", "card": "tasks/cards/c.md", "max_fix_rounds": 5},
            ):
                q.write_text(json.dumps({"tasks": [bad_task]}), encoding="utf-8")
                with self.assertRaises(ValueError, msg=f"Should reject {bad_task}"):
                    load_and_validate_queue(q, root)

    def test_branch_validator_and_remote_slug_parser(self) -> None:
        validate_branch_name("feat/factory-001")
        with self.assertRaises(ValueError):
            validate_branch_name("main")
        self.assertEqual(
            extract_github_slug_from_remote("https://github.com/jaemunpark-source/OS.git"),
            "jaemunpark-source/OS",
        )

    def test_missing_acceptance_id_fails_loudly(self) -> None:
        repo_root = FACTORY_DIR.parents[1]
        with self.assertRaisesRegex(ValueError, "ACC-999"):
            extract_acceptance_rows(repo_root, ("ACC-001", "ACC-999"))

    def test_empty_test_body_rejected_and_real_assertion_accepted(self) -> None:
        self.assertFalse(has_executable_test_assertion("class S { @Test fun t() {} }"))
        self.assertFalse(has_executable_test_assertion("class S { // @Test fun t() { assertEquals(1, 1) }\n }"))
        self.assertTrue(
            has_executable_test_assertion("class S { @Test fun t() { assertEquals(200, status) } }")
        )

    def test_load_state_recovers_orphaned_running_task(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            st_file = Path(tmp) / "state.json"
            st_file.write_text(
                json.dumps({"tasks": {"t1": {"status": "RUNNING", "fix_rounds_used": 1, "summary": "in flight"}}}),
                encoding="utf-8",
            )
            tasks = [
                TaskSpec("t1", "T1", "tasks/c.md", "feat/t1", (), "GREEN", (), 2, "agy-local", None, None, 30),
            ]
            loaded = load_state(st_file, tasks)
            self.assertEqual(loaded["tasks"]["t1"]["status"], "PENDING")
            self.assertEqual(loaded["tasks"]["t1"]["fix_rounds_used"], 1)

    def test_test_writer_validation_and_blob_tamper_detection(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            wt = Path(tmp)
            subprocess.run(["git", "init", "-q"], cwd=wt, check=True)
            subprocess.run(["git", "config", "user.email", "ci-test-local"], cwd=wt, check=True)
            subprocess.run(["git", "config", "user.name", "CI"], cwd=wt, check=True)
            (wt / "README.md").write_text("init\n", encoding="utf-8")
            subprocess.run(["git", "add", "."], cwd=wt, check=True)
            subprocess.run(["git", "commit", "-q", "-m", "init"], cwd=wt, check=True)
            subprocess.run(["git", "branch", "-M", "main"], cwd=wt, check=True)
            subprocess.run(["git", "update-ref", "refs/remotes/origin/main", "HEAD"], cwd=wt, check=True)

            pre = snapshot_locked_acceptance_tests(wt)
            # Empty @Test body -> must fail
            tfile = wt / "approval-desk" / "src" / "test" / "kotlin" / "SplitCapAcceptanceLockedTest.kt"
            tfile.parent.mkdir(parents=True)
            tfile.write_text("import org.testng.annotations.Test\nclass S { @Test fun t() {} }\n", encoding="utf-8")
            with self.assertRaisesRegex(RuntimeError, "executable `@Test` body with assertions"):
                validate_test_writer_outputs(wt, pre)

            # Real behavioral assertion -> passes
            valid_src = (
                "import org.testng.annotations.Test\n"
                "class S { @Test fun blocksSplit() { assertEquals(\"ERR_TRANSACTION_SPLITTING_BLOCKED\", err.code) } }\n"
            )
            tfile.write_text(valid_src, encoding="utf-8")
            locked = validate_test_writer_outputs(wt, pre)
            self.assertEqual(len(locked), 1)
            self.assertEqual(verify_locked_tests_untouched(wt, locked), [])

            subprocess.run(["git", "add", "."], cwd=wt, check=True)
            subprocess.run(["git", "commit", "-q", "-m", "lock test"], cwd=wt, check=True)
            head_sha = subprocess.run(["git", "rev-parse", "HEAD"], cwd=wt, capture_output=True, text=True, check=True).stdout.strip()
            self.assertEqual(verify_locked_blobs_at_commit(wt, head_sha, locked), [])

            # Tamper and commit -> blob verification catches it
            tfile.write_text("class S { @Test fun blocksSplit() { assertTrue(true) } }\n", encoding="utf-8")
            subprocess.run(["git", "add", "."], cwd=wt, check=True)
            subprocess.run(["git", "commit", "-q", "-m", "tamper"], cwd=wt, check=True)
            bad_sha = subprocess.run(["git", "rev-parse", "HEAD"], cwd=wt, capture_output=True, text=True, check=True).stdout.strip()
            self.assertTrue(verify_locked_blobs_at_commit(wt, bad_sha, locked)[0].startswith("LOCKED_BLOB_MODIFIED_AT_HEAD:"))

            # Reset to clean baseline with locked test + Prod.kt, then verify git mv attack blocked
            subprocess.run(["git", "reset", "--hard", head_sha], cwd=wt, check=True, stdout=subprocess.DEVNULL)
            prod = wt / "approval-desk" / "src" / "main" / "kotlin" / "Prod.kt"
            prod.parent.mkdir(parents=True)
            prod.write_text("class Prod\n", encoding="utf-8")
            subprocess.run(["git", "add", "."], cwd=wt, check=True)
            subprocess.run(["git", "commit", "-q", "-m", "baseline"], cwd=wt, check=True)
            subprocess.run(["git", "update-ref", "refs/remotes/origin/main", "HEAD"], cwd=wt, check=True)
            pre2 = snapshot_locked_acceptance_tests(wt)
            moved = wt / "approval-desk" / "src" / "test" / "kotlin" / "MovedAcceptanceLockedTest.kt"
            subprocess.run(["git", "mv", str(prod), str(moved)], cwd=wt, check=True)
            with self.assertRaisesRegex(RuntimeError, "non-acceptance-test"):
                validate_test_writer_outputs(wt, pre2)

    def test_breaker_schema_strictness_and_unique_card_dirs(self) -> None:
        with self.assertRaises(RuntimeError):
            parse_breaker_json('{"headline":"ok","recent_behavior_summary":[],"findings":[{}]}')
        parsed = parse_breaker_json(
            json.dumps(
                {
                    "headline": "1 blocker",
                    "recent_behavior_summary": ["x"],
                    "findings": [
                        {
                            "severity": "BLOCKER",
                            "attack_class": "authority",
                            "location": "foo.kt:10",
                            "plain_english_risk": "Bypass",
                            "repro_proof": "Direct write",
                            "proposed_task_title": "Close write bypass",
                        }
                    ],
                }
            )
        )
        with tempfile.TemporaryDirectory() as tmp:
            cards1 = emit_proposed_cards(parsed["findings"], Path(tmp), "20261207-010000")
            cards2 = emit_proposed_cards(parsed["findings"], Path(tmp), "20261207-020000")
            self.assertNotEqual(cards1[0], cards2[0])
            self.assertTrue(cards1[0].is_file() and cards2[0].is_file())

    def test_morning_briefing_separates_red_and_green(self) -> None:
        tasks = [
            TaskSpec("t1", "Green Parser", "tasks/c.md", "feat/t1", (), "GREEN", (), 2, "agy-local", None, None, 30),
            TaskSpec("t2", "Core Fix", "tasks/c.md", "feat/t2", (), "RED", (), 2, "agy-local", None, None, 30),
        ]
        state = {
            "tasks": {
                "t1": {"status": "MERGED", "pr_number": 21, "summary": "Merged cleanly"},
                "t2": {"status": "WAITING_FOUNDER_RED_ZONE", "pr_number": 22, "summary": "Touches core-layer0"},
            }
        }
        md = render_morning_briefing(tasks, state)
        self.assertIn("Needs Your Approval (Red Zone", md)
        self.assertIn("PR #22", md)
        self.assertIn("Merged Automatically Overnight (Green Zone)", md)
        self.assertIn("PR #21", md)


if __name__ == "__main__":
    unittest.main(verbosity=2)
