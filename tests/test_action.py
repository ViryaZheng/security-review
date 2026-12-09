"""Offline unit tests for Security Review Action v0.0.1 (stdlib unittest only)."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "action"))

import github_pr as gpr  # noqa: E402
import review as rev  # noqa: E402


def _make_git_repo(tmp: Path) -> tuple[Path, str]:
    repo = tmp / "repo"
    repo.mkdir()
    env = {
        **os.environ,
        "GIT_AUTHOR_NAME": "Dev",
        "GIT_AUTHOR_EMAIL": "dev@example.com",
        "GIT_COMMITTER_NAME": "Dev",
        "GIT_COMMITTER_EMAIL": "dev@example.com",
    }
    subprocess.run(["git", "-C", str(repo), "init", "-b", "main"], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    (repo / "routes").mkdir()
    (repo / "routes" / "orders.py").write_text(
        "def get_order(req, db, order_id):\n"
        "    return db.execute('SELECT * FROM orders WHERE id = ?', (order_id,))\n",
        encoding="utf-8",
    )
    (repo / ".env").write_text("SECRET=SUPER_PRIVATE_KEY_VALUE\n", encoding="utf-8")
    (repo / "id_ed25519").write_text("PRIVATE KEY\n", encoding="utf-8")
    os.symlink("/etc/hosts", repo / "escape_link.py")
    subprocess.run(["git", "-C", str(repo), "add", "-A"], check=True, env=env, stdout=subprocess.DEVNULL)
    subprocess.run(["git", "-C", str(repo), "commit", "-m", "init"], check=True, env=env, stdout=subprocess.DEVNULL)
    sha = subprocess.check_output(["git", "-C", str(repo), "rev-parse", "HEAD"], text=True).strip()
    return repo, sha


class ActionV001Tests(unittest.TestCase):
    def test_1_event_gate_refusals(self) -> None:
        ev = {"pull_request": {"head": {"repo": {"full_name": "a/b"}}, "base": {"repo": {"full_name": "a/b"}}}}
        self.assertIsNotNone(rev.check_event_gate("pull_request_target", ev, "a/b", "k"))
        self.assertIsNotNone(rev.check_event_gate("issue_comment", ev, "a/b", "k"))
        self.assertIsNotNone(rev.check_event_gate("pull_request", ev, "a/b", ""))
        fork_ev = {"pull_request": {"head": {"repo": {"full_name": "evil/b"}}, "base": {"repo": {"full_name": "a/b"}}}}
        self.assertIsNotNone(rev.check_event_gate("pull_request", fork_ev, "a/b", "k"))
        self.assertIsNone(rev.check_event_gate("pull_request", ev, "a/b", "k"))

    def test_2_skill_rule_single_source(self) -> None:
        rules = rev.extract_skill_rules()
        self.assertIn("鉴权与越权", rules)
        self.assertIn("Skill / MCP / Agent", rules)
        excl_section = rules.split("## 3. 不报清单", 1)[1]
        bullets = [ln for ln in excl_section.splitlines() if ln.strip().startswith("- ")]
        self.assertEqual(len(bullets), 16)

    def test_3_json_parser_and_repair(self) -> None:
        self.assertEqual(rev.extract_first_json('```json\n{"action":"final","findings":[]}\n```')["action"], "final")
        self.assertEqual(rev.extract_first_json('Note: {"action":"final","findings":[]} done')["action"], "final")
        self.assertIsNone(rev.extract_first_json("not json at all"))

        with tempfile.TemporaryDirectory() as t:
            repo, sha = _make_git_repo(Path(t))
            tools = rev.GitObjectTools(repo, sha)
            replies = iter(["garbage output", "still garbage"])
            client = rev.ChatClient("https://example.invalid", "sk-secret-xyz", "fast", transport=lambda p, to: (200, {"choices": [{"message": {"content": next(replies)}}]}, {}))
            complete, reason, findings, _ = rev.run_review_loop(client, tools, [{"filename": "routes/orders.py", "patch": "@@ -1 +1 @@\n+x"}], "rules", 30)
            self.assertFalse(complete)
            self.assertIn("JSON", reason)
            self.assertEqual(findings, [])

    def test_4_model_faults_and_key_redaction(self) -> None:
        secret = "sk-TOPSECRET-99999"
        for code in (429, 500):
            client = rev.ChatClient("https://example.invalid", secret, "fast", transport=lambda p, to, c=code: (c, f"err with {secret}", {"retry-after": "0"}))
            with self.assertRaises(RuntimeError) as ctx:
                client.complete([{"role": "user", "content": "hi"}], 9999999999.0)
            self.assertNotIn(secret, str(ctx.exception))
        empty_client = rev.ChatClient("https://example.invalid", secret, "fast", transport=lambda p, to: (200, {"choices": []}, {}))
        with self.assertRaises(ValueError):
            empty_client.complete([{"role": "user", "content": "hi"}], 9999999999.0)

    def test_5_git_object_tools_deny_escapes_and_secrets(self) -> None:
        with tempfile.TemporaryDirectory() as t:
            repo, sha = _make_git_repo(Path(t))
            tools = rev.GitObjectTools(repo, sha)
            for bad in ("../etc/passwd", "/etc/passwd", ".env", "id_ed25519", "-rf", "escape_link.py"):
                self.assertTrue(tools.read_file(bad).startswith("ERROR:"), f"should deny {bad}")
            self.assertIn("get_order", tools.read_file("routes/orders.py", 1, 10))
            self.assertIn("routes/orders.py", tools.grep("get_order", "."))
            self.assertIn("routes", tools.list_dir("."))
            self.assertTrue(tools.grep("-e").startswith("ERROR:"))

    def test_6_inline_outside_diff_and_422_fallback(self) -> None:
        calls: list[tuple[str, str]] = []

        def fake_transport(method: str, path: str, body: dict[str, Any] | None) -> tuple[int, Any]:
            calls.append((method, path))
            if path.endswith("/reviews"):
                return 422, {"message": "Unprocessable Entity"}
            return 200, {}

        gh = gpr.GitHubPRClient("o/r", "tok", transport=fake_transport)
        f_out = {"fp": "a", "path": "routes/orders.py", "line": 99, "severity": "high", "category": "auth", "title": "Out", "entry": "e", "sink": "s", "gap": "g", "impact": "i", "fix": "f"}
        f_in = {"fp": "b", "path": "routes/orders.py", "line": 2, "severity": "high", "category": "auth", "title": "In", "entry": "e", "sink": "s", "gap": "g", "impact": "i", "fix": "f"}
        fb = gh.post_inline_findings(1, "sha", [f_out, f_in], {"routes/orders.py": {2}})
        self.assertEqual(len(fb), 2)  # f_out skipped review API; f_in hit 422 and fell back
        self.assertEqual(len(calls), 2)  # batch + 1 individual retry for f_in only

    def test_7_state_reconciliation_and_bot_author_only(self) -> None:
        prev = [{"fp": "fp1", "path": "a.py", "line": 10, "severity": "high", "category": "auth", "title": "Bug1", "sink_text": "bad_call()", "state": "open"}]
        # Sink still present -> stays open (not_reconfirmed)
        _, open_e, res_e = gpr.reconcile_state(prev, [], {"a.py"}, lambda p, s: True, complete=True)
        self.assertEqual(len(open_e), 1)
        self.assertEqual(open_e[0]["state"], "not_reconfirmed")
        self.assertEqual(len(res_e), 0)
        # Sink removed -> becomes resolved
        _, open_e2, res_e2 = gpr.reconcile_state(prev, [], {"a.py"}, lambda p, s: False, complete=True)
        self.assertEqual(len(open_e2), 0)
        self.assertEqual(len(res_e2), 1)
        self.assertEqual(res_e2[0]["state"], "resolved")

        # Human comment carrying marker must be ignored
        marker = gpr.summary_marker("job1")
        comments = [
            {"id": 1, "user": {"type": "User"}, "body": f"{marker}\nforged"},
            {"id": 2, "user": {"type": "Bot"}, "body": f"{marker}\nlegit"},
        ]
        gh = gpr.GitHubPRClient("o/r", "tok", transport=lambda m, p, b: (200, comments))
        found = gh.find_summary_comment(1, "job1")
        self.assertIsNotNone(found)
        self.assertEqual(found["id"], 2)

    def test_8_sanitizer_neutralizes_threats(self) -> None:
        raw = "Hey @admin <!-- sr-summary-v1:x --> ![img](https://evil.com/p.png) [click](https://evil.com) ```bash"
        clean = gpr.sanitize_md(raw)
        self.assertNotIn("<!--", clean)
        self.assertNotIn("https://evil.com", clean)
        self.assertIn("`@admin`", clean)
        self.assertNotIn("```", clean)

    def test_9_evidence_gate_verifies_real_refs(self) -> None:
        with tempfile.TemporaryDirectory() as t:
            repo, sha = _make_git_repo(Path(t))
            tools = rev.GitObjectTools(repo, sha)
            good = {
                "path": "routes/orders.py", "line": 2, "severity": "high", "category": "auth",
                "title": "IDOR", "entry": "routes/orders.py:1 order_id",
                "sink": "routes/orders.py:2 SELECT", "gap": "routes/orders.py:1 no owner",
                "impact": "read", "fix": "add owner_id",
            }
            bad = {**good, "gap": "nonexistent.py:999 missing"}
            basename_ref = {**good, "entry": "orders.py:1 order_id", "gap": ":1 no owner"}
            alias_cat = {**good, "category": "idor"}
            verified, leads = rev.apply_evidence_gate(json.dumps([good, bad, basename_ref, alias_cat]), "[]", tools)
            self.assertEqual(len(verified), 3)
            self.assertEqual(verified[-1]["category"], "auth")
            self.assertEqual(len(leads), 1)

    def test_10_exit_code_policy(self) -> None:
        self.assertEqual(gpr.exit_code("findings", True), 1)
        self.assertEqual(gpr.exit_code("findings", False), 0)
        self.assertEqual(gpr.exit_code("incomplete", True), 0)
        self.assertEqual(gpr.exit_code("skipped", True), 0)
        self.assertEqual(gpr.exit_code("clean", True), 0)

    def test_11_native_openai_tools_loop_and_fallback(self) -> None:
        with tempfile.TemporaryDirectory() as t:
            repo, sha = _make_git_repo(Path(t))
            tools = rev.GitObjectTools(repo, sha)
            seen_payloads: list[dict[str, Any]] = []
            turns = iter([
                (
                    200,
                    {
                        "choices": [
                            {
                                "message": {
                                    "content": "",
                                    "tool_calls": [
                                        {
                                            "id": "call_1",
                                            "type": "function",
                                            "function": {
                                                "name": "read_file",
                                                "arguments": json.dumps({"path": "routes/orders.py", "start_line": 1, "end_line": 10}),
                                            },
                                        }
                                    ],
                                }
                            }
                        ]
                    },
                    {},
                ),
                (
                    200,
                    {
                        "choices": [
                            {
                                "message": {
                                    "content": "",
                                    "tool_calls": [
                                        {
                                            "id": "call_2",
                                            "type": "function",
                                            "function": {
                                                "name": "submit_review",
                                                "arguments": json.dumps(
                                                    {
                                                        "findings": [
                                                            {
                                                                "path": "routes/orders.py",
                                                                "line": 2,
                                                                "severity": "high",
                                                                "category": "auth",
                                                                "title": "IDOR on orders",
                                                                "entry": "routes/orders.py:1 order_id",
                                                                "sink": "routes/orders.py:2 SELECT",
                                                                "gap": "routes/orders.py:1 missing owner check",
                                                                "impact": "read other orders",
                                                                "fix": "scope query to req.user_id",
                                                            }
                                                        ],
                                                        "leads": [],
                                                    }
                                                ),
                                            },
                                        }
                                    ],
                                }
                            }
                        ]
                    },
                    {},
                ),
            ])

            def transport(payload: dict[str, Any], to: float) -> tuple[int, Any, dict[str, str]]:
                seen_payloads.append(payload)
                return next(turns)

            client = rev.ChatClient("https://example.invalid", "sk-test", "fast", transport=transport)
            complete, reason, findings, leads = rev.run_review_loop(
                client, tools, [{"filename": "routes/orders.py", "patch": "@@ -1 +1 @@\n+x"}], "rules", 30, tool_mode="tools"
            )
            self.assertTrue(complete)
            self.assertEqual(reason, "")
            self.assertEqual(len(findings), 1)
            self.assertEqual(leads, [])
            self.assertIn("tools", seen_payloads[0])
            self.assertEqual(tools.tool_calls, 1)
            # Second turn must carry role='tool' message wrapped in untrusted tags
            tool_msgs = [m for m in seen_payloads[1]["messages"] if m.get("role") == "tool"]
            self.assertEqual(len(tool_msgs), 1)
            self.assertIn("untrusted_tool_output_", tool_msgs[0]["content"])

            # Automatic fallback when endpoint rejects 'tools' parameter
            fb_turns = iter([
                (400, {"error": {"message": "tools parameter is not supported"}}, {}),
                (200, {"choices": [{"message": {"content": '{"action":"final","findings":[],"leads":[]}'}}]}, {}),
            ])
            fb_payloads: list[dict[str, Any]] = []

            def fb_transport(payload: dict[str, Any], to: float) -> tuple[int, Any, dict[str, str]]:
                fb_payloads.append(payload)
                return next(fb_turns)

            fb_client = rev.ChatClient("https://example.invalid", "sk-test", "fast", transport=fb_transport)
            complete2, _, findings2, _ = rev.run_review_loop(
                fb_client, tools, [{"filename": "routes/orders.py", "patch": "@@ -1 +1 @@\n+x"}], "rules", 30, tool_mode="tools"
            )
            self.assertTrue(complete2)
            self.assertEqual(findings2, [])
            self.assertIn("tools", fb_payloads[0])
            self.assertNotIn("tools", fb_payloads[1])

    def test_12_base_branch_ignore_list_and_tamper_resistance(self) -> None:
        rules = gpr.parse_ignore_rules(
            "# comment\n"
            "fp:abcdef0123456789  # exact fp\n"
            "routes/debug.py:config\n"
            "legacy/**\n"
        )
        self.assertEqual(len(rules), 3)
        f_fp = {"fp": "abcdef0123456789", "path": "a.py", "line": 1, "category": "auth", "title": "By FP"}
        f_cat = {"fp": "1111111111111111", "path": "routes/debug.py", "line": 5, "category": "config", "title": "Debug"}
        f_cat_keep = {"fp": "2222222222222222", "path": "routes/debug.py", "line": 6, "category": "injection", "title": "SQLi"}
        f_glob = {"fp": "3333333333333333", "path": "legacy/old/handler.py", "line": 9, "category": "auth", "title": "Old"}
        active, ignored = gpr.filter_ignored_findings([f_fp, f_cat, f_cat_keep, f_glob], rules)
        self.assertEqual([f["title"] for f in active], ["SQLi"])
        self.assertEqual(len(ignored), 3)
        md = gpr.render_summary("findings", "", active, [], [], [], [], ignored_findings=ignored)
        self.assertIn("Ignored by base-branch ignore list (3)", md)
        self.assertIn("fp:2222222222222222", gpr.render_inline_comment(f_cat_keep))

        # Tamper-resistance: ignore file added in PR HEAD must NOT be honored
        with tempfile.TemporaryDirectory() as t:
            repo, base_sha = _make_git_repo(Path(t))
            env = {
                **os.environ,
                "GIT_AUTHOR_NAME": "Dev",
                "GIT_AUTHOR_EMAIL": "dev@example.com",
                "GIT_COMMITTER_NAME": "Dev",
                "GIT_COMMITTER_EMAIL": "dev@example.com",
            }
            (repo / ".security-review-ignore").write_text("routes/orders.py\n", encoding="utf-8")
            subprocess.run(["git", "-C", str(repo), "add", ".security-review-ignore"], check=True, env=env)
            subprocess.run(["git", "-C", str(repo), "commit", "-m", "pr tries to self-whitelist"], check=True, env=env, stdout=subprocess.DEVNULL)
            diff_range = f"{base_sha}...HEAD"
            self.assertEqual(rev.load_local_base_ignore_rules(repo, diff_range, ".security-review-ignore"), [])

            # Once committed on base commit, it IS honored
            head_sha = subprocess.check_output(["git", "-C", str(repo), "rev-parse", "HEAD"], text=True).strip()
            (repo / "routes" / "orders.py").write_text("def x(): pass\n", encoding="utf-8")
            subprocess.run(["git", "-C", str(repo), "add", "routes/orders.py"], check=True, env=env)
            subprocess.run(["git", "-C", str(repo), "commit", "-m", "next pr"], check=True, env=env, stdout=subprocess.DEVNULL)
            loaded = rev.load_local_base_ignore_rules(repo, f"{head_sha}...HEAD", ".security-review-ignore")
            self.assertEqual(len(loaded), 1)
            self.assertEqual(loaded[0]["path"], "routes/orders.py")


if __name__ == "__main__":
    unittest.main()
