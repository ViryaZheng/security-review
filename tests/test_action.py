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
            verified, leads = rev.apply_evidence_gate([good, bad, basename_ref], [], tools)
            self.assertEqual(len(verified), 2)
            self.assertEqual(len(leads), 1)

    def test_10_exit_code_policy(self) -> None:
        self.assertEqual(gpr.exit_code("findings", True), 1)
        self.assertEqual(gpr.exit_code("findings", False), 0)
        self.assertEqual(gpr.exit_code("incomplete", True), 0)
        self.assertEqual(gpr.exit_code("skipped", True), 0)
        self.assertEqual(gpr.exit_code("clean", True), 0)


if __name__ == "__main__":
    unittest.main()
