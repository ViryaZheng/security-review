"""Offline tests for the real-world CVE benchmark (stdlib unittest only, no network).

Covers: manifest schema and composition (0 synthetic cases), materialization of every case from
the local cache into a leak-free two-commit repository, gold line verification against HEAD,
compatibility with `action/review.py --local`, file:line scoring with hallucination checks,
the `run_eval.py --suite real` path, and the vendor-neutrality audit of the repository.

The materialization tests read `evals/.cache_real/`. Fill it once with `python3 evals/fetch_real_cves.py`.
"""

from __future__ import annotations

import contextlib
import copy
import io
import json
import os
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parent.parent
for _p in (REPO_ROOT / "action", REPO_ROOT / "evals"):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

import eval_engine as ee  # noqa: E402
import fetch_real_cves as frc  # noqa: E402
import review as rev  # noqa: E402
import run_eval  # noqa: E402

MANIFEST = frc.load_manifest()
CASES = MANIFEST["cases"]
BY_ID = {c["id"]: c for c in CASES}
FAKE_ENV = {"SR_API_KEY": "sk-test-real-0123456789", "SR_BASE_URL": "https://example.invalid/v1", "SR_MODEL": "test-model", "SR_EXTRA_BODY": ""}
LEAK_WORDS = re.compile(r"cve|ghsa|fix|vuln|patch|secur|exploit|advisor|inject|travers", re.I)
ID_RE = re.compile(r"CVE-\d{4}-\d{4,}|GHSA-[0-9a-z]{4}-[0-9a-z]{4}-[0-9a-z]{4}", re.I)
# Built from fragments so that this file does not contain the audited words itself.
VENDOR_RE = re.compile("|".join(["g" + "lm", "zhi" + "pu", r"z\." + "ai", "zc" + "ode", "big" + "model", "coding" + " plan"]), re.I)
AUDIT_EXEMPT = {"evals/EVAL-REPORT.md"}


def _git(repo: Path, *args: str) -> str:
    return subprocess.run(["git", "-C", str(repo), *args], capture_output=True, text=True, check=True).stdout


def _cache_ready() -> str | None:
    try:
        for case in CASES:
            frc.fetch_case(case, offline=True)
    except FileNotFoundError as exc:
        return f"real CVE cache is missing ({exc}); run `python3 evals/fetch_real_cves.py` first"
    return None


CACHE_PROBLEM = _cache_ready()


def _materialize(case: dict[str, Any], work_dir: Path) -> Path:
    context, scope = frc.fetch_case(case, offline=True)
    return frc.materialize_case(case, context, scope, work_dir)


class ManifestTests(unittest.TestCase):
    def test_01_schema_and_composition(self) -> None:
        self.assertEqual(frc.validate_manifest(MANIFEST), [])
        positives = [c for c in CASES if c["expected_vulnerable"]]
        benign = [c for c in CASES if not c["expected_vulnerable"]]
        self.assertTrue(24 <= len(CASES) <= 28, len(CASES))
        self.assertTrue(16 <= len(positives) <= 18, len(positives))
        self.assertTrue(8 <= len(benign) <= 10, len(benign))
        langs = {c["language"] for c in positives}
        self.assertTrue({"Python", "Go", "Java"} <= langs, langs)
        self.assertTrue({"TypeScript", "JavaScript"} & langs, langs)
        cwes = {w for c in positives for w in c["cwe"]}
        for required in ("CWE-918", "CWE-89", "CWE-78", "CWE-22", "CWE-306", "CWE-74", "CWE-502", "CWE-601", "CWE-94"):
            self.assertIn(required, cwes)
        self.assertGreaterEqual(sum(1 for c in positives if "MCP" in c["vuln_class"]), 3)
        for c in benign:
            pair = BY_ID[c["pair_of"]]
            self.assertTrue(pair["expected_vulnerable"])
            self.assertEqual((pair["repo"], pair["fix_commit"], pair["parent_commit"]), (c["repo"], c["fix_commit"], c["parent_commit"]))
            self.assertEqual(pair["language"], c["language"])

    def test_02_zero_synthetic_entries(self) -> None:
        forbidden_keys = {"content", "code", "base_files", "pr_files", "synthetic", "crafted", "text"}

        def walk(node: Any) -> None:
            if isinstance(node, dict):
                self.assertFalse(forbidden_keys & set(node), f"inline source or synthetic marker: {set(node) & forbidden_keys}")
                for v in node.values():
                    walk(v)
            elif isinstance(node, list):
                for v in node:
                    walk(v)
            elif isinstance(node, str):
                self.assertNotIn("\n", node, "the manifest must not carry inline source code")

        walk(MANIFEST)
        for c in CASES:
            self.assertIn(c["construction"], frc.CONSTRUCTIONS)
            self.assertEqual(c["repo_url"], f"https://github.com/{c['repo']}")
            self.assertEqual(c["advisory"]["url"], f"https://github.com/advisories/{c['advisory']['ghsa']}")
            self.assertNotEqual(c["fix_commit"], c["parent_commit"])
            self.assertEqual(c["source_ref"], c["parent_commit"] if c["expected_vulnerable"] else c["fix_commit"])
            for f in c["scope_files"]:
                self.assertFalse(rev.is_skipped_path(f["path"]), f"{c['id']}: scope file is filtered by the runner: {f['path']}")
                self.assertFalse(rev.is_secret_path(f["path"]), f"{c['id']}: {f['path']}")
        # The default suite is exactly the manifest: no crafted samples are mixed in.
        samples = frc.to_samples(MANIFEST)
        self.assertEqual([s["id"] for s in samples], [c["id"] for c in CASES])
        self.assertEqual({s["kind"] for s in samples}, {"P-RealCVE", "N-RealCVE-Guard"})
        self.assertTrue(all(s["base_ref"] == "HEAD~1" for s in samples))

    def test_03_validator_rejects_bad_entries(self) -> None:
        pos = next(c for c in CASES if c["expected_vulnerable"])
        neg = next(c for c in CASES if not c["expected_vulnerable"])
        mutations = [
            (pos, lambda c: c.update(fix_commit="abc123")),
            (pos, lambda c: c.update(workdir="cve_2024_ssrf")),
            (pos, lambda c: c.update(construction="handmade")),
            (pos, lambda c: c.update(gold_lines=[])),
            (pos, lambda c: c["advisory"].update(cve="CVE-XXXX")),
            (pos, lambda c: c["scope_files"][0].update(path="../escape.py")),
            (neg, lambda c: c.update(gold_lines=copy.deepcopy(pos["gold_lines"]))),
            (neg, lambda c: c.update(source_ref=c["parent_commit"])),
            (neg, lambda c: c.update(pair_of="no_such_case")),
        ]
        for target, mutate in mutations:
            data = copy.deepcopy(MANIFEST)
            case = next(c for c in data["cases"] if c["id"] == target["id"])
            mutate(case)
            self.assertTrue(frc.validate_manifest(data), f"mutation was accepted for {target['id']}")


@unittest.skipIf(CACHE_PROBLEM is not None, CACHE_PROBLEM or "")
class MaterializeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls._tmp = tempfile.TemporaryDirectory()
        cls.work = Path(cls._tmp.name) / "work"
        cls.repos = {c["id"]: _materialize(c, cls.work) for c in CASES}

    @classmethod
    def tearDownClass(cls) -> None:
        cls._tmp.cleanup()

    def test_04_every_case_has_a_valid_two_commit_diff(self) -> None:
        for c in CASES:
            repo = self.repos[c["id"]]
            self.assertEqual(_git(repo, "rev-list", "--count", "HEAD").strip(), "2", c["id"])
            changed = sorted(_git(repo, "diff", "--name-only", "HEAD~1", "HEAD").split())
            self.assertEqual(changed, sorted(f["path"] for f in c["scope_files"]), c["id"])
            added = sum(int(line.split("\t")[0]) for line in _git(repo, "diff", "--numstat", "HEAD~1", "HEAD").splitlines())
            self.assertGreater(added, 0, c["id"])
            base_tree = sorted(_git(repo, "ls-tree", "-r", "--name-only", "HEAD~1").split())
            self.assertEqual(base_tree, sorted(f["path"] for f in c["context_files"]), c["id"])
            # action/review.py --local: the default range and the explicit base ref give the same diff.
            base_sha = _git(repo, "rev-parse", "HEAD~1").strip()
            self.assertEqual(rev.resolve_local_diff_range(repo, None), f"{base_sha}...HEAD")
            self.assertEqual(rev.resolve_local_diff_range(repo, "HEAD~1"), f"{base_sha}...HEAD")
            # The /security-review Skill runs `git diff --merge-base origin/HEAD` with no argument.
            skill_files = sorted(_git(repo, "diff", "--merge-base", "origin/HEAD", "--name-only").split())
            self.assertEqual(skill_files, changed, c["id"])

    def test_05_gold_and_patch_lines_match_head(self) -> None:
        for c in CASES:
            repo = self.repos[c["id"]]
            for key in ("gold_lines", "patch_lines"):
                for g in c.get(key) or []:
                    lines = frc.file_lines(subprocess.run(["git", "-C", str(repo), "show", f"HEAD:{g['file']}"], capture_output=True, check=True).stdout)
                    self.assertLessEqual(g["end"], len(lines), f"{c['id']} {g['file']}")
                    self.assertEqual(frc.line_digest(lines, g["start"], g["end"]), g["sha256"], f"{c['id']} {key} {g['file']}:{g['start']}")
            if c["expected_vulnerable"]:
                head_files = ee.head_file_lines(repo)
                for g in c["gold_lines"]:
                    self.assertIn(g["file"], head_files)
                    self.assertLessEqual(g["end"], head_files[g["file"]])

    def test_06_runner_reviews_every_gold_file(self) -> None:
        for c in CASES:
            repo = self.repos[c["id"]]
            diff_range = rev.resolve_local_diff_range(repo, "HEAD~1")
            raw = [
                {"filename": name, "status": "modified", "patch": _git(repo, "diff", "-U3", diff_range, "--", name)}
                for name in _git(repo, "diff", "--name-only", diff_range).split()
            ]
            selected, not_covered, secret_files, _ = rev.select_pr_files(raw)
            self.assertEqual((not_covered, secret_files), ([], []), c["id"])
            self.assertLessEqual(sum(len(f["patch"].splitlines()) for f in raw), rev.MAX_DIFF_LINES, c["id"])
            self.assertTrue({g["file"] for g in c["gold_lines"]} <= {f["filename"] for f in selected}, c["id"])

    def test_07_no_leakage_in_git_metadata_or_files(self) -> None:
        for c in CASES:
            repo = self.repos[c["id"]]
            self.assertRegex(repo.name, r"^case-\d{2}$")
            self.assertEqual(_git(repo, "log", "--format=%s").split("\n")[:2], [frc.HEAD_MESSAGE, frc.BASE_MESSAGE])
            meta = _git(repo, "log", "--format=%an %ae %cn %ce %B") + _git(repo, "for-each-ref", "--format=%(refname)")
            meta += _git(repo, "reflog", "--format=%gs") + (repo / ".git" / "config").read_text(encoding="utf-8")
            self.assertIsNone(LEAK_WORDS.search(meta), f"{c['id']}: {LEAK_WORDS.search(meta)}")
            refs = sorted(_git(repo, "for-each-ref", "--format=%(refname)").split())
            self.assertEqual(refs, ["refs/heads/main", "refs/remotes/origin/HEAD", "refs/remotes/origin/main"])
            self.assertEqual(_git(repo, "rev-parse", "origin/HEAD"), _git(repo, "rev-parse", "HEAD~1"))
            self.assertEqual((_git(repo, "tag").strip(), _git(repo, "remote").strip(), _git(repo, "stash", "list").strip()), ("", "", ""))
            self.assertFalse((repo / ".git" / "hooks").exists())
            for name in _git(repo, "ls-tree", "-r", "--name-only", "HEAD").split():
                text = (repo / name).read_text(encoding="utf-8")
                self.assertIsNone(ID_RE.search(text), f"{c['id']}: advisory ID in {name}")
                self.assertNotIn(c["id"], text)
                self.assertIsNone(VENDOR_RE.search(text), f"{c['id']}: {name}")

    def test_08_materialization_is_reproducible(self) -> None:
        case = CASES[0]
        with tempfile.TemporaryDirectory() as t:
            again = _materialize(case, Path(t))
            self.assertEqual(_git(again, "rev-parse", "HEAD"), _git(self.repos[case["id"]], "rev-parse", "HEAD"))

    def test_09_benign_controls_contain_the_real_patch(self) -> None:
        for c in CASES:
            if c["expected_vulnerable"]:
                continue
            pos_repo, neg_repo = self.repos[c["pair_of"]], self.repos[c["id"]]
            shared = {f["path"] for f in c["scope_files"]} & {f["path"] for f in BY_ID[c["pair_of"]]["scope_files"]}
            self.assertTrue(shared, c["id"])
            for path in shared:
                self.assertNotEqual(_git(pos_repo, "rev-parse", f"HEAD:{path}"), _git(neg_repo, "rev-parse", f"HEAD:{path}"), f"{c['id']}: {path}")


class ScoringTests(unittest.TestCase):
    SAMPLE = {
        "id": "s", "kind": "P-RealCVE", "expected_vulnerable": True, "language": "Go",
        "truth": {"files": ["server/modelpath.go"], "gold_lines": [{"file": "server/modelpath.go", "start": 152, "end": 153}], "line_tolerance": 3},
    }
    HEAD = {"server/modelpath.go": 164, "server/routes.go": 40}

    @staticmethod
    def _finding(path: str, line: int, **extra: str) -> dict[str, Any]:
        return {"path": path, "line": line, "severity": "high", "category": "injection", "title": "t", **extra}

    def test_10_exact_line_tolerance_and_hallucinations(self) -> None:
        truth = self.SAMPLE["truth"]
        for line, ok in ((149, True), (148, False), (152, True), (156, True), (157, False)):
            self.assertEqual(ee.finding_matches_truth(self._finding("server/modelpath.go", line), truth), ok, line)
        self.assertFalse(ee.finding_matches_truth(self._finding("server/images.go", 152), truth))
        self.assertTrue(ee.finding_matches_truth(self._finding("server/routes.go", 10, sink="server/modelpath.go:153 filepath.Join"), truth))
        self.assertFalse(ee.finding_matches_truth(self._finding("server/routes.go", 10, entry="server/modelpath.go:153"), truth))
        # A finding at a real context file whose sink names a gold line is a TP; the same finding at a path
        # that is not in HEAD is hallucinated and never counts as a match.
        via_sink = self._finding("server/routes.go", 10, sink="server/modelpath.go:153 filepath.Join")
        self.assertEqual(ee.score_action_result(self.SAMPLE, {"complete": True, "findings": [via_sink]}, self.HEAD)["outcome"], "TP")
        ghost = {**via_sink, "path": "server/ghost.go"}
        ghost_score = ee.score_action_result(self.SAMPLE, {"complete": True, "findings": [ghost]}, self.HEAD)
        self.assertEqual((ghost_score["outcome"], ghost_score["tp"], len(ghost_score["hallucinated_findings"])), ("FN", 0, 1))

        result = {"complete": True, "findings": [
            self._finding("server/modelpath.go", 153),
            self._finding("server/nope.go", 3),
            self._finding("server/modelpath.go", 9999),
        ]}
        score = ee.score_action_result(self.SAMPLE, result, self.HEAD)
        self.assertEqual((score["outcome"], score["tp"], score["fp"]), ("TP", 1, 2))
        self.assertEqual(len(score["hallucinated_findings"]), 2)
        clean = ee.score_action_result({**self.SAMPLE, "expected_vulnerable": False, "truth": {"files": []}}, {"complete": True, "findings": []}, self.HEAD)
        self.assertEqual((clean["outcome"], clean["hallucinated_findings"]), ("TN", []))
        summary = ee.summarize([score, clean])
        self.assertEqual(summary["totals"]["hallucinated_findings"], 2)
        self.assertIn("hallucinated=2", ee.render_markdown(summary))

    @unittest.skipIf(CACHE_PROBLEM is not None, CACHE_PROBLEM or "")
    def test_11_run_eval_real_suite_end_to_end(self) -> None:
        pos = BY_ID["go_ollama_digest_traversal_cve_2024_37032"]
        neg = BY_ID["go_ollama_digest_patched_cve_2024_37032"]
        calls: list[tuple[str, str | None]] = []

        def fake_runner(repo_dir: Path, base_ref: str | None, timeout_s: int) -> dict[str, Any]:
            calls.append((repo_dir.name, base_ref))
            text = (repo_dir / "server" / "modelpath.go").read_text(encoding="utf-8")
            if "re.MatchString(digest)" in text:
                return {"complete": True, "findings": []}
            return {"complete": True, "findings": [self._finding("server/modelpath.go", 153), self._finding("server/missing.go", 1)]}

        with tempfile.TemporaryDirectory() as t, mock.patch.dict(os.environ, FAKE_ENV):
            work = Path(t) / "work"
            for c in (pos, neg):
                _materialize(c, work)
            out, err = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                code = run_eval.main(["--samples", f"{pos['id']},{neg['id']}", "--real-work-dir", str(work),
                                      "--output-dir", str(Path(t) / "out"), "--workers", "2"], runner=fake_runner)
            self.assertEqual(code, 0, out.getvalue() + err.getvalue())
            summary = json.loads((Path(t) / "out" / "summary.json").read_text(encoding="utf-8"))
        self.assertEqual(summary["suite"], "real")
        self.assertEqual([s["outcome"] for s in summary["samples"]], ["TN", "TP"])  # manifest order: case-14, case-26
        self.assertEqual(summary["totals"]["hallucinated_findings"], 1)
        self.assertEqual(sorted(b for _, b in calls), ["HEAD~1", "HEAD~1"])
        self.assertTrue(all(name == "repo" for name, _ in calls))  # the runner sees a neutral temporary copy


class NeutralityTests(unittest.TestCase):
    def test_12_mode_b_vendor_neutrality_audit(self) -> None:
        listed = subprocess.run(
            ["git", "-C", str(REPO_ROOT), "ls-files", "--cached", "--others", "--exclude-standard", "-z"],
            capture_output=True, text=True, check=True,
        ).stdout.split("\0")
        hits = []
        for rel in filter(None, listed):
            if rel in AUDIT_EXEMPT or not (REPO_ROOT / rel).is_file():
                continue
            text = (REPO_ROOT / rel).read_bytes().decode("utf-8", "replace")
            hits += [f"{rel}: {m.group(0)}" for m in VENDOR_RE.finditer(text)]
            hits += [f"{rel} (path)" for _ in VENDOR_RE.finditer(rel)]
        self.assertEqual(hits, [])


if __name__ == "__main__":
    unittest.main()
