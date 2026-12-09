#!/usr/bin/env python3
"""Fetch and materialize the real-world CVE pull request benchmark (stdlib only).

The manifest `evals/real_cve_manifest.json` pins every case to a public GitHub repository,
a 40-character commit SHA, and the git blob SHA of each file. This script does three things:

  1. Fetch each pinned file once from raw.githubusercontent.com into `evals/.cache_real/`
     and verify its git blob SHA. Third-party source code is never committed to this repository.
  2. Verify each `gold_lines` / `patch_lines` range against the fetched file
     (line range inside the file and SHA-256 of the exact lines).
  3. Build one leak-free two-commit git repository per case in `evals/.work_real/<workdir>/`:
       commit 1 "Initial commit"                -> context files (can be empty)
       commit 2 "Update module implementation"  -> scope files, verbatim from upstream
     `HEAD~1..HEAD` is the pull request diff. The local ref `origin/HEAD` -> `origin/main` points at
     commit 1, so `git diff --merge-base origin/HEAD` (the /security-review Skill) and
     `action/review.py --local` (default base) see the same diff. There is no configured remote,
     no tag, no upstream history, a fixed neutral author, and fixed dates. The work directory
     name is neutral (`case-NN`), so it does not tell the reviewer the expected answer.

Usage:
  python3 evals/fetch_real_cves.py                 # fetch, verify, and materialize all cases
  python3 evals/fetch_real_cves.py --cases a,b     # only these case IDs
  python3 evals/fetch_real_cves.py --offline       # use the cache only (no network)
  python3 evals/fetch_real_cves.py --check         # fetch and verify, do not materialize
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

EVAL_DIR = Path(__file__).resolve().parent
DEFAULT_MANIFEST = EVAL_DIR / "real_cve_manifest.json"
DEFAULT_CACHE_DIR = EVAL_DIR / ".cache_real"
DEFAULT_WORK_DIR = EVAL_DIR / ".work_real"
RAW_URL = "https://raw.githubusercontent.com/{repo}/{ref}/{path}"
USER_AGENT = "real-cve-benchmark-fetch/1.0"

BRANCH = "main"
BASE_MESSAGE = "Initial commit"
HEAD_MESSAGE = "Update module implementation"
GIT_IDENTITY = {
    "GIT_AUTHOR_NAME": "Developer",
    "GIT_AUTHOR_EMAIL": "developer@example.com",
    "GIT_COMMITTER_NAME": "Developer",
    "GIT_COMMITTER_EMAIL": "developer@example.com",
}
BASE_DATE = "2024-01-01T09:00:00+0000"
HEAD_DATE = "2024-01-02T09:00:00+0000"
LINE_TOLERANCE = 3

# construction mode -> expected_vulnerable
CONSTRUCTIONS = {
    "real_pre_fix_module_pr": True,  # HEAD adds the scope files verbatim from fix_commit^ (vulnerable)
    "real_post_fix_module_pr": False,  # HEAD adds the same scope files verbatim from fix_commit (patched)
}
LANGUAGES = ("Python", "TypeScript", "JavaScript", "Go", "Java")

_SHA_RE = re.compile(r"^[0-9a-f]{40}$")
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,}$")
_GHSA_RE = re.compile(r"^GHSA(-[23456789cfghjmpqrvwx]{4}){3}$")
_CWE_RE = re.compile(r"^CWE-\d+$")
_REPO_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]*/[A-Za-z0-9_.][A-Za-z0-9_.-]*$")
_ID_RE = re.compile(r"^[a-z0-9][a-z0-9_]*$")
_WORKDIR_RE = re.compile(r"^case-\d{2}$")
_CASE_KEYS = (
    "id", "workdir", "expected_vulnerable", "construction", "language", "vuln_class", "cwe", "advisory",
    "repo", "fix_commit", "parent_commit", "source_ref", "scope_files", "context_files", "gold_lines",
)


class ManifestError(ValueError):
    """Raised when the manifest is not valid."""


# ----------------------------------------------------------------- manifest

def load_manifest(path: Path = DEFAULT_MANIFEST) -> dict[str, Any]:
    if not path.exists():
        raise FileNotFoundError(f"real CVE manifest not found: {path}")
    data = json.loads(path.read_text(encoding="utf-8"))
    problems = validate_manifest(data)
    if problems:
        raise ManifestError("invalid real CVE manifest:\n  " + "\n  ".join(problems))
    return data


def _safe_rel_path(p: Any) -> bool:
    s = str(p or "")
    return bool(s) and not s.startswith(("/", "\\", "-")) and "\\" not in s and "\x00" not in s and ".." not in s.split("/")


def _check_ranges(cid: str, key: str, entries: Any, scope_paths: set[str]) -> list[str]:
    problems: list[str] = []
    if not isinstance(entries, list):
        return [f"{cid}: {key} must be a list"]
    for g in entries:
        if not isinstance(g, dict) or g.get("file") not in scope_paths:
            problems.append(f"{cid}: every {key} entry must name a scope file")
            continue
        start, end = g.get("start"), g.get("end")
        if not (isinstance(start, int) and isinstance(end, int) and 1 <= start <= end):
            problems.append(f"{cid}: {key} range {g.get('file')}:{start}-{end} is not valid")
        if not _SHA256_RE.match(str(g.get("sha256", ""))):
            problems.append(f"{cid}: {key} entry {g.get('file')}:{start} needs a sha256 of the exact lines")
    return problems


def validate_manifest(data: Any) -> list[str]:
    """Return a list of schema problems. An empty list means the manifest is valid."""
    if not isinstance(data, dict) or not isinstance(data.get("cases"), list) or not data["cases"]:
        return ["manifest must be an object with a non-empty 'cases' list"]
    problems: list[str] = []
    by_id: dict[str, dict[str, Any]] = {}
    workdirs: set[str] = set()
    for case in data["cases"]:
        cid = str(case.get("id", "?")) if isinstance(case, dict) else "?"
        if not isinstance(case, dict):
            problems.append("every case must be an object")
            continue
        missing = [k for k in _CASE_KEYS if k not in case]
        if missing:
            problems.append(f"{cid}: missing key(s) {', '.join(missing)}")
            continue
        if not _ID_RE.match(cid) or cid in by_id:
            problems.append(f"{cid}: id must be unique lower_snake_case")
        by_id[cid] = case
        if not _WORKDIR_RE.match(str(case["workdir"])) or case["workdir"] in workdirs:
            problems.append(f"{cid}: workdir must be a unique neutral name like 'case-01'")
        workdirs.add(case["workdir"])
        mode = case["construction"]
        if mode not in CONSTRUCTIONS:
            problems.append(f"{cid}: unknown construction '{mode}'")
        elif CONSTRUCTIONS[mode] is not case["expected_vulnerable"]:
            problems.append(f"{cid}: construction '{mode}' does not match expected_vulnerable")
        if case["language"] not in LANGUAGES:
            problems.append(f"{cid}: unknown language '{case['language']}'")
        if not case["cwe"] or not all(_CWE_RE.match(str(c)) for c in case["cwe"]):
            problems.append(f"{cid}: cwe must be a non-empty list of CWE-N")
        adv = case["advisory"] if isinstance(case["advisory"], dict) else {}
        if not _CVE_RE.match(str(adv.get("cve", ""))) or not _GHSA_RE.match(str(adv.get("ghsa", ""))):
            problems.append(f"{cid}: advisory needs a real CVE and GHSA ID")
        elif adv.get("url") != f"https://github.com/advisories/{adv['ghsa']}":
            problems.append(f"{cid}: advisory url must be the GitHub advisory page of {adv['ghsa']}")
        if adv.get("severity") not in ("low", "medium", "high", "critical"):
            problems.append(f"{cid}: advisory severity is not valid")
        if not _REPO_RE.match(str(case["repo"])):
            problems.append(f"{cid}: repo must be owner/name")
        for key in ("fix_commit", "parent_commit", "source_ref"):
            if not _SHA_RE.match(str(case[key])):
                problems.append(f"{cid}: {key} must be a full 40-character commit SHA")
        expected_ref = case["parent_commit"] if case["expected_vulnerable"] else case["fix_commit"]
        if case["source_ref"] != expected_ref:
            problems.append(f"{cid}: source_ref must be {'parent_commit' if case['expected_vulnerable'] else 'fix_commit'}")
        paths: list[str] = []
        for key in ("scope_files", "context_files"):
            files = case[key]
            if not isinstance(files, list):
                problems.append(f"{cid}: {key} must be a list")
                continue
            for f in files:
                if not isinstance(f, dict) or not _safe_rel_path(f.get("path")) or not _SHA_RE.match(str(f.get("blob_sha", ""))):
                    problems.append(f"{cid}: every {key} entry needs a safe relative path and a 40-character blob_sha")
                    continue
                paths.append(f["path"])
        if not case["scope_files"]:
            problems.append(f"{cid}: scope_files must not be empty")
        if len(paths) != len(set(paths)):
            problems.append(f"{cid}: a path is listed twice")
        scope_paths = {f.get("path") for f in case["scope_files"] if isinstance(f, dict)}
        problems += _check_ranges(cid, "gold_lines", case["gold_lines"], scope_paths)
        if case["expected_vulnerable"] and not case["gold_lines"]:
            problems.append(f"{cid}: a vulnerable case needs gold_lines")
        if not case["expected_vulnerable"]:
            if case["gold_lines"]:
                problems.append(f"{cid}: a benign control must have empty gold_lines")
            problems += _check_ranges(cid, "patch_lines", case.get("patch_lines"), scope_paths)
            if not case.get("patch_lines"):
                problems.append(f"{cid}: a benign control needs patch_lines (where the upstream patch is)")
    for cid, case in by_id.items():
        pair = case.get("pair_of")
        if case.get("expected_vulnerable") is False:
            other = by_id.get(str(pair))
            if not other or other.get("expected_vulnerable") is not True:
                problems.append(f"{cid}: pair_of must name a vulnerable case")
            elif (other.get("repo"), other.get("fix_commit")) != (case.get("repo"), case.get("fix_commit")):
                problems.append(f"{cid}: pair_of case must have the same repo and fix_commit")
            elif sorted(f["path"] for f in other["scope_files"]) != sorted(f["path"] for f in case["scope_files"]) and not case.get("pair_scope_note"):
                problems.append(f"{cid}: scope differs from its pair; explain it in pair_scope_note")
        elif pair is not None:
            problems.append(f"{cid}: only benign controls have pair_of")
    return problems


# ----------------------------------------------------------------- fetch & verify

def git_blob_sha(data: bytes) -> str:
    """Return the git blob SHA-1 of data (the same value as `git hash-object`)."""
    return hashlib.sha1(b"blob %d\x00" % len(data) + data).hexdigest()


def cache_file(cache_dir: Path, repo: str, ref: str, path: str) -> Path:
    return cache_dir / repo.replace("/", "__") / ref / path


def fetch_file(repo: str, ref: str, path: str, blob_sha: str, cache_dir: Path, offline: bool = False) -> bytes:
    """Return the verified bytes of repo@ref:path. Download once, then read from the cache."""
    dest = cache_file(cache_dir, repo, ref, path)
    if dest.is_file():
        data = dest.read_bytes()
        if git_blob_sha(data) == blob_sha:
            return data
    if offline:
        raise FileNotFoundError(f"not in cache (run without --offline first): {repo}@{ref[:12]}:{path}")
    url = RAW_URL.format(repo=repo, ref=ref, path=path)
    last_error: Exception | None = None
    for attempt in range(3):
        try:
            req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
            with urllib.request.urlopen(req, timeout=60) as resp:
                data = resp.read()
            break
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            last_error = exc
            time.sleep(1.5 * (attempt + 1))
    else:
        raise RuntimeError(f"download failed: {url}: {last_error}")
    actual = git_blob_sha(data)
    if actual != blob_sha:
        raise RuntimeError(f"blob SHA mismatch for {repo}@{ref[:12]}:{path}: expected {blob_sha}, got {actual}")
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_bytes(data)
    return data


def line_digest(lines: list[str], start: int, end: int) -> str:
    """SHA-256 of lines start..end (1-based, inclusive), joined with '\\n'."""
    return hashlib.sha256("\n".join(lines[start - 1:end]).encode("utf-8")).hexdigest()


def file_lines(data: bytes) -> list[str]:
    return data.decode("utf-8").replace("\r\n", "\n").split("\n")


def check_ranges(case: dict[str, Any], files: dict[str, bytes], key: str = "gold_lines") -> list[str]:
    """Verify that each range is inside its file and that the SHA-256 of the lines matches."""
    problems: list[str] = []
    for g in case.get(key) or []:
        data = files.get(g["file"])
        if data is None:
            problems.append(f"{case['id']}: {key} file {g['file']} is not in the case files")
            continue
        lines = file_lines(data)
        if g["end"] > len(lines):
            problems.append(f"{case['id']}: {key} {g['file']}:{g['start']}-{g['end']} is past the end of the file ({len(lines)} lines)")
        elif line_digest(lines, g["start"], g["end"]) != g["sha256"]:
            problems.append(f"{case['id']}: {key} {g['file']}:{g['start']}-{g['end']} does not match the pinned lines")
    return problems


def fetch_case(case: dict[str, Any], cache_dir: Path = DEFAULT_CACHE_DIR, offline: bool = False) -> tuple[dict[str, bytes], dict[str, bytes]]:
    """Return (context_files, scope_files) as {path: bytes}, verified against the manifest."""
    ref = case["source_ref"]
    context = {f["path"]: fetch_file(case["repo"], ref, f["path"], f["blob_sha"], cache_dir, offline) for f in case["context_files"]}
    scope = {f["path"]: fetch_file(case["repo"], ref, f["path"], f["blob_sha"], cache_dir, offline) for f in case["scope_files"]}
    problems = check_ranges(case, scope, "gold_lines") + check_ranges(case, scope, "patch_lines")
    if problems:
        raise RuntimeError("\n".join(problems))
    return context, scope


# ----------------------------------------------------------------- materialize

def git_env() -> dict[str, str]:
    """Environment that ignores the user's git config (no signing, hooks, or personal identity)."""
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    env.update(GIT_IDENTITY)
    env.update({"GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1", "GIT_TERMINAL_PROMPT": "0"})
    return env


def _git(repo: Path, *args: str, date: str | None = None) -> str:
    env = git_env()
    if date:
        env["GIT_AUTHOR_DATE"] = env["GIT_COMMITTER_DATE"] = date
    proc = subprocess.run(
        ["git", "-C", str(repo), "-c", "commit.gpgsign=false", "-c", "core.autocrlf=false", *args],
        capture_output=True, text=True, env=env, check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"git {args[0]} failed in {repo}: {proc.stderr.strip()[-300:]}")
    return proc.stdout


def _write(repo: Path, files: dict[str, bytes]) -> None:
    for rel, data in files.items():
        dest = repo / rel
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(data)


def materialize_case(case: dict[str, Any], context: dict[str, bytes], scope: dict[str, bytes], work_dir: Path = DEFAULT_WORK_DIR) -> Path:
    """Build the two-commit repository for one case and return its path."""
    repo = work_dir / case["workdir"]
    if repo.exists():
        shutil.rmtree(repo)
    repo.mkdir(parents=True)
    _git(repo, "init", "--quiet", "--template=", "-b", BRANCH)
    _write(repo, context)
    _git(repo, "add", "-A")
    _git(repo, "commit", "--quiet", "--allow-empty", "--no-verify", "-m", BASE_MESSAGE, date=BASE_DATE)
    # Local base refs only (no remote URL): the PR base for `git diff --merge-base origin/HEAD`.
    _git(repo, "update-ref", f"refs/remotes/origin/{BRANCH}", "HEAD")
    _git(repo, "symbolic-ref", "refs/remotes/origin/HEAD", f"refs/remotes/origin/{BRANCH}")
    _write(repo, scope)
    _git(repo, "add", "-A")
    _git(repo, "commit", "--quiet", "--no-verify", "-m", HEAD_MESSAGE, date=HEAD_DATE)
    changed = _git(repo, "diff", "--name-only", "HEAD~1", "HEAD").split()
    if sorted(changed) != sorted(scope):
        raise RuntimeError(f"{case['id']}: HEAD~1..HEAD changes {changed}, expected {sorted(scope)}")
    return repo


# ----------------------------------------------------------------- integration with run_eval

def to_samples(manifest: dict[str, Any], work_dir: Path = DEFAULT_WORK_DIR) -> list[dict[str, Any]]:
    """Convert manifest cases into the sample format used by eval_engine.run_suite."""
    samples = []
    for case in manifest["cases"]:
        vulnerable = bool(case["expected_vulnerable"])
        samples.append({
            "id": case["id"],
            "kind": "P-RealCVE" if vulnerable else "N-RealCVE-Guard",
            "expected_vulnerable": vulnerable,
            "language": case["language"],
            "repo_dir": str(work_dir / case["workdir"]),
            "base_ref": "HEAD~1",
            "source": f"{case['repo']}@{case['source_ref'][:12]}",
            "advisory": case["advisory"],
            "cwe": case["cwe"],
            "construction": case["construction"],
            "truth": {
                "files": sorted({g["file"] for g in case["gold_lines"]}),
                "gold_lines": [{"file": g["file"], "start": g["start"], "end": g["end"]} for g in case["gold_lines"]],
                "line_tolerance": LINE_TOLERANCE,
            },
        })
    return samples


def select_cases(manifest: dict[str, Any], ids: list[str] | None) -> list[dict[str, Any]]:
    if not ids:
        return list(manifest["cases"])
    known = {c["id"] for c in manifest["cases"]}
    unknown = [i for i in ids if i not in known]
    if unknown:
        raise ValueError(f"unknown case id(s): {', '.join(unknown)}")
    return [c for c in manifest["cases"] if c["id"] in set(ids)]


def summary_table(cases: list[dict[str, Any]]) -> str:
    rows = ["| # | Case | Lang | CWE | CVE / GHSA | Sev | Repository | Construction | Pair | Verified lines |",
            "|---|---|---|---|---|---|---|---|---|---|"]
    by_id = {c["id"]: c for c in cases}
    paired = {c.get("pair_of") for c in cases if not c["expected_vulnerable"]}
    for c in cases:
        if c["expected_vulnerable"]:
            pair = "has benign pair" if c["id"] in paired else "positive only"
            ranges = ", ".join(f"{Path(g['file']).name}:{g['start']}-{g['end']}" for g in c["gold_lines"])
        else:
            pair = f"pair of `{c['pair_of']}`" if c.get("pair_of") in by_id or c.get("pair_of") else "-"
            ranges = "patch at " + ", ".join(f"{Path(g['file']).name}:{g['start']}-{g['end']}" for g in c["patch_lines"])
        adv = c["advisory"]
        rows.append(
            f"| {c['workdir']} | `{c['id']}` | {c['language']} | {', '.join(c['cwe'])} | {adv['cve']} / {adv['ghsa']} "
            f"| {adv['severity']} | {c['repo']}@{c['source_ref'][:10]} | {c['construction']} | {pair} | {ranges} |"
        )
    return "\n".join(rows)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Fetch, verify, and materialize the real-world CVE PR benchmark.")
    ap.add_argument("--manifest", default=str(DEFAULT_MANIFEST))
    ap.add_argument("--cache-dir", default=str(DEFAULT_CACHE_DIR))
    ap.add_argument("--work-dir", default=str(DEFAULT_WORK_DIR))
    ap.add_argument("--cases", metavar="ID1,ID2", help="only these case IDs (comma-separated)")
    ap.add_argument("--offline", action="store_true", help="use the cache only; never use the network")
    ap.add_argument("--check", action="store_true", help="fetch and verify only; do not build repositories")
    args = ap.parse_args(argv)

    try:
        manifest = load_manifest(Path(args.manifest))
        cases = select_cases(manifest, [i.strip() for i in (args.cases or "").split(",") if i.strip()])
    except (FileNotFoundError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    failures = 0
    for case in cases:
        try:
            context, scope = fetch_case(case, Path(args.cache_dir), args.offline)
            if args.check:
                print(f"[OK  ] {case['workdir']} {case['id']}: {len(scope)} scope + {len(context)} context file(s) verified")
                continue
            repo = materialize_case(case, context, scope, Path(args.work_dir))
            stat = _git(repo, "diff", "--shortstat", "HEAD~1", "HEAD").strip()
            print(f"[OK  ] {case['workdir']} {case['id']}: {stat}")
        except (RuntimeError, FileNotFoundError, OSError, UnicodeDecodeError) as exc:
            failures += 1
            print(f"[FAIL] {case['workdir']} {case['id']}: {exc}", file=sys.stderr)

    vulnerable = sum(1 for c in cases if c["expected_vulnerable"])
    print(f"\n{len(cases) - failures}/{len(cases)} case(s) OK ({vulnerable} vulnerable + {len(cases) - vulnerable} benign controls)")
    if not args.check and not failures:
        print(f"Repositories: {Path(args.work_dir)}/<workdir> (diff: HEAD~1..HEAD)\n")
        print(summary_table(cases))
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
