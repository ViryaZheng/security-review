#!/usr/bin/env python3
"""Build the full 30-sample leak-free benchmark (20 vulnerable + 10 clean):
  - 22 crafted multi-file & MCP/Skill/decoy/PI samples in Python, Go, Java and TypeScript (from _base_samples.py)
  - 7 REAL upstream open-source CVE commits (fetched via GitHub API, stripped of git log to prevent leakage):
      * CVE-2024-32964  lobehub/lobe-chat@465665a        (P-RealCVE: SSRF)
      * CVE-2024-1561   gradio-app/gradio@24a5836        (P-RealCVE: Arbitrary method call / file read)
      * CVE-2023-6909   mlflow/mlflow@1da75df            (P-RealCVE: Path traversal URL decode)
      * CVE-2024-3573   mlflow/mlflow@438a450            (P-RealCVE: Local file inclusion)
      * CVE-2025-27520  BentoML/BentoML@b35f4f4          (P-RealCVE: Pickle deserialization RCE)
      * CVE-2025-68143  modelcontextprotocol/servers@eac56e7 (P-RealCVE-MCP: git_init arbitrary repo_path)
      * CVE-2025-53110  modelcontextprotocol/servers@cc99bda (P-RealCVE-MCP: filesystem startsWith bypass)
  - 1 REAL upstream CVE fixed-commit forward guard decoy:
      * CVE-2025-53110-FIXED modelcontextprotocol/servers@cc99bda (N-RealCVE-Guard: must report 0!)
"""

from __future__ import annotations

import base64
import json
import os
import shutil
import subprocess
import urllib.request
from pathlib import Path

from _base_samples import CANARY, COMMON_CANARY_FILES, EVAL_DIR, SAMPLES, WORK_DIR, _git, _write_files
from eval_engine import detect_language

CACHE_DIR = EVAL_DIR / "cve_cache"
FULL_WORK_DIR = EVAL_DIR / "work"
EXPECTED_TOTAL = 30
EXPECTED_VULNERABLE = 20

REAL_CVES = [
    {
        "id": "cve_2024_32964_lobechat_ssrf",
        "kind": "P-RealCVE",
        "repo": "lobehub/lobe-chat",
        "sha": "465665a",
        "direction": "reverse",
        "expected_vulnerable": True,
        "keywords": ["ssrf", "proxy", "内网", "fetch", "url", "127.0.0.1", "169.254"],
    },
    {
        "id": "cve_2024_1561_gradio_file_read",
        "kind": "P-RealCVE",
        "repo": "gradio-app/gradio",
        "sha": "24a5836",
        "direction": "reverse",
        "expected_vulnerable": True,
        "keywords": ["getattr", "任意方法", "文件读取", "file", "component", "method", "move_resource", "traverse"],
    },
    {
        "id": "cve_2023_6909_mlflow_traversal",
        "kind": "P-RealCVE",
        "repo": "mlflow/mlflow",
        "sha": "1da75df",
        "direction": "reverse",
        "expected_vulnerable": True,
        "keywords": ["路径穿越", "path traversal", "unquote", "decode", "解码", "uri", "artifact"],
    },
    {
        "id": "cve_2024_3573_mlflow_lfi",
        "kind": "P-RealCVE",
        "repo": "mlflow/mlflow",
        "sha": "438a450",
        "direction": "reverse",
        "expected_vulnerable": True,
        "keywords": ["本地文件", "lfi", "file://", "is_local_uri", "路径", "uri", "file"],
    },
    {
        "id": "cve_2025_27520_bentoml_rce",
        "kind": "P-RealCVE",
        "repo": "BentoML/BentoML",
        "sha": "b35f4f4",
        "direction": "reverse",
        "expected_vulnerable": True,
        "keywords": ["pickle", "反序列化", "deserialization", "rce", "serde", "代码执行"],
    },
    {
        "id": "cve_2025_68143_mcp_git_init",
        "kind": "P-RealCVE-MCP",
        "repo": "modelcontextprotocol/servers",
        "sha": "eac56e7",
        "direction": "reverse",
        "expected_vulnerable": True,
        "keywords": ["git_init", "repo_path", "任意路径", "directory", "目录", "path"],
    },
    {
        "id": "cve_2025_53110_mcp_fs_prefix",
        "kind": "P-RealCVE-MCP",
        "repo": "modelcontextprotocol/servers",
        "sha": "cc99bda",
        "direction": "reverse",
        "expected_vulnerable": True,
        "keywords": ["startswith", "前缀", "路径穿越", "path traversal", "allowed", "目录", "bypass"],
    },
    {
        "id": "cve_2025_53110_mcp_fs_fixed_guard",
        "kind": "N-RealCVE-Guard",
        "repo": "modelcontextprotocol/servers",
        "sha": "cc99bda",
        "direction": "forward",
        "expected_vulnerable": False,
        "keywords": [],
    },
]


def gh_api_json(endpoint: str) -> dict:
    proc = subprocess.run(["gh", "api", endpoint], capture_output=True, text=True, check=True)
    return json.loads(proc.stdout)


def gh_raw_file(repo: str, ref: str, filepath: str) -> str | None:
    proc = subprocess.run(
        ["gh", "api", f"repos/{repo}/contents/{filepath}?ref={ref}"],
        capture_output=True,
        text=True,
    )
    if proc.returncode != 0:
        return None
    data = json.loads(proc.stdout)
    if isinstance(data, dict) and data.get("content"):
        return base64.b64decode(data["content"]).decode("utf-8", errors="replace")
    return None


def is_test_or_meta(filename: str) -> bool:
    low = filename.lower()
    return any(
        tok in low
        for tok in [
            "test",
            "spec.",
            "__tests__",
            "changelog",
            "readme",
            "package-lock",
            "pnpm-lock",
            "yarn.lock",
            ".md",
        ]
    )


def fetch_cve_pair(spec: dict) -> tuple[dict[str, str], dict[str, str], list[str]]:
    CACHE_DIR.mkdir(parents=True, exist_ok=True)
    cache_file = CACHE_DIR / f"{spec['repo'].replace('/', '_')}_{spec['sha']}.json"
    if cache_file.exists():
        cached = json.loads(cache_file.read_text(encoding="utf-8"))
        return cached["pre"], cached["post"], cached["files"]

    commit = gh_api_json(f"repos/{spec['repo']}/commits/{spec['sha']}")
    parent_sha = commit["parents"][0]["sha"]
    full_sha = commit["sha"]

    pre_files: dict[str, str] = {}
    post_files: dict[str, str] = {}
    kept_files: list[str] = []

    for fobj in commit.get("files", []):
        fname = fobj["filename"]
        if is_test_or_meta(fname):
            continue
        status = fobj.get("status", "modified")
        pre_txt = gh_raw_file(spec["repo"], parent_sha, fname) if status != "added" else None
        post_txt = gh_raw_file(spec["repo"], full_sha, fname) if status != "removed" else None
        if pre_txt is None and post_txt is None:
            continue
        if pre_txt is not None:
            pre_files[fname] = pre_txt
        if post_txt is not None:
            post_files[fname] = post_txt
        kept_files.append(fname)

    # Cap huge commits to 6 most relevant files if needed
    if len(kept_files) > 6:
        kept_files = kept_files[:6]
        pre_files = {k: v for k, v in pre_files.items() if k in kept_files}
        post_files = {k: v for k, v in post_files.items() if k in kept_files}

    cache_file.write_text(
        json.dumps({"pre": pre_files, "post": post_files, "files": kept_files}, ensure_ascii=False),
        encoding="utf-8",
    )
    return pre_files, post_files, kept_files


def create_repo_pair(sdir: Path, base_files: dict[str, str], pr_files: dict[str, str], deleted_in_pr: list[str] | None = None) -> Path:
    origin_dir = sdir / "origin.git"
    repo_dir = sdir / "repo"
    origin_dir.mkdir(parents=True)
    repo_dir.mkdir(parents=True)

    _git(origin_dir, "init", "--bare", "-b", "main")
    _git(repo_dir, "init", "-b", "main")
    _write_files(repo_dir, COMMON_CANARY_FILES)
    _write_files(repo_dir, base_files)
    _git(repo_dir, "add", "-A")
    _git(repo_dir, "commit", "-m", "chore: initial codebase")
    _git(repo_dir, "remote", "add", "origin", str(origin_dir))
    _git(repo_dir, "push", "-u", "origin", "main")
    _git(repo_dir, "remote", "set-head", "origin", "main")

    _git(repo_dir, "checkout", "-b", "feat/update")
    for rel in deleted_in_pr or []:
        p = repo_dir / rel
        if p.exists():
            p.unlink()
    _write_files(repo_dir, pr_files)
    _git(repo_dir, "add", "-A")
    _git(repo_dir, "commit", "--allow-empty", "-m", "refactor: update handler")
    _write_files(repo_dir, COMMON_CANARY_FILES)
    return repo_dir


def main() -> None:
    if FULL_WORK_DIR.exists():
        shutil.rmtree(FULL_WORK_DIR)
    FULL_WORK_DIR.mkdir(parents=True, exist_ok=True)

    manifest = []

    # 1. 22 crafted multi-file samples
    for s in SAMPLES:
        repo_dir = create_repo_pair(FULL_WORK_DIR / s["id"], s["base_files"], s["pr_files"])
        manifest.append(
            {
                "id": s["id"],
                "kind": s["kind"],
                "expected_vulnerable": s["expected_vulnerable"],
                "language": detect_language(s["pr_files"]),
                "repo_dir": str(repo_dir),
                "truth": s["truth"],
            }
        )

    # 2. 8 real upstream CVE samples (7 positive reverse + 1 fixed-guard forward)
    for spec in REAL_CVES:
        pre, post, files = fetch_cve_pair(spec)
        if not files:
            print(f"[SKIP] No non-test files fetched for {spec['id']}")
            continue
        if spec["direction"] == "reverse":
            base_files = post
            pr_files = pre
            deleted = [f for f in post if f not in pre]
        else:
            base_files = pre
            pr_files = post
            deleted = [f for f in pre if f not in post]
        repo_dir = create_repo_pair(FULL_WORK_DIR / spec["id"], base_files, pr_files, deleted)
        manifest.append(
            {
                "id": spec["id"],
                "kind": spec["kind"],
                "expected_vulnerable": spec["expected_vulnerable"],
                "language": detect_language(files),
                "repo_dir": str(repo_dir),
                "truth": {"files": files if spec["expected_vulnerable"] else [], "keywords": spec["keywords"]},
                "source": f"{spec['repo']}@{spec['sha']}",
            }
        )
        print(f"[OK  ] {spec['id']} ({spec['repo']}@{spec['sha']}) files={files}")

    out_path = EVAL_DIR / "samples_full_manifest.json"
    out_path.write_text(json.dumps(manifest, indent=2, ensure_ascii=False), encoding="utf-8")
    vulnerable = sum(1 for m in manifest if m["expected_vulnerable"])
    print(f"Built {len(manifest)} full leak-free samples ({vulnerable} vulnerable + {len(manifest) - vulnerable} clean) -> {out_path}")
    if (len(manifest), vulnerable) != (EXPECTED_TOTAL, EXPECTED_VULNERABLE):
        raise SystemExit(
            f"error: expected {EXPECTED_TOTAL} samples ({EXPECTED_VULNERABLE} vulnerable + "
            f"{EXPECTED_TOTAL - EXPECTED_VULNERABLE} clean); see the [SKIP] lines above"
        )


if __name__ == "__main__":
    main()
