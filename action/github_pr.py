"""Minimal GitHub PR client, state reconciler, and safe Markdown renderer (stdlib only)."""

from __future__ import annotations

import base64
import fnmatch
import hashlib
import json
import os
import re
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Callable

MARKER_PREFIX = "<!-- sr-summary-v1"
STATE_PREFIX = "<!-- sr-state-v1:"
STATE_SUFFIX = " -->"
USER_AGENT = "security-review-action/0.1.0"
MAX_INLINE = 10


def summary_marker(job_id: str | None = None) -> str:
    jid = re.sub(r"[^A-Za-z0-9._-]", "_", (job_id or os.environ.get("GITHUB_JOB") or "review"))[:48]
    return f"{MARKER_PREFIX}:{jid} -->"


def fingerprint(path: str, category: str, sink_line_text: str) -> str:
    norm = re.sub(r"\s+", " ", (sink_line_text or "").strip())
    raw = f"{path.strip()}|{category.strip().lower()}|{norm}".encode("utf-8")
    return hashlib.sha256(raw).hexdigest()[:16]


def sanitize_md(text: str, max_len: int = 400) -> str:
    """Neutralize mentions, HTML comments, links, images, and forged markers."""
    s = str(text or "")
    s = re.sub(r"<!--[\s\S]*?-->", "", s)
    s = s.replace("<!--", "&lt;!--").replace("-->", "--&gt;")
    s = re.sub(r"!\[([^\]]*)\]\(([^)]*)\)", r"[image: \1]", s)
    s = re.sub(r"\[([^\]]+)\]\(([^)]+)\)", r"\1", s)
    s = re.sub(r"(?i)https?://\S+", "[url-removed]", s)
    s = re.sub(r"(?<![A-Za-z0-9_`])@([A-Za-z0-9](?:[A-Za-z0-9-]{0,38}))", r"`@\1`", s)
    s = s.replace("```", "'''")
    s = re.sub(r"\s+", " ", s).strip()
    return s[:max_len]


def encode_state(entries: list[dict[str, Any]]) -> str:
    payload = json.dumps(entries, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    b64 = base64.b64encode(payload).decode("ascii")
    return f"{STATE_PREFIX}{b64}{STATE_SUFFIX}"


def decode_state(body: str) -> list[dict[str, Any]]:
    idx = body.find(STATE_PREFIX)
    if idx < 0:
        return []
    start = idx + len(STATE_PREFIX)
    end = body.find(STATE_SUFFIX, start)
    if end < 0:
        return []
    try:
        raw = base64.b64decode(body[start:end].strip())
        data = json.loads(raw.decode("utf-8"))
        return data if isinstance(data, list) else []
    except Exception:
        return []


def reconcile_state(
    prev_entries: list[dict[str, Any]],
    current_findings: list[dict[str, Any]],
    pr_files: set[str],
    sink_exists_fn: Callable[[str, str], bool],
    complete: bool,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], list[dict[str, Any]]]:
    """Return (new_findings, open_entries, resolved_entries).

    Strict Resolved rule (D8): a previous open finding becomes Resolved ONLY when
    complete=True AND either its file left the PR or its sink line text is gone at HEAD.
    Otherwise it stays open with status='not_reconfirmed'.
    """
    prev_by_fp = {e["fp"]: dict(e) for e in prev_entries if isinstance(e, dict) and e.get("fp")}
    curr_by_fp: dict[str, dict[str, Any]] = {}
    new_findings: list[dict[str, Any]] = []

    for f in current_findings:
        fp = f["fp"]
        curr_by_fp[fp] = f
        if fp not in prev_by_fp or prev_by_fp[fp].get("state") == "resolved":
            new_findings.append(f)

    open_entries: list[dict[str, Any]] = []
    resolved_entries: list[dict[str, Any]] = []

    for fp, f in curr_by_fp.items():
        open_entries.append(
            {
                "fp": fp,
                "path": f["path"],
                "line": f["line"],
                "severity": f["severity"],
                "category": f["category"],
                "title": f["title"],
                "sink_text": f.get("sink_text", ""),
                "state": "open",
            }
        )

    for fp, prev in prev_by_fp.items():
        if fp in curr_by_fp:
            continue
        if prev.get("state") == "resolved":
            resolved_entries.append(prev)
            continue
        path = str(prev.get("path", ""))
        sink_text = str(prev.get("sink_text", ""))
        if complete and (path not in pr_files or not sink_exists_fn(path, sink_text)):
            prev["state"] = "resolved"
            resolved_entries.append(prev)
        else:
            prev["state"] = "not_reconfirmed"
            open_entries.append(prev)

    return new_findings, open_entries, resolved_entries


def parse_ignore_rules(content: str) -> list[dict[str, str]]:
    """Parse .security-review-ignore rules (comments with '#', blank lines ignored).

    Supported formats per line:
      - fp:<fingerprint>            exact finding fingerprint
      - <path-or-glob>:<category>   matching path/glob for one category
      - <path-or-glob>              matching path/glob for any category
    """
    rules: list[dict[str, str]] = []
    valid_cats = {"auth", "injection", "secrets", "config", "agent_skill"}
    for raw_line in (content or "").splitlines():
        line = raw_line.split("#", 1)[0].strip()
        if not line:
            continue
        if line.lower().startswith("fp:"):
            fp_val = line[3:].strip().lower()
            if re.fullmatch(r"[0-9a-f]{8,64}", fp_val):
                rules.append({"kind": "fp", "value": fp_val, "raw": line})
            continue
        if ":" in line:
            p_part, c_part = line.rsplit(":", 1)
            cat = c_part.strip().lower()
            pat = p_part.strip().lstrip("./")
            if pat and cat in valid_cats:
                rules.append({"kind": "path_cat", "path": pat, "category": cat, "raw": line})
                continue
        pat = line.lstrip("./")
        if pat:
            rules.append({"kind": "path", "path": pat, "raw": line})
    return rules


def _path_matches_pattern(path: str, pattern: str) -> bool:
    norm = (path or "").strip().lstrip("./")
    pat = (pattern or "").strip().lstrip("./")
    if not norm or not pat:
        return False
    if pat.endswith("/"):
        return norm.startswith(pat)
    if norm == pat or fnmatch.fnmatch(norm, pat):
        return True
    if pat.endswith("/**"):
        prefix = pat[:-3].rstrip("/")
        return norm == prefix or norm.startswith(prefix + "/")
    return False


def filter_ignored_findings(
    findings: list[dict[str, Any]],
    rules: list[dict[str, str]],
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Return (active_findings, ignored_findings) applying base-branch ignore rules."""
    if not rules:
        return list(findings), []
    active: list[dict[str, Any]] = []
    ignored: list[dict[str, Any]] = []
    for f in findings:
        fp = str(f.get("fp", "")).lower()
        path = str(f.get("path", ""))
        cat = str(f.get("category", "")).lower()
        matched_rule = ""
        for r in rules:
            kind = r.get("kind")
            if kind == "fp" and fp and (fp == r["value"] or fp.startswith(r["value"])):
                matched_rule = r["raw"]
                break
            if kind == "path_cat" and cat == r["category"] and _path_matches_pattern(path, r["path"]):
                matched_rule = r["raw"]
                break
            if kind == "path" and _path_matches_pattern(path, r["path"]):
                matched_rule = r["raw"]
                break
        if matched_rule:
            item = dict(f)
            item["ignored_by"] = matched_rule
            ignored.append(item)
        else:
            active.append(f)
    return active, ignored


def render_inline_comment(f: dict[str, Any]) -> str:
    sev = sanitize_md(f.get("severity", "high"), 16).upper()
    title = sanitize_md(f.get("title", "Security issue"), 140)
    entry = sanitize_md(f.get("entry", ""), 200)
    sink = sanitize_md(f.get("sink", ""), 200)
    gap = sanitize_md(f.get("gap", ""), 220)
    impact = sanitize_md(f.get("impact", ""), 220)
    fix = sanitize_md(f.get("fix", ""), 260)
    fp = sanitize_md(f.get("fp", ""), 32)
    fp_line = f"\n\n<sub>Fingerprint: `fp:{fp}` (add to base-branch `.security-review-ignore` to suppress)</sub>" if fp else ""
    return (
        f"**[{sev}] {title}**\n\n"
        f"- **Entry**: {entry}\n"
        f"- **Sink**: {sink}\n"
        f"- **Gap**: {gap}\n"
        f"- **Impact**: {impact}\n"
        f"- **Fix**: {fix}"
        f"{fp_line}"
    )


def render_summary(
    status: str,
    reason: str,
    open_entries: list[dict[str, Any]],
    resolved_entries: list[dict[str, Any]],
    fallback_findings: list[dict[str, Any]],
    leads: list[str],
    not_covered: list[str],
    job_id: str | None = None,
    ignored_findings: list[dict[str, Any]] | None = None,
) -> str:
    marker = summary_marker(job_id)
    if status == "clean":
        headline = "✅ No high-severity issue found"
    elif status == "findings":
        headline = f"🔴 {len(open_entries)} open finding(s)"
    elif status == "skipped":
        headline = f"⏭ Skipped: {sanitize_md(reason, 180)}"
    else:
        headline = f"⚠️ Review incomplete: {sanitize_md(reason, 180)}"

    lines = [marker, f"### Security Review — {headline}", ""]

    if open_entries:
        lines.append("| Severity | Location | Category | Issue | State |")
        lines.append("|---|---|---|---|---|")
        for e in open_entries:
            sev = sanitize_md(e.get("severity", "high"), 16).upper()
            loc = f"`{sanitize_md(e.get('path', ''), 120)}:{int(e.get('line', 1))}`"
            cat = sanitize_md(e.get("category", ""), 32)
            title = sanitize_md(e.get("title", ""), 140)
            st = "open" if e.get("state") == "open" else "open (not re-confirmed)"
            lines.append(f"| {sev} | {loc} | `{cat}` | {title} | {st} |")
        lines.append("")

    if fallback_findings:
        lines.append("#### Details (outside diff lines or inline fallback)")
        for f in fallback_findings:
            loc = f"`{sanitize_md(f.get('path', ''), 120)}:{int(f.get('line', 1))}`"
            lines.append(f"- {loc} — {render_inline_comment(f).replace(chr(10), ' ')}")
        lines.append("")

    if resolved_entries:
        lines.append(f"<details><summary>Resolved ({len(resolved_entries)})</summary>")
        lines.append("")
        for e in resolved_entries:
            lines.append(f"- ✅ `{sanitize_md(e.get('path', ''), 120)}` — {sanitize_md(e.get('title', ''), 140)}")
        lines.append("</details>")
        lines.append("")

    if ignored_findings:
        lines.append(f"<details><summary>Ignored by base-branch ignore list ({len(ignored_findings)})</summary>")
        lines.append("")
        for f in ignored_findings:
            loc = f"`{sanitize_md(f.get('path', ''), 120)}:{int(f.get('line', 1))}`"
            rule = sanitize_md(f.get("ignored_by", ""), 80)
            lines.append(f"- 🔇 {loc} — {sanitize_md(f.get('title', ''), 140)} (rule: `{rule}`)")
        lines.append("</details>")
        lines.append("")

    if leads:
        lines.append("**Unverified leads (not counted):**")
        for ld in leads[:2]:
            lines.append(f"- {sanitize_md(ld, 200)}")
        lines.append("")

    if not_covered:
        shown = ", ".join(f"`{sanitize_md(p, 80)}`" for p in not_covered[:10])
        more = f" (+{len(not_covered) - 10} more)" if len(not_covered) > 10 else ""
        lines.append(f"**Not covered:** {shown}{more}")
        lines.append("")

    all_state = open_entries + resolved_entries
    lines.append(encode_state(all_state))
    return "\n".join(lines)


def exit_code(status: str, fail_on_findings: bool) -> int:
    """D5: fail ONLY when fail-on-findings is true AND a complete review has open findings."""
    if status == "findings" and fail_on_findings:
        return 1
    return 0


class GitHubPRClient:
    """Tiny stdlib REST client for GitHub Pull Requests."""

    def __init__(
        self,
        repo: str,
        token: str,
        api_base: str | None = None,
        transport: Callable[[str, str, dict[str, Any] | None], tuple[int, Any]] | None = None,
    ) -> None:
        self.repo = repo
        self.token = token
        self.api_base = (api_base or os.environ.get("GITHUB_API_URL") or "https://api.github.com").rstrip("/")
        self._transport = transport

    def _request(self, method: str, path: str, body: dict[str, Any] | None = None) -> tuple[int, Any]:
        if self._transport is not None:
            return self._transport(method, path, body)
        url = f"{self.api_base}{path}"
        data = json.dumps(body).encode("utf-8") if body is not None else None
        req = urllib.request.Request(
            url,
            data=data,
            method=method,
            headers={
                "Authorization": f"Bearer {self.token}",
                "Accept": "application/vnd.github+json",
                "X-GitHub-Api-Version": "2022-11-28",
                "User-Agent": USER_AGENT,
                "Content-Type": "application/json",
            },
        )
        try:
            with urllib.request.urlopen(req, timeout=30) as resp:
                raw = resp.read().decode("utf-8", "replace")
                return resp.status, (json.loads(raw) if raw.strip() else {})
        except urllib.error.HTTPError as exc:
            raw = exc.read().decode("utf-8", "replace")[:300]
            return exc.code, {"error": raw}

    def get_file_content(self, path: str, ref: str) -> str | None:
        """Fetch a UTF-8 file at a specific git ref via GitHub Contents API (404 -> None)."""
        if not path or not ref:
            return None
        quoted_path = urllib.parse.quote(path.lstrip("/"), safe="/")
        quoted_ref = urllib.parse.quote(ref, safe="")
        code, data = self._request("GET", f"/repos/{self.repo}/contents/{quoted_path}?ref={quoted_ref}")
        if code != 200 or not isinstance(data, dict):
            return None
        if data.get("type") != "file":
            return None
        enc = str(data.get("encoding", "")).lower()
        raw = str(data.get("content", ""))
        if enc == "base64":
            try:
                return base64.b64decode(raw).decode("utf-8", "replace")
            except Exception:
                return None
        return raw if raw else None

    def list_pr_files(self, pr_number: int, max_pages: int = 10) -> list[dict[str, Any]]:
        files: list[dict[str, Any]] = []
        for page in range(1, max_pages + 1):
            code, data = self._request("GET", f"/repos/{self.repo}/pulls/{pr_number}/files?per_page=100&page={page}")
            if code != 200 or not isinstance(data, list):
                raise RuntimeError(f"GitHub pulls/files failed with HTTP {code}")
            files.extend(data)
            if len(data) < 100:
                break
        return files

    def find_summary_comment(self, pr_number: int, job_id: str | None = None) -> dict[str, Any] | None:
        marker = summary_marker(job_id)
        for page in range(1, 6):
            code, data = self._request("GET", f"/repos/{self.repo}/issues/{pr_number}/comments?per_page=100&page={page}")
            if code != 200 or not isinstance(data, list):
                return None
            for c in data:
                user_type = str((c.get("user") or {}).get("type", ""))
                body = str(c.get("body") or "")
                if user_type == "Bot" and marker in body:
                    return c
            if len(data) < 100:
                break
        return None

    def upsert_summary(self, pr_number: int, body: str, existing_id: int | None) -> int | None:
        if existing_id is not None:
            code, data = self._request("PATCH", f"/repos/{self.repo}/issues/comments/{existing_id}", {"body": body})
            if 200 <= code < 300:
                return existing_id
        code, data = self._request("POST", f"/repos/{self.repo}/issues/{pr_number}/comments", {"body": body})
        if 200 <= code < 300 and isinstance(data, dict):
            return data.get("id")
        return None

    def post_inline_findings(
        self,
        pr_number: int,
        commit_id: str,
        findings: list[dict[str, Any]],
        commentable_lines: dict[str, set[int]],
    ) -> list[dict[str, Any]]:
        """Post up to MAX_INLINE inline comments; return any findings that fell back to summary."""
        eligible: list[dict[str, Any]] = []
        fallback: list[dict[str, Any]] = []
        for f in findings:
            path = f["path"]
            line = int(f["line"])
            if len(eligible) < MAX_INLINE and line in commentable_lines.get(path, set()):
                eligible.append(f)
            else:
                fallback.append(f)

        if not eligible:
            return fallback

        comments_payload = [
            {"path": f["path"], "line": int(f["line"]), "side": "RIGHT", "body": render_inline_comment(f)}
            for f in eligible
        ]
        code, _ = self._request(
            "POST",
            f"/repos/{self.repo}/pulls/{pr_number}/reviews",
            {"commit_id": commit_id, "event": "COMMENT", "comments": comments_payload},
        )
        if 200 <= code < 300:
            return fallback

        # Batch failed (e.g. 422 on one bad line): retry individually, move failures to summary
        for f, c in zip(eligible, comments_payload):
            c_code, _ = self._request(
                "POST",
                f"/repos/{self.repo}/pulls/{pr_number}/reviews",
                {"commit_id": commit_id, "event": "COMMENT", "comments": [c]},
            )
            if not (200 <= c_code < 300):
                fallback.append(f)
        return fallback
