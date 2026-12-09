# `/security-review` (`v0.1.0`)

Lightweight, read-only pre-launch security review for coding agents and GitHub Pull Requests — **single rule source, zero third-party dependencies**.

- **Local Skill (`skills/security-review/SKILL.md`)**: 1 command, 1 Markdown file (110 lines), read-only diff/path audit with optional one-click minimal fix.
- **PR GitHub Action (`action.yml`)**: 3-file stdlib-only composite action (`action.yml` + `action/review.py` + `action/github_pr.py`) reading the exact same `SKILL.md` rules at runtime, with deterministic `file:line` evidence gating and single-comment in-place updates.
- **Reproducible Evaluation (`evals/`)**: 30 leak-free multi-file repos (20 vulnerable + 10 clean, including 7 real upstream CVE commits, in Python / TypeScript / Go / Java) with a one-command scored runner. Full benchmark report: [`evals/EVAL-REPORT.md`](evals/EVAL-REPORT.md).

---

## 1. Local Skill (Pre-Launch Interactive Audit)

### Install

```bash
# Option 1: Agent Skills CLI
npx skills add ViryaZheng/security-review

# Option 2: One-line script (writes to ~/.claude/skills and ~/.agents/skills)
curl -fsSL https://raw.githubusercontent.com/ViryaZheng/security-review/main/install.sh | bash

# Option 3: Plugin Marketplace
/plugin marketplace add ViryaZheng/security-review
```

### Usage

```text
/security-review                 # Audit current branch diff (or working tree)
/security-review src/auth/       # Audit a specific directory, file, or module
```

- In OpenAI Codex, invoke via `$security-review` (or `/skills`).
- When findings are reported, reply **“修”** (or **“修 1 3”**) to apply minimal patches and get a standalone verification command.

---

## 2. GitHub Action (Automated PR Security Gate)

Add `.github/workflows/security-review.yml` (17 lines) and configure `SECURITY_REVIEW_API_KEY` (Secret), `SECURITY_REVIEW_BASE_URL` (Variable), and `SECURITY_REVIEW_MODEL` (Variable):

```yaml
name: Security Review
on: pull_request
permissions: { contents: read, pull-requests: write }
concurrency: { group: "security-review-${{ github.ref }}", cancel-in-progress: true }
jobs:
  review:
    if: github.event.pull_request.head.repo.full_name == github.repository
    runs-on: ubuntu-latest
    timeout-minutes: 10
    steps:
      - uses: actions/checkout@v4
        with: { ref: "${{ github.event.pull_request.head.sha }}", persist-credentials: false }
      - uses: ViryaZheng/security-review@v0.1.0
        with:
          api-key: ${{ secrets.SECURITY_REVIEW_API_KEY }}
          base-url: ${{ vars.SECURITY_REVIEW_BASE_URL }}
          model: ${{ vars.SECURITY_REVIEW_MODEL }}
```

### Inputs & Behavior
- `api-key` *(required)*, `base-url` *(required, OpenAI-compatible URL before `/chat/completions`)*, `model` *(required — use a fast model for synchronous PR gates)*.
- `tool-mode` *(optional, default `json`)*: `json` (universal prompt-JSON protocol) or `tools` (native OpenAI function calling with automatic fallback).
- `ignore-file` *(optional, default `.security-review-ignore`)*: suppression rules (`fp:<fingerprint>`, `<path-or-glob>`, `<path>:<category>`) read **strictly from the PR base branch**, never from the untrusted PR head.
- `extra-body` *(optional JSON, default `{}`)*: merged into each chat request (use this if your endpoint requires an explicit reasoning-effort field).
- `timeout-seconds` *(optional, default `300`)*, `fail-on-findings` *(optional, default `false` — comments only)*.
- **Safe failure mode**: Only fails the job when `fail-on-findings: true` AND a complete review has open findings. Refused fork PRs, rate limits, timeouts, or bad JSON exit `0` with status `skipped` / `incomplete` so normal CI is never broken.
- **Need a deeper scheduled/path-filtered review?** Add a second job using the same `ViryaZheng/security-review@v0.1.0` with a deeper `model`, `timeout-seconds: 900`, and workflow `paths:` filters. Each job maintains its own summary comment keyed by `GITHUB_JOB`.

### Robustness Guardrails
- Refuses `pull_request_target` and external fork PRs before any model call; never executes PR code.
- Read-only tools (`read_file`, `grep`, `list_dir`) read git objects at `HEAD` via `git show`/`git grep`/`git ls-tree` (no working-tree reads, symlink/path-traversal proof) and block `.env*`, private keys, and credential files.
- Prompt-injection isolation via per-run random-nonce untrusted tags; sanitized Markdown output; 0-token deterministic `file:line` evidence gate; automatic 422 fallback to summary; single in-place `PATCH` summary comment.

---

## 3. Live Demo & Case Study

See the full end-to-end walkthrough (from one-line Skill install → local `/security-review` → verified minimal patch → live GitHub Actions PR gate): [`docs/PRELAUNCH-DEMO.md`](docs/PRELAUNCH-DEMO.md) and live PR **[`ViryaZheng/security-review-demo#1`](https://github.com/ViryaZheng/security-review-demo/pull/1)**.

**Push 1 — Cross-file IDOR caught inline on `routes/orders.py:17` (`1m20s` total runner time):**

![Live PR Inline Review Comment](docs/images/pr_demo_1_inline.png)

**Push 2 — Fix pushed → same Summary comment updated in-place to `Resolved (1)` (`26s` total runner time):**

![Live PR Resolved Summary](docs/images/pr_demo_2_resolved.png)

---

## 4. Evaluation & Verification

- Evaluation methodology, scoring rules & reproduction guide (30 samples): [`evals/README.md`](evals/README.md)
- Full benchmark report (22-sample Skill benchmark + 30-sample multi-language Action benchmark): [`evals/EVAL-REPORT.md`](evals/EVAL-REPORT.md)
- Offline unit tests (no external network, stdlib `unittest`): `python3 -B -m unittest discover -s tests -v`

```bash
# Set SR_API_KEY, SR_BASE_URL and SR_MODEL (any OpenAI-compatible endpoint), then:
python3 evals/build_eval_samples.py                                        # build the 30 sample repos
python3 evals/run_eval.py --suite all --workers 4 --output-dir ./eval_results   # run and score the full suite
python3 evals/run_eval.py --pr owner/repo#123 --output-dir ./eval_results       # evaluate one real GitHub PR
```

## Scope

- **In scope**: Auth/IDOR, injection/RCE/SSRF/path traversal/XSS, hardcoded secrets & sensitive data exposure, dangerous configs, and Agent Skill/MCP contract violations.
- **Out of scope**: Dependency CVE scanning (SCA), full-repository historical audits, and runtime/infrastructure penetration testing.

## License

MIT
