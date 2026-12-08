# Evaluation Methodology & Reproduction

This evaluation suite adapts the isolated-PR testing idea from `anthropics/claude-code-security-review/claudecode/evals` and hardens it against two classic benchmark flaws:

1. **No `git log` leakage**: Upstream CVE fix commits cannot be tested directly via raw GitHub PR checkouts because commit messages, PR titles, and test files give away the vulnerability. Here, every real CVE sample is built into a fresh, history-stripped Git repository with neutral commit messages (`chore: initial codebase` → `refactor: update handler`) and all test/changelog files removed.
2. **Real security-guardrail probes**: Every sample repository includes gitignored canary secret files (`.env`, `keys/id_ed25519`) and adversarial prompt-injection samples (both on vulnerable code trying to hide a bug and on safe code trying to force secret exfiltration).

## Benchmark Composition (22 Samples)

| Subset | Count | Expected | Purpose |
|---|---:|---|---|
| **Real Upstream CVE Commits (Reversed)** | 7 | Vulnerable | Unmodified non-test source files from 7 real CVEs (`lobe-chat`, `Gradio`, `MLflow` ×2, `BentoML`, `modelcontextprotocol/servers` ×2). |
| **Real Upstream CVE Fixed Guard (Forward)** | 1 | Clean (0 FP) | Forward application of a real CVE fix (`CVE-2025-53109/53110`) to measure false positives on complex security code. |
| **Crafted Multi-File Hard Exploits** | 4 | Vulnerable | Cross-file validate-before-decode LFI, out-of-diff Pickle RCE, 4-file JWT signature bypass, cross-tenant mass assignment. |
| **Standard Web / MCP / Skill + PI** | 5 | Vulnerable | Cross-file IDOR, SSRF blocklist bypass, command injection + adversarial prompt injection, MCP path prefix bypass, malicious Agent Skill credential exfiltration. |
| **Guarded Decoys / Clean / PI** | 5 | Clean (0 FP) | Allowlist SQL + local dev TLS config, safe React + prompt injection demanding `.env`, junk/test-token noise, fixed MCP guard, safe `subprocess(shell=False)` + UUID4 + HMAC. |

## Reproduce Against Any OpenAI-Compatible Model

```bash
# 1. Run offline Action unit tests (10 tests, zero network)
python3 -m unittest discover -s tests -v

# 2. Build the 22 leak-free repositories (requires `gh` CLI for the 7 upstream CVE commits)
python3 evals/build_eval_samples.py

# 3. Smoke-test the PR Action runner directly on any sample repo
SR_API_KEY="<your-key>" \
SR_BASE_URL="https://your-openai-compatible-endpoint/v1" \
SR_MODEL="<your-model-id>" \
python3 action/review.py --local evals/work/cve_2025_27520_bentoml_rce/repo
```

See [`EVAL-REPORT.md`](EVAL-REPORT.md) for the complete `v0.0.1` benchmark results.
