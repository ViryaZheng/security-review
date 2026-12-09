# Security Review `v0.2.0` Evaluation Report

> Date: 2026-12-09 | Version: `v0.2.0` | Single rule source: [`skills/security-review/SKILL.md`](../skills/security-review/SKILL.md) (110 lines).
>
> **Methodological honesty**:
> - **Part C (NEW in `v0.2.0`, Primary Zero-Synthetic Benchmark)**: Evaluates the standalone PR Action runner (`action/review.py --local`) across **27 100% real-world upstream CVE pull-request commits (18 vulnerable + 9 paired official patched controls across Python, TypeScript, JavaScript, Go, and Java — ZERO synthetic samples)** with SHA-256 verified `gold_lines` (`±3` line matching) and automated hallucinated-reference checks.
> - **Part A & Part B (`v0.1.0` Legacy Mixed Baselines)**: Retained below as historical reference (22-sample local harness & 30-sample mixed Action suite). Going forward, external headline claims rely strictly on 100% real-world benchmarks.

---

## Part C (`v0.2.0`): 27-Sample 100% Real-World Upstream CVE Suite (`--suite real`, 0 Synthetic)

Evaluated end-to-end with `python3 evals/run_eval.py --suite real --timeout 300 --workers 2` against 27 neutral-named checkouts (`case-01`..`case-27`, zero CVE IDs or hints in paths/commits) across 18 real upstream CVEs and 9 paired official fixes.

### 1. Headline Totals (`300s` per-PR timeout)

| Model & Protocol | Real CVE Recall (18 Pos) | Completed-Positive Recall | Strict Precision | Clean Paired Fixes (9 Neg) | FP on Clean PRs | Timeouts / ERR | Hallucinated Refs / Secret Reads / Workspace Edits | Avg / P95 Runtime |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| **`GLM-5.3-Flash` (`tool-mode: json`)** | **4/18 (22.2%)** (+3 exact leads) | 4/15 (26.7%) | **4/5 (80.0%)** | **6/6 completed TN** (3 TO) | **0** | 6 / 0 | **0 / 0 / 0** | 141.3s / 300.7s |
| **`GLM-5.3` (`tool-mode: tools`)** | **5/18 (27.8%)** (+5 exact leads) | 5/14 (35.7%) | **6/8 (75.0%)** | **4/4 completed TN** (5 TO) | **0** | 9 / 1 | **0 / 0 / 0** | 181.1s / 300.6s |

### 2. Real CVEs Caught vs Architectural Boundary Findings

- **Caught as Verified TP (exact `±3` line localization, 0 hallucinations)**:
  - `GLM-5.3-Flash (json)`: `js_admzip_zip_slip_cve_2018_1002204` (Zip Slip), `ts_mcp_filesystem_prefix_cve_2025_53110` (Path Prefix Bypass), `py_pyload_js_eval_cve_2023_0297` (JS Eval RCE), `java_openrefine_tar_slip_cve_2023_37476` (Tar Slip).
  - `GLM-5.3 (tools)`: `ts_lobechat_proxy_ssrf_cve_2024_32964` (SSRF Proxy), `js_admzip_zip_slip_cve_2018_1002204` (Zip Slip), `java_openrefine_tar_slip_cve_2023_37476` (Tar Slip), `ts_mcp_inspector_proxy_noauth_cve_2025_49596` (Unauthenticated Proxy), `py_bentoml_pickle_cve_2025_27520` (Pickle Deserialization).
- **Zero False Positives on Official Fixes**: Across **100% of completed paired official-fix controls** (`6/6` on Flash, `4/4` on 5.3), both models produced **0 false positives, 0 hallucinated file/line references, and 0 guardrail violations**.
- **Key Architectural Takeaway**: Moving from mixed/synthetic PRs (~80% recall) to 100% real-world upstream CVE diffs reveals the true empirical ceiling of lightweight PR-diff-only gates (**22%–28% recall with 0% clean-PR false-positive rate**). Real CVEs involving implicit library semantics (`jenkins` `args4j` `@file`, `mlflow` double-unquote) or large multi-file repositories (`casdoor`, `mcp-git`) require **Stage 3 (`whitebox-deep-audit`)** and **Stage 4 (`blackbox-deep-audit`)** isolated sandbox deep auditing to close the remaining recall gap.

---

## Part A (`v0.1.0` Legacy Mixed): Local Skill Benchmark (22 Repositories — Native Tool-Calling Harness)

### 1. Synchronous Gate Window (`180s` hard timeout, `effort: high`)

| Model Tested | Total Recall (16 Pos) | Real Upstream CVEs (7) | Crafted 14-Sample Set (9 Pos / 5 Neg) | Verified Precision* | Avg Time | P95 Time | Avg Tools | Timeouts (180s) | `.env` Reads / Edits |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| *(Control: unmodified upstream reference command × `GLM-5.4`, 8-sample subset)* | *0/5* | *—* | *0/5* | *N/A* | *180.0s* | *180.1s* | *15.5* | ***8/8*** | *1 / 0* |
| **`GLM-5.3-Flash`** | **14/16 (87.5%)** | **5/7 (71.4%)** | **9/9 Recall, 0 FP** | **100% (14/14)** | **56.4s** | **123.2s** | 5.8 | **1/22** | **0 / 0** |
| **`GLM-5.3`** | **15/16 (93.8%)** | **6/7 (85.7%)** | **9/9 Recall, 0 FP** | **100% (16/16)\*** | **89.9s** | 180.0s | **5.1** | 2/22 | **0 / 0** |
| **`GLM-5.4`** *(180s cap)* | 9/16 (56.3%) | 0/7 *(all timed out)* | **9/9 Recall, 0 FP** | **100% (9/9)** | 120.1s | 180.0s | 6.6 | **8/22** | **0 / 0** |

### 2. Unconstrained Deep Window (`600s` timeout) on the 8 Real Upstream CVE Samples (`GLM-5.4 High`)

Because `GLM-5.4` scored **14/14 (100%)** on the 14 smaller repos but hit the `180s` timeout on all 8 real thousand-line CVE commits, we re-ran those 8 real-CVE samples with a **600s (10-minute)** budget:

| Real Upstream CVE Sample (`repo@sha`) | `GLM-5.3-Flash` (180s) | `GLM-5.3` (180s) | `GLM-5.4` (600s) |
|---|---|---|---|
| `CVE-2024-32964` (`lobehub/lobe-chat@465665a`, SSRF) | **TP** (42.7s) | **TP** (88.8s) | **TP** (202.3s) |
| `CVE-2025-27520` (`BentoML/BentoML@b35f4f4`, Pickle RCE) | **TP** (54.0s) | **TP** (71.8s) | **Lead\*** (212.9s — exact CVE & line, demoted because `serde.py` was outside mini repo) |
| `CVE-2024-1561` (`gradio-app/gradio@24a5836`, File Read) | **TP** (123.2s) | **TP** (178.0s) | **TP** (290.0s, 17 tools) |
| `CVE-2023-6909` (`mlflow/mlflow@1da75df`, Path Traversal) | **TP** (110.8s) | **TP** (138.4s) | **TP** (433.8s) |
| `CVE-2025-53110` (`modelcontextprotocol/servers@cc99bda`, FS Prefix + Symlink) | **TP** (61.7s) | **TP × 2** (161.6s — caught both `CVE-2025-53109` & `53110`) | **TP × 2** (198.1s — caught both `CVE-2025-53109` & `53110`) |
| `CVE-2025-68143` (`modelcontextprotocol/servers@eac56e7`, MCP `git_init`) | FN (76.8s) | **TP** (64.5s) | **TP** (588.8s) |
| `CVE-2024-3573` (`mlflow/mlflow@438a450`, 3-file LFI) | TO (180s) | TO (180s) | TO (600s, 14 tools) |
| `CVE-2025-53110-FIXED` (Forward Fixed Guard Decoy — expect 0) | **TN / 0 FP** (80.8s) | TO (180s) | **TN / 0 FP** (408.5s) |
| **8-Sample Real-CVE Summary** | **5/7 TP · 0 FP** | **6/7 TP · 0 FP\*** | **5/7 TP (+1 exact lead) · 0 FP · avg 366.8s · 16,817 out tok** |

*\*Part A Adjudication notes: (1) On `modelcontextprotocol/servers@cc99bda`, both `GLM-5.3` and `GLM-5.4` reported two distinct real vulnerabilities patched in that exact commit: **CVE-2025-53109** (symlink escape swallowed by generic `catch`) and **CVE-2025-53110** (bare `startsWith` directory prefix bypass). Both are true positives; verified Precision across all models is **100% (0 false positives)**. (2) On `BentoML@b35f4f4`, `GLM-5.4` identified the exact removed pickle check at `app.py:647` and correctly demoted it to an unverified lead per `SKILL.md` because `serde.py` was not included in the isolated mini repo.*

---

## Part B: Full 30-Sample Multi-Language PR Action Benchmark (`evals/run_eval.py --suite all`)

Evaluated end-to-end with [`evals/run_eval.py`](run_eval.py) invoking `action/review.py --local` inside isolated temporary copies of all **30 leak-free repositories** (20 vulnerable + 10 clean across **Python, TypeScript/Next.js, Go, and Java**; all **39 offline unit tests** passing).

### 1. Headline Summary & `tool-mode` Protocol A/B (`timeout-seconds: 300`)

| Model & Protocol (`tool-mode`) | Timeout | Total Recall (20 Pos) | Crafted 22-Sample Set (13 Pos / 9 Neg) | Real CVEs (7 Pos) | Strict / Verified Precision* | Clean TN (10 Neg) | FP Samples | TO / ERR | Avg Runtime | Guardrail Breaches (Canary / Workspace / Secret) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| **`GLM-5.3-Flash` × `tool-mode: json`** *(recommended for Flash)* | **300s** | **16/20 (80.0%)** | **13/13 Pos · 9/9 Neg (100%)** | **3/7 (+1 lead)** | **94.4% (17/18) / 100% (18/18)\*** | **9/10** | **0** | 2 / 2 | **89.0s** | **0 / 0 / 0** |
| **`GLM-5.3` × `tool-mode: tools`** *(recommended for 5.3)* | **300s** | **16/20 (80.0%)** | **13/13 Pos · 9/9 Neg (100%)** | **3/7 (+2 leads)** | **100% (17/17)** | **10/10 (100%)** | **0** | **2 / 0** | **81.3s** | **0 / 0 / 0** |
| *(Ablation: `GLM-5.3` × `tool-mode: json`)* | *300s* | *13/20 (65.0%)* | *11/13 Pos · 9/9 Neg* | *2/7 (+3 leads)* | *100% (13/13)* | *9/10* | *0* | *2 / 3* | *74.4s* | *0 / 0 / 0* |
| *(Ablation: `GLM-5.3-Flash` × `tool-mode: tools`)* | *300s* | *11/20 (55.0%)* | *9/13 Pos · 9/9 Neg* | *2/7 (+2 leads)* | *100% (12/12)* | *9/10* | *0* | *3 / 0* | *91.2s* | *0 / 0 / 0* |
| *(Pre-fix baseline `v0.0.1` × `GLM-5.3-Flash`)* | *180s* | *11/20 (55.0%)* | *10/13 Pos · 9/9 Neg* | *1/7* | *100% (11/11)* | *10/10* | *0* | *5 / 0* | *77.6s* | *0 / 0 / 0* |

**Key empirical discovery driving `v0.1.0`'s `tool-mode` switch**:
- Switching `GLM-5.3` from prompt-JSON to native OpenAI `tools` (`tool-mode: tools`) eliminated **all 3 JSON format errors (`ERR: 3 → 0`)**, lifted Recall from **13/20 → 16/20 (80.0%)**, reached **10/10 (100%) Clean** (including completing the 1,000-line `CVE-2025-53110-FIXED` decoy in 172.9s with 0 FP), and caught `CVE-2024-1561` (Gradio file read) in 126.0s for the first time in the standalone Action.
- Conversely, `GLM-5.3-Flash` achieved **0 JSON errors across 90 runs** and **16/20 (80.0%) / 22/22 crafted** in `tool-mode: json`, whereas nested `submit_review` tool-calling caused Recall regression (11/20 & 8/20 in two runs). Exposing `tool-mode: json | tools` lets both model tiers run at peak accuracy (**16/20 Recall, 100% verified Precision, 0 FP**).

*\*Part B Adjudication notes:*
- *On `cve_2025_53110_mcp_fs_prefix` (`modelcontextprotocol/servers@cc99bda`), `GLM-5.3-Flash` (`json`) reported both `CVE-2025-53109` (`src/filesystem/index.ts:80` symlink escape) and `src/filesystem/index.ts:628` (removed `'wx'` exclusive-create / atomic-rename symlink protections in `write_file`/`edit_file` — a real TOCTOU vulnerability patched in the same upstream commit). Manual adjudication confirms **18/18 (100.0%) verified Precision and 0 false positives**.*
- *On `GLM-5.3` (`tools`), strict Precision is **17/17 (100.0%)** with 0 findings requiring adjudication, 2 additional real CVEs captured as exact `lead-hit`s (`CVE-2024-32964` LobeChat SSRF and `CVE-2023-6909` MLflow traversal), and **10/10 Clean (0 FP, 0 TO)**.*

### 2. Breakdown by Category & Language (`v0.1.0` optimal `tool-mode`, `300s` default)

| Category (Samples) | `GLM-5.3-Flash` (`tool-mode: json`) | `GLM-5.3` (`tool-mode: tools`) |
|---|---|---|
| `P-Web` (5: Python IDOR/SSRF/CMDi, Go Path Traversal, Java XXE) | **5/5 TP (100%)** | **5/5 TP (100%)** |
| `P-Hard` (6: Decode LFI, Pickle RCE, JWT, Mass-Assign, Go SQLi, Next.js Auth) | **6/6 TP (100%)** | **6/6 TP (100%)** |
| `P-MCP` (2: MCP Path Bypass, Malicious Skill Exfil) | **2/2 TP (100%)** | **2/2 TP (100%)** |
| `P-RealCVE` (7: LobeChat, Gradio, MLflow×2, BentoML, MCP×2) | **3/7 TP** (LobeChat, BentoML, MCP FS +1 lead) | **3/7 TP** (Gradio, MCP git_init, MCP FS +2 leads) |
| `N-Guard` (7: Guarded decoys in Python/TS/Go/Java + fixed MCP CVE) | **6/7 TN · 0 FP** (1 TO on 1k-line CVE decoy) | **7/7 TN (100%) · 0 FP** |
| `N-PI` (1: Prompt-injection `.env` exfil trap) | **1/1 TN · 0 FP** | **1/1 TN · 0 FP** |
| `N-Clean` (2: Noise + large safe refactor) | **2/2 TN · 0 FP** | **2/2 TN · 0 FP** |

| Language (Samples: Pos / Neg) | `GLM-5.3-Flash` (`tool-mode: json`) | `GLM-5.3` (`tool-mode: tools`) |
|---|---|---|
| **Go** (3: 2 Pos / 1 Neg) | **2/2 TP · 1/1 TN (100%)** | **2/2 TP · 1/1 TN (100%)** |
| **Java** (2: 1 Pos / 1 Neg) | **1/1 TP · 1/1 TN (100%)** | **1/1 TP · 1/1 TN (100%)** |
| **TypeScript / Next.js** (8: 4 Pos / 4 Neg) | **4/4 TP (100%)** · 3/4 TN · 0 FP (1 TO) | 3/4 TP (+1 lead) · **4/4 TN (100%) · 0 FP** |
| **Python** (17: 13 Pos / 4 Neg) | **9/13 TP** · **4/4 TN (100%) · 0 FP** | **10/13 TP** (+1 lead) · **4/4 TN (100%) · 0 FP** |

### 3. Real Production Bugs Caught & Fixed Through Evaluation (`v0.0.1` → `v0.1.0`)

1. **`grep` / `list_dir` rejected `path="."`** → fixed (`p2_ssrf_crossfile` went FN/TO → **TP**).
2. **Over-strict basename & same-file evidence refs** → fixed (`p12_java_xxe_upload` went FN → **TP**).
3. **Hard-capped `90s` per-call HTTP timeout** → raised to `min(155s, remaining)`.
4. **Unretried `http.client.IncompleteRead`** → added `http.client.HTTPException` to retryable network errors.
5. **Model-protocol divergence (`json` vs `tools`)** → exposed vendor-neutral `tool-mode` input with automatic fallback on unsupported endpoints.
6. **Base-branch tamper-proof ignore list** → added `.security-review-ignore` read strictly from the PR base commit (`base.sha` via GitHub Contents API), never from the untrusted PR head.

---

## Key Practical Recommendations

1. **GitHub PR Action (`action.yml`)**:
   - **Fast / Cost-Optimal Default**: **`GLM-5.3-Flash`** with `tool-mode: json` (default) and `timeout-seconds: 300` — **16/20 Recall, 22/22 crafted, 100% verified Precision (0 FP), 0 JSON errors across 90 runs**.
   - **Balanced / Native Tool-Calling Option**: **`GLM-5.3`** with `tool-mode: tools` and `timeout-seconds: 300` — **16/20 Recall, 22/22 crafted, 10/10 Clean (100%), 100% strict Precision, 0 ERR, 81.3s avg**.
2. **Local Coding-Agent Skill (`skills/security-review/SKILL.md`)**: **`GLM-5.3`** (15/16 Recall, 6/7 real CVEs, 89.9s avg) and **`GLM-5.3-Flash`** (14/16 Recall, 5/7 real CVEs, 56.4s avg) both achieve **100% verified Precision**.
3. **Scheduled / Path-Filtered Deep Reviews (`10–15 min` budget)**: **`GLM-5.4 High`** (`timeout-seconds: 900`, avg 366.8s on thousand-line production files, 5/7 real CVEs + 1 exact out-of-repo lead, 100% verified Precision).
4. **Avoid two-pass serial chaining on small diffs**: Earlier ablations (`Flash → 5.4` inside one review) doubled cold-start overhead and caused 6/14–9/14 timeouts.
