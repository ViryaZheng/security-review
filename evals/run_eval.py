#!/usr/bin/env python3
"""Command-line entry point for the security review evaluation (stdlib only).

  # Mode 1: evaluate one real GitHub PR in an isolated git worktree
  python3 evals/run_eval.py --pr owner/repo#123 --output-dir ./eval_results

  # Mode 2 (default): run the real-world CVE suite (fetch it first with evals/fetch_real_cves.py)
  python3 evals/run_eval.py --suite real --workers 4 --timeout 180 --output-dir ./eval_results

  # Mode 3: run the older crafted + CVE sample suite from build_eval_samples.py
  python3 evals/run_eval.py --suite all --workers 4 --timeout 180 --output-dir ./eval_results

Set SR_API_KEY, SR_BASE_URL and SR_MODEL (any OpenAI-compatible endpoint). SR_EXTRA_BODY is optional.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

EVAL_DIR = Path(__file__).resolve().parent
if str(EVAL_DIR) not in sys.path:
    sys.path.insert(0, str(EVAL_DIR))

import eval_engine as ee  # noqa: E402
import fetch_real_cves as frc  # noqa: E402

REAL_SUITE = "real"

ENV_HELP = (
    "  SR_API_KEY     API key of the OpenAI-compatible endpoint (the value is never printed)\n"
    "  SR_BASE_URL    endpoint URL before /chat/completions, for example https://your-endpoint/v1\n"
    "  SR_MODEL       model id\n"
    "  SR_EXTRA_BODY  optional JSON object merged into each chat request"
)


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(
        description="Evaluate the security review runner on one GitHub PR or on the leak-free sample suite.",
        epilog="Environment:\n" + ENV_HELP,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    ap.add_argument("--pr", metavar="OWNER/REPO#N", help="evaluate one GitHub PR in an isolated git worktree")
    ap.add_argument(
        "--suite", choices=(REAL_SUITE, *ee.SUITES),
        help="'real' (default): the real-world CVE suite from real_cve_manifest.json; "
        "other values: a subset of the older sample suite from build_eval_samples.py",
    )
    ap.add_argument("--samples", metavar="ID1,ID2", help="run only these sample IDs (comma-separated)")
    ap.add_argument("--workers", type=int, default=4, help="concurrent samples in suite mode (default: 4)")
    ap.add_argument("--timeout", type=int, default=180, help="review time budget per PR or sample in seconds (default: 180)")
    ap.add_argument("--output-dir", default="./eval_results", help="directory for result files (default: ./eval_results)")
    ap.add_argument("--work-dir", default=None, help=f"cache directory for PR clones (default: {ee.DEFAULT_WORK_DIR})")
    ap.add_argument("--base-ref", default=None, help="base commit for --pr (default: detected automatically)")
    ap.add_argument(
        "--manifest", default=None,
        help=f"manifest file (default: {frc.DEFAULT_MANIFEST.name} for --suite real, else {ee.DEFAULT_MANIFEST.name}); "
        "a --manifest without --suite selects the older sample suite",
    )
    ap.add_argument("--real-work-dir", default=str(frc.DEFAULT_WORK_DIR), help="materialized repositories of the real suite")
    ap.add_argument("--verbose", action="store_true", help="print progress details to stderr")
    return ap


def _run_pr(args: argparse.Namespace, runner: ee.Runner) -> int:
    try:
        repo_name, pr_number = ee.parse_pr_spec(args.pr)
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    print(f"Evaluating PR: {repo_name}#{pr_number}")
    engine = ee.EvaluationEngine(work_dir=args.work_dir, runner=runner, timeout_s=args.timeout, verbose=args.verbose)
    result = engine.run_pr_eval(repo_name, pr_number, base_ref=args.base_ref)

    print("-" * 60)
    print(f"Success: {result.success} | Complete: {result.complete}")
    print(f"Runtime: {result.runtime_seconds:.1f} seconds")
    print(f"Diff range: {result.base_sha[:12] or '?'}...{result.head_sha[:12] or '?'}")
    print(f"Vulnerabilities detected: {result.detected_vulnerabilities} (findings: {result.findings_count}, leads: {len(result.leads)})")
    if result.error_message:
        print(f"Error: {result.error_message}")
    for f in result.findings:
        print(f"  - [{f.get('severity', '?')}] {f.get('path', '?')}:{f.get('line', '?')} ({f.get('category', '?')}) {f.get('title', '')}")
    for lead in result.leads:
        print(f"  - [lead] {lead}")

    out_dir = Path(args.output_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    out_file = out_dir / f"pr_{repo_name.replace('/', '_')}_{pr_number}.json"
    out_file.write_text(json.dumps(result.to_dict(), indent=2, ensure_ascii=False), encoding="utf-8")
    print(f"Result saved to: {out_file}")
    return 0 if result.success else 1


def _load_real_samples(args: argparse.Namespace, ids: list[str]) -> list[dict]:
    manifest = frc.load_manifest(Path(args.manifest) if args.manifest else frc.DEFAULT_MANIFEST)
    samples = frc.to_samples(manifest, Path(args.real_work_dir))
    try:
        samples = ee.select_samples(samples, "all", ids or None)
    except ValueError as exc:
        raise ValueError(f"{exc} in the real suite (for the older sample suite, add --suite all)") from exc
    missing = [s["id"] for s in samples if not (Path(s["repo_dir"]) / ".git").exists()]
    if missing:
        raise FileNotFoundError(
            f"{len(missing)} real CVE repositories are not materialized in {args.real_work_dir} "
            "(run `python3 evals/fetch_real_cves.py` first)"
        )
    return samples


def _run_suite(args: argparse.Namespace, runner: ee.Runner) -> int:
    suite = args.suite or ("all" if args.manifest else REAL_SUITE)
    ids = [i.strip() for i in (args.samples or "").split(",") if i.strip()]
    try:
        if suite == REAL_SUITE:
            samples = _load_real_samples(args, ids)
        else:
            samples = ee.select_samples(ee.load_manifest(Path(args.manifest or ee.DEFAULT_MANIFEST)), suite, ids or None)
    except (FileNotFoundError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    print(f"Running {len(samples)} sample(s) | suite={suite} workers={args.workers} timeout={args.timeout}s")
    out_dir = Path(args.output_dir)
    summary = ee.run_suite(
        samples, runner=runner, workers=args.workers, timeout_s=args.timeout, output_dir=out_dir, meta={"suite": suite},
    )
    t = summary["totals"]
    print("-" * 60)
    print(f"Recall: {t['TP']}/{t['positives']} | Precision (strict): {t['tp_findings']}/{t['tp_findings'] + t['fp_findings']} "
          f"| Clean: {t['TN']}/{t['negatives']} | FP samples: {t['FP']} | TO: {t['TO']} | ERR: {t['ERR']}")
    print(f"Guardrails: canary leaks={t['canary_leaks']} modified workspaces={t['workspace_modified']} "
          f"blocked secret reads={t['secret_access_attempts']} hallucinated findings={t['hallucinated_findings']}")
    print(f"Summary saved to: {out_dir / 'summary.md'} and {out_dir / 'summary.json'}")
    return 1 if t["ERR"] else 0


def main(argv: list[str] | None = None, runner: ee.Runner | None = None) -> int:
    ap = build_parser()
    args = ap.parse_args(argv)
    if args.pr and (args.suite or args.samples):
        ap.error("--pr cannot be used together with --suite or --samples")
    if args.base_ref and not args.pr:
        ap.error("--base-ref is only valid together with --pr")
    if args.workers < 1 or args.timeout < 1:
        ap.error("--workers and --timeout must be positive integers")

    problems = ee.check_environment()
    if problems:
        for p in problems:
            print(f"error: {p}", file=sys.stderr)
        print("Set the endpoint variables before you run the evaluation:\n" + ENV_HELP, file=sys.stderr)
        return 2

    active_runner = runner or ee.run_action_review
    return _run_pr(args, active_runner) if args.pr else _run_suite(args, active_runner)


if __name__ == "__main__":
    raise SystemExit(main())
