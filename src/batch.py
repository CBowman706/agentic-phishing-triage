"""Batch triage runner: triage every .eml in a folder through the pipeline.

Reuses the existing LangGraph pipeline (`src.graph.run`) unchanged — no graph
construction is duplicated here. Each email is processed independently and
defensively: a single failing email is logged, recorded with verdict="error",
and never aborts the batch.

Results are written to a timestamped CSV under results/ and a summary is
pretty-printed to stdout.
"""

import csv
import logging
import os
import sys
import time
from datetime import datetime
from glob import glob

from src.agents.headers import deterministic_risk_floor, parse_email
from src.graph import run

logger = logging.getLogger(__name__)

CSV_FIELDS = [
    "filename",
    "risk_score",
    "floor",
    "verdict",
    "conflict",
    "latency_sec",
    "cost_usd",
    "summary",
]

CONFLICT_TAG = "[CONFLICT]"
_SUMMARY_MAX = 160


def find_eml_files(folder):
    """Return the .eml files in `folder`, sorted for deterministic ordering."""
    return sorted(glob(os.path.join(folder, "*.eml")))


def summarize_explanation(text):
    """Collapse an explanation to a single trimmed line for the CSV/summary.

    Drops a leading [CONFLICT] tag (it has its own column) and truncates.
    """
    if not text:
        return ""
    flat = " ".join(str(text).split())
    if flat.startswith(CONFLICT_TAG):
        flat = flat[len(CONFLICT_TAG):].strip()
    if len(flat) > _SUMMARY_MAX:
        flat = flat[: _SUMMARY_MAX - 1].rstrip() + "…"
    return flat


def _floor_only(raw_email):
    """Best-effort deterministic floor without the LLM (pure Python).

    Used on the error path so an LLM outage still yields the header-derived
    risk floor. Returns "" if even parsing fails.
    """
    try:
        state = parse_email({"raw_email": raw_email})
        return deterministic_risk_floor(state["parsed_headers"])[0]
    except Exception:  # pragma: no cover - defensive only
        return ""


def process_email(path):
    """Triage one .eml file, returning a CSV row dict. Never raises."""
    filename = os.path.basename(path)
    start = time.perf_counter()
    raw_email = None
    try:
        with open(path, encoding="utf-8") as f:
            raw_email = f.read()
        state = run(raw_email)
        latency = time.perf_counter() - start
        explanation = state.get("explanation", "")
        return {
            "filename": filename,
            "risk_score": state.get("risk_score", ""),
            "floor": state.get("risk_floor", ""),
            "verdict": state.get("verdict", "error"),
            "conflict": CONFLICT_TAG in str(explanation),
            "latency_sec": round(latency, 3),
            "cost_usd": state.get("total_cost_usd", ""),
            "summary": summarize_explanation(explanation),
        }
    except Exception as exc:
        latency = time.perf_counter() - start
        logger.error("batch: failed to triage %s: %s", filename, exc)
        return {
            "filename": filename,
            "risk_score": "",
            # Still record the deterministic floor if we managed to read the file.
            "floor": _floor_only(raw_email) if raw_email is not None else "",
            "verdict": "error",
            "conflict": False,
            "latency_sec": round(latency, 3),
            "cost_usd": "",
            "summary": f"ERROR: {exc}",
        }


def write_csv(rows, results_dir="results"):
    """Write rows to a timestamped CSV under results_dir; return its path."""
    os.makedirs(results_dir, exist_ok=True)
    stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    path = os.path.join(results_dir, f"batch_{stamp}.csv")
    with open(path, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=CSV_FIELDS)
        writer.writeheader()
        writer.writerows(rows)
    return path


def summarize(rows):
    """Pure aggregation of rows -> counts and error list (for testability)."""
    counts = {"benign": 0, "spam": 0, "suspicious": 0, "malicious": 0, "error": 0}
    for row in rows:
        verdict = row.get("verdict", "error")
        counts[verdict] = counts.get(verdict, 0) + 1
    conflicts = sum(1 for row in rows if row.get("conflict"))
    errors = [row["filename"] for row in rows if row.get("verdict") == "error"]
    total_cost = sum(
        row["cost_usd"] for row in rows if isinstance(row.get("cost_usd"), (int, float))
    )
    return {
        "counts": counts,
        "conflicts": conflicts,
        "errors": errors,
        "total_cost_usd": round(total_cost, 6),
    }


def run_batch(folder, results_dir="results", progress=True):
    """Triage every .eml in `folder`; write a CSV and return (rows, path, secs)."""
    files = find_eml_files(folder)
    rows = []
    batch_start = time.perf_counter()
    for i, path in enumerate(files, 1):
        row = process_email(path)
        rows.append(row)
        if progress:
            print(
                f"[{i}/{len(files)}] {row['filename']} → "
                f"{row['verdict']} (score={row['risk_score']}, "
                f"floor={row['floor']}, {row['latency_sec']}s)"
            )
    elapsed = time.perf_counter() - batch_start
    csv_path = write_csv(rows, results_dir)
    return rows, csv_path, elapsed


def print_summary(rows, csv_path, elapsed):
    """Pretty-print the per-email table and aggregate summary to stdout."""
    # Per-email table.
    header = (
        f"{'FILE':<28} {'FLOOR':>5} {'SCORE':>5} {'VERDICT':<11} "
        f"{'CONFLICT':<8} {'LAT(s)':>7} {'COST($)':>9}"
    )
    print("\n" + header)
    print("-" * len(header))
    for row in rows:
        cost = row["cost_usd"]
        cost_str = f"{cost:.6f}" if isinstance(cost, (int, float)) else str(cost)
        print(
            f"{row['filename']:<28} {str(row['floor']):>5} {str(row['risk_score']):>5} "
            f"{row['verdict']:<11} {str(row['conflict']):<8} {str(row['latency_sec']):>7} "
            f"{cost_str:>9}"
        )

    agg = summarize(rows)
    counts = agg["counts"]
    print("\nSummary")
    print("-------")
    print(f"  total emails : {len(rows)}")
    print(
        f"  by verdict   : malicious={counts['malicious']} "
        f"suspicious={counts['suspicious']} spam={counts['spam']} "
        f"benign={counts['benign']} error={counts['error']}"
    )
    print(f"  conflicts    : {agg['conflicts']}")
    if agg["errors"]:
        print(f"  errored files: {', '.join(agg['errors'])}")
    print(f"  total cost   : ${agg['total_cost_usd']:.6f}")
    print(f"  total runtime: {elapsed:.2f}s")
    print(f"  results CSV  : {csv_path}")


def main(argv=None):
    argv = sys.argv if argv is None else argv
    if len(argv) != 2:
        print("usage: python run_batch.py <folder-of-eml-files>", file=sys.stderr)
        return 2
    folder = argv[1]
    if not os.path.isdir(folder):
        print(f"error: not a directory: {folder}", file=sys.stderr)
        return 2

    files = find_eml_files(folder)
    if not files:
        print(f"no .eml files found in {folder}", file=sys.stderr)
        return 0

    rows, csv_path, elapsed = run_batch(folder)
    print_summary(rows, csv_path, elapsed)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
