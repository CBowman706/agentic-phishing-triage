"""CLI entry point: triage a .eml file and pretty-print the result."""

import sys
from pprint import pprint

from src.graph import run


def main() -> None:
    if len(sys.argv) != 2:
        print("usage: python run.py <path/to/email.eml>", file=sys.stderr)
        sys.exit(1)

    with open(sys.argv[1], encoding="utf-8") as f:
        raw_email = f.read()

    result = run(raw_email)
    pprint(result)
    _print_telemetry(result)


def _print_telemetry(result) -> None:
    telemetry = result.get("telemetry")
    if not telemetry:
        return
    print("\n--- telemetry ---")
    for agent, u in telemetry.get("per_agent", {}).items():
        print(
            f"  {agent:<14} tokens={u['total_tokens']:>6} "
            f"(in={u['prompt_tokens']}, out={u['completion_tokens']})  "
            f"latency={u['latency_sec']:.3f}s  cost=${u['cost_usd']:.6f}"
        )
    print(
        f"  {'TOTAL':<14} tokens={telemetry['total_tokens']:>6}  "
        f"llm_latency={telemetry['total_llm_latency_sec']:.3f}s  "
        f"cost=${telemetry['total_cost_usd']:.6f}"
    )


if __name__ == "__main__":
    main()
