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


if __name__ == "__main__":
    main()
