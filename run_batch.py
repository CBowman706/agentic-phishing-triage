"""CLI entry point: batch-triage every .eml in a folder.

Usage: python run_batch.py <folder-of-eml-files>
"""

from src.batch import main

if __name__ == "__main__":
    raise SystemExit(main())
