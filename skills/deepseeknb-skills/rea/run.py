#!/usr/bin/env python3
"""[VIP-INTEGRATION] run.py cho skill rea — dispatch sang skills/_runner.py.

    python3 skills/deepseeknb-skills/rea/run.py <subcommand> [args...]
"""
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "skills"))
from _runner import main  # noqa: E402


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
