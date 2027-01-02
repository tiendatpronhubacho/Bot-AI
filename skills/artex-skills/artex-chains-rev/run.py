#!/usr/bin/env python3
"""[VIP-INTEGRATION] run.py cho skill artex-chains-rev — dispatch sang skills/_runner.py."""
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "skills"))
from _runner import main  # noqa: E402


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
