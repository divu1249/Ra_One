#!/usr/bin/env python3
import os
import sys

CORE_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "ra_one_core")
if CORE_DIR not in sys.path:
    sys.path.insert(0, CORE_DIR)

from cli import main  # noqa: E402


if __name__ == "__main__":
    raise SystemExit(main())
