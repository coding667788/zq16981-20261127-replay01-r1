#!/usr/bin/env python3
"""Windows-friendly JSON planning CLI: python plan.py case.json"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from credentialfence.cli import main

if __name__ == "__main__":
    raise SystemExit(main(["plan", *sys.argv[1:]]))
