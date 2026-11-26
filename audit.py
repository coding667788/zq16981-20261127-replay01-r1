#!/usr/bin/env python3
"""Windows-friendly JSON audit CLI: python audit.py case.json"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from credentialfence.cli import main

if __name__ == "__main__":
    raise SystemExit(main(["audit", *sys.argv[1:]]))
