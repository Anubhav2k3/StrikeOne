#!/usr/bin/env python3
"""Strike1 CLI entrypoint shim (redirects to installed strike1 package)."""
import os
import sys

# Ensure src is in pythonpath if running directly from repo root
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "src"))

from strike1.cli import cli_entrypoint

if __name__ == "__main__":
    cli_entrypoint()
