#!/usr/bin/env python3
"""Unified test suite runner."""
import os
import subprocess
import sys

test_script = os.path.join(os.path.dirname(__file__), "tests", "test_strike1.py")
ret = subprocess.run([sys.executable, test_script])
sys.exit(ret.returncode)
