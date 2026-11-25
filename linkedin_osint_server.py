#!/usr/bin/env python3
"""Shim runner for the LinkedIn OSINT intelligence server example."""
import os
import sys

example_dir = os.path.join(os.path.dirname(os.path.abspath(__file__)), "examples", "linkedin_osint")
sys.path.insert(0, example_dir)
from server import main

if __name__ == "__main__":
    main()
