"""Shared pytest configuration for vitna-mandate Python conformance and unit suites."""

from __future__ import annotations

import sys
from pathlib import Path

PYTHON_DIR = Path(__file__).resolve().parents[1]
REPO_ROOT = PYTHON_DIR.parent
VECTORS_DIR = REPO_ROOT / "vectors"

if str(PYTHON_DIR) not in sys.path:
    sys.path.insert(0, str(PYTHON_DIR))
