#!/usr/bin/env python3
"""Lab 11.3 (VULNERABLE): rate-limited API. See limiter.py in this directory.

Usage: python3 server.py <port> [--fake-clock]   (--algo is accepted but ignored: fixed window only)
"""
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "support"))
sys.path.insert(0, HERE)
import app  # noqa: E402
import limiter  # noqa: E402

if __name__ == "__main__":
    app.serve(limiter.make, sys.argv)
