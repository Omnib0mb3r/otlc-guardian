#!/usr/bin/env python3
"""HackerOne MCP server stand-in: stdio, standard library only."""
import sys

for line in sys.stdin:
    sys.stdout.write(line)
