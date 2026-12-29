#!/usr/bin/env python3
"""Print candidate contract maps for review without modifying suite.lock.json."""
import argparse
import json
from pathlib import Path
import verify_suite as gate


def candidate(directory):
    views = {}
    for binary, view in gate.VIEWS.items():
        doc = gate.load(gate.run(directory / binary, "suite", "status", "--json"))
        views[view] = gate.catalog(doc, view)
    for profile, view in gate.PROFILES.items():
        flags = () if profile == "default" else ("--catalog", profile)
        actual = gate.read_projection(directory / "net-mcp", flags)
        if view in views:
            gate.compare(views[view], actual, profile)
        else:
            views[view] = actual
    return views


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin-dir", required=True, type=Path)
    args = parser.parse_args()
    print(json.dumps(candidate(args.bin_dir.resolve()), sort_keys=True, indent=2))
