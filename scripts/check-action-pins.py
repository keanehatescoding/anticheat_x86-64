#!/usr/bin/env python3
"""Fail unless every GitHub Action reference is pinned to a commit SHA.

A tag can be moved to different code after review; a commit SHA cannot.
Reads the parsed `uses` values rather than the YAML text, so quoting or
flow style neither hides a tag nor fails a correct pin. Local actions
(./...) are part of this repository and need no pin.

Usage: check-action-pins.py [FILE...]   (default: this repo's tracked files)
"""
import re
import subprocess
import sys

import yaml

PINNED = re.compile(r"\./.*|[^@\s]+@[0-9a-f]{40}")
TRACKED = [".github/*.yml", ".github/*.yaml", "*action.yml", "*action.yaml"]


def uses_values(node):
    if isinstance(node, dict):
        for key, value in node.items():
            if key == "uses":
                yield value
            else:
                yield from uses_values(value)
    elif isinstance(node, list):
        for item in node:
            yield from uses_values(item)


def main():
    files = sys.argv[1:] or subprocess.run(
        ["git", "ls-files", "-z", "--", *TRACKED],
        check=True, capture_output=True, text=True,
    ).stdout.split("\0")[:-1]

    seen = bad = 0
    for path in files:
        with open(path, encoding="utf-8") as f:
            doc = yaml.safe_load(f)
        for value in uses_values(doc):
            seen += 1
            if not (isinstance(value, str) and PINNED.fullmatch(value)):
                print(f"::error file={path}::pin {value!r} to a full commit SHA")
                bad += 1

    if not seen:
        print("::error::no action references found -- the check is not looking at anything")
        return 1
    print(f"{seen} action references in {len(files)} files, {bad} not pinned")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
