#!/usr/bin/env python3
"""Keep the test suite's exemption lists from silently growing.

Every gate that says "this difference is fine" carries a small list of cases,
each with a reason written beside it. An exemption list that grows unchecked is
how a gate turns itself off: one more record in a skip list and the sweep still
passes. This script counts the exemptions and fails when a count moves, so the
change has to be deliberate and visible in review.

Counted:

  * `tests/extensions.rs`       — `REQUIRED_EXTENSIONS` rows.
  * `tools/check_extensions.py` — ids that may differ from a capture for a
    reason other than a capability gap (`RESUMED_ONLY`, `PADDING`).
  * `tools/gen_fingerprints.py` — `SUPPORTED_EXTENSIONS`, the ids the
    generator may declare.

The counts live in `tools/escape-hatch-counts.json`. Updating is deliberate:

    python3 -I tools/check_escape_hatches.py --update

Usage:
    python3 -I tools/check_escape_hatches.py
"""

import argparse
import importlib.util
import json
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
COUNTS = os.path.join(HERE, "escape-hatch-counts.json")


def read(relative):
    with open(os.path.join(ROOT, relative), encoding="utf-8") as handle:
        return handle.read()


def required_extension_rows():
    """Rows in `tests/extensions.rs`'s REQUIRED_EXTENSIONS table."""
    text = read("tests/extensions.rs")
    start = text.index("const REQUIRED_EXTENSIONS")
    end = text.index("];", start)
    return len(re.findall(r'\("[a-z0-9_]+", \d+\)', text[start:end]))


def generator_supported_extensions():
    """Ids in `tools/gen_fingerprints.py`'s SUPPORTED_EXTENSIONS set."""
    text = read("tools/gen_fingerprints.py")
    start = text.index("SUPPORTED_EXTENSIONS = {")
    end = text.index("}", start)
    body = text[start:end]
    # The set spans numeric ids on several lines and union-like fragments.
    return len(re.findall(r"\b\d{1,5}\b", re.sub(r"#[^\n]*", "", body)))


def check_extensions_exemptions():
    """Ids that may differ from a capture: resumed 41 and padding 21."""
    module_path = os.path.join(HERE, "check_extensions.py")
    spec = importlib.util.spec_from_file_location("check_extensions", module_path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return sorted({module.RESUMED_ONLY, module.PADDING})


def counted():
    return {
        "required_extension_rows": required_extension_rows(),
        "generator_supported_extensions": generator_supported_extensions(),
        "capture_difference_exemptions": check_extensions_exemptions(),
    }


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--update", action="store_true")
    args = parser.parse_args()

    current = counted()
    if args.update:
        with open(COUNTS, "w", encoding="utf-8") as handle:
            json.dump(current, handle, indent=1, sort_keys=True)
            handle.write("\n")
        print(f"counts written: {os.path.relpath(COUNTS, ROOT)}")
        print(json.dumps(current, indent=1, sort_keys=True))
        return 0

    try:
        with open(COUNTS, encoding="utf-8") as handle:
            expected = json.load(handle)
    except FileNotFoundError:
        print(f"no counts at {os.path.relpath(COUNTS, ROOT)}; run --update")
        return 1

    problems = []
    for key, value in current.items():
        if expected.get(key) != value:
            problems.append(f"{key}: was {expected.get(key)}, now {value}")

    for problem in problems:
        print("FAIL", problem)
    if problems:
        print("\nAn exemption list moved. A deliberate change is "
              "`python3 -I tools/check_escape_hatches.py --update` plus a look at the diff.")
        return 1
    print(f"OK: {len(current)} exemption counts unchanged")
    return 0


if __name__ == "__main__":
    sys.exit(main())
