#!/usr/bin/env python3
"""The extension gates catch what they claim to.

A gate that silently passes is worse than no gate, so each failure mode is
exercised here against a mutated copy of the real data:

  * a capture that gained an extension the record does not declare
    (`check_extensions`);
  * a record whose declared shape moved (`check_regression_baseline`);
  * an exemption list that grew (`check_escape_hatches`).

Run: python3 -I tools/test_check_extensions.py
"""

import importlib.util
import json
import os
import shutil
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)


def load(name):
    spec = importlib.util.spec_from_file_location(name, os.path.join(HERE, name + ".py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_check_extensions_sees_a_new_captured_extension():
    module = load("check_extensions")
    with tempfile.TemporaryDirectory() as tmp:
        raw = os.path.join(tmp, "raw")
        shutil.copytree(module.RAW, raw)
        path = os.path.join(raw, "chrome160.json")
        document = json.load(open(path, encoding="utf-8"))
        document["tls"]["extensions"].append({"name": "Unknown extension 9999", "data": "00"})
        json.dump(document, open(path, "w", encoding="utf-8"))
        module.RAW = raw
        _, _, problems = module.audit(False)
        assert problems == [("chrome160", "chrome160.json", [9999], "")], problems
    print("ok check_extensions: a new captured extension fails the declaring record")
    return True


def test_baseline_sees_a_moved_record():
    module = load("check_regression_baseline")
    with tempfile.TemporaryDirectory() as tmp:
        baseline = json.load(open(module.BASELINE, encoding="utf-8"))
        baseline["chrome160"]["min"] = "1.3"
        path = os.path.join(tmp, "baseline.json")
        json.dump(baseline, open(path, "w", encoding="utf-8"))
        module.BASELINE = path
        sys.argv = ["check_regression_baseline"]
        rc = module.main()
        assert rc == 1, rc
    print("ok baseline: a moved field fails by record name")
    return True


def test_escape_hatch_counts_move():
    module = load("check_escape_hatches")
    with tempfile.TemporaryDirectory() as tmp:
        counts = json.load(open(module.COUNTS, encoding="utf-8"))
        counts["required_extension_rows"] += 1
        path = os.path.join(tmp, "counts.json")
        json.dump(counts, open(path, "w", encoding="utf-8"))
        module.COUNTS = path
        sys.argv = ["check_escape_hatches"]
        rc = module.main()
        assert rc == 1, rc
    print("ok escape_hatches: a grown exemption list fails")
    return True


def test_api_reference_sees_a_new_function():
    """A prototype the reference does not describe makes it stale."""
    module = load("render_api_reference")
    original = open(module.DOC, encoding="utf-8").read()
    stale = original.replace("### `rci_version`", "### `rci_version_old`", 1)
    with tempfile.TemporaryDirectory() as tmp:
        path = os.path.join(tmp, "native-api.md")
        open(path, "w", encoding="utf-8").write(stale)
        module.DOC = path
        module.PUBLIC = path
        sys.argv = ["render_api_reference"]
        rc = module.main()
        assert rc == 1, rc
    print("ok render_api_reference: a diverged reference fails")
    return True


def main():
    checks = [
        test_api_reference_sees_a_new_function,
        test_check_extensions_sees_a_new_captured_extension,
        test_baseline_sees_a_moved_record,
        test_escape_hatch_counts_move,
    ]
    failed = 0
    for check in checks:
        try:
            check()
        except AssertionError as error:
            failed += 1
            print(f"FAIL {check.__name__}: {error}")
    print(f"{len(checks) - failed}/{len(checks)} gate failure modes verified")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
