#!/usr/bin/env python3
"""Keep a locked, per-record expectation of the hello each record sends.

`tests/extensions.rs` compares a record with its capture. The capture can be
recaptured at any time and the record regenerated from it, so a regression in
the *record generation* (a field silently dropped from `gen_fingerprints.py`,
a new BoringSSL rule flips an extension off) would move the record and its
capture together and the sweep would still pass. This baseline freezes the
record's own declared shape — extension set, cipher list, groups, signature
algorithms, ALPN, fidelity and deviation — so a regeneration that changes any
of them fails here, by record name, before it reaches a release.

It is the "every version is a case" memory for the library: one row per record,
checked on every CI run. Updating it is deliberate:

    python3 -I tools/check_regression_baseline.py --update

and the diff then shows exactly which records changed and how, which is the
review a silent fingerprint change needs.

Usage:
    python3 -I tools/check_regression_baseline.py            # verify
    python3 -I tools/check_regression_baseline.py --update   # rewrite
"""

import argparse
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
LIBRARY = os.path.join(ROOT, "src", "fingerprint", "builtin.json")
BASELINE = os.path.join(ROOT, "tools", "regression-baseline.json")


def shape(record):
    """The fields that decide the ClientHello a record sends."""
    tls = record.get("tls") or {}
    return {
        "extensions": tls.get("extension_order"),
        "ciphers": tls.get("ciphers"),
        "curves": tls.get("curves"),
        "sigalgs": tls.get("sigalgs"),
        "sigalg_codes": tls.get("sigalg_codes"),
        "key_shares": tls.get("key_shares"),
        "alpn": tls.get("alpn"),
        "min": tls.get("min_version"),
        "max": tls.get("max_version"),
        "padding": tls.get("padding"),
        "trust_anchors": bool(tls.get("trust_anchors")),
        "server_padding_request": tls.get("server_padding_request"),
        "channel_id": tls.get("channel_id"),
        "pre_shared_key": tls.get("pre_shared_key"),
        "grease": tls.get("grease"),
        "permute_extensions": tls.get("permute_extensions"),
        "fidelity": record.get("fidelity"),
        "deviations": record.get("deviations"),
    }


def library():
    return json.load(open(LIBRARY, encoding="utf-8"))["fingerprints"]


def build_baseline():
    """One row per record, aliases included (they carry their own metadata)."""
    rows = {}
    for record in library():
        rows[record["name"]] = shape(record)
    return rows


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--update", action="store_true")
    args = parser.parse_args()

    current = build_baseline()
    if args.update:
        os.makedirs(os.path.dirname(BASELINE), exist_ok=True)
        with open(BASELINE, "w", encoding="utf-8") as handle:
            json.dump(current, handle, indent=1, sort_keys=True)
            handle.write("\n")
        print(f"baseline written: {os.path.relpath(BASELINE, ROOT)} ({len(current)} records)")
        return 0

    try:
        with open(BASELINE, encoding="utf-8") as handle:
            baseline = json.load(handle)
    except FileNotFoundError:
        print(f"no baseline at {os.path.relpath(BASELINE, ROOT)}; run --update")
        return 1

    problems = []
    for name in sorted(set(baseline) | set(current)):
        expected = baseline.get(name)
        actual = current.get(name)
        if expected is None:
            problems.append(f"{name}: new record with no baseline row")
            continue
        if actual is None:
            problems.append(f"{name}: baseline row but the record is gone")
            continue
        for field in expected:
            if expected[field] != actual.get(field):
                problems.append(f"{name}: {field} changed\n    baseline: {expected[field]}\n    now:      {actual.get(field)}")

    print(f"{len(baseline)} baseline rows, {len(current)} records, {len(problems)} problems")
    for problem in problems:
        print("  FAIL", problem)
    if problems:
        print("\nA record's hello changed. If the change is intended, run "
              "`python3 -I tools/check_regression_baseline.py --update` and review the diff.")
        return 1
    print("OK: every record still sends the shape the baseline froze.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
