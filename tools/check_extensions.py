#!/usr/bin/env python3
"""Every captured Chrome extension must be declared or explained by its record.

Two different gates cover extension gaps, and both are needed:

  1. `tests/extensions.rs` sends a live ClientHello for every record and
     compares its extension ids with the capture. That catches "the build can
     no longer send what the record declares".

  2. this script compares the capture with the record's *declaration*. A new
     Chrome release adds an extension; `gen_fingerprints.py` either declares
     it in `tls.extension_order` (when BoringSSL can send it) or names it in
     `deviations` (when it cannot). If neither happens, the record silently
     sends a hello with one fewer extension than the browser, and the JA4
     moves — the gap that shipped for Chrome 153's 4832.

So the rule here is: for every record with a raw capture, every extension id
in the capture is either

    * in the record's `tls.extension_order` (the record promises to send it),
    * named in the record's `deviations` (the transport cannot send it), or
    * a legitimate first-connection/padding difference: 41 `pre_shared_key`
      on a resumed capture, 21 `padding` (the transport's size rule).

Anything else is a record that dropped a captured extension without saying so.

Usage:
    python3 -I tools/check_extensions.py [--verbose]

Exits non-zero on the first failing record; prints every one.
"""

import argparse
import json
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(HERE, "handshake"))
import capture as hello  # noqa: E402  (path is set above)
RAW = os.path.join(ROOT, "tools", "capture", "raw")
LIBRARY = os.path.join(ROOT, "src", "fingerprint", "builtin.json")

# Extensions whose presence can differ from the capture for a reason other
# than a capability gap.
RESUMED_ONLY = 41  # pre_shared_key, first connection has no cached ticket
PADDING = 21  # added or omitted by the transport's own size rule


def capture_ids(path):
    """Extension ids a capture lists, GREASE removed."""
    return hello.capture_extension_ids(hello.load_capture(path))


def captured_relative(record):
    """The raw file a record names in its `source`, or None."""
    source = record.get("source") or ""
    if "tools/capture/raw/" not in source:
        return None
    return source.split("tools/capture/raw/")[-1].strip().rstrip(",")


def deviation_explains(note, ident):
    """Whether a record's deviations name extension `ident` as a gap.

    The notes spell a list as `captured extension 22 (encrypt_then_mac), 49
    (post_handshake_auth)`, so a clause that starts with `captured extension`
    is read for all of its ids; a standalone `extension N` is read as itself.
    """
    for clause in note.split(";"):
        at = clause.find("captured extension")
        if at >= 0:
            if ident in [int(part) for part in re.findall(r"\d+", clause[at:])]:
                return True
            continue
        if f"extension {ident} (" in clause or clause.strip().endswith(f"extension {ident}"):
            return True
    return False


def audit(verbose):
    records = json.load(open(LIBRARY, encoding="utf-8"))["fingerprints"]
    base = [record for record in records if not record.get("extends")]
    problems = []
    checked = 0
    for record in base:
        relative = captured_relative(record)
        if relative is None:
            continue
        path = os.path.join(RAW, relative)
        if not os.path.exists(path):
            # A missing capture is `audit_provenance.py`'s failure; skip here.
            continue
        captured = capture_ids(path)
        order = [int(part) for part in (record.get("tls", {}).get("extension_order") or "").split("-") if part]
        note = "; ".join(record.get("deviations") or [])
        undeclared = []
        for ident in captured:
            if ident in order or ident in (PADDING, RESUMED_ONLY):
                continue
            if deviation_explains(note, ident):
                continue
            undeclared.append(ident)
        if undeclared:
            problems.append((record["name"], relative, undeclared, note))
        else:
            checked += 1
        if verbose:
            print(f"ok {record['name']:<30} {len(captured)} captured extensions")
    return base, checked, problems


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--verbose", action="store_true")
    args = parser.parse_args()
    base, checked, problems = audit(args.verbose)
    print(f"{len(base)} records, {checked} reproduce every captured extension, {len(problems)} problems")
    for name, relative, undeclared, note in problems:
        print(f"  FAIL {name:<30} {relative}: captured extension(s) {undeclared} are neither "
              f"declared in extension_order nor explained in deviations")
        if note:
            print(f"       deviations: {note[:200]}")
        else:
            print("       deviations: (none)")
    print()
    if problems:
        print("A new capture added an extension this record does not declare. Either add it to "
              "extension_order (BoringSSL can send it) or to deviations (it cannot).")
    else:
        print("OK: every captured extension is declared or explained.")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
