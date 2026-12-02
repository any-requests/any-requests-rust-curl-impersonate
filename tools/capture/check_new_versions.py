#!/usr/bin/env python3
"""Find Chrome/Firefox builds the library does not describe yet.

The library covers every captured version, but a new release is not captured
until somebody runs the capture tools. This script answers "which channels are
ahead of the library?" without capturing anything: it reads the official
version listings and compares their build numbers with the versions already in
`src/fingerprint/builtin.json`.

  Chrome for Testing: last-known-good-versions-with-downloads.json
  Firefox:            the latest-version JSON on product-details.mozilla.org

A version newer than every record for that family is reported as a gap. It then
names the copy of the capture to take (`tools/capture/chromium_capture.py` or
`tools/capture/firefox_capture.py`), and the extension gates
(`tools/check_extensions.py` + `tests/extensions.rs`) are what turn the new
capture into a record and prove it sends every captured extension.

Run it on a schedule (cron, CI, a `/loop`), and from the release checklist. It
needs network access and makes no changes, so a failed fetch is reported and
does not fail the build:

    python3 -I tools/capture/check_new_versions.py
    python3 -I tools/capture/check_new_versions.py --json   # machine-readable
"""

import argparse
import json
import os
import re
import sys
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
LIBRARY = os.path.join(ROOT, "src", "fingerprint", "builtin.json")

CHROME_FOR_TESTING = (
    "https://googlechromelabs.github.io/chrome-for-testing/"
    "last-known-good-versions.json"
)
FIREFOX = "https://product-details.mozilla.org/1.0/firefox_versions.json"


def fetch_json(url, timeout=60):
    with urllib.request.urlopen(url, timeout=timeout) as response:
        return json.loads(response.read().decode("utf-8", "replace"))


def chrome_channels():
    """{channel: version} for Chrome for Testing's Stable/Beta/Dev/Canary."""
    document = fetch_json(CHROME_FOR_TESTING)
    return {name.lower(): entry.get("version", "") for name, entry in (document.get("channels") or {}).items()}


def firefox_channels():
    """{channel: version} for Firefox from Mozilla's version listing."""
    document = fetch_json(FIREFOX)
    names = {
        "LATEST_FIREFOX_VERSION": "stable",
        "FIREFOX_DEVEDITION": "dev",
        "FIREFOX_NIGHTLY": "nightly",
    }
    return {channel: document.get(key, "") for key, channel in names.items()}


def major(version):
    match = re.match(r"(\d+)", version or "")
    return int(match.group(1)) if match else None


def recorded_majors(families):
    """The highest major version each family already describes."""
    records = json.load(open(LIBRARY, encoding="utf-8"))["fingerprints"]
    lit = {}
    for record in records:
        if record.get("extends") or record.get("family") not in families:
            continue
        number = major(record.get("version"))
        if number is not None:
            lit[record["family"]] = max(lit.get(record["family"], 0), number)
        # A version like `156.0.8078.47` names its major; a `tlsclient` row
        # names a bare major, which the same call reads.
    return lit


def gaps(channels, family):
    """Channels whose major version is ahead of what the library records."""
    highest = recorded_majors([family]).get(family, 0)
    ahead = []
    for channel, version in channels.items():
        number = major(version)
        if number is not None and number > highest:
            ahead.append({"channel": channel, "version": version, "major": number})
    return highest, ahead


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args()

    report = {}
    try:
        report["chrome"] = chrome_channels()
    except Exception as error:  # noqa: BLE001 - a failed fetch is reported, not fatal
        print(f"Chrome for Testing unreachable: {error}", file=sys.stderr)
    try:
        report["firefox"] = firefox_channels()
    except Exception as error:  # noqa: BLE001
        print(f"Firefox version listing unreachable: {error}", file=sys.stderr)

    findings = {}
    if "chrome" in report:
        highest, ahead = gaps(report["chrome"], "chrome")
        findings["chrome"] = {"recorded_major": highest, "ahead": ahead}
    if "firefox" in report:
        highest, ahead = gaps(report["firefox"], "firefox")
        findings["firefox"] = {"recorded_major": highest, "ahead": ahead}

    if args.json:
        print(json.dumps(findings, indent=2))
        return 0

    for family, data in findings.items():
        print(f"{family}: library records up to major {data['recorded_major']}")
        if not data["ahead"]:
            print("  nothing newer than the library")
            continue
        for entry in data["ahead"]:
            print(f"  NEW {family} {entry['version']} ({entry['channel']})")
        capture = "chromium_capture.py" if family == "chrome" else "firefox_capture.py"
        print(f"  capture it with tools/capture/{capture}, add the raw file, run")
        print("  python3 -I tools/gen_fingerprints.py, then the two gates:")
        print("  python3 -I tools/check_extensions.py && cargo test --test extensions")

    if not findings:
        print("no version listing could be read (network?)")
        return 0
    return 0


if __name__ == "__main__":
    sys.exit(main())
