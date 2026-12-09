#!/usr/bin/env python3
"""Extract curl-impersonate's `impersonations[]` table from `patches/curl.patch`.

`tools/gen_profiles.py` reads this C table, not the raw patch: the patch adds
`lib/impersonate.c` as a file, so every line carries a leading `+`. This script
turns the hunk into the `.c` source the generator wants, so the profile table is
regenerated from the upstream data instead of edited by hand.

    python3 -I tools/gen_profiles.py <(python3 -I tools/extract_impersonations.py)

The patch is not committed (it is 280 KB of upstream sources); fetch the
matching release's `patches/curl.patch` into `patches/` first.
"""

import re
import sys

START = "+const struct impersonate_opts impersonations[] = {"
END = "+};"


def extract(patch_text):
    begin = patch_text.index(START)
    end = patch_text.index(END, begin) + len(END)
    block = patch_text[begin:end]
    lines = block.splitlines()
    # The first line is the table header; the body starts with two-space braces.
    out = ["const struct impersonate_opts impersonations[] = {"]
    for line in lines[1:]:
        if not line.startswith("+"):
            raise ValueError(f"a table line lost its hunk prefix: {line!r}")
        out.append(line[1:])
    return "\n".join(out) + "\n"


def main():
    path = sys.argv[1] if len(sys.argv) > 1 else "patches/curl.patch"
    text = open(path, encoding="utf-8", errors="replace").read()
    sys.stdout.write(extract(text))


if __name__ == "__main__":
    main()
