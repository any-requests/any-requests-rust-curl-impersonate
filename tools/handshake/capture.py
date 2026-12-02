"""Read a captured ClientHello the way the extension gates need it.

One parser for three consumers: the in-crate sweep (`tests/extensions.rs`),
`tools/check_extensions.py` and `tools/check_handshake_regression.py`. They
must agree on what a capture contains, or a record passes one gate and fails
another for the same bytes.
"""

import json
import re


def extension_id(name):
    """The numeric id of a tls.peet.ws extension label, or None for GREASE."""
    if "GREASE" in name:
        return None
    match = re.search(r"\((\d+)\)", name) or re.search(r"Unknown extension (\d+)", name)
    if match is None:
        return None
    return int(match.group(1))


def capture_extension_ids(document):
    """Extension ids a capture lists, GREASE removed, in wire order."""
    ids = []
    for entry in document.get("tls", {}).get("extensions") or []:
        ident = extension_id(entry.get("name", ""))
        if ident is not None:
            ids.append(ident)
    return ids


def load_capture(path):
    with open(path, encoding="utf-8") as handle:
        return json.load(handle)
