#!/usr/bin/env python3
"""One reader for the C ABI contract.

`bindings/ffi/rci.h` is the single authoritative declaration of the ABI: a C
caller (and every language binding) knows only what the header and the export
table say. Two tools read it, and they must not disagree about what a
prototype looks like:

    tools/gen_signatures.py   derives Java/Go declarations from rci.h
    tools/check_abi.py        enforces the append-only rule against abi-lock.json

Both import this module, so the prototype parser and the `@since` marker
syntax live in one place.

The `@since` marker is a line in the block comment directly above a prototype:

    /* ABI version. ...
     * @since ABI 1 (2026-11-12). */
    uint32_t rci_version(void);

The Rust definition carries the same fact as a doc line

    /// ABI 1, added 2026-11-12.

so a function cannot be added on either side without saying when it arrived.
"""

import os
import re
from dataclasses import dataclass
from typing import Optional

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
HEADER = os.path.join(ROOT, "bindings", "ffi", "rci.h")
LOCK = os.path.join(ROOT, "bindings", "ffi", "abi-lock.json")
LIB_RS = os.path.join(ROOT, "bindings", "ffi", "src", "lib.rs")
TIMELINE = os.path.join(ROOT, "docs", "ops", "abi-timeline.md")
# The compile-time guard, generated from the lock and `include!`d by src/lib.rs.
GUARD = os.path.join(ROOT, "bindings", "ffi", "src", "abi_guard_generated.rs")

# A return type (maybe a pointer), the name, and a parameter list. The same
# shape `python/rci_bindings.py` parses at load time.
PROTOTYPE = re.compile(
    r"^\s*(?P<ret>(?:const\s+)?\w+(?:\s+\w+)*\s*\*?)(?:\s*)"
    r"(?P<name>rci_[a-z0-9_]+)"
    r"\s*\((?P<params>[^;{}]*)\)\s*;",
    re.MULTILINE,
)

PARAM_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]*\s*$")

SINCE = re.compile(r"@since\s+ABI\s+(\d+)\s+\((\d{4}-\d{2}-\d{2})\)")

HEADER_VERSION = re.compile(r"ABI version\s+(\d+)")
RUST_VERSION = re.compile(r"const ABI_VERSION: u32 = (\d+);")
RUST_SINCE = re.compile(r"ABI\s+(\d+),\s+added\s+(\d{4}-\d{2}-\d{2})")
RUST_EXPORT = re.compile(r'pub extern "C" fn (rci_[a-z0-9_]+)')


@dataclass
class Function:
    """One exported function as the header declares it."""

    name: str
    returns: str
    # (type, parameter name). The parameter name is documentation; the type
    # and the arity are the ABI.
    params: list
    # ABI version that introduced the function, and the date it landed.
    since: Optional[int] = None
    added: Optional[str] = None
    # 1-based line of the prototype in the header, for error messages.
    line: int = 0


def parse_header(text):
    """Return every `rci_*` prototype in header order, with its marker."""
    functions = []
    for match in PROTOTYPE.finditer(text):
        params = match.group("params").strip()
        if not params or params == "void":
            arguments = []
        else:
            arguments = []
            for part in params.split(","):
                spelling = " ".join(part.split())
                name_match = PARAM_NAME.search(spelling)
                if name_match is None:
                    raise SystemExit(f"cannot read parameter {part!r}")
                type_text = spelling[: name_match.start()].strip()
                arguments.append((type_text, name_match.group(0)))
        line = text.count("\n", 0, match.start()) + 1
        marker = _marker_above(text, match.start())
        functions.append(
            Function(
                name=match.group("name"),
                returns=" ".join(match.group("ret").split()),
                params=arguments,
                since=int(marker.group(1)) if marker else None,
                added=marker.group(2) if marker else None,
                line=line,
            )
        )
    return functions


def _marker_above(text, start):
    """The `@since` marker in the block comment immediately above `start`.

    Only whitespace may sit between the end of that comment and the prototype:
    a marker on some unrelated comment higher up must not attach itself to a
    function.
    """
    prefix = text[:start]
    trimmed = prefix.rstrip()
    if not trimmed.endswith("*/"):
        return None
    end = len(trimmed)
    begin = trimmed.rfind("/*", 0, end - 2)
    if begin < 0:
        return None
    return SINCE.search(trimmed[begin:end])


def current_abi_version(header_text):
    """The `ABI version N` the header's top comment declares."""
    match = HEADER_VERSION.search(header_text)
    return int(match.group(1)) if match else None


def rust_abi_version(lib_text):
    match = RUST_VERSION.search(lib_text)
    return int(match.group(1)) if match else None


def rust_exports(lib_text):
    """Every `#[no_mangle] pub extern "C" fn rci_*` with its doc marker.

    Returns {name: {"line", "abi", "added"}}. `abi`/`added` are None when the
    doc comment does not carry the marker, which is what the gate reports.
    """
    lines = lib_text.splitlines()
    exports = {}
    for index, line in enumerate(lines):
        if line.strip() != "#[no_mangle]":
            continue
        # Doc lines and other attributes may sit between the doc comment and
        # `#[no_mangle]`; collect the contiguous block.
        previous = index - 1
        docs = []
        while previous >= 0 and (lines[previous].strip().startswith("///") or lines[previous].strip().startswith("#[")):
            docs.append(lines[previous])
            previous -= 1
        following = index + 1
        while following < len(lines) and following <= index + 5 and not RUST_EXPORT.search(lines[following]):
            following += 1
        if following >= len(lines) or not RUST_EXPORT.search(lines[following]):
            continue
        name = RUST_EXPORT.search(lines[following]).group(1)
        marker = RUST_SINCE.search("\n".join(docs))
        exports[name] = {
            "line": index + 1,
            "abi": int(marker.group(1)) if marker else None,
            "added": marker.group(2) if marker else None,
        }
    return exports


def signature(function):
    """The ABI-relevant shape: return spelling and parameter types.

    Parameter names are documentation, so they are left out; `const char *`
    versus `char *` is not, because that difference is the ownership rule.
    """
    return {
        "returns": function.returns,
        "params": [type_text for type_text, _ in function.params],
    }
