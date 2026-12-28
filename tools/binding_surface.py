#!/usr/bin/env python3
"""Count the named API surface of each language binding.

Two numbers per binding, the pair `bindings/ffi/README.md`'s matrix prints:

* 具名 (named) — public entry points declared in the binding's main file: a
  language-level function or method a caller can name, excluding constructors,
  `toString`/`equals`/`hashCode`/`main` and anything underscore- or `_`
  prefixed (the internal helpers). These are the calls a consumer makes
  instead of reaching for the raw function table.
* 反射 (reflected) — the distinct `rci_*` functions of `abi-lock.json` the
  binding mentions at all, including its declaration table. 73 means the whole
  frozen surface is bound, which the per-binding drift test compares against
  `rci.h`.

The scan is deliberately shallow: it splits each file into declaration blocks
by a per-language pattern. That keeps the matrix honest and reproducible
without pulling in a parser per language.

    python3 -I tools/binding_surface.py            # markdown table
    python3 -I tools/binding_surface.py --json     # the same numbers as JSON
"""

import argparse
import ast
import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
FFI = ROOT / "bindings" / "ffi"

EXCLUDED = {
    "__init__", "__del__", "__construct", "__toString", "__repr__",
    "constructor", "toString", "hashCode", "equals", "main", "initialize",
    "Dispose", "Free", "Close",
}
ABI = re.compile(r"rci_[a-z0-9_]+")


def abi_names() -> set[str]:
    lock = json.loads((FFI / "abi-lock.json").read_text())
    return {entry["name"] if isinstance(entry, dict) else entry for entry in lock["functions"]}


def balanced_block(text: str, open_at: int) -> str:
    """The brace-balanced body starting at the first `{` at/after open_at."""
    i = text.find("{", open_at)
    if i < 0:
        return ""
    depth = 0
    start = i
    while i < len(text):
        character = text[i]
        if character == "{":
            depth += 1
        elif character == "}":
            depth -= 1
            if depth == 0:
                return text[start : i + 1]
        i += 1
    return text[start:]


def indented_block(text: str, open_at: int, indent: int) -> str:
    lines = []
    for line in text[open_at:].split("\n"):
        if line.strip() and len(line) - len(line.lstrip()) <= indent:
            break
        lines.append(line)
    return "\n".join(lines)


def python_blocks(text: str):
    for node in ast.walk(ast.parse(text)):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            yield node.name, ast.get_source_segment(text, node) or ""


def plain_blocks(text: str, pattern: str, indent: int = 2):
    for match in re.finditer(pattern, text, re.M):
        if pattern.startswith("^  def"):
            yield match.group("name"), indented_block(text, match.end(), indent)
        else:
            yield match.group("name"), balanced_block(text, match.end())


DART_KEYWORDS = r"(?!(?:if|for|while|switch|return|final|var|await|throw|assert|try|catch|else|new)\b)"
BINDINGS = [
    ("python", ["python/rci_bindings.py"], None),
    ("node", ["node/rci.js"], r"^  (?P<name>[a-zA-Z_][A-Za-z0-9_]*)\("),
    ("php", ["php/rci.php"], r"function (?P<name>[a-zA-Z_][A-Za-z0-9_]*)\("),
    ("ruby", ["ruby/rci.rb"], r"^  def (?P<name>[a-zA-Z_][A-Za-z0-9_?!=]*)"),
    ("go", ["go/rci.go"],
     r"^func (?P<name>[A-Z][A-Za-z0-9_]*)\(|^func \([^)]*\) (?P<name2>[A-Z][A-Za-z0-9_]*)\("),
    ("csharp", ["csharp/Rci.cs"], r"\n        public [\w<>\[\], ?]+ (?P<name>[A-Z][A-Za-z0-9_]*)\([^{;]*\)\s*$"),
    ("dart", ["dart/lib/rci.dart"],
     r"^  " + DART_KEYWORDS + r"(?:late final |static )?[\w<>\[\]?, ]+ (?P<name>[a-z][A-Za-z0-9_]*)\([^;]*$"),
    ("java", ["java/src/main/java/io/github/crawlerrequests/impersonate/RustCurlImpersonate.java"],
     r"\n    public [\w<>\[\], ?]+ (?P<name>[a-zA-Z][A-Za-z0-9_]*)\("),
]

# Files whose own text contributes the declaration table to the reflected count.
REFLECTED_FILES = {
    "go": ["go/cgo.go"],
    "java": ["java/src/main/java/io/github/crawlerrequests/impersonate/RciLibrary.java"],
}


def name_of(match) -> str:
    return match.groupdict().get("name") or match.groupdict().get("name2")


def is_named(name: str) -> bool:
    return bool(name) and name not in EXCLUDED and not name.startswith("_")


def scan(label, files, pattern, surface):
    named = set()
    names = set()
    for relative in files + REFLECTED_FILES.get(label, []):
        text = (FFI / relative).read_text()
        names.update(surface & set(ABI.findall(text)))
        if relative not in files:
            continue
        blocks = python_blocks(text) if pattern is None else plain_blocks(text, pattern)
        for block_name, _body in blocks:
            if is_named(block_name):
                named.add(block_name)
    return {"binding": label, "named": len(named), "named_api": sorted(named), "reflected": len(names)}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--json", action="store_true", help="print JSON instead of a table")
    args = parser.parse_args()
    surface = abi_names()
    rows = [scan(*entry, surface) for entry in BINDINGS]
    if args.json:
        print(json.dumps(rows, indent=2))
        return 0
    print("| Binding | 具名 | 反射 |")
    print("|---|---|---|")
    for row in rows:
        print(f"| {row['binding']} | {row['named']} | {row['reflected']} |")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
