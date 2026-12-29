#!/usr/bin/env python3
"""Check the documentation layout and that every link in it resolves.

Documents are filed under a category directory, not dumped in `docs/`:

    docs/README.md            the index (the only file at the root)
    docs/audits/              what we measured and what we found
    docs/design/              how the crate is put together and why
    docs/guides/              how to use, embed, and test it
    docs/ops/                 generated or operational files (the ABI timeline)
    docs/archive/             superseded documents (optional)

This script is the gate that keeps that true, because a rule in a document is
a rule nobody runs. It fails when:

  * a `.md` file sits directly in `docs/` and its name is not `README.md`;
  * a document under `docs/` is not listed in `docs/README.md`;
  * a relative link (in `docs/`, the two READMEs, or the FFI README) points at
    a file that does not exist. Site copies under `website/public/` are
    mirrored from those sources, so fixing the source fixes the copy.

Absolute URLs are left alone: they are checked by `check_agent_entry.py --live`
against the deployed site, where they actually have to answer 200.

Run from the repository root: `python3 -I scripts/check_docs.py`.
"""

import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DOCS = os.path.join(ROOT, "docs")
INDEX = os.path.join(DOCS, "README.md")

# Documents a reader reaches from the repository root, not only through the
# docs index. Their links have to resolve too.
EXTRA = [
    os.path.join(ROOT, "README.md"),
    os.path.join(ROOT, "README.zh-CN.md"),
    os.path.join(ROOT, "bindings", "ffi", "README.md"),
]

LINK = re.compile(r"\]\(([^)\s]+)\)")


def documents():
    """Every Markdown document under `docs/`, as paths relative to the repo."""
    found = []
    for base, directories, names in os.walk(DOCS):
        directories[:] = [d for d in directories if d not in {"__pycache__"}]
        for name in sorted(names):
            if name.endswith(".md"):
                found.append(os.path.relpath(os.path.join(base, name), ROOT))
    return sorted(found)


def flat_documents():
    """The ones filed directly in `docs/`, which should be only the index."""
    return [name for name in documents()
            if os.path.dirname(name) == "docs" and os.path.basename(name) != "README.md"]


def missing_links():
    """(file, link) for every relative link whose target does not exist.

    A link is resolved against the file that contains it, which is how a
    reader's Markdown viewer resolves it. Anchors are dropped: they name a
    heading in the target, not another file.
    """
    problems = []
    sources = [os.path.join(ROOT, name) for name in documents()] + EXTRA
    for path in sources:
        if not os.path.exists(path):
            continue
        with open(path, encoding="utf-8") as handle:
            text = handle.read()
        for match in LINK.finditer(text):
            target = match.group(1)
            if target.startswith(("http://", "https://", "mailto:", "#", "/")):
                continue
            target = target.split("#", 1)[0]
            if not target:
                continue
            resolved = os.path.normpath(os.path.join(os.path.dirname(path), target))
            if not os.path.exists(resolved):
                problems.append((os.path.relpath(path, ROOT), match.group(1)))
    return problems


def unindexed(index_text):
    """Documents under `docs/` that the index does not link to."""
    linked = set()
    for match in LINK.finditer(index_text):
        target = match.group(1).split("#", 1)[0]
        if target.startswith(("http://", "https://", "mailto:")):
            continue
        linked.add(os.path.normpath(os.path.join("docs", target)))
    return [name for name in documents() if name != "docs/README.md" and name not in linked]


def main():
    problems = []

    for name in flat_documents():
        problems.append(f"{name} is filed directly in docs/; move it to a category directory")

    if not os.path.exists(INDEX):
        problems.append("docs/README.md is missing; it is the index every category hangs off")
    else:
        with open(INDEX, encoding="utf-8") as handle:
            text = handle.read()
        for name in unindexed(text):
            problems.append(f"{name} is not linked from docs/README.md")

    for name, target in missing_links():
        problems.append(f"{name} links {target}, which does not exist")

    if problems:
        for problem in problems:
            print(problem)
        print(f"FAIL: {len(problems)} documentation problem(s)")
        return 1

    count = len(documents())
    print(f"OK: {count} documents under docs/ in category directories, "
          "every relative link resolves, every one is indexed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
