#!/usr/bin/env python3
"""Check the layout rules this crate's size depends on.

At a few thousand lines, a reviewer can hold the module graph in their head.
At a million, nobody can. These rules are the ones that stop the graph from
turning into a mesh, so they are checked by a script rather than remembered:

  * a source file stays under the line budget, counting product code only
    (everything before the first `#[cfg(test)]` mod). A file that grows past it
    is a file that is doing more than one job.
  * the module graph stays acyclic, apart from the one cycle that is real.
    Each `use crate::<module>` is an edge; a cycle would mean two modules that
    cannot be read or tested separately. `profile` and `fingerprint` are the
    exception: a record names the profile it extends, and a profile resolves to
    the record it sends, so each holds a reference to the other. Every other
    cycle is a mistake and fails.
  * the leaf modules (the ones the transport and the public API read from)
    never import the orchestration modules. `policy`, `form`, `dns` and
    `socks` answer questions; `client` and `prepare` drive the request.

Run from the repository root: `python3 -I scripts/check_structure.py`.

Exit 1 and print every violation. `--verbose` prints the graph.
"""

import argparse
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SRC = os.path.join(ROOT, "src")

# Product-code budget per file. `profile/generated.rs` is excluded: it is one
# table produced by a generator, not hand-written code.
MAX_PRODUCT_LINES = 900
GENERATED = {"src/profile/generated.rs"}

# Modules that only answer questions. They may import lower-level helpers but
# must not reach back into the request pipeline, which is what would make the
# dependency graph circular in practice.
LEAVES = {"policy", "form", "dns", "socks", "cookies"}
DRIVERS = {"client", "prepare"}

# Dependencies that are part of the domain, not an accident. `profile` reads
# records (a preset can be described by a capture) and `fingerprint` reads
# profiles (a record can extend a preset, or be installed as one). Both
# directions are used by the public API, so neither can be dropped without
# moving a documented operation. Any other pair that points both ways is a
# finding.
ALLOWED_CYCLES = {frozenset({"profile", "fingerprint"})}

USE_CRATE = re.compile(r"^use crate::([\w:]+)", re.M)

# A function whose whole body is one call into another module:
#
#     fn parse(spec: &str) -> Result<T, String> {
#         policy::parse(spec)
#     }
#
# A pure forwarder duplicates the entry point, and the two copies drift; at
# scale the second one is what a fix misses. It is legal only when the body
# does something else too. Detected line-wise so a signature split across
# lines cannot swallow the rest of the file.
FORWARDER = re.compile(
    r"^\s*(?:pub(?:\(crate\))?\s+)?fn (\w+)\s*[<(]", re.M
)
FN_BODY_CALL = re.compile(r"\s*(?:return\s+)?((?:\w+::)+\w+)\s*\(")
# `use crate::profile::shared::H3Setting;` names the leaf type in a shared
# module. Only the first component after `crate::` becomes an edge; a path
# that starts with a shared-data module is a leaf dependency either way.
MOD_DECL = re.compile(r"^(?:pub|pub\(crate\)) mod (\w+);", re.M)
CFG_TEST = re.compile(r"^#\[cfg\(test\)\]", re.M)


def source_files():
    for base, _, names in os.walk(SRC):
        for name in names:
            if name.endswith(".rs"):
                yield os.path.join(base, name)


def module_path(path):
    """`src/quic/crypto.rs` -> `quic::crypto`; `src/quic/mod.rs` -> `quic`."""
    rel = os.path.relpath(path, SRC).replace(os.sep, "/")
    rel = rel[:-3]  # strip .rs
    if rel.endswith("/mod"):
        rel = rel[:-4]
    return rel.replace("/", "::")


def product_lines(text):
    """Lines before the first #[cfg(test)]-gated module."""
    match = CFG_TEST.search(text)
    return text[: match.start()].count("\n") + 1 if match else text.count("\n") + 1


def is_test_only(path):
    """Files compiled only under cfg(test): `*_tests.rs` and the QUIC peer."""
    name = os.path.basename(path)
    return name.endswith("_tests.rs") or name == "testserver.rs"


def normalize_module(dotted, path):
    """A `use crate::x` may name a child module or a re-exported item."""
    parts = [part for part in dotted.split("::") if part]
    # The longest prefix that names a real module on disk wins; anything after
    # it is an item (`crate::profile::Profile` -> `profile`).
    for size in range(len(parts), 0, -1):
        candidate = parts[:size]
        # A prefix of a module path is a real module when there is a mod.rs or
        # the file exists.
        base = os.path.join(SRC, *candidate)
        if os.path.exists(base + ".rs") or os.path.exists(os.path.join(base, "mod.rs")):
            return "::".join(candidate)
    return None


def import_targets(text, path):
    found = set()
    for match in USE_CRATE.finditer(text):
        module = normalize_module(match.group(1), path)
        if module and module != module_path(path):
            found.add(module)
    return found


# Path heads that name the standard library or a dependency type rather than
# another module of this crate.
STANDARD_PREFIXES = {
    "Box", "Vec", "String", "Option", "Result", "Self", "std", "core",
    "serde_json", "wreq", "btls", "btls_sys", "quinn_proto", "tokio", "getrandom",
}


def forwarders(text, rel, module):
    """One-call bodies that only forward to another module."""
    found = []
    lines = text.splitlines()
    for match in FORWARDER.finditer(text):
        name = match.group(1)
        index = text.count("\n", 0, match.start()) + 1
        # `index` is the 1-based declaration line; walk from there to the
        # opening brace, then take the next non-blank line as the body.
        cursor = index - 1
        while cursor < len(lines) and "{" not in lines[cursor]:
            cursor += 1
        body = [line.strip() for line in lines[cursor + 1 : cursor + 3] if line.strip()]
        if len(body) < 2:  # need a call line and a closing brace
            continue
        call = FN_BODY_CALL.match(body[0])
        if not call:
            continue
        if body[1] not in ("}", "},"):
            continue
        callee = call.group(1)
        head = callee.split("::")[0]
        # Only a same-name forwarder is a duplicate entry point. A delegating
        # helper (`records()` returning `snapshot()`, an error constructor, a
        # file reader) has a name of its own and adds a step the caller would
        # otherwise repeat; it is not two copies of one implementation.
        if callee.split("::")[-1] != name:
            continue
        # `Box::leak`, `str::to_string`, `Self::…` and a call into this same
        # module are not a second implementation: the first is the standard
        # library, the last is a thin public overload (`cookie_headers` ->
        # `cookie_headers_for`) that exists so a caller need not name a
        # protocol.
        if head in STANDARD_PREFIXES or head == "Self" or head == module.split("::")[-1]:
            continue
        found.append(
            f"{rel}:{index}: `{name}` forwards to `{callee}`; call the other"
            " module directly instead of wrapping it"
        )
    return found


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--verbose", action="store_true", help="print the graph")
    args = parser.parse_args()

    files = sorted(source_files())
    graph = {}
    modules = {module_path(path) for path in files}

    problems = []
    for path in files:
        text = open(path, encoding="utf-8").read()
        rel = os.path.relpath(path, ROOT).replace(os.sep, "/")
        module = module_path(path)
        edges = import_targets(text, path)
        graph[module] = edges

        problems.extend(forwarders(text, rel, module))

        size = product_lines(text)
        if size > MAX_PRODUCT_LINES and rel not in GENERATED and not is_test_only(path):
            problems.append(
                f"{rel}: {size} product lines, over the {MAX_PRODUCT_LINES}-line budget;"
                " split it by the job it does"
            )

        if module.split("::")[0] in LEAVES:
            for edge in sorted(edges):
                head = edge.split("::")[0]
                if head in DRIVERS:
                    problems.append(
                        f"{rel}: leaf module imports `{edge}`; leaves must not"
                        " reach back into the request pipeline"
                    )

    # Cycle detection over the module graph. Only edges between modules of
    # this crate count; the walk reports the path it took so the cycle is
    # visible rather than inferred.
    color = {}

    def visit(node, stack):
        color[node] = 1
        for edge in graph.get(node, ()):
            if edge not in graph:
                continue
            if color.get(edge) == 1:
                cycle = stack[stack.index(edge) :] + [edge]
                members = {m.split("::")[0] for m in cycle[:-1]}
                # A cycle is allowed only when its members are exactly the pair
                # listed above, not a longer loop that happens to pass through
                # them.
                pair = frozenset(members) if len(members) == 2 else frozenset()
                if pair not in ALLOWED_CYCLES:
                    problems.append("dependency cycle: " + " -> ".join(cycle))
            elif color.get(edge) is None:
                visit(edge, stack + [edge])
        color[node] = 2

    for module in graph:
        if color.get(module) is None:
            visit(module, [module])

    if args.verbose:
        for module in sorted(graph):
            if graph[module]:
                print(f"{module}: {' '.join(sorted(graph[module]))}")
        print()

    if problems:
        for problem in sorted(set(problems)):
            print(problem)
        print(f"FAIL: {len(set(problems))} structural problem(s)", file=sys.stderr)
        return 1

    print(f"OK: {len(modules)} modules, no cycles, every file under {MAX_PRODUCT_LINES} product lines")
    return 0


if __name__ == "__main__":
    sys.exit(main())
