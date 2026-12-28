#!/usr/bin/env python3
"""Derive per-language declarations from rci.h, so the header stays the one source.

A C ABI has no reflection: a binding author only knows what the library exposes
from the header and the export table. This tool reads `bindings/ffi/rci.h` and
emits (or checks) the declarations other languages need, so adding a function
to the header cannot leave a binding silently behind.

Usage:
    python3 tools/gen_signatures.py --check          # CI gate
    python3 tools/gen_signatures.py --java           # print the Java interface body
    python3 tools/gen_signatures.py --go             # print a Go cgo extern block
    python3 tools/gen_signatures.py --list           # print the ABI table
"""

import argparse
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

# One parser for every tool that reads rci.h, so the header's prototype shape
# and its `@since` markers are understood the same way here and in
# tools/check_abi.py.
import abi_contract  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
HEADER = os.path.join(ROOT, "bindings", "ffi", "rci.h")
JAVA = os.path.join(
    ROOT, "bindings", "ffi", "java", "src", "main", "java",
    "io", "github", "crawlerrequests", "impersonate", "RciLibrary.java",
)


def parse_header(text):
    """Return [(return type, name, [(type, param name)]), ...] in header order."""
    return [(function.returns, function.name, function.params) for function in abi_contract.parse_header(text)]


# -- Java -----------------------------------------------------------------

# C type -> Java type. A `char *` result is owned by the library, so JNA must
# see a raw Pointer; a `const char *` result is borrowed, so String is safe.
JAVA_SCALARS = {
    "uint32_t": "int",
    "uint16_t": "short",
    "unsigned short": "short",
    "int": "int",
    "int64_t": "long",
    # `uint64_t`/`unsigned long long` has no unsigned Java type; JNA marshals it
    # as a `long` (the value range a timeout/size uses fits).
    "uint64_t": "long",
    "unsigned long long": "long",
    "size_t": "long",
    "bool": "boolean",
    "void": "void",
}


def java_type(spelling, is_result):
    spelling = " ".join(spelling.split())
    if spelling in JAVA_SCALARS:
        return JAVA_SCALARS[spelling]
    # A typedef'd callback is a nullable function pointer; JNA takes it as a
    # raw address, which is also what a JNA Callback marshals to.
    if spelling in ("RciHeadCallback", "RciChunkCallback"):
        return "Pointer"
    # A JNA callback interface is a typed declaration, so rci_request_upload's
    # body source is generated as `Read` rather than a raw address.
    if spelling == "RciReadCallback":
        return "Read"
    # The WebSocket events are JNA callback interfaces too (see RciLibrary).
    if spelling in ("RciEventCallback", "RciMessageCallback", "RciTextCallback", "RciCloseCallback"):
        return spelling
    if spelling.startswith("const ") and spelling.endswith("*"):
        inner = spelling[len("const "): -1].strip()
        if inner == "char":
            # A `const char *` argument is a borrowed input string: JNA accepts
            # a Java String and converts it to UTF-8. As a result it is the
            # caller's to free, so the same spelling becomes String.
            return "String"
        if inner in ("uint8_t", "unsigned char"):
            return "byte[]"
        return "Pointer"
    if spelling.endswith("*"):
        if spelling == "char *" and is_result:
            return "Pointer"      # owned by the library
        return "Pointer"
    return spelling


def java_declaration(return_type, name, arguments):
    params = ", ".join(
        f"{java_type(type_text, False)} {param_name}"
        for type_text, param_name in arguments
    )
    return f"{java_type(return_type, True)} {name}({params});"


JAVA_METHOD = re.compile(r"\s*[A-Za-z_][A-Za-z0-9_<>\[\], ]*\s+rci_[a-z0-9_]+\([^;]*\);")


def java_methods(text):
    """The rci_* method declarations present in a Java source file."""
    return [" ".join(match.group(0).split()) for match in JAVA_METHOD.finditer(text)]


def check_java(functions):
    if not os.path.exists(JAVA):
        return [f"{JAVA} is missing"]
    declared = java_methods(open(JAVA, encoding="utf-8").read())
    expected = [java_declaration(*function) for function in functions]
    problems = []
    missing = [line for line in expected if line not in declared]
    extra = [line for line in declared if line not in expected]
    for line in missing:
        problems.append(f"Java is missing: {line}")
    for line in extra:
        problems.append(f"Java declares something rci.h does not: {line}")
    return problems


# -- Go -------------------------------------------------------------------


def go_block(functions):
    """A cgo `// #include` preamble declaring every function in C, plus the
    opaque handle. This is the block a Go consumer pastes above `import "C"`."""
    lines = [
        "#include <stddef.h>",
        "#include <stdint.h>",
        "",
        "typedef struct RciClient RciClient;",
    ]
    for return_type, name, arguments in functions:
        params = ", ".join(f"{t} {n}" for t, n in arguments) or "void"
        # A pointer return type already ends with a space: `char *`. A scalar
        # one does not: `uint32_t`.
        separator = "" if return_type.endswith("*") else " "
        lines.append(f"extern {return_type}{separator}{name}({params});")
    return "\n".join(lines)


GO = os.path.join(ROOT, "bindings", "ffi", "go", "cgo.go")


def go_preamble(text):
    """The `/* ... */` block above `import "C"` in a cgo file."""
    start = text.find("/*")
    end = text.find("*/", start)
    if start < 0 or end < 0:
        return ""
    return text[start:end]


def go_parameters(line):
    """Split a C parameter list on its top-level commas (a callback parameter
    carries its own parenthesis)."""
    parts, depth, current = [], 0, ""
    for char in line:
        if char == "(":
            depth += 1
        elif char == ")":
            depth -= 1
        if char == "," and depth == 0:
            parts.append(current)
            current = ""
        else:
            current += char
    parts.append(current)
    return [part.strip() for part in parts if part.strip() and part.strip() != "void"]


GO_EXTERN = re.compile(r"extern\s+([^;{}]*);")
GO_EXTERN_NAME = re.compile(r"(rci_[a-z0-9_]+)\s*\(")


def go_declarations(text):
    """{name: arity} for every `extern` prototype in a cgo preamble.

    The parenthesis is scanned with a depth counter because a callback
    parameter (`long long (*read)(void *, char *, size_t)`) carries its own
    pair, and a flattened match would swallow the next extern with it.
    """
    stage = go_preamble(text)
    declarations = {}
    for match in GO_EXTERN.finditer(stage):
        declaration = match.group(1)
        named = GO_EXTERN_NAME.search(declaration)
        if not named:
            continue
        open_index = named.end() - 1
        depth, index = 0, open_index
        while index < len(declaration):
            if declaration[index] == "(":
                depth += 1
            elif declaration[index] == ")":
                depth -= 1
                if depth == 0:
                    break
            index += 1
        declarations[named.group(1)] = len(go_parameters(declaration[open_index + 1:index]))
    return declarations


def check_go(functions):
    """The Go binding keeps its own spelling, so the comparison is the set of
    declared functions and their arity — the two facts cgo itself needs."""
    if not os.path.exists(GO):
        return [f"{GO} is missing"]
    declared = go_declarations(open(GO, encoding="utf-8").read())
    wanted = {name: len(arguments) for _, name, arguments in functions}
    problems = []
    for name, arity in wanted.items():
        if name not in declared:
            problems.append(f"Go cgo.go does not declare {name}")
        elif declared[name] != arity:
            problems.append(
                f"Go cgo.go declares {name} with {declared[name]} arguments, rci.h has {arity}"
            )
    for name in declared:
        if name not in wanted:
            problems.append(f"Go cgo.go declares {name}, which rci.h does not")
    return problems


# -- main -----------------------------------------------------------------


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--check", action="store_true", help="fail when a binding is out of step")
    parser.add_argument("--java", action="store_true", help="print the Java interface body")
    parser.add_argument("--go", action="store_true", help="print a Go cgo extern block")
    parser.add_argument("--list", action="store_true", help="print the ABI table")
    args = parser.parse_args()

    functions = parse_header(open(HEADER, encoding="utf-8").read())
    if not functions:
        sys.exit(f"no rci_* prototypes found in {HEADER}")

    if args.list or not (args.check or args.java or args.go):
        for return_type, name, arguments in functions:
            params = ", ".join(f"{t} {n}" for t, n in arguments) or "void"
            print(f"{name}({params}) -> {return_type}")
        print(f"\n{len(functions)} functions, ABI version "
              + re.search(r"ABI version (\d+)", open(HEADER, encoding="utf-8").read()).group(1))
    if args.java:
        print("\n".join(java_declaration(*function) for function in functions))
    if args.go:
        print(go_block(functions))
    if args.check:
        problems = check_java(functions) + check_go(functions)
        if problems:
            print("\n".join(problems), file=sys.stderr)
            sys.exit(1)
        print(f"rci.h and {os.path.relpath(JAVA, ROOT)} agree on "
              f"{len(functions)} functions; {os.path.relpath(GO, ROOT)} agrees on "
              f"{len(go_declarations(open(GO, encoding='utf-8').read()))}")


if __name__ == "__main__":
    main()
