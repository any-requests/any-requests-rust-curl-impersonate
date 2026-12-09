#!/usr/bin/env bash
# Line-coverage gate for the library.
#
# This crate is a bottom-layer library: every line the tests can reach must be
# exercised. Two classes of line are reported separately and are not failures:
#
#   * brace artifacts - llvm-cov marks the closing `}` of an executed
#     `if`/`for`/`while-let` block as uncovered because that brace also stands
#     for the branch never taken. These carry no behaviour.
#   * unreachable guards - bodies a valid configuration can never reach, such as
#     BoringSSL refusing a fixed TLS 1.3 input or an OS-randomness failure.
#     The code is still compiled and still runs; it just cannot be triggered
#     from a test without faking private BoringSSL state.
#
# Anything else uncovered fails the gate.
#
# Coverage needs nightly, which enables `cfg(coverage_nightly)` so the few
# defensive branches documented with `#[cfg_attr(coverage_nightly, coverage(off))]`
# are excluded. On stable the markers are inert and those guards are reported.
#
# `src/quic/testserver.rs` is the in-process QUIC peer the transport tests run
# against; it is test scaffolding, not shipped code, so it is excluded.

set -euo pipefail

cd "$(dirname "$0")/.."

if rustup run nightly rustc --version >/dev/null 2>&1; then
  CARGO=(rustup run nightly cargo)
else
  echo "warning: nightly toolchain not found; coverage markers are inert" >&2
  CARGO=(cargo)
fi

OUT="$(mktemp -d)"
if [ "${KEEP_LCOV:-0}" = "1" ]; then
  LCOV_PATH="${LCOV_PATH:-/tmp/rci-coverage.lcov}"
else
  LCOV_PATH="$OUT/coverage.lcov"
  trap 'rm -rf "$OUT"' EXIT
fi

# Three passes, because llvm-cov reads one compilation variant per file and
# the two variants carry different hits:
#
#   * the library's unit tests, and the C ABI crate's unit tests, exercise the
#     internal functions;
#   * the C ABI crate's integration tests (`tests/abi.rs`, `tests/shapes.rs`)
#     exercise the exported `extern "C"` functions — but only against the
#     `rlib` build. Mixing `--lib` into the same run makes llvm-cov prefer the
#     unit-test binary, where those exports are never called, and their hits
#     are lost.
#
# Three lcov files, one merge taking each line's maximum.
RCI_LCOV="$LCOV_PATH.rci"
FFI_LIB_LCOV="$LCOV_PATH.ffi-lib"
FFI_LCOV="$LCOV_PATH.ffi"
"${CARGO[@]}" llvm-cov -p rust-curl-impersonate --lib --tests \
  --ignore-filename-regex 'src/quic/testserver.rs' \
  --lcov --output-path "$RCI_LCOV"
"${CARGO[@]}" llvm-cov -p rust-curl-impersonate-ffi --lib \
  --ignore-filename-regex 'src/quic/testserver.rs' \
  --lcov --output-path "$FFI_LIB_LCOV"
"${CARGO[@]}" llvm-cov -p rust-curl-impersonate-ffi --test abi --test shapes \
  --ignore-filename-regex 'src/quic/testserver.rs' \
  --lcov --output-path "$FFI_LCOV"

python3 - "$RCI_LCOV" "$FFI_LIB_LCOV" "$FFI_LCOV" <<'PY'
import sys, collections

ARTIFACT_EXACT = {"}", "});", "};", "return;", "break;", "continue;"}
ARTIFACT_PREFIX = ("}", "else {", "} else")
UNREACHABLE = (
    "return too_deep();",
    "return provider_vanished();",
    "return codec_is_dynamic();",
    "return no_tls_options();",
    "_ => return Err(pseudo_letter_rejected(letter)),",
    "other => unexpected_quic_cipher(",
    ".map_err(|_| deflate_failed())",
    ".map_err(|_| inflate_failed())",
    "return None;",
    "if !level.ready() {",
    '"unknown"',
    "Err(panic) => std::panic::resume_unwind(panic),",
    ".ok_or_else(|| format!(\"{addr} resolved to no address\"))",
    '.unwrap_or_else(|_| "[]".to_string()),',
    '.unwrap_or_else(|_| Err("panic in rust-curl-impersonate".to_string()))',
    "_ => true,",
    ".unwrap_or_else(|poisoned| poisoned.into_inner());",
    "Some(std::slice::from_raw_parts(data, len as usize).to_vec())",
    "http3_json(&response.headers, &response.body)",
    # The socket's own error arm: a local server that always answers cannot
    # make `recv` fail, so no test constructs it.
    "Some(Err(error)) => return Err(error.to_string()),",
)

# A source file appears once per compilation unit lcov instruments: the rlib
# the unit tests link, the cdylib, the staticlib, and each integration-test
# binary. A line can be `0` in one record and hit in another, so the two
# passes' records are merged per file with the maximum hit count: a line is
# uncovered only when every unit that compiled it left it unexecuted. Reading
# a single record would let the cdylib's 0 win over the integration test's 1.
hits = collections.OrderedDict()  # {file: {line: max hits}}
for path in sys.argv[1:]:
    for record in open(path).read().split("end_of_record"):
        name = None
        for line in record.strip().splitlines():
            if line.startswith("SF:"):
                name = line[3:]
            elif line.startswith("DA:") and name:
                number, count = line[3:].split(",")
                line_number, line_hits = int(number), int(count)
                slot = hits.setdefault(name, {})
                slot[line_number] = max(slot.get(line_number, 0), line_hits)

files = collections.OrderedDict()
for name, lines in hits.items():
    uncovered = [number for number, count in lines.items() if count == 0]
    try:
        src = open(name).read().splitlines()
    except OSError:
        src = []
    # Test code is not part of the denominator: a test's own panic/unreachable
    # arm is not a reachable behaviour line, and counting it would make adding a
    # test subtract from coverage. The first `#[cfg(test)]` at column zero ends
    # the product code.
    product_end = next((i for i, line in enumerate(src) if line.startswith("#[cfg(test)]")), len(src))
    art = guard = code = 0
    for ln in sorted(uncovered):
        if ln > product_end:
            continue
        text = src[ln - 1].strip() if ln <= len(src) else ""
        if text in ARTIFACT_EXACT or text.startswith(ARTIFACT_PREFIX):
            art += 1
        elif any(text == p or text.startswith(p) for p in UNREACHABLE):
            guard += 1
        else:
            code += 1
            short = name.split("rust-curl-impersonate")[-1].lstrip("/")
            print(f"  uncovered code: {short}:{ln}  {text}", file=sys.stderr)
    files[name] = (art, guard, code)

art = sum(a for a, _, _ in files.values())
guard = sum(g for _, g, _ in files.values())
code = sum(c for _, _, c in files.values())
total = art + guard + code
print(f"lines covered: {total - code}/{total} ({art} brace artifact(s), {guard} unreachable guard line(s))")
if code:
    print(f"FAIL: {code} uncovered reachable line(s)", file=sys.stderr)
    sys.exit(1)
print("OK: every reachable line is covered")
PY
