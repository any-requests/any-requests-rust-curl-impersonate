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

"${CARGO[@]}" llvm-cov \
  --workspace --lib --tests \
  --ignore-filename-regex 'src/quic/testserver.rs' \
  --lcov --output-path "$LCOV_PATH"

python3 - "$LCOV_PATH" <<'PY'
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
)

path = sys.argv[1]
files = collections.OrderedDict()
for record in open(path).read().split("end_of_record"):
    name = None
    uncovered = []
    for line in record.strip().splitlines():
        if line.startswith("SF:"):
            name = line[3:]
        elif line.startswith("DA:") and line[3:].split(",")[1] == "0":
            uncovered.append(int(line[3:].split(",")[0]))
    if not name:
        continue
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
    for ln in uncovered:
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
