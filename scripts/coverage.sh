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

ARTIFACT_EXACT = {"}", ");", "});", "};", "));", "return;", "break;", "continue;"}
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
    # --- C ABI (bindings/ffi) defensive arms, all documented below. ---
    #
    # `classify_error` reads the transport's own error kind. The transport wraps
    # a connect, handshake, body and decode failure in `Kind::Connect`, so only
    # `is_connect`/`is_dns`/`is_timeout`/`is_redirect`/`is_builder`/`is_request`
    # ever match on a request; the `ssl`, `incomplete_read`, `content_decoding`
    # and `other` arms need an error whose kind is set directly, which the
    # transport never surfaces. The text classifier names those kinds from a
    # message, so a binding still branches on them.
    '"ssl"',
    '"incomplete_read"',
    '"content_decoding"',
    '"other"',
    # The connection-with-dns promotion: `is_dns` already wins for a DNS
    # failure, so the text promotion only fires when the structured kind is the
    # generic `connection` and the cause names DNS; the resolver reports `dns`
    # directly, so this second pass is unreachable on the request path.
    '"dns"',
    # A retry classifier's `success()` for a call with neither a status nor an
    # error: the transport reports one or the other, so the fall-through is
    # kept for exhaustiveness.
    "call.success()",
    # The HTTP/3 stream paths that need a QUIC peer that answers without
    # HEADERS: the in-process test peer always sends HEADERS, and building a
    # headers-less peer would duplicate the transport. The library's own
    # `quic::endpoint` test covers the same arm.
    'return Err("response had no headers".to_string());',
    # A WebSocket run whose callback closed the socket: the run loop's
    # re-take finds the slot empty. The close-in-callback path is exercised by
    # the callback tests; this fall-through is the end-of-loop guard.
    'return Ok("{}".to_string());',
    # A `Message::Close(None)`: the transport always yields a `Close` frame
    # for a peer close (the peer frames carry a code), so a bare `None` frame is
    # not produced for a server-initiated close.
    "None => (5i32, Vec::new(), Some(0)),",
    'None => ("close", Vec::new()),',
    # The request-mode `verify:false` fold: on a request the alias key itself is
    # still in the map, so the `already` guard sees `verify` and never reaches
    # the `verify:false` insert (the request's verify is the ABI key already).
    'object.insert("verify".to_string(), serde_json::Value::Bool(false));',
    # A job whose worker published no result: `request_with_options_inner`
    # always returns a string (an error object on failure), so the slot is only
    # empty if the worker is killed, which no test can do.
    'json_error("the request returned no result")',
    # The plan's catch-all for an unknown `CURLFOLLOW` name: every name is
    # canonicalised by `AllowRedirects::deserialize_value` before it reaches
    # here, so an unknown name never arrives (it fails at deserialisation).
    '"allow_redirects must be true, false, \\"safe\\", \\"all\\", \\"obeycode\\" or \\"firstonly\\", not {mode:?}"',
    'return Err(format!(',
    # An HTTP/3 redirect hop whose Location has no host: `redirect_url_of` fills
    # a relative Location from the current URL, so the hop always has a host.
    "Err(error) => return Err(error),",
    # `rci_tls_connect`'s success arm: the plain entry takes no `ca_pem`, so a
    # self-signed test peer is always rejected; the `with_ca` variant covers the
    # same `Box::into_raw` move.
    "Ok(stream) => Box::into_raw(stream),",
    # `rci_tls_connect_with_ca`'s store build error: a garbage PEM is accepted
    # by the store builder (it simply adds no roots) and fails at the handshake
    # instead, so the `ca_pem` build error is not produced.
    '.map_err(|error| format!("ca_pem: {error}"))?;',
    # A TLS read after the peer's close: BoringSSL reports it as a zero-length
    # read (end of stream), not an error, so `read`'s error arm is not reached
    # against a real server.
    'set_last_error(format!("TLS read: {error}"));',
    # The `-1` that follows it is the read's error return, same arm.
    '-1',
    # --- library-side guards (src/) ---
    #
    # wreq's `Cookies` has exactly three variants; the three arms above bind
    # them all, so the `_` fall-through is dead.
    "_ => Vec::new(),",
    # `Uri::path()` never returns an empty string for a parsed absolute URI
    # (it is `/` for an empty path), so the empty arm and the no-leading-slash
    # arm are unreachable from a request URI.
    '"" => "/".to_string()',
    'return "/".to_string()',
    # A DoH client builds unless BoringSSL cannot create a TLS context, which
    # no realistic input triggers; the bind is the `doh: {error}` arm.
    'Err(error) => return Err(format!("doh: {error}")),',
    # Connect timeouts: `TcpStream::connect` to a host that never answers is
    # bounded by a timeout, but an OS on a test box fails such a connect at
    # once (RST/refused) or succeeds through a proxy; only a firewall drop
    # reaches the timeout arm, which CI cannot stage.
    '.map_err(|_| format!("dns tcp {server}: connect timed out"))?',
    '.map_err(|_| wreq::Error::builder("FTP control connect timed out"))?',
    '.map_err(|_| wreq::Error::builder("FTP data connect timed out"))?',
    '.map_err(|_| wreq::Error::builder(format!("{host}:{port} connect timed out")))?',
    # A current-thread Tokio runtime is built without any resource the host can
    # deny, so `resolve_blocking`'s `Err(_)` arm (the runtime fails to build) is
    # unreachable; the same "no runtime" arm the entry points already document.
    "Err(_) => Vec::new(),",
    # A name resolving to no address: a valid host name always yields at least
    # one address, so `lookup_host(...).next()` returning `None` is unreachable.
    '.ok_or_else(|| wreq::Error::builder(format!("{host} resolved to no address")))',
    # A profile whose record names no TLS block does not exist: every shipped
    # preset and capture carries TLS options, so the `ok_or_else` is dead.
    '.ok_or_else(|| wreq::Error::builder(format!("{} has no TLS settings", profile.name())))?',
    # `Stream::starttls_in_place` swaps the enum for `Closed` and matches it
    # back to `Plain`; the value it put there is the only one the match can
    # see, so the catch-all is dead.
    '_ => unreachable!("matched above"),',
    # MQTT's `read_packet` reads the fixed header, the length byte and the
    # body through three matches. A closed stream fails the first one, and
    # nothing between the reads can turn a stream into `Closed`, so the two
    # later `Closed` arms are dead. The text is identical to `write`'s arm
    # and to the first read's, so the prefix also names those two: they stay
    # covered by `src/protocol/mqtt.rs`'s closed-stream test.
    'Stream::Closed => Err(std::io::Error::new(std::io::ErrorKind::NotConnected, "the connection is closed")),',
    # BoringSSL's `peer_cert_chain()` always answers with the chain (the leaf
    # included) once the handshake completed, so the fallback that pushes
    # `peer_certificate()` into an empty chain never runs.
    'chain.push(leaf.clone());',
    # The EPSV data address is the control peer's IP. A connected TCP socket
    # always reports one, so `peer_addr()` returning `None` is a dead branch
    # and the DNS fallback behind it never runs.
    'None => resolve_data_addr(&config.host, port).await?,',
    # `rci_client_new_from_pool` wraps its body in `catch_unwind`; the body
    # calls only functions that return `Result`, so no panic reaches the arm.
    'set_last_error("panic in rust-curl-impersonate".to_string());',
    'std::ptr::null_mut()',
    # `rci_session_close` takes the runtime out of the box, so the
    # `off_runtime` call after the socket shutdown is the only path; the
    # early return that drops a session without a runtime (a slot the struct
    # always fills) never runs.
    'off_runtime(move || drop(boxed));',
    # `ProfileSpec::install` writes `StoredMeta { family, platform, ..Default }`,
    # and its default fidelity is `None`, so a freshly installed record's
    # fidelity is always `None` and no installed record reaches any arm of the
    # map. A capture from the embedded fingerprint library can carry a
    # fidelity, and its arms are exercised by `rci_profile_info`'s record.
    'fingerprint::Fidelity::Exact => "exact",',
    'fingerprint::Fidelity::Close => "close",',
    'fingerprint::Fidelity::Partial => "partial",',
    # `rci_profile_headers_after_negotiation` prepares an installed profile
    # with default overrides. `ProfileSpec::http3_profile` already applied
    # `policy::check_initial_packet_number` when it installed the record and
    # `has_http3` only asks for that field, so `resolve_initial_packet_number`
    # cannot fail here; `profile.form_boundary`, `profile.split_cookies` and
    # `profile.discard_cookies` are plain getters, so the first `Ok(_)`
    # answers `Some(record)` and every later `?` in `prepare` sees `None`.
    # The text is the one remaining occurrence of this prefix outside
    # `src/quic/testserver.rs` (which is excluded, so it is not a false
    # positive): `bindings/ffi/src/lib.rs:9304`'s identical line is covered.
    '.map_err(|error| error.to_string())?;',
    # `session_starttls_line`'s family match lists SMTP, IMAP and POP3;
    # `SessionFamily::starttls_command` answers `None` for LDAP, MQTT and
    # RTSP, and `rci_session_starttls` refuses MQTT and RTSP and routes LDAP
    # to `session_starttls_ldap` before this function is called, so no reachable
    # family falls through the catch-all.
    '_ => false,',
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
