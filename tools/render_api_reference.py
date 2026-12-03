#!/usr/bin/env python3
"""Render the complete native API reference from the header, the lock and the shapes.

A binding author has exactly three machine-readable facts about the C ABI: the
prototypes in `rci.h`, the symbol table of the built library, and the JSON
shapes the functions return. This document is those three plus the prose in the
header and the Rust definitions, assembled in one file so every function can be
implemented from it without reading the Rust source:

    python3 -I tools/render_api_reference.py            # verify the checked-in doc
    python3 -I tools/render_api_reference.py --render   # rewrite docs/native-api.md

The checked-in `docs/native-api.md` is compared by CI: a header prototype that
was added, removed, reordered, or whose `@since` moved makes it stale, so the
reference cannot fall behind the library (it was 17 functions behind once).

It deliberately does not invent prose. Each function's description, its
ownership rule, and the meaning of its JSON keys come from the header comment
block and the frozen `abi-shapes.json`; when a key has no description in
`abi-shapes.json` it is printed as `-`, which is a prompt to add one, not a
silent blank.
"""

import argparse
import json
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import abi_contract  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DOC = os.path.join(ROOT, "docs", "native-api.md")
SHAPES = os.path.join(ROOT, "bindings", "ffi", "abi-shapes.json")
PUBLIC = os.path.join(ROOT, "website", "public", "docs", "native-api.md")

# What each response key means, in the terms a binding decodes it. A key the
# shapes file lists but this table does not is printed as `-` and reported by
# the script, so the table cannot silently fall behind a new key.
KEY_MEANING = {
    "status": "HTTP status code (number). HTTP/3 reads it from the `:status` pseudo-header.",
    "version": '`"HTTP/0.9"`, `"HTTP/1.0"`, `"HTTP/1.1"`, `"HTTP/2.0"` or `"HTTP/3.0"`; `"unknown"` otherwise.',
    "url": "final URL after redirects.",
    "headers": "`[[name, value], ...]` in arrival order; repeated names are listed once per value.",
    "body": "response body: UTF-8 text when `body_is_text` is true, lowercase hex otherwise.",
    "body_is_text": "false means `body` is lowercase hex; decode it, do not print it.",
    "name": "the name passed in.",
    "wire": "the preset whose bytes the handle actually sends (an alias points at its base).",
    "family": 'coarse client family, e.g. "chrome", "go".',
    "platform": '"linux", "windows", "macos", "android", "ios", or "" when unknown.',
    "fidelity": '"exact", "close", "partial", or null for a built-in preset.',
    "deviation": "one string, `; `-joined, naming what the record cannot send; null when nothing.",
    "http1_only": "true when the client must not negotiate HTTP/2.",
    "has_http3": "true when the profile carries a QUIC/HTTP-3 configuration (rci_http3_get).",
    "source": "where the record came from (a capture path or a provider name).",
    "cookies": 'one `SET\\t...` or `DELETE\\t...` line per cookie change seen by the handle.',
    "redirects": 'one `status\\turl` line per followed redirect.',
    "aborted": "true only when a chunk callback returned non-zero.",
    "kind": '"text", "binary", "ping", "pong" or "close".',
    "ok": "true when `200 <= status < 400` (curl_cffi's `Response.ok`), on every response.",
    "reason": 'the canonical reason phrase for `status` (`"OK"`, `"Not Found"`, ...); `""` for a code this table does not know.',
    "elapsed_ms": "wall-clock time of the request, in milliseconds.",
    "download_size": "response body size in bytes.",
    "upload_size": "request body size in bytes, including a multipart form's encoded length; 0 only for a body streamed from a reader.",
    "header_size": "the status line, each header field and the terminating blank line, in bytes; exact for HTTP/1.x, and the same fields' HTTP/1.1 size over HTTP/2 (curl's convention).",
    "redirect_count": "how many redirects the handle had followed when the response arrived.",
    "primary_ip": "the address the request reached; null when the transport does not report it.",
    "primary_port": "the port of `primary_ip`; null when `primary_ip` is null.",
    "options": "the options object a handle was built from (keys at their default are omitted).",
    "error": "a human-readable message; its presence is the failure signal.",
}

# Return-type ownership, which is the one rule a binding gets wrong first.
OWNERSHIP = {
    "char *": "owned by the library; the caller must call `rci_string_free`.",
    "const char *": "borrowed; valid until the next ABI call on the same thread; do **not** free.",
    "RciClient *": "owned by the caller; release with `rci_client_free` (NULL on failure).",
    "uint32_t": "a plain value.",
    "void": "nothing returned.",
}

# The `options_json` keys of `rci_client_new_with_options`, which the header
# documents in prose. Typed here so the reference states each key's type,
# default and effect, which is what a wrapper author implements against.
OPTIONS = [
    ("timeout_ms", "number", "30000", "total timeout of one request, in milliseconds."),
    ("proxy", "string", "none", "`http://`, `https://`, `socks5://` or `socks5h://`."),
    ("follow_redirects", "boolean", "true", "kept for forward compatibility. The redirect policy itself is decided by `follow_safe`; "
     "the default is `true` so a binding that passes only this key is not surprised."),
    ("follow_safe", "boolean", "unset = no redirects", "the redirect policy. When set, redirects are followed (and recorded in "
     "`rci_client_activity`): `true` also rejects a target resolving to a private/loopback address, `false` follows without that check. "
     "Unset returns the 3xx response as-is, even with `follow_redirects: true`."),
    ("pool_max_idle_per_host", "number", "unset", "idle connections kept per host."),
    ("headers", "array of [name, value]", "[]", "added to every request; an empty value removes that preset header."),
    ("split_cookies", "boolean", "unset", "one `Cookie` header per cookie over HTTP/2."),
    ("http1_only", "boolean", "unset", "force HTTP/1.1 instead of negotiating HTTP/2."),
    ("insecure", "boolean", "false", "skip TLS certificate and hostname checks (curl `-k`); the ClientHello is unchanged."),
    ("base_headers", "boolean", "true", "false drops the preset's own headers before the caller's."),
    ("default_headers", "boolean", "true", "curl_cffi's `default_headers`; `false` is the same as `base_headers: false`."),
    ("ciphers", "string", "preset's", "replace the TLS cipher list (`:` separated BoringSSL names)."),
    ("curves", "string", "preset's", "replace the key-exchange groups (`:` separated names)."),
    ("sigalgs", "string", "preset's", "replace the signature algorithm list (`:` separated names)."),
    ("target_name", "string", "the profile name", "change the name the handle records itself under."),
    ("http2_settings", "string", "preset's", "`1:65536;2:0;...` in frame order."),
    ("http2_window_update", "number", "preset's", "the connection WINDOW_UPDATE increment."),
    ("http2_initial_window_size", "number", "preset's", "the HTTP/2 stream window."),
    ("http2_streams", "number", "preset's", "max concurrent streams."),
    ("http2_no_priority", "boolean", "preset's", "send `NO_RFC7540_PRIORITIES`."),
    ("http2_pseudo_order", "string", "preset's", "`m`, `a`, `s`, `p`."),
    ("extension_order", "string", "preset's", "`-` separated extension ids to permute."),
    ("permute_extensions", "boolean", "preset's", "shuffle the extension list per connection."),
    ("grease", "boolean", "preset's", "RFC 8701 GREASE values."),
    ("alps", "boolean", "preset's", "advertise ALPS for HTTP/2."),
    ("new_alps_codepoint", "boolean", "preset's", "use the newer ALPS code point."),
    ("cert_compression", "string", "preset's", "`zlib`, `brotli`, `zstd`, or a `:` list."),
    ("session_ticket", "boolean", "preset's", "send the session ticket extension."),
    ("pre_shared_key", "boolean", "preset's", "resume a TLS session when one is cached."),
    ("signed_cert_timestamps", "boolean", "preset's", "send the SCT extension."),
    ("status_request", "boolean", "preset's", "send OCSP stapling."),
    ("trust_anchors", "string", "none", "comma-separated OIDs under 1.3.6.1.4.1 (extension 51764)."),
    ("record_size_limit", "number", "preset's", "the record size limit value."),
    ("delegated_credentials", "string", "preset's", "delegated credential signature algorithms."),
    ("key_shares_limit", "number", "all", "keep at most this many key shares."),
    ("form_boundary", "string", "preset's", "`webkit` or `firefox` multipart boundary."),
    ("header_order", "string", "preset's", "comma-separated header names sent first."),
    ("http3_settings", "string", "preset's", "HTTP/3 SETTINGS (`;` separated `id:value`)."),
    ("http3_curves", "string", "preset's", "HTTP/3-only groups."),
    ("http3_sigalgs", "string", "preset's", "HTTP/3-only signature algorithms."),
    ("http3_pseudo_order", "string", "preset's", "HTTP/3 pseudo-header order."),
    ("http3_header_order", "string", "preset's", "HTTP/3 header order."),
    ("quic_cid", "string", "preset's", "`webkit` or `firefox` connection id profile."),
    ("initial_packet_number", "number", "preset's", "the first Initial's packet number."),
    ("quic_transport_parameters", "string", "preset's", "QUIC transport parameters."),
    ("ws_header_order", "string", "preset's", "WebSocket handshake header order."),
    ("ws_disable_ticket", "boolean", "preset's", "do not send a WebSocket session ticket."),
    ("ws_cert_compression", "string", "preset's", "WebSocket certificate compression."),
    ("proxy_credential_no_reuse", "boolean", "false", "do not resume a TLS session across proxy credentials."),
    ("ja3", "string", "none", "`version,ciphers,extensions,groups,point_formats`; expands into `ciphers`, `curves`, `extension_order` and the version bounds."),
    ("discard_cookies", "boolean", "false", "record `Set-Cookie` but keep no jar, so a later request carries no cookie."),
    ("retry", "number", "0 (no retry)", "retry transient protocol errors this many times."),
    ("retry_statuses", "array of number", "[]", "also retry these HTTP status codes."),
    ("auth", "array [user, password]", "none", "`Authorization: Basic` on every request (`Session(auth=)`)."),
    ("cookies", "array of [name, value]", "[]", "cookies to put in the jar before the first request (`Session(cookies=)`)."),
    ("params", "array of [key, value]", "[]", "query parameters added to every request (`Session(params=)`)."),
    ("base_url", "string", "none", "a base URL a relative request URL is resolved against (`/path` or `path`)."),
    ("ca_pem", "string", "system roots", "extra PEM trust roots, the system roots are kept (curl_cffi `verify=<path>`)."),
    ("akamai", "string", "none", "`settings|window_update|pseudo_order`; expands into `http2_settings`, `http2_window_update` and `http2_pseudo_order`."),
]

# The two callback types, which a wrapper must marshal.
CALLBACKS = [
    ("RciHeadCallback", "void (void *userdata, uint16_t status, const char *version, const char *url, const char *headers_json)",
     "Runs once, before any chunk. The three strings are valid only during the call; copy them if kept."),
    ("RciChunkCallback", "int (void *userdata, const uint8_t *bytes, size_t length)",
     "Runs per 64 KiB of body. Return 0 to keep reading, 1 to abort (the call then reports `{\"aborted\":true}`)."),
]

COMMENT = re.compile(r"\s*(?:\*|///)\s?")
FUNCTION_DOC = re.compile(r"^pub extern \"C\" fn (rci_[a-z0-9_]+)", re.M)


def strip_block(comment_lines):
    """The text of a `/* ... */` or `///` comment block, without the markers."""
    words = []
    for line in comment_lines:
        text = line.replace("/*", "").replace("*/", "").strip()
        text = text.lstrip("/").strip()
        # Drop the `ABI n, added yyyy-mm-dd.` line (Rust) and the `@since`
        # marker (header): both are rendered as their own "Since" line.
        if text.startswith("ABI ") and ", added " in text:
            continue
        text = text.lstrip("*").strip()
        if text.startswith("@"):
            continue
        if text:
            words.append(text)
    return "\n".join(words).strip()


# A comment line that both starts and ends the block on the same line.
ONE_LINE_BLOCK = re.compile(r"^/[*].*[*]/$")

# A section banner: the `====` rules plus the title line between them.
def is_banner(line, previous, following):
    """Whether a one-line comment is a section banner rather than a doc."""
    if line.startswith("/* ==") or "=" * 20 in line:
        return True
    # The title between two rules: both neighbours are `====` rules.
    return previous is not None and following is not None and "=" * 20 in previous and "=" * 20 in following


def header_blocks(text):
    """The doc block and `@since` marker above each prototype, by name.

    `abi_contract.parse_header` resolves the function name and the line its
    prototype starts on, so a prototype spanning several lines is still found.
    From the line above the prototype the walk goes upward collecting whole
    comment blocks, and stops at the first line that is not a comment. Section
    banners (`/* ==== */` and the title between them) are dropped.
    """
    lines = text.splitlines()
    blocks = {}
    for function in abi_contract.parse_header(text):
        index = function.line - 2  # parse_header's line is 1-based, on the prototype's first line
        runs = []  # contiguous comment blocks, nearest first, each top-to-bottom
        while index >= 0:
            stripped = lines[index].strip()
            if not stripped:
                index -= 1
                continue
            if not (stripped.startswith("/*") or stripped.startswith("*")):
                break
            if stripped.startswith("/*") and stripped.endswith("*/"):
                runs.append([stripped])  # one-line block
                index -= 1
                continue
            run = [stripped]  # ends on this `*/`; walk up to its `/*`
            index -= 1
            while index >= 0 and not lines[index].strip().startswith("/*"):
                run.append(lines[index].strip())
                index -= 1
            if index >= 0:
                run.append(lines[index].strip())
            index -= 1
            runs.append(list(reversed(run)))
        ordered = [line for run in reversed(runs) for line in run]
        kept = []
        for position, piece in enumerate(ordered):
            previous = ordered[position - 1] if position else None
            following = ordered[position + 1] if position + 1 < len(ordered) else None
            if piece.startswith("/*") and piece.endswith("*/") and "=" * 20 in piece:
                continue  # banner rule
            if piece.startswith("/*") and piece.endswith("*/") and "=" * 20 in (previous or "") and "=" * 20 in (following or ""):
                continue  # the title between two rules
            kept.append(piece)
        blocks[function.name] = kept
    return blocks


def rust_blocks(text):
    """The `///` doc comment directly above each `pub extern "C" fn`."""
    lines = text.splitlines()
    blocks = {}
    pending = []
    for line in lines:
        if line.lstrip().startswith("///"):
            pending.append(line)
            continue
        match = FUNCTION_DOC.match(line)
        if match:
            blocks[match.group(1)] = pending
            pending = []
        elif "#[no_mangle]" in line or line.lstrip().startswith("pub extern"):
            continue
        elif line.strip() == "":
            continue
        else:
            if line.lstrip().startswith("#["):
                continue  # an attribute between the doc and the fn
            pending = []
    return blocks


def render():
    header_text = open(abi_contract.HEADER, encoding="utf-8").read()
    functions = abi_contract.parse_header(header_text)
    lock = json.load(open(abi_contract.LOCK, encoding="utf-8"))
    shapes = json.load(open(SHAPES, encoding="utf-8"))
    lib_text = open(abi_contract.LIB_RS, encoding="utf-8").read()
    hdr = header_blocks(header_text)
    rust = rust_blocks(lib_text)
    abi = lock["abi"]
    lines = [
        "# Native API reference (C ABI)",
        "",
        "Generated by `python3 -I tools/render_api_reference.py --render` from",
        "`bindings/ffi/rci.h` (prototypes and descriptions),",
        "`bindings/ffi/abi-lock.json` (frozen signatures and ABI versions),",
        "`bindings/ffi/abi-shapes.json` (the JSON keys each function returns) and",
        "`bindings/ffi/src/lib.rs` (the Rust definitions' doc comments). Do not edit",
        "by hand; CI fails when it is stale.",
        "",
        f"- ABI version: **{abi}** (`rci_version()` returns it)",
        f"- Exported functions: **{len(functions)}**",
        "- The ABI is append-only: a shipped function keeps its prototype and JSON",
        "  shape; a new capability is a new function with a new `@since`.",
        "- The three facts a wrapper checks at load time: this table (the prototypes),",
        "  the symbol table (`nm -D --defined-only` on Unix, `dumpbin /exports` on",
        "  Windows, `scripts/peexports.py` here) and `rci_version()`; CI keeps them equal.",
        "",
        "## Contract that holds for every function",
        "",
        "- Every call is **synchronous**: the calling thread blocks until it returns.",
        "- A handle is **not thread-safe**. Use one handle per thread; `rci_last_error`",
        "  is thread-local.",
        f"- Strings returned as `char *` are **owned by the library**: free them with",
        "  `rci_string_free`. A `const char *` result is borrowed and must not be freed.",
        "- Request failures return a JSON object `{\"error\": \"...\"}`, not NULL.",
        "  Only `rci_client_new*` returns NULL; read `rci_last_error()` for why. The",
        "  pointer is thread-local and valid until the next call on that thread; a failed",
        "  request does not update it — read the returned `error` field instead.",
        "- A body that is not valid UTF-8 is returned as **lowercase hex** with",
        "  `body_is_text: false`, so no byte is lost through a `char *`.",
        "",
        "## JSON keys",
        "",
        "| key | meaning |",
        "|---|---|",
    ]
    missing = []
    for key, meaning in KEY_MEANING.items():
        lines.append(f"| `{key}` | {meaning} |")
    for function, shape in shapes.get("responses", {}).items():
        for key in shape:
            if key not in KEY_MEANING:
                if key not in missing:
                    missing.append(key)
    lines += ["", "## `options_json` for `rci_client_new_with_options`", "",
              "Unknown keys are rejected (a typo is an error, not a silent default).",
              "Pass NULL, `{}`, empty or blank text for all defaults.", "",
              "| key | type | default | effect |", "|---|---|---|---|"]
    for key, kind, default, effect in OPTIONS:
        lines.append(f"| `{key}` | {kind} | {default} | {effect} |")
    lines += ["", "## Callback types", "", "| type | C signature | behaviour |", "|---|---|---|"]
    for name, signature, behaviour in CALLBACKS:
        lines.append(f"| `{name}` | `{signature}` | {behaviour} |")
    lines += [
        "",
        "## What the calls mean",
        "",
        "- **Listing.** `rci_targets()` returns the 48 curl-impersonate preset names;",
        "  `rci_profiles()` returns every name `rci_client_new` accepts (the presets plus",
        "  every record in the built-in library). Both are JSON string arrays.",
        "- **Creating.** `rci_client_new(name)` and `rci_client_new_with_options(name, json)`",
        "  return NULL on failure; read `rci_last_error()` on the same thread. The second",
        "  form reads `options_json` (table below); unknown keys are an error.",
        "- **Sending.** `rci_request` sends one request and returns the whole response as",
        "  one JSON object. `rci_request_with` adds per-request headers. `rci_request_stream`",
        "  hands the head to a callback once and the body in 64 KiB chunks to another;",
        "  either callback may be NULL. `rci_get(profile, url)` is the one-shot form: it",
        "  creates a throwaway handle, sends GET, and frees the handle, so it keeps no",
        "  cookie, connection or redirect history across calls.",
        "- **HTTP/3.** `rci_http3_get(profile, addr, host, path)` sends a GET over QUIC. The",
        "  profile must carry an HTTP/3 configuration; check `rci_profile_info(name).has_http3`",
        "  first. A profile without one returns `{\"error\":\"HTTP/3 is unavailable\"}` and does",
        "  **not** silently fall back to HTTP/2.",
        "- **WebSockets.** `rci_websocket_open` upgrades through the handle's emulated",
        "  client (the upgrade carries the profile's ClientHello). The socket lives on the",
        "  handle; `rci_websocket_send`/`recv` use it, `rci_websocket_close` drops it. A",
        "  send/recv with no open socket reports `no open WebSocket; call rci_websocket_open first`.",
        "- **Introspection.** `rci_client_profile` is the preset whose bytes the handle sends.",
        "  `rci_client_last_headers` is the most recent response's headers (`[]` before any).",
        "  `rci_client_activity` is `{\"cookies\":[...], \"redirects\":[...]}`; the arrays are",
        "  empty until the handle sees a cookie change or follows a redirect.",
        "- **Registration.** `rci_load_fingerprints` validates and appends a document from",
        "  `docs/provider-protocol.md`; names it adds (or shadows) resolve for this process.",
        "- **Errors and memory.** Request failures are `{\"error\":\"...\"}` objects. Only",
        "  `rci_client_new*` returns NULL. `char *` results are freed with `rci_string_free`,",
        "  `RciClient *` with `rci_client_free`; both accept NULL.",
        "",
        "## Functions",
        "",
    ]

    for function in functions:
        doc = strip_block(hdr.get(function.name, []))
        rdoc = strip_block(rust.get(function.name, []))
        signature = f"{function.returns} {function.name}({', '.join(t + ' ' + n for t, n in function.params) or 'void'})"
        lines += [
            f"### `{function.name}`",
            "",
            f"- **Since**: ABI {function.since} ({function.added})"
            if function.since is not None
            else "- **Since**: not frozen (run `tools/check_abi.py --add`)",
            f"- **Prototype**: `{signature}`",
            f"- **Return**: `{function.returns}` — {OWNERSHIP.get(function.returns, 'see the header')}",
        ]
        # Parameter notes: which are nullable, which are inputs.
        lines.append("- **Parameters**: " + (", ".join(
            f"`{name}` ({_param_role(function.returns, type_text, name, function.name)})"
            for type_text, name in function.params
        ) or "none"))
        if doc:
            lines += ["", "```text", doc, "```", ""]
        elif rdoc:
            lines += ["", "```text", rdoc, "```", ""]
        # Functions whose header prose names every possible result but whose
        # shape is "{}"/error only (e.g. rci_load_fingerprints) still need the
        # success value stated; the header block above already carries it.
        shape = shapes.get("responses", {}).get(function.name)
        if shape:
            lines += ["", "Response keys:", "", "| key | expected type |", "|---|---|"]
            for key, kind in shape.items():
                lines.append(f"| `{key}` | `{kind}` |")
            lines.append("")
        lines.append("")

    if missing:
        lines += ["<!-- keys without a meaning in KEY_MEANING: " + ", ".join(missing) + " -->", ""]
    return "\n".join(lines).rstrip() + "\n", missing


def _param_role(returns, type_text, name, function=""):
    """One phrase per parameter, so a binding knows what to pass."""
    if function == "rci_websocket_send" and type_text == "void *":
        return "the frame bytes; `length` says how many to send"
    if type_text.startswith("const char"):
        return "NUL-terminated UTF-8 input; NULL only where the header says optional"
    if type_text == "RciClient *":
        return "the handle; NULL is reported as an error by most calls"
    if type_text == "const uint8_t *":
        return "raw bytes; may be NULL when the length is 0"
    if type_text == "void *":
        return "the callback's userdata, passed back unchanged"
    if type_text in ("RciHeadCallback", "RciChunkCallback"):
        return "callback; NULL to skip it"
    if type_text in ("size_t", "uint16_t", "uint32_t", "int"):
        return "a plain value"
    return "see the header"


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--render", action="store_true")
    args = parser.parse_args()
    text, missing = render()
    if missing:
        print(f"note: these response keys have no meaning table entry: {missing}", file=sys.stderr)

    if args.render:
        for target in (DOC, PUBLIC):
            os.makedirs(os.path.dirname(target), exist_ok=True)
            with open(target, "w", encoding="utf-8") as handle:
                handle.write(text)
        print(f"wrote {os.path.relpath(DOC, ROOT)} and {os.path.relpath(PUBLIC, ROOT)}")
        return 0

    for target in (DOC, PUBLIC):
        try:
            current = open(target, encoding="utf-8").read()
        except FileNotFoundError:
            print(f"FAIL: {os.path.relpath(target, ROOT)} is missing; run --render")
            return 1
        if current != text:
            print(f"FAIL: {os.path.relpath(target, ROOT)} is stale; run --render")
            return 1
    print(f"OK: native API reference covers {len(abi_contract.parse_header(open(abi_contract.HEADER, encoding='utf-8').read()))} functions")
    return 0


if __name__ == "__main__":
    sys.exit(main())
