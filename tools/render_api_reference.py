#!/usr/bin/env python3
"""Render the complete native API reference from the header, the lock and the shapes.

A binding author has exactly three machine-readable facts about the C ABI: the
prototypes in `rci.h`, the symbol table of the built library, and the JSON
shapes the functions return. This document is those three plus the prose in the
header and the Rust definitions, assembled in one file so every function can be
implemented from it without reading the Rust source:

    python3 -I tools/render_api_reference.py            # verify the checked-in doc
    python3 -I tools/render_api_reference.py --render   # rewrite docs/guides/native-api.md

The checked-in `docs/guides/native-api.md` is compared by CI: a header prototype
that was added, removed, reordered, or whose `@since` moved makes it stale, so the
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
DOC = os.path.join(ROOT, "docs", "guides", "native-api.md")
SHAPES = os.path.join(ROOT, "bindings", "ffi", "abi-shapes.json")
PUBLIC = os.path.join(ROOT, "website", "public", "docs", "native-api.md")

# What each response key means, in the terms a binding decodes it. A key the
# shapes file lists but this table does not is printed as `-` and reported by
# the script, so the table cannot silently fall behind a new key.
KEY_MEANING = {
    "handle": '`rci_option_keys` only: the option keys `rci_client_new_with_options` reads.',
    "request": '`rci_option_keys` only: the option keys the options-carrying request entries read.',
    "status": "HTTP status code (number). HTTP/3 reads it from the `:status` pseudo-header.",
    "version": '`"HTTP/0.9"`, `"HTTP/1.0"`, `"HTTP/1.1"`, `"HTTP/2.0"` or `"HTTP/3.0"`; `"unknown"` otherwise.',
    "url": "final URL after redirects.",
    "headers": "`[[name, value], ...]` in arrival order; repeated names are listed once per value.",
    "body": "response body: UTF-8 text when `body_is_text` is true, lowercase hex otherwise.",
    "body_is_text": "false means `body` is lowercase hex; decode it, do not print it.",
    "body_base64": "the raw body bytes, standard base64, independent of `body_is_text`; a binding decodes this rather than `body` when it wants bytes.",
    "decoded_text": "the final text, always a string: `body` when the body is UTF-8, otherwise the charset-decoded form (`text`). curl_cffi's `Response.text` is exactly this.",
    "name": "the name passed in.",
    "wire": "the preset whose bytes the handle actually sends (an alias points at its base).",
    "family": 'coarse client family, e.g. "chrome", "go".',
    "platform": '"linux", "windows", "macos", "android", "ios", or "" when unknown.',
    "fidelity": '"exact", "close", "partial", or null for a built-in preset.',
    "deviation": "one string, `; `-joined, naming what the record cannot send; null when nothing.",
    "http1_only": "true when the client must not negotiate HTTP/2.",
    "has_http3": "true when the profile carries a QUIC/HTTP-3 configuration (rci_http3_get).",
    "source": "where the record came from (a capture path or a provider name).",
    "cookies": "in a request response: `[{name, value, domain, path, secure, http_only, host_only, expires}, ...]`, one object per `Set-Cookie` parsed with the library's RFC 6265 code (`expires` is Unix time, `0` for a session cookie); it is the response's own cookies, not the handle's jar. In `rci_client_activity`: one `SET\\t...` or `DELETE\\t...` line per cookie change seen by the handle.",
    "removed": "how many cookies `rci_client_delete_cookies` took out of the jar.",
    "redirects": 'one `status\\turl` line per followed redirect.',
    "aborted": "true only when a chunk callback returned non-zero.",
    "trailers": "response trailer fields (an HTTP/2- or HTTP/3-HEADERS block after the body) as `[name, value]` rows; `[]` when the peer sent none.",
    "kind": '"text", "binary", "ping", "pong" or "close".',
    "ok": "true when `200 <= status < 400` (curl_cffi's `Response.ok`), on every response.",
    "reason": 'the canonical reason phrase for `status` (`"OK"`, `"Not Found"`, ...); `""` for a code this table does not know.',
    "elapsed_ms": "wall-clock time of the request, in milliseconds.",
    "download_size": "response body size in bytes.",
    "upload_size": "request body size in bytes, including a multipart form's encoded length; 0 only for a body streamed from a reader.",
    "header_size": "the status line, each header field and the terminating blank line, in bytes; exact for HTTP/1.x, and the same fields' HTTP/1.1 size over HTTP/2 (curl's convention).",
    "response_size": "`download_size + header_size`, as curl_cffi reports it.",
    "redirect_count": "how many redirects the handle had followed when the response arrived.",
    "primary_ip": "the address the request reached; null when the transport does not report it.",
    "primary_port": "the port of `primary_ip`; null when `primary_ip` is null.",
    "local_ip": "the local address the request was sent from (curl `CURLINFO_LOCAL_IP`); null when the transport does not report it.",
    "local_port": "the local port of `local_ip`; null when `local_ip` is null.",
    "request": "the request as the transport sent it: `{method, url, headers, body_size}` (curl_cffi's `Response.request`); null when unavailable.",
    "request_size": "request head plus body bytes (curl `CURLINFO_REQUEST_SIZE`); over HTTP/2 it is the HTTP/1.1 spelling of the same request.",
    "redirect_url": "the `Location` a 3xx would take, resolved against `url`; null when the response carried none (curl `CURLINFO_REDIRECT_URL`).",
    "history": 'the redirect hops this response went through, oldest first, as `[{"status": 302, "url": "..."}, ...]` (curl_cffi\'s `Response.history`); empty when the request did not follow any, even if an earlier request on the same handle did.',
    "text": "the body decoded with `encoding`, when that differs from `body` (a non-UTF-8 charset or invalid UTF-8); null otherwise, so a binding uses `body`.",
    "encoding": "the charset used to decode `text`: Content-Type's charset, else `default_encoding`, else `utf-8`.",
    "cached": "true when the object was served from the handle's `cache` instead of the network.",
    "infos": "an object keyed by the `CURLINFO_*` codes a request asked for in `curl_infos`; empty when it asked for none.",
    "debug": "the `>`/`<`/`*` verbose trace, when `debug` is on; empty otherwise.",
    "boundary": "the multipart boundary string `rci_form_boundary` produced; the `Content-Type` is `multipart/form-data; boundary=<value>`.",
    "options": "the options object a handle was built from (keys at their default are omitted).",
    "error": "a human-readable message; its presence is the failure signal.",
    "id": "a provider: the registration id a binding passes to `rci_provider_remove`; the embedded library is `builtin`.",
    "provider": "`rci_load_fingerprints`: the id of the provider the document landed in (`user-<n>`); `rci_provider_of`: the id of the provider whose records win the name.",
    "records": "a provider: how many records it supplies.",
    "names": "`rci_load_fingerprints`: the distinct record names the document added, in document order; `rci_client_direct_queries`: the host names this handle passed to the system resolver, in order.",
    "providers": "every registered provider, in resolution order: `[{id, description, priority, records, overrides}, ...]`.",
    "priority": "a provider: the order its records win. The embedded library is 0; a user provider is higher and outranks a built-in record of the same name.",
    "description": "a provider: the text it supplies about itself.",
    "overrides": "a provider: the record names it takes over from a provider below it.",
    "refreshed": "`rci_provider_refresh`: the ids of the providers it reloaded (never the embedded library).",
    "errors": "`rci_provider_refresh`: reload failures as `[{id, error}, ...]`; `[]` when every provider reloaded.",
    "libraries": "the request-library names the built-in records distinguish (`webkit`, `webkit-macos`, `cfnetwork`, `cronet`, `conscrypt`, `swiftnio`, `webkitgtk`, `webview`).",
    "library": "the library name a catalogue reply is about, echoed back.",
    "versions": "`rci_library_records`: the capture versions of that library, newest first; a library whose records carry no version (`cfnetwork`) lists none.",
    "entries": "`rci_library_records`: every entry that names a profile, newest first, as `[{name, version, library, preset}, ...]`.",
    "preset": "true when the entry is a curl-impersonate preset rather than a capture record.",
    "covering_versions": "`rci_library_version`: the captures that share the shape of the entry covering `version`; `[]` when no capture covers it.",
    # ABI 14
    "line": "`rci_session_send`: the line it wrote, without the trailing CRLF.",
    "sent": "`rci_session_send_nl`: the line it wrote, with the trailing CRLF.",
    "length": "the byte count of the command line or the chunk just read.",
    "bytes": "the chunk as text when `is_text` is true, lowercase hex otherwise.",
    "hex": "the chunk as lowercase hex, independent of `is_text`.",
    "is_text": "true when `bytes` is printable UTF-8; false means it is hex.",
    "tls": "`rci_session_starttls`: true once the upgrade completed and the session speaks TLS.",
    "sni": '`rci_session_starttls`: the name the upgraded certificate was checked against; `rci_tls_info`: the Server Name Indication the handshake actually sent (`""` when none was offered).',
    "alpn": '`rci_tls_info`: the ALPN protocol the peer selected (`"h2"`, `"http/1.1"`); `""` when nothing was negotiated.',
    "cipher": '`rci_tls_info`: the cipher suite name the handshake settled on (btls\'s spelling, such as `"TLS13_AES_128_GCM_SHA256"`).',
    "verified": "`rci_tls_info`: true when the certificate chain verified against the trust anchors the connection was given.",
    "peer_certificate_sha256": "`rci_tls_info`: lowercase hex SHA-256 of the peer's leaf certificate (DER); compare it with `openssl x509 -outform der | sha256sum`.",
    "peer_certificate_chain_sha256": "`rci_tls_info`: the same digest for every certificate the peer sent, leaf first; always at least the leaf.",
    "http3": "`rci_profile_headers_after_negotiation`: true when the profile carries an HTTP/3 header list and the caller asked for it; false means `headers` is the regular (HTTP/1.1 and HTTP/2) list.",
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
    ("proxies", "object", "none", "per-scheme proxies (`{\"http\": ..., \"https\": ..., \"all\": ..., \"https://host\": ...}`): the URL scheme's entry, else `all`, then a host-specific entry overrides. Cannot be combined with `proxy`."),
    ("proxy_auth", "array of [user, password]", "none", "credentials for the selected proxy (curl_cffi `proxy_auth=`); userinfo in the proxy URL also works."),
    ("follow_redirects", "boolean", "true", "follow redirects, as curl_cffi does. `false` returns the first 3xx response as-is. "
     "`rci_client_activity` records every hop."),
    ("follow_safe", "boolean", "false", "with redirects followed, `true` also rejects a target resolving to a private/loopback address."),
    ("max_redirects", "number", "30", "cap a followed redirect chain at this many hops."),
    ("pool_max_idle_per_host", "number", "unset", "idle connections kept per host."),
    ("headers", "array of [name, value|null]", "[]", "added to every request; a null (or empty) value removes that preset header — curl_cffi's "
     "`headers={\"Name\": None}`."),
    ("split_cookies", "boolean", "unset", "one `Cookie` header per cookie over HTTP/2."),
    ("http1_only", "boolean", "unset", "force HTTP/1.1 instead of negotiating HTTP/2."),
    ("http_version", "string", "unset", "curl_cffi's `http_version`: `1.1`, `2.0` (h2c prior knowledge over cleartext), `2tls` (https only) or `2_prior_knowledge`. Overrides `http1_only`; `1.0` and `3` are refused."),
    ("insecure", "boolean", "false", "skip TLS certificate and hostname checks (curl `-k`); the ClientHello is unchanged."),
    ("connect_timeout_ms", "number", "unset", "bound connection establishment (DNS + TCP + TLS) alone, in milliseconds."),
    ("read_timeout_ms", "number", "unset", "bound the gap between each read of a response body, in milliseconds (`0` is unbounded). The whole exchange also has `timeout_ms`; HTTP/3 honours the same bound."),
    ("interface", "string", "none", "bind outbound sockets to this interface (`eth0`, `lo`)."),
    ("local_address", "string", "none", "bind outbound sockets to this source address (`192.168.1.83`, `::1`); a config error if it is not an IP address. The HTTP/3 UDP socket binds too."),
    ("local_addresses", "array of [v4, v6]", "none", "per-family source addresses, `[\"192.168.1.83\", \"::1\"]`; either may be null, each is validated, and it overrides `local_address`."),
    ("dns", "string or array of string", "system resolver", "DNS servers for every lookup the client makes (curl_cffi `dns=`, curl "
     "`CURLOPT_DNS_SERVERS`). Entries are IP addresses; an `ip:port` entry uses that port, a bare IP uses 53."),
    ("doh_url", "string", "none", "resolve names through this DNS-over-HTTPS endpoint (RFC 8484 POST, curl_cffi `doh_url=`); "
     "must be `https://` and wins over `dns`. The endpoint's own host is resolved by the system resolver."),
    ("pkcs12_base64", "string", "none", "client certificate (mTLS) as PKCS#12 bytes, standard base64."),
    ("pkcs12_password", "string", "empty", "the PKCS#12 passphrase; empty means none is needed."),
    ("cert_pem_base64", "string", "none", "client certificate chain as PEM, standard base64; needs `key_pem_base64`."),
    ("key_pem_base64", "string", "none", "the matching PKCS#8 private key as PEM, standard base64; wins over `pkcs12_*` when both are set."),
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
    (
        "ech_config",
        "string",
        "none",
        "base64 `ECHConfigList` (an HTTPS DNS record's `ech=` value) offered with real Encrypted ClientHello; without it the preset only greases ECH.",
    ),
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
    ("tls_min_version", "string", "preset's", "the lowest TLS version the handshake may negotiate (`1.2`, `1.3`)."),
    ("http2_stream_weight", "number", "preset's", "the outgoing HEADERS stream's weight (`1..=256`)."),
    ("http2_stream_exclusive", "number", "preset's", "the outgoing HEADERS stream's exclusive bit (`0` or `1`)."),
    ("form_boundary", "string", "preset's", "`webkit` or `firefox` multipart boundary."),
    ("header_order", "string", "preset's", "comma-separated header names sent first."),
    ("http3_settings", "string", "preset's", "HTTP/3 SETTINGS (`;` separated `id:value`)."),
    ("http3_curves", "string", "preset's", "HTTP/3-only groups."),
    ("http3_sigalgs", "string", "preset's", "HTTP/3-only signature algorithms."),
    ("http3_pseudo_order", "string", "preset's", "HTTP/3 pseudo-header order."),
    ("http3_header", "array of [name, value] | object | list of strings", "preset's",
     "HTTP/3 field overrides laid over the preset's HTTP/3 set: a matching name replaces it, an empty value removes it, any other name is appended (the same merge `headers` gets; it used to swap the whole set). Handle-level pairs apply to every QUIC request; a request-level `http3_header` further overrides them for one exchange. A name or value that is not a legal header, or a `\"Name: value\"` line with no `:`, is an error (ABI 12)."),
    ("http3_header_order", "string", "preset's", "HTTP/3 header order."),
    ("http3_extension_order", "string", "preset's", "HTTP/3-only TLS extension permutation."),
    ("quic_cid", "string", "preset's", "`webkit` or `firefox` connection id profile."),
    ("initial_packet_number", "number", "preset's", "the first Initial's packet number."),
    ("quic_transport_parameters", "string", "preset's", "QUIC transport parameters."),
    ("ws_header", "array of [name, value] | object | list of strings", "preset's",
     "WebSocket handshake field overrides laid over the preset's handshake set: a matching name replaces it, an empty value removes it, any other name is appended. Handle-level pairs apply to every upgrade; `rci_websocket_open_with_options`'s `headers`/`header_order` lay further ones over them for one connection. An illegal name or value, or a line with no `:`, is an error (ABI 12)."),
    ("ws_header_order", "string", "preset's", "WebSocket handshake header order."),
    ("ws_disable_ticket", "boolean", "preset's", "do not send a WebSocket session ticket."),
    ("ws_cert_compression", "string", "preset's", "WebSocket certificate compression."),
    ("proxy_credential_no_reuse", "boolean", "false", "do not resume a TLS session across proxy credentials."),
    ("ja3", "string", "none", "`version,ciphers,extensions,groups,point_formats`; expands into `ciphers`, `curves`, `extension_order` and the version bounds."),
    ("discard_cookies", "boolean", "false", "record `Set-Cookie` but keep no jar, so a later request carries no cookie."),
    ("retry", "number", "0 (no retry)", "retry transient protocol errors this many times."),
    ("retry_statuses", "array of number", "[]", "also retry these HTTP status codes."),
    ("retry_delay_ms", "number", "0", "base wait before a retry in milliseconds (`RetryStrategy.delay`)."),
    ("retry_jitter_ms", "number", "0", "add a uniformly random wait in `0..=jitter` on top of the backoff (`RetryStrategy.jitter`)."),
    ("retry_backoff", "string", "linear", "`linear` (delay * attempt) or `exponential` (delay * 2^(attempt-1)) (`RetryStrategy.backoff`)."),
    ("auth", "array [user, password]", "none", "`Authorization: Basic` on every request (`Session(auth=)`)."),
    ("cookies", "array of [name, value]", "[]", "cookies to put in the jar before the first request (`Session(cookies=)`)."),
    ("params", "array of [key, value]", "[]", "query parameters added to every request (`Session(params=)`)."),
    ("base_url", "string", "none", "a base URL a relative request URL is resolved against (`/path` or `path`)."),
    ("ca_pem", "string", "system roots", "extra PEM trust roots, the system roots are kept (curl_cffi `verify=<path>`)."),
    ("no_system_proxy", "boolean", "false", "ignore the process's `HTTP(S)_PROXY`/`ALL_PROXY`/`NO_PROXY` (curl_cffi `trust_env=False`)."),
    ("default_encoding", "string", "utf-8", "charset for a response whose Content-Type names none (curl_cffi `default_encoding`); "
     "it decides the response's `text`/`encoding`."),
    ("cache", "boolean | number | object", "off", "response cache (curl_cffi `cache=`): `true` is a one-second TTL, a number is seconds "
     "(`0` never expires), an object is `{expires_seconds, methods, ignored, max_entries, dir}`; `dir` is a file backend (curl_cffi `FileCacheBackend`) that survives the process. A hit is served from the handle and reported "
     "with `\"cached\": true`; it is keyed by method, URL (ignoring the listed query parameters) and a hash of the body."),
    ("stream_buffer_chunks", "number", "64", "accepted for curl_cffi compatibility; the callback model has no Python-side chunk queue, "
     "so chunking is unchanged. A value below 1 is an error."),
    ("curl_cffi", "object", "none", "ABI 10: a curl_cffi-shaped argument object (`timeout`, `verify`, `cert`, `data`, `files`, `extra_fp`, `http_version`, `form_boundary`, ...); the ABI translates every spelling into its own keys, so a binding passes the caller's arguments through. An explicit top-level key wins."),
    ("max_filesize", "number", "0", "ABI 10: cap a response body at this many bytes (`0` is no cap); a larger body is `{\"error\":...,\"kind\":\"incomplete_read\"}`."),
    ("debug", "boolean", "false", "record a verbose `>`/`<`/`*` trace in every response's `debug` array (curl `CURLOPT_VERBOSE`)."),
    ("curl_options", "object of number: value", "{}", "numeric `CURLOPT_*` codes, keyed by the decimal number, for a binding that already "
     "speaks libcurl. Supported codes are listed in `rci.h`; 61/99/121/213/237 are accepted as no-ops, and every other "
     "unsupported code is an error rather than a silent no-op."),
    ("akamai", "string", "none", "`settings|window_update|pseudo_order`; expands into `http2_settings`, `http2_window_update` and `http2_pseudo_order`."),
    ("perk", "string", "none", "`settings|pseudo_order|quic_transport_parameters`; expands into `http3_settings`, "
     "`http3_pseudo_order` and `quic_transport_parameters`. An empty part keeps that setting, and an explicit field wins."),
    # The spellings `rci_option_keys` reports because the ABI folds them into its
    # own fields before the strict deserialiser runs. They are real handle keys,
    # so they belong in this table; a reference that omits one leaves a wrapper
    # author guessing what the reflection is reporting.
    ("timeout", "number or [connect, read]", "none", "curl_cffi's `timeout=`: seconds, or a [connect, read] pair, folded into `timeout_ms`; the pair's read half also lands on `read_timeout_ms`, and on a handle its first element becomes `connect_timeout_ms`. An explicit `timeout_ms`/`read_timeout_ms`/`connect_timeout_ms` wins."),
    ("verify", "boolean or string", "none", "curl_cffi's `verify=`: `false` folds to `insecure: true`, a CA path folds to `ca_pem`."),
    ("cert", "string or [cert, key]", "none", "curl_cffi's `cert=`: a PEM path or a `[cert, key]` pair, read and folded to `cert_pem_base64`/`key_pem_base64`."),
    ("extra_fp", "object", "none", "curl_cffi's `ExtraFingerprints` names (`tls_grease`, `tls_permute_extensions`, `tls_signature_algorithms`, `http2_no_priority`, ...), folded onto the matching knob."),
    ("follow", "boolean or string or number", "none", "`requests`' spelling of `allow_redirects`; a `CurlFollow` name or its number also works."),
    ("trust_env", "boolean", "true", "`requests`' `trust_env`: `false` folds to `no_system_proxy: true`. Handle-only: it has no per-request meaning."),
    ("allow_redirects", "boolean or string or number", "true", "`requests`' `allow_redirects`; folded to `follow_redirects`. A `CurlFollow` name (`safe`, `all`, `obeycode`, `firstonly`) or its number also works."),
    ("key_usage_no_check", "boolean", "false", "skip the key-usage checks on the client certificate chain (a TLS knob with no byte-visible difference, for a peer that sends a chain BoringSSL's default check rejects). Applies to the TCP handshake and the QUIC handshake both."),
]

# The `options_json` keys a request accepts that are *not* handle keys, typed
# the same way. A binding reads `rci_option_keys` for the machine-readable
# split; this table is the prose half, so a wrapper author sees what a request
# can carry beyond the handle's set.
REQUEST_ONLY_OPTIONS = [
    ("body", "string", "none", "the request body as text; see `body_encoding` for its wire form."),
    ("body_hex", "boolean", "false", "true means `body` is lowercase hex bytes."),
    ("body_encoding", "string", "text", "`text`, `hex` or `base64`: how `body` is encoded; `base64` overrides `body_hex` (ABI 9)."),
    ("json", "any", "none", "the body serialized as JSON, with `Content-Type: application/json`."),
    ("form", "array of [name, value] | object", "none", "a `application/x-www-form-urlencoded` body."),
    ("files", "array | object", "none", "a multipart body: an `{name, file, ...}` list, or curl_cffi's name-to-value mapping. Rejected over HTTP/3, where wreq never hands the QUIC path the bytes."),
    ("accept_encoding", "string", "preset's", "the request's `Accept-Encoding` value."),
    ("referer", "string", "none", "a `Referer` header for this request."),
    ("quote", "boolean", "true", "whether `params` are percent-encoded when appended."),
    ("max_recv_speed", "number", "0", "download rate cap in bytes per second (`0` is no cap)."),
    ("curl_infos", "array of number", "[]", "numeric `CURLINFO_*` codes to report in the response's `infos` object; an unknown code is an error."),
    ("http3", "object", "none", "`{addr, host, path, fallback, follow_redirects, redirect_on_3xx}`: send this request over QUIC to `addr`. `fallback` sends the request over the handle's HTTP/2-or-1.1 path when the QUIC attempt fails."),
    ("impersonate", "string", "the handle's profile", "send this request through a handle built for another profile (builds a derived client)."),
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


# The Rust side of the option sets: the two structs, the alias spellings the
# ABI folds before the strict deserialiser runs, and the reflection that reads
# both. The reference's tables are prose; this is the code they describe.
LIB = os.path.join(ROOT, "bindings", "ffi", "src", "lib.rs")
ALIAS_CONST = re.compile(r"^const (HANDLE_ALIAS_KEYS|REQUEST_ALIAS_KEYS): &\[&str\] = &\[([^\]]*)\];$", re.M)


def rust_option_keys():
    """The handle and request keys as the Rust side defines them.

    `option_key_names` adds every struct field (serde's own list) to the alias
    spellings, so the union of the two here is the shipped set, without a copy
    of it in this file. A rename attribute would break the correspondence, and
    there is none in `lib.rs`; the assertion below says so out loud rather than
    trusting the reader.
    """
    text = open(LIB, encoding="utf-8").read()
    if "serde(rename" in text:
        raise SystemExit("lib.rs carries a serde rename: the field name is no longer the key")
    aliases = {}
    for name, body in ALIAS_CONST.findall(text):
        aliases[name] = [part.strip().strip('"') for part in body.split(",") if part.strip()]
    handle = _struct_fields(text, "struct Options {")
    request = _struct_fields(text, "struct RequestOptions {")
    return (
        sorted(set(handle) | set(aliases["HANDLE_ALIAS_KEYS"])),
        sorted(set(request) | set(aliases["REQUEST_ALIAS_KEYS"])),
    )


def _struct_fields(text, marker):
    """The field names of the one struct `marker` opens."""
    start = text.index(marker)
    end = text.index("\n}\n", start)
    return re.findall(r"^    ([a-z0-9_]+): ", text[start:end], re.M)


def check_options_tables():
    """The prose tables and the shipped key sets must agree, both directions."""
    handle, request = rust_option_keys()
    problems = []
    prose = [key for key, *_ in OPTIONS]
    if sorted(set(handle) - set(prose)):
        problems.append(f"handle keys with no row in OPTIONS: {sorted(set(handle) - set(prose))}")
    if sorted(set(prose) - set(handle)):
        problems.append(f"OPTIONS rows the handle does not accept: {sorted(set(prose) - set(handle))}")
    extra = [key for key, *_ in REQUEST_ONLY_OPTIONS]
    undocumented = sorted(set(request) - set(prose) - set(extra))
    if undocumented:
        problems.append(f"request keys with no row in either table: {undocumented}")
    if sorted(set(extra) - set(request)):
        problems.append(f"REQUEST_ONLY_OPTIONS rows a request does not accept: {sorted(set(extra) - set(request))}")
    if len(set(prose)) != len(prose):
        problems.append("OPTIONS repeats a key")
    # Every row states its type, its default and its effect: a row that says
    # nothing would render as a blank cell, which is what a wrapper author
    # cannot implement against.
    for table_name, rows in (("OPTIONS", OPTIONS), ("REQUEST_ONLY_OPTIONS", REQUEST_ONLY_OPTIONS)):
        for row in rows:
            if len(row) != 4 or not all(isinstance(cell, str) and cell.strip() for cell in row):
                problems.append(f"{table_name} row {row[0]!r} is missing a type, default or effect")
    if len(set(extra)) != len(extra):
        problems.append("REQUEST_ONLY_OPTIONS repeats a key")
    return problems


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
    lines += ["", "## `options_json` a request adds", "",
              "These are the keys `rci_request_with_options` (and the streamed and",
              "upload entries) accept that a handle does not; every other key",
              "carries the same meaning it has on a handle. Which key belongs where",
              "is also machine-readable: `rci_option_keys()` returns the two sets",
              "from the ABI's own structs.", "",
              "| key | type | default | effect |", "|---|---|---|---|"]
    for key, kind, default, effect in REQUEST_ONLY_OPTIONS:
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
        "  `docs/design/provider-protocol.md`; names it adds (or shadows) resolve for this process.",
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
    # Comparing is the default; `--check` spells it out so a CI step can say
    # what it means instead of relying on the absence of a flag.
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    text, missing = render()
    if missing:
        print(f"note: these response keys have no meaning table entry: {missing}", file=sys.stderr)
    # The prose tables and the shipped key sets are checked in both directions,
    # so a new option key cannot land in the library and be missing here.
    problems = check_options_tables()
    if problems:
        for problem in problems:
            print(f"FAIL: {problem}", file=sys.stderr)
        return 1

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
    handle_keys, request_keys = rust_option_keys()
    print(f"OK: native API reference covers {len(abi_contract.parse_header(open(abi_contract.HEADER, encoding='utf-8').read()))} functions,"
          f" {len(handle_keys)} handle and {len(request_keys)} request option keys")
    return 0


if __name__ == "__main__":
    sys.exit(main())
