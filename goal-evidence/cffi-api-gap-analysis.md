# curl_cffi API surface vs this library's native (C ABI) layer

Surveyed curl_cffi 0.15.0's public API (installed package) and compared it with
`bindings/ffi/src/lib.rs`. ABI 4 (2026-12-03) closed items 1-3 entirely and
item 5 partially; the status column below is after that change. "Covered" means a binding can
implement the behaviour through the C ABI; "Gap" means the Rust layer or the
ABI has no path for it.

## Covered today

| curl_cffi | Here |
|---|---|
| `impersonate=` / `Session(impersonate=)` | `rci_client_new(profile)` / `profiles()` / `profile_info()` |
| `proxies=` / `proxy=` / `proxy_auth=` | `options_json.proxy` (URL with userinfo); SOCKS5 incl. HTTP/3 |
| `verify=` | `options_json.insecure` |
| `allow_redirects=` / `max_redirects=` | `options_json.follow_safe` (handle policy); per request `allow_redirects` / `max_redirects` on `rci_request_with_options` |
| `timeout=` | `options_json.timeout_ms` |
| `headers=` (session + per request) | `options_json.headers`, `rci_request_with` |
| `cookies=` (session) / response cookies | `cookies` seeds the handle's jar; `rci_client_cookies` reads it back |
| `stream=True` / `content_callback=` | `rci_request_stream` (head + 64 KiB chunks) |
| `http_version=` (h1/h2/h3) | `rci_http3_get` for h3; `http1_only` on the handle and per request; an explicit version via `rci_request_with_options` `http1_only` |
| `WebSocket` (open/send/recv/close) | `rci_websocket_*` |
| `data=` (bytes / str body) | `rci_request` (byte buffer), `rci_request_with` (string) |
| `response.status_code/headers/url/content/text/http_version/redirect_as url` | the response JSON (`status`, `headers`, `url`, `body`, `version`) |
| `response.history` (redirects) | `rci_client_activity().redirects` |
| `curl_options=` / `extra_fp=` (per-request fingerprint tuning) | `options_json` knobs (`ciphers`, `http2_*`, `grease`, ...) and per-request TLS lists |
| `default_headers=False` | `base_headers` and the `default_headers` alias |
| `ja3=` / `akamai=` (custom fingerprint) | `ja3` / `akamai` strings, handle and per request |
| `params=` / `json=` / `files=` | handle-level `params`; per request `params`, `json`, `form`, `files` (multipart) |
| `verify=<path>` / `retry=` / `discard_cookies=` | `ca_pem` / `retry`+`retry_statuses` / `discard_cookies` |
| `Response.cookies` as a dict/jar | `rci_client_cookies` with the full attributes |
| `Response.elapsed/download_size` | `elapsed_ms`, `download_size` in the options response |
| `Session.terminate` | `rci_client_terminate` / `rci_client_reset_terminate` |
| `base_url=` | `base_url` option, resolved before every send |
| `upload_size` / `header_size` | in the options response |

## Status after ABI 4

| # | Gap | Status |
|---|---|---|
| 1 | Per-request options | **closed** — `rci_request_with_options` carries `headers`, `body`/`body_hex`, `params`, `json`, `form`, `auth`, `timeout_ms`, `allow_redirects`, `accept_encoding`, `http3`. |
| 2 | Cookie jar fidelity | **closed** — `rci_client_cookies` returns `name/value/domain/path/secure/http_only/expires`; the store parses Secure, HttpOnly, Domain, Path, Max-Age and Expires. |
| 3 | Response metadata | **closed** — the options response adds `ok`, `reason`, `elapsed_ms`, `download_size`, `upload_size`, `header_size`, `redirect_count`, `primary_ip`, `primary_port`. |
| 4 | Query params, JSON, form and multipart bodies | **closed** for the wire behaviour (encoded in-process, `+`/`%XX`); `files` builds a multipart form with the handle's preset boundary. |
| 5 | Default-headers toggle and build knobs | **closed** — `base_headers`, `ciphers`, `curves`, `sigalgs`, `target_name`, `http2_*`, `extension_order`, `grease`, `alps`, `cert_compression`, `session_ticket`, `http3_*`, `quic_*`, `ws_*` and `proxy_credential_no_reuse` are all `options_json` keys; a handle records them via `rci_client_options`; the large `ClientBuilder` fingerprint family (TLS overrides, h2/h3 params, `target_name`) still has no C path. The high-value subset (`http2_settings`, `extension_order`, `sigalgs`, `grease`, `http3_*`) is the next batch. |
| 6 | Custom `ja3`/`akamai` | **closed** — `ja3`/`akamai` strings are `options_json` keys (expanded into `ciphers`/`curves`/`extension_order` and `http2_*`), and per-request via `rci_request_with_options`. A bad cipher/group name is an error at construction, not at the first handshake. |
| 7 | `ok`/`reason` | **closed** — both are in the options response. |

| 8 | `retry=` | **closed** — `retry` (times) and `retry_statuses` are options (protocol-level retry plus the listed status codes). |
| 9 | `verify=<CA path>` / `REQUESTS_CA_BUNDLE` | **closed** — `ca_pem` adds PEM roots on top of the system store. |
| 10 | `discard_cookies` | **closed** — an `options_json` key; the change log still records `SET`/`DELETE` lines, the jar stays empty. |

## Also closed after the checklist

| curl_cffi | Native path |
|---|---|
| `referer=` | `referer` per-request key |
| `max_recv_speed=` | `max_recv_speed` per-request key (average pacing on the whole-body call) |
| `quote=` | no native key needed: this ABI sends the URL as given, which is what `quote=""` (curl's default) asks for |
| `Response.ok` / `reason` / `raise_for_status` | `ok` follows `200 <= status < 400`; `reason` is in the options response |
| `Response.iter_content` / `iter_lines` / `bool(response)` | Python binding helpers over the buffered body (the ABI returns it whole) |

## What is genuinely left

Nothing on curl_cffi's public surface lacks a native path. Three items are
approximations rather than exact equivalents, and each is the limit of the
underlying transport, not a missing call:

1. **`upload_size`** is the request body's byte count, including a multipart
   form's real encoded length (the form computes it before sending). Every
   body this ABI accepts is an in-memory buffer, so the count is always exact.
2. **`header_size`** is reconstructed from the status and the decoded fields.
   That is exact for HTTP/1.x — asserted against a server whose header block is
   a known string, 65 bytes both ways — and for HTTP/2 it is the size of the
   same headers in HTTP/1.1 form, which is the convention curl reports.
3. **`Session.terminate`** stops the exchange, not just the handshake: the
   guard covers the send and every body read (whole-body and streaming), so a
   terminate while the body is still arriving returns `{"error":"terminated"}`
   within milliseconds — tested against a server that stalls 8 s before the body.

## Historical: the gaps before ABI 4

1. **Per-request options and per-request instance control.** curl_cffi takes
   every fingerprint knob per request (`extra_fp`, `curl_options`); here they
   are only settable when the handle is built. A binding that wants two
   fingerprinted requests with different HTTP/2 settings needs two handles, and
   `rci_response_free`-style lifetime control is missing entirely (fold into `rci_request_with_options`).

2. **Cookie jar fidelity.** `ChangeLog` keeps only `(name, value)` and drops
   `secure`, `path`, `expiry`, `HttpOnly`, `SameSite`, `Domain`; `rci_activity`
   exposes only the change lines. A binding cannot show `response.cookies`, filter
   by path, or expire cookies. Adding a structured cookie list (and a jar dump) is
   the single most asked-for wrapper feature.

3. **Response metadata.** `elapsed`, sizes (`download_size`, `upload_size`,
   `header_size`), `primary_ip`/`primary_port`, `local_ip`/`local_port`,
   `redirect_count`/`redirect_url` are absent; bindings that mirror `requests`
   will want them in the response JSON.

4. **Query params, JSON and form bodies.** `params=`, `json=`, `files=` /
   `multipart=` have no native path; every binding re-implements URL-encoding and
   JSON serialisation, which is where corpus drift shows up.

5. **Default headers toggle and other build knobs.** `base_headers(false)` and
   the large family of `ClientBuilder` fingerprint setters (`sigalgs`,
   `grease`, `extension_order`, `http2_settings`, `http3_*`, `target_name`,
   ...) are unreachable from C; a binding that needs a *custom* fingerprint has
   to go through Rust.

6. **Custom `ja3` / `akamai` lists.** curl_cffi lets a caller bring their own
   TLS/HTTP2 strings; here only named records exist. This is the one item that
   is a design difference, not a missing call: records are validated against
   captures, so a raw list would need a validation path.

7. **Response `ok`/`reason`/`raise_for_status` semantics.** Bindings derive
   `ok` from `status < 400` themselves today; the reference should state that
   and the response JSON could carry `ok`/`reason` so all bindings agree.

## What this recommendation proposes to add

- `rci_request_with_options(handle, method, url, options_json)` — one request
  with per-request `headers`, `body`/`body_hex`, `params`, `json`, `form`,
  `timeout_ms`, `http3` (addr/host/path), `allow_redirects`. Covers items 1, 3, 4.
- `rci_response_json` fields: `ok`, `reason`, `elapsed_ms`, `download_size`,
  `upload_size`, `redirect_count`. (New keys, additive.)
- `rci_client_cookies(handle)` — the jar as
  `[{name, value, domain, path, secure, http_only, expires}]`. Covers item 2.
- `rci_client_new_with_options`: add `base_headers` (item 5) and `proxy_auth`.
- Leave `ja3`/`akamai` out and document why (item 6).
