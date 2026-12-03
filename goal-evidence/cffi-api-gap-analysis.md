# curl_cffi API surface vs this library's native (C ABI) layer

Surveyed curl_cffi 0.17.1b1's public API (local clone, commit `46da6d0`) and
compared it with `bindings/ffi/src/lib.rs`. ABI 4 (2026-12-03) closed items 1-3
entirely and item 5 partially; a second pass the same day closed the four
remaining difference groups (libcurl-style introspection, binding conveniences,
per-request connector options, the redirect default), a third pass closed
the remaining request-level aliases (`impersonate`, `perk`, `akamai`,
`verify`, `default_headers`), and a fourth pass closed real ECH, the
scheme-aware `proxies` map, per-request cookie splitting and proxy auth, and
made the non-HTTP scheme boundary explicit. "Covered" means a binding can implement the
behaviour through the C ABI; "Gap" means the Rust layer or the ABI has no path
for it.

> **Correction (2026-12-03 capability audit).** Several "closed" rows below
> overstate the runtime behaviour. The jar *parses* cookie attributes but does
> not enforce Domain/Path/Secure/HostOnly/expiry when sending
> (`src/cookies.rs:123` ignores the request URI); `rci_client_activity().redirects`
> is a handle-wide cumulative log, not a per-response `history`; `http_version`
> is only `http1_only` plus GET-only HTTP/3; per-request `extra_fp` covers 6 of
> `ExtraFingerprints`' 16 fields; and `rci_request_stream` is download-only. See
> `curl-cffi-capability-audit-2026-12-03.md` for the measured gaps, probes and
> priority order. Treat this document as an API-path inventory, not as a
> behavioural parity claim.

## Covered today

| curl_cffi | Here |
|---|---|
| `impersonate=` / `Session(impersonate=)` | `rci_client_new(profile)` / `profiles()` / `profile_info()`; per request, `impersonate` on `rci_request_with_options` sends one request as another profile (a derived connector sharing the jar and redirect log) |
| `proxies=` / `proxy=` / `proxy_auth=` | `options_json.proxy` (URL with userinfo) and `proxies` (scheme/`all`/host map, handle and per request); `proxy_auth` at both levels; SOCKS5 incl. HTTP/3 |
| `verify=` | `options_json.insecure`, or per-request `verify` (`false` skips the checks) |
| real ECH (HTTPS-record `ech=` config) | `options_json.ech_config` (base64 ECHConfigList) at handle and request level, installed with BoringSSL `SSL_set1_ech_config_list`; without it the preset keeps sending ECH grease |
| `allow_redirects=` / `max_redirects=` | redirected by default, like curl_cffi; `options_json.follow_redirects: false` stops at the first 3xx, `follow_safe: true` also refuses a private target. Per request `allow_redirects` (`true`/`false`/`"safe"`) and `max_redirects` on `rci_request_with_options` (cap 30) |
| `timeout=` | `options_json.timeout_ms` |
| `headers=` (session + per request) | `options_json.headers`, `rci_request_with`; a `null` value removes the header even when the preset adds it (curl_cffi's `None`), `""` sends it empty |
| `dns=` / `doh_url=` | `options_json.dns` (string or array, `ip[:port]`) and `options_json.doh_url` (https only, wins over `dns`); UDP/TCP DNS and RFC 8484 DoH in `src/dns.rs` |
| `cert=(cert, key)` (PEM files) | `options_json.cert_pem_base64` + `key_pem_base64` (PKCS#8); PKCS#12 also supported |
| `cookies=` (session + per request) / response cookies | handle `cookies` seeds the jar, `rci_client_cookies` reads it back; per-request `cookies` merges over the jar (same name replaced, jar unchanged) |
| `discard_cookies=` | handle or per-request `discard_cookies`: `Set-Cookie` is recorded but not kept |
| `stream=True` / `content_callback=` | `rci_request_stream` (head + 64 KiB chunks) |
| `http_version=` (h1/h2/h3) | `rci_http3_get` for h3; `http1_only` on the handle and per request; an explicit version via `rci_request_with_options` `http1_only` |
| `WebSocket` (open/send/recv/close) | `rci_websocket_*` |
| `data=` (bytes / str body) | `rci_request` (byte buffer), `rci_request_with` (string) |
| `response.status_code/headers/url/content/text/http_version/redirect_as url` | the response JSON (`status`, `headers`, `url`, `body`, `version`) |
| `Response.request` / `request_size` / `redirect_url` | `request` (`method`, `url`, `headers`, `body_size`), `request_size`, `redirect_url` in the response JSON |
| `Response.text` / `encoding` / `default_encoding=` | `text` (decoded when it differs from `body`), `encoding`, handle or per-request `default_encoding`; Content-Type's charset wins |
| `cache=` | handle `cache` (bool / seconds / object); a hit returns `"cached": true` |
| `curl_infos=` / `Response.infos` | per-request `curl_infos` numeric codes; the values are in `infos` |
| `curl_options=` | handle or per-request `curl_options` map of numeric `CURLOPT_*` codes; an unsupported code is an error |
| `debug=` | handle or per-request `debug`; a `>`/`<`/`*` trace in `debug` |
| `dns=`, `doh_url=`, `interface=`, `cert=` per request | the same keys on `rci_request_with_options`; a derived connector keeps the handle's cookies and redirect log |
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

## What is left after the second pass (2026-12-03)

The four groups below were the remaining differences. All but the binding-only
conveniences and the transport's own approximations are now closed.

**libcurl-only introspection — closed.** The ABI does not link libcurl, but the
surface curl_cffi exposes through it now has a native path:

- `curl_options=` is accepted at handle and request level for a documented
  table of numeric `CURLOPT_*` codes (timeouts, redirects, TLS verification,
  HTTP version, proxy, interface, DNS/DoH, ciphers, user agent, referer,
  accept-encoding, basic auth, header list, cookies, client-certificate files,
  verbose). An unsupported code is an error, never a silent no-op.
- `curl_infos=` takes numeric `CURLINFO_*` codes and returns their values under
  `infos`: total/connect time, sizes and speeds, content length, HTTP version,
  effective method and URL, redirect count and URL, primary/local address and
  port, proxy usage, retry-after.
- `debug=` records a curl-shaped `>`/`<`/`*` trace in `debug`.
- `Response.request` is `request` (`method`, `url`, `headers`, `body_size`),
  `request_size` is the head-plus-body byte count, and `redirect_url` is the
  `Location` a 3xx would take, resolved against `url`.

**Binding-level — the remainder is deliberate.** `default_encoding`, `cache=`,
`stream_buffer_chunks` and `debug=` are native now (above).
`iter_content`/`iter_lines`, `response_class` and the `Response.ok` /
`raise_for_status` conveniences stay in the binding: they are loops over the
body this ABI already returns whole, and writing them in C would duplicate what
every wrapper does better in its own language.

**Handle-level only — closed.** `dns`, `doh_url` and `cert` (PEM or PKCS#12)
are per-request options now. A request that sets one gets a derived connector
that shares the handle's cookie jar and redirect log, so the session still
behaves as one. `interface` and `proxy` were already applied per request by the
transport.

**Approximations — unchanged, by construction.** Three numbers are the
transport's limit, not a missing call: `upload_size` is exact because every
body this ABI accepts is an in-memory buffer; `header_size` is reconstructed
and exact for HTTP/1.x, and for HTTP/2 it is the same fields in HTTP/1.1 form
(curl's convention); `terminate` stops the exchange, including every body
read.

**Redirect default — closed.** The handle follows redirects by default, as
curl_cffi does; `follow_redirects: false` returns the first 3xx,
`follow_safe: true` refuses a private/loopback hop, and `max_redirects` caps
the chain (30 by default). All eight binding suites assert both the follow
default and the opt-out.

## Follow-up after the 0.17.1b1 comparison (2026-12-03)

- **`headers={"Name": None}`** now removes a header at both levels, including a
  header the emulated preset adds. wreq grew `RequestBuilder::remove_header`
  and a `RemovedHeaders` extension that `ConfigService` applies *after* the
  client defaults are merged; the extension survives a redirect because the
  redirect layer clones the request. `""` still sends an empty value, and
  `json=` no longer re-adds a `Content-Type` the caller explicitly removed.
- **Per-request `allow_redirects`** accepts `true`, `false` and `"safe"`
  (GET/HEAD only). The explicit cap is 30, curl_cffi's default.
- **`response_size`** (`download_size + header_size`) is in the options
  response, matching `Response.response_size`.
- **`dns` / `doh_url`** are handle options. `src/dns.rs` speaks DNS itself:
  A/AAAA over UDP, TCP retry on truncation, CNAME chains, and RFC 8484 DoH
  over an internal wreq client that inherits `insecure` and `ca_pem`. The
  proxy host is resolved by the same resolver; `getaddrinfo` is not called.
- **`cert=(cert, key)`**: `cert_pem_base64` + `key_pem_base64` (PKCS#8).
- **`extra_fp` leftovers**: `http2_stream_exclusive` (handle and per request)
  and `http3_extension_order` (handle) are now `options_json` keys, so every
  field of curl_cffi's `ExtraFingerprints` has a native name.
- Verified by 5 unit tests in `src/dns.rs` (UDP server, TLS DoH server, CNAME
  chain, SERVFAIL) and 5 ABI tests (`dns`, `doh_url`, non-https refusal,
  non-IP server, half a PEM pair), beside the full workspace suite.

## Second follow-up (2026-12-03)

- **`curl_options` / `curl_infos` / `debug`**: numeric `CURLOPT_*` and
  `CURLINFO_*` codes are translated onto the named options and the response
  metadata; unsupported codes are rejected. `Response.request`,
  `request_size` and `redirect_url` join the response JSON.
- **`default_encoding` and `cache=`**: Content-Type charset > `default_encoding`
  > utf-8 for `text`/`encoding`; the cache is keyed by method, normalised URL
  and body hash, stores successful responses only, and reports `"cached": true`.
- **Per-request connector options**: `dns`, `doh_url` and client certificates
  derive a connector that shares `ClientShares` (cookie jar + redirect log)
  with the handle; `proxy` and `interface` are applied on the request builder.
- **Redirects follow by default**: `follow_redirects` now defaults to `true`
  and the handle installs a logging policy, so `redirect_count` and
  `rci_client_activity().redirects` are accurate for both the whole-body and
  per-request calls. Every binding suite was updated in the same change.
- Verified by the FFI ABI suite (74 tests, including `curl_infos_and_debug_are_reported`,
  `curl_options_apply_at_handle_and_request_level`, `the_response_cache_serves_a_second_identical_request`,
  `default_encoding_and_a_charset_decode_the_text`, `a_per_request_dns_override_derives_a_client`)
  and all eight binding suites.

## Third follow-up (2026-12-03)

- **Request-level aliases**: `impersonate=` switches one request to another
  profile through a derived connector (sharing the cookie jar and redirect
  log); `akamai=` and `perk=` are accepted per request as well, expanding into
  the same fields the handle-level names set. `perk` also works at handle
  level. An empty part of a `perk` string keeps that setting, and an explicit
  field wins over the alias.
- **Request-level `verify`, `cookies` and `discard_cookies`**: `verify: false`
  derives a client with TLS verification off for that request (`true` forces it
  back on); `cookies` merges over the handle's jar for that request without
  changing the jar; `discard_cookies` derives a client that records but keeps
  no `Set-Cookie`. `default_headers` is curl_cffi's name for `base_headers`.
- **CURLOPT 64/81 per request**: the numeric alias for insecure verification
  now applies at request level too (it was handle-only).
- Verified by 5 new FFI unit tests (perk splitting, alias expansion into
  overrides, derived client profile and cookie sharing) and two ABI tests that
  read the wire through a header-echo server
  (`a_request_can_switch_profile_and_take_the_akamai_and_perk_aliases`,
  `per_request_cookies_merge_over_the_jar`), plus a Python smoke check.

## Fourth follow-up (2026-12-03): the six residual gaps

1. **Real ECH — closed.** `vendor/wreq`'s `TlsOptions` now carries an
   `ech_config_list`, applied with `SSL_set1_ech_config_list` in `setup_ssl2`;
   the library exposes `ClientBuilder::ech_config` and `Overrides::ech_config`,
   and the ABI takes base64 `ech_config` at handle and request level. Tests
   prove the outer SNI becomes the config's public name, a server holding the
   matching key reports `ech_accepted()`, and a malformed base64 list is
   rejected before connecting. It remains the caller's job to fetch the
   `ech=` value from DNS (there is no automatic HTTPS-record lookup), and
   HTTP/3 rejects the key (no standardized QUIC ECH).
2. **FTP/SMTP/TELNET — explicitly out of scope, now loud.** The request paths
   validate the URL scheme: anything other than `http`/`https` (and
   `ws`/`wss` for WebSocket) returns
   `{"error":"unsupported scheme ...: this client speaks HTTP/1.1, HTTP/2,
   HTTP/3 and WebSocket only"}`, instead of a transport-level failure. This
   client is not a libcurl replacement; the boundary is now part of the ABI.
3. **libcurl code table — still a deliberate subset, documented.** Added
   `CURLOPT_SSLVERSION` (32, 5 = TLS 1.2 / 6 = TLS 1.3),
   `CURLOPT_PROXYUSERPWD` (10006) and `CURLOPT_PROXYUSERNAME`/`PASSWORD`
   (10175/10176) at both levels. `rci.h` now lists every supported
   `CURLOPT_*` and `CURLINFO_*` code; any other code is an error, never a
   silent no-op. Full libcurl equality is not a goal — that is the honest
   difference that remains.
4. **Scheme-aware `proxies` — closed.** `options_json.proxies` at handle and
   request level (`{"http": ..., "https": ..., "all": ..., "scheme://host":
   ...}`) selects per URL exactly as curl_cffi does: scheme entry, else
   `all`, then a host-specific entry overrides. A request-level map replaces
   the handle's map. `proxy` and `proxies` together are rejected.
   `proxy_auth` supplies Basic credentials at both levels, and the proxy is
   applied on the whole-body, streaming, WebSocket and per-request paths.
5. **Per-request cookies and h1/h2 splitting — closed.** Request cookies are
   no longer flattened into a header by the ABI: they ride as an
   `OverlayCookies` `CookieStore` that merges them over the handle jar inside
   wreq's cookie layer, after version negotiation. The preset's split rule
   then sees the negotiated HTTP/1.1 or HTTP/2, so an `https://` request that
   ends up on HTTP/1.1 gets one `Cookie` header, and `Set-Cookie` still
   reaches the handle's jar and change log. The old URL-scheme heuristic is
   gone.
6. **Redirect default — documented as an ABI 4 change.** Following is the
   curl_cffi-compatible default. A wrapper written against ABI 3 must opt out
   explicitly: `follow_redirects: false` on the handle, `allow_redirects:
   false` per request, or `CURLOPT 52 = 0`. This is stated in `rci.h` next to
   the option and in `docs/embedding.md`; the opt-out is the compatibility
   switch, so no global environment variable was added.

Verified by the new ABI tests (`a_proxies_map_*`, `proxy_and_proxies_*`,
`proxy_auth_credentials_reach_the_proxy`,
`curl_proxy_credentials_and_ssl_version_map_to_named_options`,
`non_http_schemes_are_rejected_with_a_clear_error`, the ECH pair), library
tests for the overlay cookie store, the ECH handshake tests in
`src/client.rs`, and the full workspace suite.

## Fifth follow-up (2026-12-03): HTTP/3 proxies and binding surfaces

1. **HTTP/3 through a proxy — closed for the transport that can carry it.**
   QUIC needs UDP, so the HTTP/3 path accepts `socks5://` / `socks5h://` with
   an IP host and opens a UDP ASSOCIATE relay (`socks::udp_associate`); the
   handle's `proxy`/`proxies` selection and the request's `proxy`/`proxies`
   both apply. An `http(s)://` proxy is an explicit error and `proxy_auth`
   (or userinfo in the SOCKS URL) is refused, because the UDP ASSOCIATE
   greeting is no-auth. A handle or request that previously fell back to a
   direct QUIC connection when a proxy was set now either relays or errors.
2. **Binding option surfaces — closed.** Node/Ruby/PHP no longer keep an
   allowlist: unknown keys go to the library and serde rejects typos with
   `unknown field ...`. Go/C#/Dart/Java gained typed fields for `proxies`,
   `proxy_auth`, `no_system_proxy`, `default_headers`, `base_headers` and
   `ech_config`, plus an `Extra` escape hatch (duplicate keys throw), so a
   future `options_json` key needs no binding release. Every binding's ABI
   floor is 4; the five ABI 4 calls are bound and tested.
3. **Published docs and the skill — refreshed.** The skill's `api.md` is the
   ABI 4 contract, `verify_abi.py` checks the 27-export set while accepting an
   ABI 3 library at its 22-export floor, and its assets mirror the current
   bindings. `rci.h` documents `base_url`, and the embedding/wrapper guides,
   both READMEs, `agent.md` and the published mirrors carry the current counts
   (48 presets + 312 records = 360 selectable names, 27 functions).

Verified by `bindings/ffi/tests/abi.rs::http3_rejects_an_http_proxy_and_socks_credentials`
and the workspace suite, plus every binding's own test run (Python, Java, Go,
Node, PHP, Ruby, C++, C#, Dart).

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

## 2026-12-03, later: ABI 5 closes the async path

`curl_cffi`的 async 用法（`AsyncSession`）靠的是「请求不阻塞调用线程」。
ABI 4 的同步调用做不到，ABI 5（另一会话）加了：

- `rci_request_start(handle, method, url, options_json)` → `RciRequestJob *`，
  后台线程跑，立即返回；
- `rci_request_poll(job)`：运行中返回 NULL，完成后返回与
  `rci_request_with_options` 相同的 JSON（含 `ok`/`reason`/`sizes`）；
- `rci_request_job_free(job)`：释放，运行中的请求被 detach，释放永远安全。

`AsyncSession`/`AsyncWebSocket` 现在是可实现的：poll 循环包成
`asyncio` future 即可。`curl_options=`/`trust_env=` 的桥接（`no_system_proxy`、
`CURLOPT_*` 码表）也在同一批。
