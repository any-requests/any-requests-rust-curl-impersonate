# The C ABI — authoritative contract (ABI version 11)

Derived from `rci.h`; every statement here was verified against a built library.
52 functions, all `extern "C"`. The ABI is append-only: every signature and
JSON shape that shipped in an earlier version is unchanged, and a new version
only appends.

## Ownership rules (read these first — they are what crash wrappers)

| Return | Owner | Release |
|---|---|---|
| `char *` from any query/request function | the **library** | `rci_string_free(ptr)` |
| `const char *rci_last_error()` | **borrowed**, never free | — |
| `RciClient *` handle | the **caller** | `rci_client_free(handle)` |
| `NULL` passed to either free function | no-op, always safe | — |

Consequences per language:

- ctypes: declare `char *` results as **`c_void_p`**, never `c_char_p` (the
  latter copies and drops the original pointer, so freeing it releases memory
  the library never handed out). `rci_last_error` stays `c_char_p`.
- JNA: declare `char *` results as **`Pointer`**, never `String`. `rci_last_error`
  may be `String` because it is borrowed.
- Anything else: keep the raw pointer, read the bytes, then free.

## The 47 functions

```c
uint32_t      rci_version(void);                                    /* 4 */
char         *rci_targets(void);                                    /* 48 preset names, JSON array */
char         *rci_profiles(void);                                   /* presets + library records, JSON array */
char         *rci_profile_info(const char *profile);                /* JSON object or {"error":...} */
RciClient    *rci_client_new(const char *profile);                  /* NULL on unknown profile */
RciClient    *rci_client_new_with_options(const char *profile, const char *options_json);
void          rci_client_free(RciClient *handle);                   /* NULL is a no-op */
char         *rci_client_profile(RciClient *handle);                /* bare preset name, not JSON */
char         *rci_client_terminate(RciClient *handle);              /* "{}" */
char         *rci_client_reset_terminate(RciClient *handle);        /* "{}" */
char         *rci_request(RciClient *h, const char *method, const char *url,
                          const uint8_t *body, size_t body_len);    /* body NULL when len 0 */
char         *rci_request_with(RciClient *h, const char *method, const char *url,
                               const char *headers_json, const char *body); /* body NUL-terminated string */
char         *rci_request_stream(RciClient *h, const char *method, const char *url,
                                 const char *headers_json, const char *body,
                                 RciHeadCallback head, RciChunkCallback chunk,
                                 void *userdata);                    /* "{}" or {"aborted":true} */
char         *rci_request_with_options(RciClient *h, const char *method,
                                       const char *url, const char *options_json);
char         *rci_get(const char *profile, const char *url);        /* builds, sends, frees a client */
char         *rci_http3_get(const char *profile, const char *addr,
                            const char *host, const char *path);
char         *rci_http3_stream(RciClient *h, const char *addr, const char *method,
                               const char *host, const char *path,
                               const char *headers_json, const char *body,
                               RciHeadCallback head, RciChunkCallback chunk,
                               void *userdata);                    /* H3 head once, DATA per frame */
char         *rci_websocket_open(RciClient *h, const char *url, const char *headers_json);
char         *rci_websocket_send(RciClient *h, void *payload, size_t length, int binary);
char         *rci_websocket_recv(RciClient *h);
char         *rci_websocket_close(RciClient *h);
char         *rci_websocket_send_kind(RciClient *h, void *payload, size_t length,
                                      const char *kind_json);      /* text|binary|ping|pong */
char         *rci_websocket_close_with(RciClient *h, uint16_t code, const char *reason);
char         *rci_websocket_open_with_options(RciClient *h, const char *url,
                                             const char *headers_json, const char *options_json);
char         *rci_websocket_open_with_callbacks(RciClient *h, const char *url,
                                                const char *headers_json,
                                                const char *options_json,
                                                RciEventCallback on_open,
                                                RciMessageCallback on_message,
                                                RciTextCallback on_error,
                                                RciCloseCallback on_close,
                                                void *userdata);
char         *rci_websocket_run(RciClient *h);                     /* drive callbacks until close */
char         *rci_tls_connect(const char *profile, const char *host, unsigned short port,
                            const char *sni, const char *alpn_json); /* opaque stream */
char         *rci_tls_connect_with_ca(const char *profile, const char *host,
                            unsigned short port, const char *sni,
                            const char *alpn_json, const char *ca_pem); /* + private CA */
int64_t       rci_tls_read(RciTlsStream *stream, unsigned char *buffer, size_t length);
int64_t       rci_tls_write(RciTlsStream *stream, const unsigned char *buffer, size_t length);
void          rci_tls_shutdown(RciTlsStream *stream);
void          rci_tls_free(RciTlsStream *stream);
char         *rci_ftp_get(const char *profile, const char *url, const char *user,
                          const char *password, const char *ca_pem);
char         *rci_protocol_run(const char *profile, const char *url,
                             const char *action_json, const char *ca_pem);
char         *rci_client_last_headers(RciClient *handle);           /* JSON [name,value] pairs */
char         *rci_client_activity(RciClient *handle);               /* {"cookies":[..],"redirects":[..]} */
char         *rci_client_options(RciClient *handle);                /* {"options":{...}} */
char         *rci_client_cookies(RciClient *handle);                /* {"cookies":[{...}]} */
char         *rci_client_set_cookie(RciClient *handle, const char *cookie_json);   /* "{}" */
char         *rci_client_delete_cookies(RciClient *handle, const char *selector_json); /* {"removed":n} */
char         *rci_request_upload(RciClient *h, const char *method, const char *url,
                                 const char *options_json, RciReadCallback read,
                                 void *userdata);                    /* body pulled 64 KiB at a time */
RciRequestJob *rci_request_start(RciClient *h, const char *method,
                                 const char *url, const char *options_json);
char         *rci_request_poll(RciRequestJob *job);                 /* NULL while running */
void          rci_request_job_free(RciRequestJob *job);
const char   *rci_last_error(void);                                 /* thread-local, do not free */
char         *rci_load_fingerprints(const char *json);              /* "{}" or {"error":...} */
void          rci_string_free(char *text);
```

**Only `rci_client_new*` returns `NULL`.** Every query and request function
returns a JSON object, including on failure (`{"error": "..."}`).

`rci_last_error()` records **client-construction failures only**. A failed
request does not update it — read the `error` field of the reply instead.

Only `http://` and `https://` request URLs are accepted (`ws://`/`wss://` for
the WebSocket calls); FTP, SMTP and other libcurl protocols return an
"unsupported scheme" error.

## Errors, exactly as they come back

Real strings from a built library:

```
rci_client_new("not-a-profile")                -> NULL, rci_last_error() = "unknown profile not-a-profile"
{"nonesuch":true} options                       -> NULL, "invalid options: unknown field `nonesuch`, expected one of `timeout_ms`, `proxy`, `proxies`, ..."
{"timeout_ms":"x"}                              -> NULL, "invalid options: invalid type: string \"x\", expected u64"
rci_profile_info("not-a-profile")               -> {"error":"unknown profile not-a-profile"}
rci_request(h, "BOG US", url, ...)              -> {"error":"invalid HTTP method"}
rci_request(h, "GET", "ftp://example.com/", ..) -> {"error":"unsupported scheme ..."}
rci_request(h, "GET", "http://127.0.0.1:1/", ..)-> {"error":"...client error (Connect)"}
rci_http3_get("go1.26", ...)                    -> {"error":"HTTP/3 is unavailable"}
rci_http3_get(profile, "bad-addr", ...)         -> {"error":"resolve bad-addr: invalid socket address"}
rci_client_profile(NULL)                        -> {"error":"null client handle"}
```

## Response JSON

```json
{
  "status": 200,
  "version": "HTTP/2.0",
  "url": "https://example.com/",
  "headers": [["content-type","text/html"], ["server","nginx"]],
  "body": "...",
  "body_is_text": true,
  "request": {"method":"GET","url":"...","headers":[["user-agent","..."]],"body_size":0},
  "request_size": 142,
  "redirect_url": null,
  "text": null,
  "encoding": "utf-8",
  "cached": false,
  "infos": {},
  "debug": []
}
```

- `version`: `HTTP/0.9` / `HTTP/1.0` / `HTTP/1.1` / `HTTP/2.0` / `HTTP/3.0` / `unknown`.
- `url`: the final URL after redirects (unchanged when none were followed).
- `headers`: `[name, value]` pairs in arrival order; repeats appear as separate entries.
- `body_is_text: false` → `body` is **lowercase hex**; decode it, never parse as text.
- `text`/`encoding` appear when the body was decoded from a non-UTF-8 charset.
- `infos` holds only the `CURLINFO_*` codes the request asked for.
- `rci_http3_get` returns `{status, headers, body, body_is_text}` — **no `version`
  and no `url`** (it is always HTTP/3). Do not index those fields.
- `rci_request_with_options` adds `ok`, `reason`, `elapsed_ms`, `download_size`,
  `upload_size`, `header_size`, `response_size`, `redirect_count`, `primary_ip`,
  `primary_port`, `local_ip`, `local_port`.

## `options_json` keys for `rci_client_new_with_options` (all optional; unknown keys are rejected)

| Key | Type | Default | Behaviour |
|---|---|---|---|
| `timeout_ms` | int | 30000 | total request timeout |
| `proxy` | string | — | `http://`, `https://`, `socks5://`, `socks5h://` |
| `proxies` | object | — | per-scheme map: `{"http":...,"https":...,"all":...,"https://host":...}`; `all` is the fallback, a `scheme://host` entry overrides it. Cannot be combined with `proxy` |
| `proxy_auth` | `[user,pass]` | — | credentials for the selected proxy; userinfo in the URL also works |
| `follow_redirects` | bool | true | `false` returns the first 3xx as-is |
| `follow_safe` | bool | — | with following enabled, `true` refuses loopback/private targets |
| `max_redirects` | int | 30 | cap a followed chain at this many hops |
| `pool_max_idle_per_host` | int | — | idle connection cap |
| `headers` | `[["n","v"],…]` | `[]` | added to every request; same name replaces the preset's header, `null`/empty value suppresses it |
| `split_cookies` | bool | — | one `Cookie` header per cookie in HTTP/2 |
| `http1_only` | bool | — | force HTTP/1.1 |
| `insecure` | bool | false | skip chain + hostname checks; ClientHello unchanged |
| `connect_timeout_ms` | int | — | bound connection establishment alone |
| `interface` | string | — | bind outbound sockets to this interface |
| `dns` | string or array | — | DNS servers (`1.1.1.1`, `ip:port`) |
| `doh_url` | string | — | resolve via DNS-over-HTTPS; https only, wins over `dns` |
| `pkcs12_base64` / `pkcs12_password` | string | — | client certificate (mTLS) |
| `cert_pem_base64` / `key_pem_base64` | string | — | PEM chain + PKCS#8 key (wins over `pkcs12_*`) |
| `base_headers` / `default_headers` | bool | — | drop the preset's own headers (`default_headers` is curl_cffi's name) |
| `ciphers`, `curves`, `sigalgs` | string | — | replace the TLS lists |
| `target_name` | string | — | rename the handle |
| `http2_settings`, `http2_window_update`, `http2_initial_window_size`, `http2_streams`, `http2_no_priority`, `http2_pseudo_order`, `http2_stream_weight`, `http2_stream_exclusive` | — | — | HTTP/2 fingerprint knobs |
| `extension_order`, `permute_extensions`, `grease` | — | — | ClientHello extension order |
| `ech_config` | base64 string | — | real Encrypted ClientHello (`SSL_set1_ech_config_list`) instead of ECH grease |
| `alps`, `new_alps_codepoint`, `cert_compression`, `session_ticket`, `pre_shared_key`, `signed_cert_timestamps`, `status_request`, `trust_anchors`, `record_size_limit`, `tls_min_version`, `delegated_credentials`, `key_shares_limit` | — | — | TLS knobs |
| `form_boundary`, `header_order` | string | — | multiplexing form boundary and header order |
| `http3_settings`, `http3_curves`, `http3_sigalgs`, `http3_pseudo_order`, `http3_header_order`, `http3_extension_order`, `quic_cid`, `initial_packet_number`, `quic_transport_parameters` | — | — | HTTP/3-only overrides |
| `ws_header_order`, `ws_disable_ticket`, `ws_cert_compression` | — | — | WebSocket handshake overrides |
| `proxy_credential_no_reuse` | bool | — | do not cache proxy credentials |
| `ja3` | string | — | `version,ciphers,extensions,groups,point_formats` |
| `akamai` | string | — | `settings|window_update|pseudo_order` |
| `perk` | string | — | `settings|pseudo_order|quic_transport_parameters` |
| `retry` / `retry_statuses` | int / `[int]` | — | retry transient protocol errors / these statuses |
| `ca_pem` | PEM string | — | extra trust roots |
| `discard_cookies` | bool | — | record `Set-Cookie` without keeping it |
| `auth` | `[user,pass]` | — | `Authorization: Basic` on every request |
| `cookies` | `[["n","v"],…]` | — | seed the jar |
| `params` | `[["k","v"],…]` | — | query parameters added to every request |
| `base_url` | string | — | resolve relative request URLs against it |
| `no_system_proxy` | bool | — | ignore `HTTP(S)_PROXY`/`ALL_PROXY` (curl_cffi `trust_env=False`) |
| `default_encoding` | string | utf-8 | charset when the response names none |
| `cache` | bool/int/object | — | response cache: `true` = 1 s TTL, `N` seconds (0 never expires), or `{"expires_seconds":N,"methods":[...],"ignored":[...],"max_entries":N}` |
| `stream_buffer_chunks` | int | — | accepted for curl_cffi compatibility; no Python-side queue |
| `debug` | bool | — | record a verbose trace in `debug` |
| `curl_options` | object | — | numeric `CURLOPT_*` codes as string keys; unsupported codes are an error (see `rci.h`) |

`NULL`, `""`, `"{}"` and whitespace all mean "use defaults".

**Redirects are followed by default (ABI 4), as curl_cffi does.** A client
built without options follows a 302 to its target. `follow_redirects: false`
(or `CURLOPT 52 = 0`) stops at the first 3xx; `follow_safe: true` keeps
following but refuses a target that resolves to a private/loopback address.
This differs from ABI 3, which returned the 3xx itself.

Verified header behaviour:

```
{"headers":[["accept-language","zh-CN"]]}   replaces only the preset's accept-language
{"headers":[["user-agent",""]]}             suppresses user-agent; other preset headers remain
{"headers":[["x-test","1"],["x-test","2"]]} last value wins (x-test: 2)
```

## Per-request options (`rci_request_with_options`)

Keys (all optional; unknown keys are rejected): `headers`, `body`, `body_hex`,
`params`, `json`, `form`, `auth`, `cookies`, `discard_cookies`, `timeout_ms`,
`allow_redirects` (`true|false|"safe"`), `max_redirects`, `http1_only`,
`accept_encoding`, `referer`, `max_recv_speed`, `proxy`, `proxies`,
`proxy_auth`, `verify`, `base_headers`/`default_headers`, `interface`, `dns`,
`doh_url`, `cert_pem_base64`/`key_pem_base64`, `pkcs12_base64`/
`pkcs12_password`, `default_encoding`, `stream_buffer_chunks`, `debug`,
`curl_infos`, `curl_options`, `files`, `ciphers`/`curves`/`extension_order`,
`ech_config`, `ja3`, `impersonate`, `akamai`, `perk`, `tls_min_version`,
`http2_stream_weight`, `http2_stream_exclusive`, `http3`
(`{"addr":"ip:port","host":null,"path":null}`).

A `headers` value of `null` removes that header (curl_cffi's `None`); `""`
sends it empty. `cookies` merge over the handle's jar for one request without
changing the jar. `impersonate` sends this request as another profile while
sharing the handle's cookies and redirect history.

**HTTP/3 and proxies.** QUIC needs UDP, so only `socks5://` / `socks5h://`
with an IP host can carry it (UDP ASSOCIATE). The handle's `proxy`, the
handle's `proxies` selection and the request's `proxy`/`proxies` all apply. An
`http(s)://` proxy is an explicit error, and `proxy_auth` (or userinfo in a
SOCKS URL) is refused because the UDP ASSOCIATE greeting is no-auth.

HTTP/3 carries the request's method, field set, cookies and body: `headers`,
`body`/`body_hex`, `json`, `form`, `cookies`, `auth`, `accept_encoding`,
`referer` and the TLS lists (`ciphers`, `curves`, `sigalgs`, `ech_config`, ...)
all apply. Only a multipart `files` list is rejected (wreq builds it and never
hands the QUIC path bytes); send the encoded body through `body` instead.

## `rci_profile_info` object

```json
{
  "name": "go1.26", "wire": "go1.26", "family": "go", "platform": "linux",
  "fidelity": "close",
  "deviation": "BoringSSL always sends the TLS 1.3 cipher suites before …",
  "http1_only": false, "has_http3": false,
  "source": "tls.peet.ws capture, tools/capture/raw/go1.26.json"
}
```

- `wire`: the preset whose bytes are actually sent (aliases point at their base).
- `fidelity`: `"exact"` / `"close"` / `"partial"` / `null` (built-in presets are `null`).
- `deviation`: one `; `-joined string describing fields that cannot be sent, or `null`.
- `has_http3`: whether `rci_http3_get` can work for this profile.
- Unknown names → `{"error":"unknown profile <name>"}`.

Verified values: `chrome150` → `family: chrome`, `has_http3: true`, `fidelity: null`.
`go1.26` → `family: go`, `fidelity: "close"`, `has_http3: false`.

## Handle introspection

- `rci_client_options` → `{"options":{...}}`, the object passed to
  `rci_client_new_with_options` with defaults omitted; never null, `{}` options
  give `{"options":{}}`. Binary bodies are not recorded.
- `rci_client_cookies` → `{"cookies":[{"name","value","domain","path",
  "secure","http_only","expires"}]}`; `expires` is a Unix time, 0 for a
  session cookie.
- `rci_client_last_headers` → the last request's response headers as
  `[name,value]` pairs, `[]` before any request.
- `rci_client_activity` → `{"cookies":["SET\t..."],"redirects":["302\t..."]}`.
- `rci_client_terminate` makes the call in flight return
  `{"error":"terminated"}` and later calls fail at once; `rci_client_reset_terminate`
  clears it. Both return `"{}"`.

## `rci_load_fingerprints`

Takes a library-schema document — one record `{...}`, a list `[...]`, or
`{"fingerprints":[…]}`. Validates the whole document before keeping anything;
a bad document is rejected entirely. A record whose name matches a built-in
one **overrides it for the life of the process** (user priority 100 beats builtin 0).
Returns `"{}"` on success.

Verified:

```
before: go1.26 source = "tls.peet.ws capture, tools/capture/raw/go1.26.json"
after : go1.26 source = "cloud.acme.example/fingerprints, overrides built-in go1.26 until unregistered"
new   : cloud_premium -> wire=chrome150, fidelity=exact
```

The record schema (fields for TLS, HTTP/2, HTTP/3, headers, multipart boundary,
cookie splitting) is in the upstream repository's `docs/provider-protocol.md`.

## Streaming and WebSocket

- `rci_request_stream` calls `head(userdata, status, version, url, headers_json)`
  once, then `chunk(userdata, bytes, length)` per 64 KiB. Strings passed to the
  callbacks are borrowed for the call only. Return 1 from `chunk` to abort.
  The function returns `"{}"`, `{"aborted":true}`, or `{"error":"..."}`.
- `rci_websocket_open` upgrades through the handle's emulated client, keeping
  the socket on the handle. `rci_websocket_send` sends a text frame (payload
  must be UTF-8) or a binary frame verbatim. `rci_websocket_recv` returns
  `{"kind":"text"|"binary"|"ping"|"pong"|"close","body":"...","body_is_text":...}`.

## WebSocket frames and close codes

`rci_websocket_send_kind` sends a `text`, `binary`, `ping` or `pong` frame
(`kind_json` is `{"kind":"..."}`, omitted means text), so ping/pong no longer
have to go through a raw socket. `rci_websocket_recv` reports a close frame as
`{"kind":"close","close":{"code":4000,"reason":"bye"}}` (curl_cffi's
`close_code`/`close_reason`); a stream that ends without a frame has no
`close` object. `rci_websocket_close_with(code, reason)` closes with a code and
reason (`code` 0 means 1000, NULL `reason` means none).

## Cookie jar writes (`rci_client_set_cookie` / `rci_client_delete_cookies`)

The jar is readable (`rci_client_cookies`) and writable. `set_cookie` takes
`{"name","value","domain","path","secure","http_only","expires"}`; `name` is
required, `domain` defaults to `""` (every host) and `path` to `/`, and an
entry with the same name/domain/path is replaced. `delete_cookies` takes
`{"name":...}` (every cookie with that name), `{"name","domain","path"}` (one
exact key) or `{"all":true}` (the whole jar), and answers `{"removed":n}`.

## Streaming upload (`rci_request_upload`)

```c
typedef long long (RciReadCallback)(void *userdata, char *buffer, size_t capacity);
```

The callback is called with a 64 KiB buffer to fill: return the byte count just
written, `0` to end the body, or a negative value to fail the request (the
code is repeated in the error text). HTTP/1.1 sends the body chunked because
the length is unknown up front. The response carries `upload_size` and
`request_size`. `options_json` must not name another body source (`body`,
`body_hex`, `json`, `form`, `files`, `http3`); only `str`/`bytes`/file objects/
iterables are streamed, and an async iterable has to be consumed by the
wrapper's own event loop and handed in chunks.

## Background jobs (`rci_request_start`)

A job runs the request on the library's own thread, so a caller with an event
loop does not block it:

- `rci_request_poll(job)` returns `NULL` while the request runs and the response
  JSON once it finished. Polling is cheap and may be called as often as the
  caller likes.
- `rci_request_job_free(job)` releases the job; a job freed while running
  detaches, so the request finishes in the background and its result is
  dropped (that is always safe).
- The job keeps the handle's state alive, so `rci_client_free` during a running
  job does not pull the runtime out from under it.

## Threading and blocking

- Every call except `rci_request_start`/`rci_request_poll` blocks the calling
  thread until the response arrives.
- A handle is **not thread-safe**: one handle per thread.
- `rci_last_error` is thread-local.
- Reuse a handle; `rci_get` builds a runtime and connection pool each call.

## Reference fingerprints (chrome150, from a real capture)

Against `https://tls.peet.ws/api/all`:

```
JA4        t13d1516h2_8daaf6152771_d8a2da3f94cd
Akamai h2  1:65536;2:0;4:6291456;6:262144|15597570|0|m,s,a,p
```

A wrapper that reproduces these has the profile's bytes going out. One that
does not has not integrated the library, whatever it compiled.
