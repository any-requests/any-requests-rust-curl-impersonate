# The C ABI — authoritative contract (ABI version 14)

Derived from `rci.h`; every statement here was verified against a built library.
73 functions, all `extern "C"`. The ABI is append-only: every signature and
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

## The 73 functions

Every function below is one `extern "C"` symbol. Grouped by the ABI that
introduced it; a library that reports ABI `N` exports every group up to `N`.

#### ABI 1 — 7 functions

```c
uint32_t     rci_version(void);                                  /* the version this library speaks */
RciClient   *rci_client_new(const char *profile);                /* NULL on unknown profile */
void         rci_client_free(RciClient *handle);                 /* NULL is a no-op */
char        *rci_request(RciClient *handle, const char *method, const char *url,
                         const uint8_t *body, size_t body_len);  /* body NULL when len 0 */
char        *rci_get(const char *profile, const char *url);      /* builds, sends, frees a client */
const char  *rci_last_error(void);                               /* thread-local, do not free */
void         rci_string_free(char *text);
```

#### ABI 2 — 10 functions

```c
char        *rci_targets(void);                                  /* 48 preset names, JSON array */
char        *rci_profiles(void);                                 /* presets + library records, JSON array */
char        *rci_profile_info(const char *profile);              /* JSON object or {"error":...} */
RciClient   *rci_client_new_with_options(const char *profile, const char *options_json);
char        *rci_client_profile(RciClient *handle);              /* bare preset name, not JSON */
char        *rci_request_with(RciClient *handle, const char *method, const char *url,
                              const char *headers_json, const char *body); /* body NUL-terminated */
char        *rci_http3_get(const char *profile, const char *addr, const char *host,
                           const char *path);                    /* always HTTP/3 */
char        *rci_client_last_headers(RciClient *handle);         /* JSON [name,value] pairs */
char        *rci_client_activity(RciClient *handle);             /* {"cookies":[..],"redirects":[..]} */
char        *rci_load_fingerprints(const char *json);            /* "{}" or {"error":...} */
```

#### ABI 3 — 5 functions

```c
char        *rci_request_stream(RciClient *handle, const char *method, const char *url,
                                const char *headers_json, const char *body,
                                RciHeadCallback head, RciChunkCallback chunk,
                                void *userdata);                       /* cookies, or aborted + stats */
char        *rci_websocket_open(RciClient *handle, const char *url, const char *headers_json);
char        *rci_websocket_send(RciClient *handle, void *payload, size_t length, int binary);
char        *rci_websocket_recv(RciClient *handle);
char        *rci_websocket_close(RciClient *handle);
```

#### ABI 4 — 5 functions

```c
char        *rci_client_terminate(RciClient *handle);            /* "{}" */
char        *rci_client_reset_terminate(RciClient *handle);      /* "{}" */
char        *rci_request_with_options(RciClient *handle, const char *method,
                                      const char *url, const char *options_json);
char        *rci_client_options(RciClient *handle);              /* {"options":{...}} */
char        *rci_client_cookies(RciClient *handle);              /* {"cookies":[{...}]} */
```

#### ABI 5 — 12 functions

```c
char        *rci_http3_stream(RciClient *handle, const char *addr, const char *method,
                              const char *host, const char *path,
                              const char *headers_json, const char *body,
                              RciHeadCallback head, RciChunkCallback chunk,
                              void *userdata);                    /* H3 head once, DATA per frame */
char        *rci_websocket_open_with_options(RciClient *handle, const char *url,
                                             const char *headers_json, const char *options_json);
char        *rci_websocket_open_with_callbacks(RciClient *handle, const char *url,
                                               const char *headers_json,
                                               const char *options_json,
                                               RciEventCallback on_open,
                                               RciMessageCallback on_message,
                                               RciTextCallback on_error,
                                               RciCloseCallback on_close,
                                               void *userdata);
char        *rci_websocket_run(RciClient *handle);               /* drive callbacks until close */
char        *rci_websocket_send_kind(RciClient *handle, void *payload, size_t length,
                                     const char *kind_json);     /* text|binary|ping|pong */
char        *rci_websocket_close_with(RciClient *handle, uint16_t code, const char *reason);
char        *rci_request_upload(RciClient *handle, const char *method, const char *url,
                                const char *options_json, RciReadCallback read,
                                void *userdata);                 /* body pulled 64 KiB at a time */
RciRequestJob *rci_request_start(RciClient *handle, const char *method, const char *url,
                                 const char *options_json);
char        *rci_request_poll(RciRequestJob *job);               /* NULL while running */
void         rci_request_job_free(RciRequestJob *job);           /* free while running detaches */
char        *rci_client_set_cookie(RciClient *handle, const char *cookie_json);   /* "{}" or an error */
char        *rci_client_delete_cookies(RciClient *handle, const char *selector_json); /* {"removed":n} */
```

#### ABI 6 — 8 functions

```c
RciTlsStream *rci_tls_connect(const char *profile, const char *host, unsigned short port,
                              const char *sni, const char *alpn_json); /* opaque stream */
RciTlsStream *rci_tls_connect_with_ca(const char *profile, const char *host,
                              unsigned short port, const char *sni,
                              const char *alpn_json, const char *ca_pem); /* + private CA */
int64_t      rci_tls_read(RciTlsStream *stream, unsigned char *buffer, size_t length);
int64_t      rci_tls_write(RciTlsStream *stream, const unsigned char *buffer, size_t length);
void         rci_tls_shutdown(RciTlsStream *stream);
void         rci_tls_free(RciTlsStream *stream);
char        *rci_ftp_get(const char *profile, const char *url, const char *user,
                        const char *password, const char *ca_pem);
char        *rci_protocol_run(const char *profile, const char *url,
                              const char *action_json, const char *ca_pem);
```

#### ABI 7–11 — one function each

```c
char        *rci_request_stream_with_options(RciClient *handle, const char *method,
                                             const char *url, const char *options_json,
                                             RciHeadCallback head, RciChunkCallback chunk,
                                             void *userdata);     /* ABI 7: stream + per-request options */
char        *rci_cookie_header(RciClient *handle, const char *url,
                               const char *options_json);         /* ABI 8: the Cookie header for this URL */
char        *rci_form_boundary(const char *profile, const char *style); /* ABI 9: a multipart boundary */
char        *rci_request_wait(RciRequestJob *job, uint64_t timeout_ms); /* ABI 10: NULL on timeout */
char        *rci_option_keys(void);                              /* ABI 11: {"handle":[...],"request":[...]} */
```

#### ABI 12 — 9 functions

```c
char        *rci_libraries(void);                                /* {"libraries":["webkit", ...]} */
char        *rci_library_records(const char *library);           /* versions + entries, newest first */
char        *rci_library_version(const char *library, const char *version); /* covering entry, or null */
RciClient   *rci_client_new_from_pool(const char *library, const char *rule,
                                      const char *min_version, const char *max_version);
                                                                 /* NULL on unknown rule / empty pool */
char        *rci_client_direct_queries(RciClient *handle);       /* destinations resolved without a proxy */
char        *rci_provider_list(void);                            /* {"providers":[{id,priority,records,...}]} */
char        *rci_provider_remove(const char *id);                /* {"error":...,"kind":"builtin_locked"} */
char        *rci_provider_refresh(void);                         /* {"refreshed":[...],"errors":[...]} */
char        *rci_provider_of(const char *name);                  /* the provider winning a name */
```

#### ABI 14 — 12 functions

```c
char        *rci_profile_install(const char *document);          /* {"name","wire","family","platform","fidelity":null,"has_http3"} */
char        *rci_profile_register(const char *name, const char *base); /* {"name","wire":"<base>'s wire"} */
char        *rci_profile_headers_after_negotiation(const char *profile, int64_t http3);
                                                                 /* {"http3":bool,"headers":[["name","value"],...]} */
char        *rci_tls_info(RciTlsStream *stream);                 /* {"version","alpn","cipher","sni","verified","peer_certificate_sha256","peer_certificate_chain_sha256"} */
RciSession  *rci_session_open(const char *profile, const char *kind,
                              const char *url, const char *options_json);
                                                                 /* NULL with rci_last_error() on failure */
char        *rci_session_send(RciSession *session, const char *line);     /* {"line","length"} — NULL line = read only */
char        *rci_session_send_nl(RciSession *session, const char *line);  /* {"sent","length"} */
char        *rci_session_recv(RciSession *session, int64_t timeout_ms);   /* chunk: {"bytes","length","hex","text","is_text"} */
char        *rci_session_take(RciSession *session, uint32_t length);      /* the same chunk, exactly length bytes */
char        *rci_session_take_line(RciSession *session);                  /* the same chunk, pushed bytes only */
char        *rci_session_starttls(RciSession *session, const char *sni);  /* {"tls":true,"sni":...} */
void         rci_session_close(RciSession *session);                      /* idempotent, NULL safe */
```

ABI 13 ships no new symbol: it changes the response shape only.

- `rci_profile_install` writes a captured-or-synthetic target. `family` names
  the engine family, `platform` is "" when it applies everywhere, and
  `fidelity` stays null. A built-in target name or an unknown key is an error.
- `rci_profile_register` makes `name` resolve to `base`'s wire settings; a
  built-in name or an already-registered name is refused.
- `rci_profile_headers_after_negotiation` returns the captured header order;
  `http3` in the reply is true only when an HTTP/3 list actually came back, so
  a profile without QUIC configuration falls back to the regular list.
- `rci_tls_info` reports the negotiated handshake: `version` is "TLSv1.2" /
  "TLSv1.3", `alpn` is "" when the server selected none, and
  `peer_certificate_chain_sha256` is the leaf followed by the intermediates the
  server sent. A closed stream answers `{"error":"...","kind":"closed"}`.
- The `rci_session_*` family keeps one connection open across calls for SMTP,
  IMAP, POP3, LDAP, MQTT and RTSP. `kind` and the URL's scheme must agree
  (`kind imap does not speak the smtp scheme`); `mqtt`/`rtsp` have no plain
  form, so the URL must be `mqtts://` / `rtsps://`. `rci_session_recv` takes a
  `timeout_ms` (-1 waits indefinitely, 0 returns only buffered bytes), and its
  chunk object's `bytes`/`hex` are the same lowercase hex — `text` is the
  UTF-8 view, empty when the chunk is not text. `rci_session_take_line` never
  reads the socket: it returns only what the server pushed past the last
  consumed byte. `rci_session_starttls` upgrades in place (SMTP STARTTLS,
  IMAP/POP3 STARTTLS/STLS, LDAP's BER StartTLS ExtendedRequest) and leaves
  the session plain and usable when the server refuses. `rci_session_close`
  is idempotent, and every other call on a closed pointer answers
  "null session".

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
  `primary_port`, `local_ip`, `local_port`, and since ABI 13 `trailers`.
- **ABI 13 gave `rci_request`, `rci_request_with` and `rci_request_upload` the
  same keys**: `ok`, `reason`, `elapsed_ms`, `download_size`, `upload_size`,
  `header_size`, `response_size`, `redirect_count`, `primary_ip`,
  `primary_port`, `local_ip`, `local_port`, `trailers`. Every buffered entry
  point now reports one response shape, so a binding needs one model.
- The streaming entries (`rci_request_stream`, `rci_request_stream_with_options`,
  `rci_http3_stream`) return `{"cookies":[...]}` or `{"aborted":true}` and, since
  ABI 13, carry the six statistics a streaming caller needs: `elapsed_ms`,
  `download_size`, `upload_size`, `header_size`, `response_size`,
  `redirect_count`.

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

## Cookie header, form boundary, option keys (ABI 8, 9, 11)

Three helpers a binding otherwise re-derives by hand:

- `rci_cookie_header(handle, url, options_json)` returns the `Cookie` header
  values curl_cffi would send for `url`: the handle's jar scoped the RFC 6265
  way, the request's own cookies laid over it, in libcurl's last-in-first-out
  wire order (`c=3; b=2; a=1` for a jar filled `a`, `b`, `c`). `options_json`
  may be `NULL`/`{}` or `{"cookies":[["name","value"],...],
  "protocol":"1.1"|"2"|"3"}`; HTTP/2 and HTTP/3 split when the handle's
  `split_cookies` says so. Reply: `{"headers":["a=1", ...]}` in send order
  (empty for no cookies) or `{"error":"..."}` for a bad URL, protocol or
  options object.
- `rci_form_boundary(profile, style)` returns a boundary for a
  `multipart/form-data` body, so a binding that builds the body itself carries
  the browser's boundary instead of inventing one: `webkit` gives
  `------WebKitFormBoundary` + 16 alphanumerics, `firefox` gives
  `------geckoformboundary` + 32 hex characters. `style` is `"webkit"`,
  `"firefox"`, or `NULL` to take the profile's own `form_boundary`. A profile
  that names none (`okhttp4_android`) with `NULL` style is an error. Reply:
  `{"boundary":"------WebKitFormBoundary..."}` — the value alone, so the
  header is `multipart/form-data; boundary=<value>`.
- `rci_option_keys()` returns `{"handle":[...],"request":[...]}`: the option
  keys each entry point accepts. `rci_client_new_with_options` reads the handle
  set; `rci_request_with_options`, `rci_request_upload` and
  `rci_request_stream_with_options` read the request set. A set lists the
  strict struct's fields plus the requests-shaped spellings the ABI folds first
  (`timeout`, `verify`, `cert`, `extra_fp`, `follow`, `data`, `curl_cffi`). A
  binding that offers one-shot module functions routes each keyword to the
  handle or the request with `key in handle and key not in request`, without
  copying the list by hand.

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
- `rci_client_direct_queries` (ABI 12) → `{"names":["example.com"]}`: the names
  this handle handed to the system resolver. Empty when origin DNS was delegated
  (an HTTP proxy, a SOCKS5h resolve-at-proxy hop) or answered by a custom
  resolver (`dns=`/`doh_url=`), so a caller can prove from the client that no
  direct lookup happened instead of reading a packet capture. Never null.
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
cookie splitting) is in the upstream repository's `docs/design/provider-protocol.md`.

## Providers (`rci_provider_list` and friends, ABI 12)

`rci_load_fingerprints` registers a **provider** as a side effect; these calls
read and manage the registry so a binding does not have to remember an id it
never saw.

- `rci_provider_list()` → `{"providers":[{"id":"builtin","description":"",
  "priority":0,"records":312,"overrides":[]}, {"id":"user-1",...,
  "overrides":["chrome150"]}]}`, in registration order. `overrides` names the
  records this provider takes from a lower-priority one.
- `rci_provider_remove(id)` → `"{}"` on success; names whose only source was
  that provider stop resolving. `{"error":...,"kind":"unknown_provider"}` for
  an unknown id and `kind:"builtin_locked"` for the embedded library, which
  cannot be removed.
- `rci_provider_refresh()` reloads every provider except the embedded one and
  applies the records that changed: `{"refreshed":["user-1"],
  "errors":[{"id":"user-2","error":"..."}]}`. A provider that fails keeps its
  previous records.
- `rci_provider_of(name)` returns the provider whose records win `name` right
  now, in the `rci_provider_list` object shape, or `{"error":"unknown name
  <name>","kind":"unknown_name"}`. This is how a caller confirms which provider
  supplied a record after a clash was resolved by priority.

## Library catalogue (`rci_libraries` and friends, ABI 12)

The records carry two kinds of name: 48 curl-impersonate presets and captures
grouped by the TLS library that produced them. These calls expose the grouping:

- `rci_libraries()` → `{"libraries":["cfnetwork","conscrypt","cronet","swiftnio",
  "webkit","webkit-macos","webkitgtk","webview"]}`. A record whose stack is not
  meaningful (a command-line client) has no library and is left out.
- `rci_library_records(library)` → every version the library was captured at and
  every entry that can name it, newest first:
  `{"library":"webkit","versions":["27.0","26.0.1",...],"entries":[{"name":
  "safari270","version":"27.0","library":"webkit","preset":true}, ...]}`. A
  preset is one of the 48 Safari targets, standing in for browser versions newer
  than any capture. Unknown library: `{"error":"unknown library <name>",
  "kind":"unknown_library"}`.
- `rci_library_version(library, version)` → the entry covering one version and
  every capture sharing its ClientHello: `{"library":"webkit","version":"17.5",
  "name":"ios_safari18_5","covering_versions":["15.5","18.0"]}`. A version
  between two captures of the same shape resolves to the newer one; one no
  capture covers names `null` with empty `covering_versions`.
- `rci_client_new_from_pool(library, rule, min_version, max_version)` builds a
  client from the version pool. `rule` is `"newest"`, `"random_shape"` (uniform
  over distinct ClientHellos), `"random_version"` (uniform over captures) or
  `"fixed"` (newest, like `"newest"`); the bounds are optional (`NULL` for
  none). It returns `NULL` and sets `rci_last_error()` when the rule is unknown
  or the bounded pool is empty, and the handle shares nothing with any other.

## Streaming and WebSocket

- `rci_request_stream` calls `head(userdata, status, version, url, headers_json)`
  once, then `chunk(userdata, bytes, length)` per 64 KiB. Strings passed to the
  callbacks are borrowed for the call only. Return 1 from `chunk` to abort.
  The function returns `{"cookies":[...]}` when the response completed,
  `{"aborted":true}`, or `{"error":"..."}`; either of the first two also
  carries the six ABI 13 statistics keys.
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
- `rci_request_wait(job, timeout_ms)` (ABI 10) blocks until the job finishes
  or `timeout_ms` elapses (clamped to at least 1 ms), returning the same reply
  `rci_request_poll` would, or `NULL` on timeout (after which `rci_request_poll`
  still answers). It replaces the poll/sleep loop a binding's `Job.wait(timeout)`
  used to implement.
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
