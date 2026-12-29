/* C ABI for rust-curl-impersonate.
 *
 * Link against librust_curl_impersonate_ffi.so (or the platform equivalent).
 * Every request call is synchronous; the calling thread blocks until the
 * response arrives. Strings returned by this library are owned by it and must
 * be released with rci_string_free.
 *
 * ABI version 14. `rci_version()` returns it. Every function present in
 * versions 1 to 13 keeps its signature and its JSON shape, so an older
 * caller keeps working.
 *
 * ABI 14 details:
 *   - `rci_profile_install` takes a profile record as a JSON document and
 *     `rci_profile_register` names an alias of one, so a Chrome release this
 *     tree never captured is installed from Python, Java or Node without a
 *     Rust call site. A built-in name is refused either way.
 *   - `rci_session_*` keeps a protocol conversation open across calls: SMTP,
 *     IMAP, POP3, LDAP and the request/response formats (MQTT, RTSP), with a
 *     STARTTLS upgrade in the middle instead of a fresh connection.
 *   - `rci_tls_info` and `rci_profile_headers_after_negotiation` report what
 *     the handshake actually negotiated, so a binding can check the
 *     fingerprint it claims rather than trust it.
 *
 * ABI 13 adds no function and changes no prototype;
 * it makes the response shape one shape:
 *   - `rci_request` and `rci_request_with` report the same eleven statistics
 *     `rci_request_with_options` does — `elapsed_ms`, `download_size`,
 *     `upload_size`, `header_size`, `response_size`, `redirect_count`,
 *     `primary_ip`, `primary_port`, `local_ip`, `local_port` and `trailers`.
 *     A binding used to branch on which entry point it called to know whether
 *     `response.elapsed_ms` existed; now every buffered entry carries it.
 *   - the streamed entries (`rci_request_stream`,
 *     `rci_request_stream_with_options`, `rci_http3_stream`) report the six
 *     counters a streaming caller needs — `elapsed_ms`, `download_size`,
 *     `upload_size`, `header_size`, `response_size` and `redirect_count` —
 *     beside whatever else their reply already carried (`cookies`, or
 *     `aborted`).
 * Keys are added, never renamed or removed, so a caller that ignored them
 * before is unaffected.
 *
 * ABI version 12 details:
 *   - `rci_libraries`, `rci_library_records`, `rci_library_version` and
 *     `rci_client_new_from_pool` expose the catalogue the Rust side already
 *     has: which request libraries exist, the versions each was captured at,
 *     which capture covers a version, and a client built from a version pool.
 *   - `rci_provider_list`, `rci_provider_remove`, `rci_provider_refresh` and
 *     `rci_provider_of` complete the provider lifecycle. `rci_load_fingerprints`
 *     used to register a provider nothing could list or undo; its reply now
 *     names the provider and its records.
 *   - `rci_client_direct_queries` reports the names this handle handed to the
 *     system resolver, which is the evidence that a proxy or a custom resolver
 *     absorbed origin DNS.
 *
 * ABI 11 adds one function, `rci_option_keys`.
 *
 * ABI 10 adds no function, only option keys:
 *   - `curl_cffi` on the handle and request options: a curl_cffi-shaped
 *     argument object (`timeout`, `verify`, `cert`, `data`, `files`,
 *     `extra_fp`, `http_version`, `form_boundary`, ...). The ABI translates
 *     every spelling into its own keys, so a `requests`-shaped binding passes
 *     the caller's arguments through instead of re-implementing the mapping
 *     in its language. An explicit top-level key wins over the expansion.
 *   - `max_filesize` on the handle and request options: cap a response body at
 *     that many bytes; a larger body is `{"error":...,"kind":"incomplete_read"}`.
 *   - the `requests`-shaped spellings also work at once (no `curl_cffi`
 *     wrapper), on both a handle and a request: `timeout` (seconds, or a
 *     `[connect, read]` pair, whose first element sets `connect_timeout_ms` on a
 *     handle), `cert` (a path or a `[cert, key]` pair), `verify`
 *     (a bool or a CA path), `allow_redirects`/`follow` (a bool, a `CurlFollow`
 *     name or its number), `extra_fp` (curl_cffi's `ExtraFingerprints` names),
 *     and on a handle `trust_env`, `retry` (a `RetryStrategy` object) and
 *     `allow_redirects`; `base_url` and `proxy`/`proxies`/`proxy_auth` work on a
 *     request too.
 *   - `headers`, `params`, `form`, `cookies` accept a JSON object as well as a
 *     pair list (curl_cffi's dict spelling), and `files` accepts curl_cffi's
 *     `{"name": ...}` mapping.
 *   - `http_version` accepts curl's `CURL_HTTP_VERSION_*` numbers with their
 *     curl meanings: `1`=1.0, `2`=1.1, `3`=2.0, `4`=2tls (2 for https, 1.1
 *     for http), `5`=2_prior_knowledge, `30`=v3 (QUIC, falls back to the
 *     handle's HTTP/2-or-1.1 path with no QUIC peer), `31`=v3only (no fallback).
 *     The `"v1"`/`"v2"`/`"v2tls"`/`"v3"`/`"v3only"` names are the same set.
 *   - `rci_request_wait(job, timeout_ms)` blocks on a condition variable until
 *     a background job finishes or the timeout elapses (NULL on timeout), so a
 *     binding's `Job.wait(timeout)` no longer polls with a sleep loop.
 * ABI 9 details (still in effect):
 *   - `rci_form_boundary`, `decoded_text`, `body_base64` on every response,
 *     and the request option `body_encoding` ("text", "hex", "base64").
 * `body` keeps its ABI 1–8 meaning exactly, so an older caller is unaffected.
 * ABI 11 details:
 *   - `rci_option_keys` reports the option keys each entry point accepts, so a
 *     binding that splits `curl_cffi.requests.get(url, timeout=...)` keywords
 *     between a handle and a request stops copying the list by hand.
 *
 * The ABI is append-only: once a function ships in a release (a `v*` tag) its
 * prototype and its JSON shape are frozen, and a new capability arrives as a
 * new function rather than a changed signature.
 */
#ifndef RUST_CURL_IMPERSONATE_FFI_H
#define RUST_CURL_IMPERSONATE_FFI_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct RciClient RciClient;
typedef struct RciRequestJob RciRequestJob;

/* Receives one response chunk. `length` is 0 for an empty body. Return 0 to
 * keep reading, 1 to abort the transfer. */
typedef int (RciChunkCallback)(void *userdata, const uint8_t *bytes, size_t length);

/* Receives the response head once, before any chunk. All strings are owned by
 * the library and valid only for the duration of the call. */
typedef void (RciHeadCallback)(void *userdata, uint16_t status,
                               const char *version, const char *url,
                               const char *headers_json);

/* Produces the next request-body bytes for rci_request_upload. Write at most
 * `capacity` bytes into `buffer` and return how many were written. Return 0
 * when the body is complete; a negative return aborts the send and its value
 * appears in the response's error. The callback runs on the calling thread
 * and must not panic or re-enter the handle. */
typedef long long (RciReadCallback)(void *userdata, char *buffer,
                                    size_t capacity);

/* ====================================================================== */
/* Version and library                                                     */
/* ====================================================================== */

/* ABI version. */
/* @since ABI 1 (2026-11-12) */
uint32_t rci_version(void);

/* Names of the 48 curl-impersonate presets, as a JSON array of strings.
 * Release with rci_string_free. */
/* @since ABI 2 (2026-11-25) */
char *rci_targets(void);

/* Names selectable with rci_client_new: the 48 presets plus every record in
 * the built-in fingerprint library. JSON array of strings. */
/* @since ABI 2 (2026-11-25) */
char *rci_profiles(void);

/* Metadata for one profile as a JSON object:
 *   {"name":"...","wire":"...","family":"...","platform":"...",
 *    "fidelity":"exact"|"close"|"partial"|null,
 *    "deviation":null|"...","http1_only":true|false,
 *    "has_http3":true|false,"source":"..."}
 * Unknown profile: {"error":"unknown profile <name>"}. */
/* @since ABI 2 (2026-11-25) */
char *rci_profile_info(const char *profile);

/* Every request library the built-in records distinguish, newest-independent
 * enumeration a caller filters by:
 *   {"libraries":["cfnetwork","conscrypt","cronet","swiftnio","webkit",
 *                 "webkit-macos","webkitgtk","webview"]}
 * A record whose stack is not meaningful (a command-line client) has no
 * library and is left out. */
/* @since ABI 12 (2026-12-28) */
char *rci_libraries(void);

/* One library's catalogue: every version it was captured at and every entry
 * (capture record or Safari preset) that can name it, newest first.
 *   {"library":"webkit",
 *    "versions":["27.0","26.0.1",...],
 *    "entries":[{"name":"safari270","version":"27.0","library":"webkit",
 *                "preset":true},
 *               {"name":"ios_safari18_5","version":"18.5","library":"webkit",
 *                "preset":false}]}
 * A preset is one of the 48 curl-impersonate Safari targets, which stand in
 * for browser versions newer than any capture. Unknown library:
 * {"error":"unknown library <name>","kind":"unknown_library"}. */
/* @since ABI 12 (2026-12-28) */
char *rci_library_records(const char *library);

/* The entry that covers one version of a library, and every capture that
 * shares its ClientHello:
 *   {"library":"webkit","version":"17.5","name":"ios_safari18_5",
 *    "covering_versions":["15.5","18.0"]}
 * A version between two captures of the same shape resolves to the newer one;
 * one that no capture covers names `null` and leaves `covering_versions`
 * empty. Unknown library: {"error":"unknown library <name>"}. */
/* @since ABI 12 (2026-12-28) */
char *rci_library_version(const char *library, const char *version);

/* Create a client from a library's version pool. `rule` is "newest",
 * "random_shape" (uniform over distinct ClientHellos), "random_version"
 * (uniform over captures) or "fixed" (newest, like "newest"); `min_version`
 * and `max_version` are optional bounds (pass NULL for none). Picks an entry
 * and builds its client, sharing nothing with other handles.
 * Returns NULL and sets rci_last_error() when the rule is unknown or the
 * bounded pool is empty. */
/* @since ABI 12 (2026-12-28) */
RciClient *rci_client_new_from_pool(const char *library, const char *rule,
                                    const char *min_version,
                                    const char *max_version);


/* ====================================================================== */
/* Client construction                                                     */
/* ====================================================================== */

/* Create a client for a profile name with default settings (30 s timeout).
 * Returns NULL and sets rci_last_error() when the name is unknown. */
/* @since ABI 1 (2026-11-12) */
RciClient *rci_client_new(const char *profile);

/* Create a client with settings read from a JSON object. Unknown keys are
 * rejected with an error. Every key is optional:
 *   {
 *     "timeout_ms": 30000,          total request timeout,
 *     "proxy": "http://h:8080",     http://, https://, socks5://, socks5h://,
 *     "proxies": {"http":"http://h:8080","https":"socks5://h:1080",
 *                 "all":"http://fallback:8080","https://host":"http://h2:80"},
 *                                  per-scheme proxies (curl_cffi's proxies=):
 *                                  the URL scheme's entry, else "all", then a
 *                                  host-specific "scheme://host"/"all://host"
 *                                  entry overrides; cannot be combined with
 *                                  "proxy",
 *     "proxy_auth": ["user","pass"],  credentials for the selected proxy
 *                                  (curl_cffi's proxy_auth=, CURLOPT 10006);
 *                                  a userinfo in the proxy URL also works,
 *     "follow_redirects": true,     follow redirects (curl_cffi's default); false
 *                                  returns the first 3xx response as-is. A
 *                                  CurlFollow name also works ("safe", "all",
 *                                  "obeycode", "firstonly"); "firstonly" is
 *                                  CURLFOLLOW_FIRSTONLY, applied to every
 *                                  request this handle sends,
 *     "follow_safe": false,         with follows enabled, true also refuses a
 *                                  redirect whose target is private/loopback;
 *                                  resolved through the handle's own dns=/doh_url=
 *                                  resolver, not the system one, so a custom
 *                                  resolver cannot redirect onto a private
 *                                  address the guard never saw,
 *     "max_redirects": 30,         cap a followed chain at this many hops,
 *     "pool_max_idle_per_host": 4,
 *     "headers": [["name","value"], ...],   added to every request; a null
 *                                  value removes that preset header, as an
 *                                  empty string does (curl_cffi's None),
 *     "split_cookies": false,
 *     "http1_only": false,
 *     "http_version": "2.0",       a handle's preference: "1.1", "2.0", "2tls"
 *                                  (https only) or "2_prior_knowledge" (h2c).
 *                                  "1.0" is refused here — a handle is rebuilt
 *                                  around its own client, so ask for 1.0 per
 *                                  request instead; "3" is refused too.
 *     "insecure": false,           skip TLS certificate and hostname checks
 *                                  (the QUIC handshake included),
 *     "connect_timeout_ms": 5000,  bound connection establishment alone,
 *     "read_timeout_ms": 15000,    bound the gap between each READ of a
 *                                  response body (not the total; that is
 *                                  timeout_ms). 0 means unbounded. curl's
 *                                  CURLOPT_LOW_SPEED_TIME analogue; HTTP/3
 *                                  honours it on the QUIC body reads too.
 *     "interface": "eth0",         bind outbound sockets to this interface
 *                                  (the HTTP/3 UDP socket included). Only
 *                                  platforms with SO_BINDTODEVICE/IP_BOUND_IF
 *                                  (Linux, Android, *BSD/Solaris, macOS/iOS)
 *                                  honour it; elsewhere the option is an
 *                                  explicit error, never a silent no-op.
 *     "local_address": "192.168.1.83",  bind outbound sockets to this source
 *                                  address (an IP, not a name); the HTTP/3
 *                                  UDP socket binds to it too. A non-IP string
 *                                  is an error.
 *     "local_addresses": ["192.168.1.83", "::1"],  per-family source
 *                                  addresses; either may be null, each entry
 *                                  is validated against its family position
 *                                  (index 0 is IPv4, index 1 IPv6), and this
 *                                  list overrides "local_address".
 *     "dns": "1.1.1.1,8.8.8.8",    DNS servers for lookups (string or array;
 *                                  "ip:port" accepted, port 53 otherwise).
 *                                  It also carries the HTTP/3 `addr`: a name
 *                                  there is resolved through this resolver,
 *                                  not the system one,
 *     "doh_url": "https://1.1.1.1/dns-query",
 *                                  resolve through DNS-over-HTTPS instead;
 *                                  https only, wins over "dns",
 *     "pkcs12_base64": "...",      client certificate (mTLS), PKCS#12 bytes
 *     "pkcs12_password": "...",    as standard base64, with this passphrase
 *     "cert_pem_base64": "...",    client certificate chain as PEM, base64,
 *     "key_pem_base64": "...",     with its PKCS#8 private key; both required,
 *                                  and they win over pkcs12_* when both are set,
 *
 *     // fingerprint knobs, the ClientBuilder setters curl_cffi's extra_fp tunes:
 *     "base_headers": false,       drop the preset's own headers,
 *     "default_headers": false,    curl_cffi's name for the same switch,
 *     "ciphers": "TLS_AES_128_GCM_SHA256:...",   replace the cipher list,
 *     "curves": "X25519:P-256",                  replace the groups,
 *     "sigalgs": "ecdsa_secp256r1_sha256:...",   replace the sigalgs,
 *     "target_name": "custom",                   rename the handle,
 *     "http2_settings": "1:65536;2:0;4:6291456",
 *     "http2_window_update": 15663105,
 *     "http2_initial_window_size": 6291456,
 *     "http2_streams": 100,
 *     "http2_no_priority": true,
 *     "http2_pseudo_order": "masp",
 *     "extension_order": "0-5-10-...",           extension permutation,
 *     "permute_extensions": true,
 *     "grease": false,
 *     "ech_config": "<base64 ECHConfigList>",   real Encrypted ClientHello
 *                                  (the `ech=` value of an HTTPS DNS record);
 *                                  without it the preset only greases ECH,
 *     "alps": true,
 *     "new_alps_codepoint": true,
 *     "cert_compression": "brotli:zstd",
 *     "session_ticket": false,
 *     "pre_shared_key": false,
 *     "signed_cert_timestamps": true,
 *     "status_request": true,
 *     "trust_anchors": "2.16.840.1.101.3.4.1.1,...",
 *     "record_size_limit": 16385,
 *     "tls_min_version": "1.2",            the lowest TLS version allowed
 *     "http2_stream_weight": 220,          outgoing HEADERS stream weight (1..=256)
 *     "http2_stream_exclusive": 1,         its exclusive bit (0 or 1)
 *     "delegated_credentials": "...",
 *     "key_shares_limit": 1,
 *     "form_boundary": "webkit"|"firefox",
 *     "header_order": "x-a,x-b",
 *     "http3_settings": "...", "http3_curves": "...", "http3_sigalgs": "...",
 *     "http3_pseudo_order": "masp", "http3_header_order": "x-a,x-b",
 *     "http3_header": ["X-Handle: one", ["X-Extra","v"]],
 *                                  HTTP/3 field overrides: replaced, removed
 *                                  (empty value) or appended over the preset's
 *                                  HTTP/3 set, for every QUIC request on this
 *                                  handle (ABI 12),
 *     "http3_extension_order": "0-5-10-...",
 *     "quic_cid": "webkit"|"firefox", "initial_packet_number": 1,
 *     "quic_transport_parameters": "...",
 *     "ws_header": ["X-Ws: hello", ["Sec-WebSocket-Protocol","chat"]],
 *                                  WebSocket handshake field overrides over
 *                                  the preset's handshake set (ABI 12),
 *     "ws_header_order": "...", "ws_disable_ticket": true,
 *     "ws_cert_compression": "...",
 *     "proxy_credential_no_reuse": true,
 *
 *     "discard_cookies": true,     record Set-Cookie but never send cookies back,
 *     "auth": ["user","pass"],     Authorization: Basic on every request,
 *     "cookies": [["sid","abc"]],  start the jar with these name/value pairs,
 *     "params": [["k","v"]],       query parameters added to every request,
 *     "base_url": "https://h/api/",  resolve a relative request URL (/p, p)
 *                                  against this base (curl_cffi's base_url=),
 *     "retry": 2,                  retry transient protocol errors this many times,
 *     "retry_statuses": [429,503], also retry these status codes,
 *     "retry_delay_ms": 500,       base wait before a retry (RetryStrategy.delay),
 *     "retry_jitter_ms": 100,      add a random wait in 0..=100ms (jitter),
 *     "retry_backoff": "exponential",  linear (default, delay*attempt) or
 *                                  exponential (delay*2^(attempt-1)),
 *     "ca_pem": "<PEM>",           extra trust roots (curl_cffi verify=<path>),
 *                                  added to the TCP and QUIC handshakes both,
 *     "no_system_proxy": true,     ignore HTTP(S)_PROXY/ALL_PROXY (curl_cffi trust_env=False),
 *     "default_encoding": "gbk",   charset for a response whose Content-Type
 *                                  names none (curl_cffi default_encoding),
 *     "cache": true|N|{...},       response cache (curl_cffi cache=): true is a
 *                                  one-second TTL, N seconds (0 never expires),
 *                                  or {"expires_seconds":N,"methods":["GET"],
 *                                  "ignored":["utm_source"],"max_entries":128,
 *                                  "dir":"/var/tmp/rci-cache"}. "dir" is a file
 *                                  backend (curl_cffi FileCacheBackend): entries
 *                                  survive the process and are shared by every
 *                                  handle pointed at the directory.
 *     "stream_buffer_chunks": 64,  accepted for curl_cffi compatibility; the
 *                                  callback model has no chunk queue,
 *     "debug": true,               record a verbose trace in each response's
 *                                  "debug" array (CURLOPT_VERBOSE),
 *     "max_filesize": 4096,        ABI 10: cap a response body at this many
 *                                  bytes. A larger body is
 *                                  {"error":...,"kind":"incomplete_read"}, on
 *                                  the HTTP/2 path and the QUIC path both.
 *                                  "0" is no cap.
 *     "curl_options": {"10018":"agent"},  numeric CURLOPT_* codes; unsupported
 *                                  codes are an error. Supported at handle
 *                                  level: 13/155 timeout, 78/156 connect
 *                                  timeout, 159 read timeout, 10065 local
 *                                  address, 52 follow, 68 max redirects,
 *                                  64/81 insecure, 84 HTTP version, 10004 proxy,
 *                                  10062 interface, 10211 dns, 10279 doh_url,
 *                                  10083 ciphers, 10018 user agent, 10016
 *                                  referer, 10102 accept-encoding, 10005
 *                                  user:password, 10023 header list, 10022
 *                                  cookies, 10025/10087 client certificate
 *                                  files, 41 verbose, 32 SSL version (0, 5 =
 *                                  TLS 1.2, 6 = TLS 1.3), 10006 proxy
 *                                  user:password, 10175/10176 proxy username/
 *                                  password. Codes 61, 99, 121, 213 and 237
 *                                  are accepted as no-ops (signal handling
 *                                  and socket tuning do not change the
 *                                  request bytes); every other code is an
 *                                  error, never a silent no-op.
 *
 *     // raw fingerprint strings (curl_cffi's ja3= / akamai= / perk=):
 *     "ja3": "771,4865-4866-...,0-23-...,29-23,0",
 *     "akamai": "1:65536;2:0;4:6291456|15663105|m,a,s,p",
 *     "perk": "1:9;6:3;GREASE|m,a,s,p|ff00...",  HTTP/3 SETTINGS, pseudo
 *                                  order and QUIC transport parameters
 *                                  (an empty part keeps that setting)
 *   }
 * Redirects are followed by default, as curl_cffi does; `follow_redirects:
 * false` stops at the first 3xx, and `follow_safe: true` keeps following but
 * refuses a target that resolves to a private/loopback address. This is an
 * observable ABI 4 change: a wrapper that relied on ABI 3 returning the first
 * 3xx must pass `follow_redirects: false` (or CURLOPT 52 = 0) on the handle,
 * or `allow_redirects: false` on the request.
 * Only `http://` and `https://` requests are accepted (`ws://`/`wss://` for
 * `rci_websocket_open`). libcurl's FTP, SMTP, TELNET and other non-HTTP
 * protocols are out of scope and return an "unsupported scheme" error.
 * `insecure` is curl's `-k` / requests' `verify=False`: only the chain and
 * hostname checks are skipped, the ClientHello is unchanged. Default false.
 * Pass NULL or "{}" for defaults. Returns NULL and sets rci_last_error() on
 * an unknown profile or invalid settings. */
/* @since ABI 2 (2026-11-25) */
RciClient *rci_client_new_with_options(const char *profile, const char *options_json);

/* Free a handle; NULL is a no-op. */
/* @since ABI 1 (2026-11-12) */
void rci_client_free(RciClient *handle);

/* The preset whose bytes this handle sends. Stable for the handle's life.
 * Free with rci_string_free. */
/* @since ABI 2 (2026-11-25) */
char *rci_client_profile(RciClient *handle);

/* The option keys each entry point accepts, as {"handle":[...],
 * "request":[...]}. rci_client_new_with_options reads the handle set; the
 * options-carrying request entries (rci_request_with_options, rci_request_upload,
 * rci_request_stream_with_options) read the request set. A set lists the strict
 * struct's fields plus the requests-shaped spellings the ABI folds first
 * (timeout, verify, cert, extra_fp, follow, data, curl_cffi).
 *
 * A binding that offers one-shot module functions (curl_cffi.requests.get(url,
 * timeout=..., follow_redirects=...)) has to route each keyword to the handle or
 * the request; both sets are here so the rule is `key in handle and key not in
 * request` and no binding copies the list by hand. Free with rci_string_free. */
/* @since ABI 11 (2026-12-10) */
char *rci_option_keys(void);

/* Stop a request running on another thread. The call in flight on the handle
 * reports {"error":"terminated"} and returns; later calls return it at once.
 * Idempotent; rci_client_reset_terminate clears it. Returns "{}". */
/* @since ABI 4 (2026-12-03) */
char *rci_client_terminate(RciClient *handle);

/* Clear the terminate flag so the handle can send requests again. "{}". */
/* @since ABI 4 (2026-12-03) */
char *rci_client_reset_terminate(RciClient *handle);

/* ====================================================================== */
/* Requests                                                                */
/* ====================================================================== */

/* Send a request. `method` is "GET", "POST", ...; `body` may be NULL when
 * `body_len` is 0.
 *
 * Returns a JSON object:
 *   {"status":200,"version":"HTTP/1.1"|"HTTP/2.0"|"HTTP/3",
 *    "url":"<final url>","headers":[["name","value"], ...],
 *    "body":"<utf-8 text>","body_is_text":true,
 *    "request":{"method":"GET","url":"...","headers":[...],"body_size":0},
 *    "request_size":142,   request head + body bytes (CURLINFO_REQUEST_SIZE),
 *    "redirect_url":null,  the Location target of a 3xx (CURLINFO_REDIRECT_URL),
 *    "history":[],         the redirects this request followed, oldest first,
 *                          as [{"status":302,"url":"..."}, ...]; empty when it
 *                          followed none, regardless of the handle's log,
 *    "cookies":[...],      one object per Set-Cookie field in this response,
 *                          parsed with the library's RFC 6265 code (name,
 *                          value, domain, path, secure, http_only, host_only,
 *                          expires as Unix time); not the handle's jar — read
 *                          rci_client_cookies for that,
 *    "text":null,          body decoded with "encoding" when that differs from
 *                          the plain "body" (a non-UTF-8 charset),
 *    "encoding":"utf-8",   charset used for "text",
 *    "cached":false,       true when served from the handle's "cache",
 *    "infos":{},           values for the CURLINFO_* codes a request asked for,
 *    "debug":[],           verbose trace when "debug" is on,
 *    "elapsed_ms":120,     ABI 13: wall time from send to the last body byte,
 *    "download_size":538,  body bytes received,
 *    "upload_size":0,      request body bytes sent,
 *    "header_size":182,    response head bytes (curl's CURLINFO_HEADER_SIZE),
 *    "response_size":720,  "header_size"+"download_size" (curl_cffi's spelling),
 *    "redirect_count":0,   the redirects this request followed,
 *    "primary_ip":null,    peer address, "ip:port"'s parts (null when unknown),
 *    "primary_port":null,
 *    "local_ip":null,      local socket address, same rule,
 *    "local_port":null,
 *    "trailers":[]}        peer trailers; non-empty only over HTTP/3, whose
 *                          endpoint decodes a second HEADERS block
 *   (the last eleven are ABI 13 and are the same keys
 *    rci_request_with_options reports, so a binding has one response shape).
 * A body that is not valid UTF-8 is returned as lowercase hex with
 * "body_is_text":false. On failure the object is {"error":"..."}.
 * Free the returned string with rci_string_free. */
/* @since ABI 1 (2026-11-12) */
char *rci_request(RciClient *handle,
                  const char *method,
                  const char *url,
                  const uint8_t *body,
                  size_t body_len);

/* Like rci_request, with extra headers for this one request.
 * `headers_json` is a JSON array of [name, value] pairs, NULL or "" for none.
 * `body` is a NUL-terminated UTF-8 string, NULL for no body. The reply is the
 * same document rci_request returns, statistics included. */
/* @since ABI 2 (2026-11-25) */
char *rci_request_with(RciClient *handle,
                       const char *method,
                       const char *url,
                       const char *headers_json,
                       const char *body);

/* Send a request and hand the response back incrementally instead of as one
 * JSON document. `headers_json` and `body` follow rci_request_with; the body
 * may be NULL for no body. `head` runs once before the first chunk with the
 * status, version, final URL and headers; `chunk` runs per 64 KiB of body as
 * it arrives. Passing NULL for either callback skips it. `userdata` is
 * passed back to both callbacks unchanged.
 *
 * Returns {"cookies":[...]} when the response completed (the response's
 * Set-Cookie fields parsed by the library's RFC 6265 code, the same objects
 * rci_request_with_options reports), {"aborted":true} when the chunk
 * callback asked to stop, or {"error":"..."}. Either way the object also
 * carries the six statistics a streaming caller needs (ABI 13):
 * "elapsed_ms", "download_size", "upload_size", "header_size",
 * "response_size" and "redirect_count". Redirects are followed before
 * `head` runs, so the reported status and URL are those of the final
 * response. Free the returned string with rci_string_free. */
/* @since ABI 3 (2026-12-03) */
char *rci_request_stream(RciClient *handle, const char *method, const char *url,
                         const char *headers_json, const char *body,
                         RciHeadCallback head, RciChunkCallback chunk,
                         void *userdata);

/* A streamed request with per-request options: the same callback model as
 * rci_request_stream, but `options_json` is that of rci_request_with_options
 * (params, json/form bodies, auth, cookies, redirects, timeout, per-request
 * TLS overrides, ...). Use it when a binding streams a response whose request
 * carries more than headers and a raw body; without it a streaming caller had
 * to buffer the whole body through rci_request_with_options.
 *
 * Two options are refused here because their body is not known before `send`:
 * "files" (a multipart form) and the HTTP/3 object / "http_version":"3" (that
 * path is rci_http3_stream). Every other rci_request_with_options key applies.
 *
 * Returns {"cookies":[...]} when the response completed (the parsed
 * Set-Cookie rows, as above), {"aborted":true} when `chunk` asked to stop (its
 * `head` already ran), or {"error":"..."}; each of the first two also carries
 * the same six ABI 13 statistics rci_request_stream reports. */
/* @since ABI 7 (2026-12-06) */
char *rci_request_stream_with_options(RciClient *handle, const char *method,
                                      const char *url, const char *options_json,
                                      RciHeadCallback head,
                                      RciChunkCallback chunk, void *userdata);

/* One-shot GET: creates a client, sends the request, and frees the client. */
/* @since ABI 1 (2026-11-12) */
char *rci_get(const char *profile, const char *url);

/* Send the same GET over HTTP/3. The profile must carry an HTTP/3 record;
 * rci_profile_info reports "has_http3".
 *
 * `addr` is "ip:port" the QUIC socket connects to, `host` is the SNI and
 * :authority value, `path` is the request target. A `addr` host that is a
 * name (not an IP) is resolved first.
 *
 * Returns {"status":<u16>,"headers":[["name","value"], ...],
 * "body":"...","body_is_text":true|false,"cookies":[...]}. The body follows
 * the same rule as rci_request: UTF-8 text inline, anything else as lowercase
 * hex; "cookies" is the response's Set-Cookie fields parsed like rci_request's.
 * Failure: {"error":"..."}. */
/* @since ABI 2 (2026-11-25) */
char *rci_http3_get(const char *profile,
                    const char *addr,
                    const char *host,
                    const char *path);

/* Stream one HTTP/3 request: `head` fires once with the response fields and
 * `chunk` for every DATA frame as it arrives, so a large H3 body never sits
 * in memory whole. `handle` is a real handle whose preset carries a QUIC
 * config; `addr`/`host` are the QUIC peer and authority; `method`,
 * `headers_json` ([[name,value],...] or NULL) and `body` (NUL-terminated, or
 * NULL) are the request. Returns the ordinary response JSON after the stream
 * finishes (including the response's parsed `cookies`, which also reach the
 * handle's jar, and the ABI 13 statistics
 * `elapsed_ms`/`download_size`/`upload_size`/`header_size`/`response_size`/
 * `redirect_count`); a non-zero `chunk` return aborts the read as an error. */
/* @since ABI 5 (2026-12-04) */
char *rci_http3_stream(RciClient *handle,
                       const char *addr,
                       const char *method,
                       const char *host,
                       const char *path,
                       const char *headers_json,
                       const char *body,
                       RciHeadCallback head,
                       RciChunkCallback chunk,
                       void *userdata);

/* ====================================================================== */
/* WebSocket                                                              */
/* ====================================================================== */

/* Open a WebSocket handshake on `url` (ws:// or wss://) through the handle's
 * emulated client, so the upgrade carries the profile's ClientHello. The
 * socket is kept on the handle for the send/recv calls. `headers_json` is an
 * optional JSON array of [name, value] pairs; NULL for none.
 * Returns "{}" on success or {"error":"..."}. */
/* @since ABI 3 (2026-12-03) */
char *rci_websocket_open(RciClient *handle, const char *url, const char *headers_json);

/* Open a WebSocket with the full connection-level option set. `options_json`
 * is NULL or {}: {"headers":[[n,v],...],"cookies":[[n,v],...],
 * "auth":["user","pass"],"bearer":"token","params":[[k,v],...],
 * "timeout_ms":30000,"interface":"eth0","proxy":"socks5://127.0.0.1:1",
 * "proxy_auth":["u","p"],"protocols":["chat"],"max_message_size":1048576,
 * "max_frame_size":4096,"read_buffer_size":n,"write_buffer_size":n,
 * "max_write_buffer_size":n,"accept_unmasked_frames":true}. Unknown keys are
 * rejected. Returns "{}" or {"error":"..."}. */
/* @since ABI 5 (2026-12-04) */
char *rci_websocket_open_with_options(RciClient *handle, const char *url,
                                       const char *headers_json,
                                       const char *options_json);

/* Send one frame. `payload` is `length` bytes: a text frame must be valid
 * UTF-8, a binary frame is sent verbatim. `binary` non-zero sends a binary
 * message, 0 a text one (an empty text frame is allowed).
 * Returns "{}" on success or {"error":"..."}. */
/* @since ABI 3 (2026-12-03) */
char *rci_websocket_send(RciClient *handle, void *payload, size_t length, int binary);

/* Receive the next frame, blocking until one arrives.
 * Returns {"kind":"text"|"binary"|"ping"|"pong"|"close","body":"...",
 * "body_is_text":true|false}; the body follows rci_request's rule (UTF-8 text
 * inline, anything else as lowercase hex). A close frame also carries
 * "close":{"code":n,"reason":"..."}; a stream that ended without one is
 * reported as {"kind":"close","body":"","body_is_text":true} with no `close`
 * object. Failure: {"error":"..."}. */
/* @since ABI 3 (2026-12-03) */
char *rci_websocket_recv(RciClient *handle);

/* Callbacks for rci_websocket_open_with_callbacks / rci_websocket_run.
 *
 * on_open fires once after the handshake; on_message for every received frame
 * (kind: 1 text, 2 binary, 3 ping, 4 pong, 5 close; bytes is the payload);
 * on_error with an error's text; on_close once with the peer's close code and
 * reason. All run on the thread that drives the socket. */
typedef void (RciEventCallback)(void *userdata);
typedef void (RciMessageCallback)(void *userdata, int kind,
                                  const uint8_t *bytes, size_t length);
typedef void (RciTextCallback)(void *userdata, const char *text);
typedef void (RciCloseCallback)(void *userdata, uint16_t code,
                                const char *reason);

/* Open a WebSocket handshake with `rci_websocket_open_with_options`'s options
 * plus a callback set. The callbacks are stored on the handle and run by
 * rci_websocket_run (or by any later receive loop); on_open fires here.
 * Returns "{}" or {"error":"..."}. */
/* @since ABI 5 (2026-12-04) */
char *rci_websocket_open_with_callbacks(RciClient *handle, const char *url,
                                        const char *headers_json,
                                        const char *options_json,
                                        RciEventCallback on_open,
                                        RciMessageCallback on_message,
                                        RciTextCallback on_error,
                                        RciCloseCallback on_close,
                                        void *userdata);

/* Drive the callback loop until the peer closes the socket, handing each frame
 * to the callbacks registered at open (curl_cffi's run_forever). Returns "{}"
 * once the socket closed, or {"error":"..."}.
 *
 * The socket is on the handle while a callback runs, so a callback may call
 * rci_websocket_send / send_kind on the same handle to answer a message (the
 * common "reply as soon as it arrives" pattern). Two things a callback must
 * not do: call rci_websocket_recv (it consumes the next frame before this loop
 * sees it), or throw across the C boundary (a panic cannot unwind into the
 * caller; the frame is reported to on_error instead of the callback's value).
 * Closing the socket from a callback ends the loop. */
/* @since ABI 5 (2026-12-04) */
char *rci_websocket_run(RciClient *handle);

/* Send one frame of any kind: `kind_json` is {"kind":"text"|"binary"|"ping"|
 * "pong"}; an omitted kind is "text". `payload` is `length` bytes, and a text
 * frame must be valid UTF-8. Returns "{}" or {"error":"..."}. */
/* @since ABI 5 (2026-12-04) */
char *rci_websocket_send_kind(RciClient *handle, void *payload, size_t length,
                              const char *kind_json);

/* Close the socket with an RFC 6455 code and reason, if any, and drop it.
 * `code` 0 means the normal 1000; `reason` is UTF-8, or NULL for none.
 * Returns "{}" or {"error":"..."}. */
/* @since ABI 5 (2026-12-04) */
char *rci_websocket_close_with(RciClient *handle, uint16_t code,
                               const char *reason);

/* Close the socket, if any, and drop it. Same as
 * rci_websocket_close_with(handle, 1000, NULL). Returns "{}" or {"error":"..."}. */
/* @since ABI 3 (2026-12-03) */
char *rci_websocket_close(RciClient *handle);

/* ====================================================================== */
/* Per-request options                                                     */
/* ====================================================================== */

/* Send a request with per-request options. `options_json` is an object whose
 * keys are all optional; an unknown key is an error:
 *   {"headers":[["name","value"], ...],   a null value removes the header even
 *                                        when the request or its preset adds
 *                                        it (curl_cffi's None); "" sends it empty
 *    "body":"...", "body_hex":false,     body as text, or lowercase hex bytes
 *    "body_encoding":"text"|"hex"|"base64",  the wire form of "body" (ABI 9);
 *                                        "base64" sends bytes without a hex
 *                                        loop, and overrides "body_hex"
 *    "params":[["k","v"], ...],          appended to the URL query,
 *                                        percent-encoded unless "quote":false
 *    "json":{...},                       body + Content-Type: application/json
 *    "form":[["k","v"], ...],            urlencoded body
 *    "auth":["user","pass"],             Authorization: Basic
 *    "cookies":[["k","v"], ...],         merged over the handle's jar for this
 *                                        request (a same-named jar cookie is
 *                                        replaced); the jar itself is unchanged,
 *    "discard_cookies":true,             record Set-Cookie without keeping it
 *                                        (builds a derived client),
 *    "timeout_ms":30000,         total timeout for this request,
 *    "connect_timeout_ms":5000,  bound connection establishment (DNS + TCP +
 *                                TLS) alone for this request; the total timeout
 *                                still applies to the response,
 *    "read_timeout_ms":15000,    bound the gap between each read of this
 *                                request's response body (a derived client);
 *                                must be positive, 0 is an error here,
 *    "allow_redirects":true|false|"safe"|"all"|"obeycode"|"firstonly",
 *                                        overrides the handle's policy. "safe"
 *                                        follows GET/HEAD only (curl_cffi's
 *                                        mode); "all"/"obeycode" are
 *                                        CurlFollow's names for true (the
 *                                        follower honours the status, 303 ->
 *                                        GET); "firstonly" is
 *                                        CURLFOLLOW_FIRSTONLY: the caller's
 *                                        method applies to the first request
 *                                        only, and a followed 301/302 drops it
 *                                        for GET (curl's `http_ignorecustom`),
 *                                        while a 307/308 replay keeps it.
 *    "max_redirects":10,                 a redirect cap (wins over the boolean);
 *                                        -1 is unlimited
 *    "http1_only":true,                  force HTTP/1.1 for this request
 *    "http_version":"2.0",               "1.0", "1.1", "2.0" (h2c over cleartext),
 *                                        "2tls" (https only),
 *                                        "2_prior_knowledge", or "3"/"v3"
 *                                        (HTTP/3 derived from the URL; "v3"
 *                                        falls back to HTTP/2-or-1.1 on a
 *                                        QUIC failure, "v3only" does not) for
 *                                        this request
 *    "accept_encoding":"gzip, br",
 *    "referer":"https://example.com/",
 *    "max_recv_speed":1024,      cap the download rate in bytes per second,
 *    "max_filesize":4096,        ABI 10: cap this response body at this many
 *                                bytes; a larger body is
 *                                {"error":...,"kind":"incomplete_read"}. Wins
 *                                over the handle's value; "0" is no cap.
 *    "proxy":"socks5://h:1080",  proxy for this request alone,
 *    "proxies":{"http":"http://h:8080","all":"socks5://h:1080"},
 *                                per-scheme proxies for this request, replacing
 *                                the handle's map (same selection rule);
 *                                cannot be combined with "proxy",
 *    "proxy_auth":["user","pass"],  credentials for this request's proxy;
 *                                unset keeps the handle's,
 *    "verify":false,             skip certificate and hostname checks for this
 *                                request alone (curl_cffi's verify=),
 *    "base_headers":false,       drop the preset's own headers,
 *    "default_headers":false,    curl_cffi's name for the same switch,
 *    "interface":"eth0",         bind this request's sockets to an interface,
 *    "local_address":"192.168.1.83",  bind this request's sockets to a source
 *                                address (a derived client). Unlike the other
 *                                request keys this one replaces the handle's
 *                                bind outright: a family it leaves null is
 *                                unbound for this request, not inherited,
 *    "local_addresses":["192.168.1.83","::1"],  per-family source addresses
 *                                (a derived client; same validation and same
 *                                replace-not-merge rule as the single key),
 *    "dns":"1.1.1.1",            DNS servers for this request's lookups,
 *    "doh_url":"https://...",    resolve this request through DoH,
 *    "cert_pem_base64":"...", "key_pem_base64":"...",  client certificate,
 *    "pkcs12_base64":"...", "pkcs12_password":"...",   or a PKCS#12 bundle
 *    "default_encoding":"gbk",   charset when the response names none,
 *    "stream_buffer_chunks":64,  accepted for curl_cffi compatibility,
 *    "debug":true,               record a trace in the response's "debug",
 *    "curl_infos":[2097154,6291464],  CURLINFO_* codes to report in "infos";
 *                                every code must be supported (an unsupported
 *                                one is an error). Supported: 1048577
 *                                effective URL, 2097154 response code,
 *                                3145731 total seconds, 6291506 total
 *                                microseconds, 6291463/6291464 uploaded/
 *                                downloaded bytes, 6291465/6291466 download/
 *                                upload speed, 2097163 header size, 2097164
 *                                request size, 6291471 content length
 *                                download, 6291472 upload size, 1048594
 *                                content type, 2097172 redirect count,
 *                                1048607 redirect URL, 1048608/2097192 primary
 *                                ip/port, 1048617/2097194 local ip/port,
 *                                2097198 HTTP version, 1048625 scheme,
 *                                1048634 effective method, 6291513 retry-after,
 *                                2097218 used proxy,
 *    "curl_options":{"52":false,"68":0},  numeric CURLOPT_* codes for this
 *                                request: the handle's codes, plus 30146
 *                                max receive speed. Unsupported codes are an
 *                                error, never a silent no-op,
 *    "files":[["name","v",null], ["f","<base64>",["a.txt","text/plain"]],
 *             ["f","@/path/to/x.txt",["x.txt","text/plain"]]],
 *                                        multipart form (curl_cffi's files=);
 *                                        an "@path" value streams the file
 *    "ciphers":"...", "curves":"...", "extension_order":"...",  TLS lists
 *    "ech_config":"<base64 ECHConfigList>",  real Encrypted ClientHello for
 *                                        this request's next handshake,
 *                                        HTTP/3 and HTTP/1.1-or-2 alike
 *    "ja3":"771,...",                    a JA3 string for this request
 *    "impersonate":"chrome150",          send this request as another profile,
 *                                        sharing the handle's cookies and
 *                                        redirect history,
 *    "akamai":"1:65536;...|15663105|m,a,s,p",  an Akamai h2 string,
 *    "perk":"1:9;6:3|m,a,s,p|ff00...",   HTTP/3 SETTINGS, pseudo order and
 *                                        QUIC transport parameters,
 *    "tls_min_version":"1.2",            the lowest TLS version for this request
 *    "http2_stream_weight":220,          outgoing HEADERS stream weight (1..=256)
 *    "http2_stream_exclusive":1,         its exclusive bit (0 or 1)
 *    "permute_extensions":true,          random TLS extension order for this request
 *    "sigalgs":"...",                    its signature algorithm list
 *    "pre_shared_key":true,              offer a TLS 1.3 pre-shared key
 *    "trust_anchors":"...",              advertised trust anchor ids
 *    "delegated_credentials":"...",      advertised delegated credential
 *    "key_shares_limit":2,               cap the key shares sent
 *    "key_usage_no_check":true,          skip key-usage checks on the client chain
 *    "form_boundary":"webkit",           multipart boundary style
 *    "split_cookies":true,               one Cookie header per cookie over h2
 *    "http3_settings":"1:9", "http3_curves":"...", "http3_sigalgs":"...",
 *    "http3_extension_order":"...", "http3_pseudo_order":"masp",
 *    "http3_header_order":"...",         HTTP/3 overrides for this request
 *    "http3_header": [["x-request","two"], ["accept-language",""]],
 *                                        further HTTP/3 fields for this QUIC
 *                                        exchange only; a pair merges over
 *                                        the handle's field set, an empty
 *                                        value removes a field. Only an
 *                                        `http3` request reads it (ABI 12).
 *    "quic_cid":"8", "initial_packet_number":7,
 *    "quic_transport_parameters":"ff00...",
 *    "http3":{"addr":"ip:port","host":null,"path":null,"fallback":false,
 *             "follow_redirects":false,"redirect_on_3xx":false}}
 *                                one exchange over QUIC. "fallback":true is
 *                                curl's CURL_HTTP_VERSION_V3 (curl_cffi's `v3`):
 *                                when the QUIC attempt fails the same request is
 *                                sent over the handle's normal HTTP/2-or-1.1
 *                                path. Unset/false is the strict form
 *                                (CURL_HTTP_VERSION_V3ONLY, `v3only`).
 * HTTP/3 carries the request's method, field set, cookies and body: `headers`
 * (a null value removes an emulated header), `body`/`body_hex`, `json`,
 * `form`, `cookies`, `auth`, `accept_encoding`, `referer` and the TLS lists
 * (`ciphers`, `curves`, `sigalgs`, `ech_config`, ...) all apply. A multipart
 * `files` list is rejected: wreq builds it and never hands the QUIC path
 * bytes, so send the encoded body through `body` or `body_hex`.
 *
 * HTTP/3 redirects: `"follow_redirects":true` follows a 3xx `Location` with a
 * new QUIC exchange (at most the handle's redirect limit); a 303 drops the
 * body and becomes GET. `"redirect_on_3xx":true` also follows a `Location` on
 * any other status (curl_cffi's wrapped-redirect convention). The response's
 * `history` and `redirect_count` list the hops followed, and `redirect_url` is
 * the first `Location`.
 *
 * HTTP/3 and proxies: QUIC needs UDP, so only `socks5://` / `socks5h://` with an
 * IP host can carry it (UDP ASSOCIATE). The handle's `proxy`, the handle's
 * `proxies` selection and this request's `proxy`/`proxies` all apply; an
 * `http(s)://` proxy is an explicit error, and `proxy_auth` (or userinfo in a
 * SOCKS URL) is refused because the UDP ASSOCIATE greeting is no-auth.
 *
 * The response object is the rci_request shape plus
 *   "ok":true|false, "reason":"OK", "elapsed_ms":12,
 *   "download_size":34, "upload_size":0, "header_size":120,
 *   "response_size":154, "redirect_count":0,
 *   "primary_ip":"1.2.3.4", "primary_port":443,
 *   "local_ip":"172.16.0.2", "local_port":51234
 * Over HTTP/3 the response carries everything the HTTP/1.1-or-2 shape does,
 * including `infos` (the requested CURLINFO_* codes), `debug`, `trailers` and
 * `cookies`; a response `Set-Cookie` reaches the handle's jar. The handle's
 * `timeout_ms`, `max_filesize`, `insecure`/`verify`, `ca_pem` and `interface`
 * all apply to the QUIC exchange too, as do the request's `timeout_ms`,
 * `max_filesize` and `max_recv_speed`, so a QUIC peer that never answers is
 * `kind=timeout` within the bound. Failure: {"error":"..."}. */
/* @since ABI 4 (2026-12-03) */
char *rci_request_with_options(RciClient *handle,
                               const char *method,
                               const char *url,
                               const char *options_json);

/* ====================================================================== */
/* Streaming upload                                                        */
/* ====================================================================== */

/* Send a request whose body is pulled from `read`, so a large payload never
 * has to be held in memory (curl_cffi's `content=` with a file object or an
 * iterable). `userdata` is passed back to every callback invocation.
 *
 * `options_json` is the rci_request_with_options object with one restriction:
 * `body`, `body_hex`, `json`, `form`, `files` and `http3` are rejected because
 * the body has one source. Headers, cookies, auth, proxy, redirects, timeout,
 * HTTP version, fingerprint overrides, `params`, `debug` and `curl_infos` work
 * as they do there. The length is unknown in advance, so HTTP/1.1 sends the
 * body chunked; a 307/308 redirect cannot replay a stream and is reported as
 * an error.
 *
 * Returns the detailed response object rci_request_with_options returns,
 * including `upload_size` (the bytes the callback produced). */
/* @since ABI 5 (2026-12-03) */
char *rci_request_upload(RciClient *handle, const char *method,
                         const char *url, const char *options_json,
                         RciReadCallback read, void *userdata);

/* ====================================================================== */
/* Asynchronous requests                                                   */
/* ====================================================================== */

/* Start a request on a background thread and return a job at once, so a
 * caller's event loop is not blocked. The arguments are `rci_request_with_options`
 * arguments; every string is copied before the call returns.
 *
 * Returns NULL only when `handle` is NULL. An argument error is reported by
 * `rci_request_poll` as {"error":"..."}. */
/* @since ABI 5 (2026-12-03) */
RciRequestJob *rci_request_start(RciClient *handle, const char *method,
                                 const char *url, const char *options_json);

/* NULL while the request is still running; the same JSON object
 * `rci_request_with_options` returns once it finished (or {"error":"..."}).
 * A finished job keeps returning its JSON. Free the string as usual. */
/* @since ABI 5 (2026-12-03) */
char *rci_request_poll(RciRequestJob *job);

/* Block until the job finishes or `timeout_ms` elapses (clamped to >= 1 ms).
 * Returns the same JSON `rci_request_poll` would once the job is ready
 * (`{"error":"..."}` included), or NULL on timeout (after which
 * `rci_request_poll` still answers). This is the single wait a bindings'
 * `Job.wait(timeout)` used to reimplement as a poll/sleep loop. */
/* @since ABI 10 (2026-12-08) */
char *rci_request_wait(RciRequestJob *job, uint64_t timeout_ms);

/* Release a job. A request still running finishes in the background and its
 * result is dropped, so freeing is always safe. NULL is a no-op. */
/* @since ABI 5 (2026-12-03) */
void rci_request_job_free(RciRequestJob *job);

/* ====================================================================== */
/* Handle introspection                                                    */
/* ====================================================================== */

/* Headers of the most recent request on this handle, as a JSON array of
 * [name, value] pairs, or "[]" before any request. */
/* @since ABI 2 (2026-11-25) */
char *rci_client_last_headers(RciClient *handle);

/* Cookie changes and redirect history recorded by the handle:
 * {"cookies":["SET\t..."], "redirects":["302\t..."]}. */
/* @since ABI 2 (2026-11-25) */
char *rci_client_activity(RciClient *handle);

/* The names this handle handed to the system resolver, as
 * {"names":["example.com"]}. Empty when origin DNS was delegated (an HTTP
 * proxy, a SOCKS5h resolve-at-proxy hop) or answered by a custom resolver
 * (`dns=`/`doh_url=`), so a caller that expects no direct lookup can prove it
 * from the client rather than from a packet capture. Never null. */
/* @since ABI 12 (2026-12-28) */
char *rci_client_direct_queries(RciClient *handle);

/* The options a handle was built from, wrapped as {"options": {...}} where
 * the object is what rci_client_new_with_options accepted (the binary body is
 * not recorded, so a rebuilt handle re-supplies it per request). Keys left at
 * their default are omitted. Never null: defaults give {"options":{}}. */
/* @since ABI 4 (2026-12-03) */
char *rci_client_options(RciClient *handle);

/* The cookies the handle holds, with their attributes:
 * {"cookies":[{"name":"...","value":"...","domain":"...","path":"/",
 *              "secure":true|false,"http_only":true|false,"expires":0}]}
 * `expires` is a Unix time, 0 for a session cookie. */
/* @since ABI 4 (2026-12-03) */
char *rci_client_cookies(RciClient *handle);

/* Add or replace one cookie in the jar:
 * {"name":"sid","value":"abc","domain":"example.com","path":"/",
 *  "secure":false,"http_only":false,"expires":0}
 * `name` is required; `domain` defaults to "" (matches every host), `path`
 * to "/". An entry with the same name, domain and path is replaced. Returns "{}"
 * or {"error":"..."}. */
/* @since ABI 5 (2026-12-04) */
char *rci_client_set_cookie(RciClient *handle, const char *cookie_json);

/* Remove cookies: {"name":"sid"} (every cookie with that name),
 * {"name":"sid","domain":"e.com","path":"/"} (one exact key), or
 * {"all":true} (the whole jar). Returns {"removed":n} or {"error":"..."}. */
/* @since ABI 5 (2026-12-04) */
char *rci_client_delete_cookies(RciClient *handle, const char *selector_json);

/* The Cookie header values curl_cffi would send for `url`: the handle's jar
 * scoped the RFC 6265 way, the request's own cookies laid over it, and the
 * whole set in libcurl's last-in-first-out wire order (`c=3; b=2; a=1` for a
 * jar filled `a`, `b`, `c`). HTTP/2 and HTTP/3 split when the handle's
 * `split_cookies` says so; HTTP/1.1 keeps one header.
 *
 * `options_json` may be NULL or {}:
 *   "cookies":[["name","value"],...]  the request's own cookies (`cookies=`)
 *   "protocol":"1.1"|"2"|"3"          the version the connection uses;
 *                                     the default "1.1" keeps one header
 * A relative `url` resolves against the handle's `base_url` first.
 * Returns {"headers":["a=1", ...]} in send order (empty for no cookies), or
 * {"error":"..."} for a bad URL, protocol or options object. */
/* @since ABI 8 (2026-12-07) */
char *rci_cookie_header(RciClient *handle, const char *url, const char *options_json);

/* A multipart boundary string for a profile, so a binding that builds a
 * `multipart/form-data` body itself carries the browser's boundary instead of
 * inventing one. curl-impersonate's presets use two shapes:
 *   webkit  -> "------WebKitFormBoundary" + 16 alphanumeric characters
 *              (Chrome, Edge, Safari)
 *   firefox -> "------geckoformboundary" + 32 hex characters
 *              (Firefox, Tor)
 *
 * `style` is "webkit", "firefox", or NULL to take the profile's own
 * `form_boundary` (the same style `files=` uses inside rci_request_with_options).
 * A profile that names no boundary (`okhttp4_android`) with a NULL style is
 * an error: the caller must name the style. Returns
 * {"boundary":"------WebKitFormBoundary..."} — the boundary value alone, so the
 * Content-Type header is `multipart/form-data; boundary=<value>` — or
 * {"error":"..."} for an unknown profile or style. Free with rci_string_free. */
/* @since ABI 9 (2026-12-07) */
char *rci_form_boundary(const char *profile, const char *style);

/* ====================================================================== */
/* TLS on a caller-owned stream (non-HTTP protocols)                       */
/* ====================================================================== */

/* The fingerprint is a TLS-record-layer property, not an HTTP one. These
 * four calls drive a profile's ClientHello on a plain TCP stream and then
 * carry whatever protocol is on the other side: FTP over implicit TLS,
 * SMTP/IMAP/POP3 STARTTLS, a custom one.
 *
 * An RciTlsStream * owns the socket and the record layer. It is used from
 * the thread that created it (the same one-stream-one-thread rule as the
 * rest of this ABI) and is not shared. */

/* Connect a TCP socket to host:port, then drive the profile's handshake for
 * `sni` (both the SNI and the name the certificate is checked against). `alpn_json`
 * is NULL for the profile's own ALPN (browser profiles send h2/http/1.1),
 * "[]" for none, or a JSON array of names such as ["smtp"] or ["ftp"].
 * Returns an opaque stream, or NULL with the reason in rci_last_error(). */
typedef struct RciTlsStream RciTlsStream;
typedef struct RciSession RciSession;

/* @since ABI 6 (2026-12-04) */
RciTlsStream *rci_tls_connect(const char *profile, const char *host,
                              unsigned short port, const char *sni,
                              const char *alpn_json);

/* Same as rci_tls_connect, but the certificate may also chain to a PEM
 * `ca_pem` (the full text, not a path): a private CA or a self-signed test
 * server. NULL keeps the rci_tls_connect behaviour. */
/* @since ABI 6 (2026-12-04) */
RciTlsStream *rci_tls_connect_with_ca(const char *profile, const char *host,
                                      unsigned short port, const char *sni,
                                      const char *alpn_json,
                                      const char *ca_pem);

/* Read up to `length` decrypted bytes into `buffer`; returns the count,
 * 0 at end of stream, or -1 on error (see rci_last_error). */
/* @since ABI 6 (2026-12-04) */
int64_t rci_tls_read(RciTlsStream *stream, unsigned char *buffer, size_t length);

/* Write `length` plaintext bytes; returns how many were accepted (a large
 * write may be split - loop until all are accepted), or -1 on error. */
/* @since ABI 6 (2026-12-04) */
int64_t rci_tls_write(RciTlsStream *stream, const unsigned char *buffer,
                     size_t length);

/* Send a TLS close_notify and drop the record layer. The pointer is invalid
 * afterwards; still call rci_tls_free. NULL is a no-op. */
/* @since ABI 6 (2026-12-04) */
void rci_tls_shutdown(RciTlsStream *stream);

/* Free an RciTlsStream * from rci_tls_connect; NULL is a no-op. A stream
 * that was not shut down first has its socket closed without close_notify. */
/* @since ABI 6 (2026-12-04) */
void rci_tls_free(RciTlsStream *stream);

/* What the handshake actually negotiated on a stream rci_tls_connect built.
 *
 * The ClientHello is the profile's, but the parameters are the server's
 * pick, and a crawler that wants to prove the fingerprint travelled needs
 * to read them back from the live connection:
 *
 *   {"version":"TLSv1.3","alpn":"h2","cipher":"TLS_AES_128_GCM_SHA256",
 *    "sni":"example.com","verified":true,
 *    "peer_certificate_sha256":"<leaf, lowercase hex>",
 *    "peer_certificate_chain_sha256":["<leaf>","<intermediate>", ...]}
 *
 * `version` is "TLSv1.2" / "TLSv1.3" (the negotiated one, not the range),
 * `alpn` is the selected protocol or "" when the server selected none,
 * `cipher` is the negotiated suite's name, `sni` the name the certificate
 * was checked against, `verified` true when X.509 verification passed,
 * `peer_certificate_sha256` the leaf's SHA-256 digest, and
 * `peer_certificate_chain_sha256` the leaf first, then the intermediates
 * the server sent (each SHA-256, lowercase hex; the list is never empty —
 * the leaf is at least in it).
 *
 * A stream that was shut down or freed answers {"error":"...","kind":"closed"};
 * NULL answers a "null TLS stream" error. The caller frees the result with
 * rci_string_free. */
/* @since ABI 14 (2026-12-28) */
char *rci_tls_info(RciTlsStream *stream);

/* The header set a profile sends when a protocol is negotiated, before any
 * per-request header is merged.
 *
 * `http3` non-zero asks for the HTTP/3 field set: a profile that carries a
 * QUIC configuration uses that captured list, and one that does not falls
 * back to the regular list. Zero asks for the regular (HTTP/1.1/HTTP/2)
 * list. The reply is
 *
 *   {"http3":true,"headers":[["name","value"], ...]}
 *
 * where `http3` is true only when an HTTP/3 list was actually returned, so a
 * binding can present both without re-deriving it. The header order is the
 * profile's captured order. An unknown profile answers {"error":"..."}. */
/* @since ABI 14 (2026-12-28) */
char *rci_profile_headers_after_negotiation(const char *profile, int64_t http3);

/* Download a file over FTP or FTPS, with the profile's fingerprint on both
 * the control and data channels. `url` is ftp://, ftps:// (implicit TLS),
 * ftpes:// or ftps-explicit:// (explicit TLS). `user`/`password` override the
 * URL's userinfo; `ca_pem` (NULL for none) is extra PEM trust roots.
 * Returns the ordinary response object (status 226 on a completed RETR,
 * body, sizes), or {"error":"..."}. */
/* @since ABI 6 (2026-12-04) */
char *rci_ftp_get(const char *profile, const char *url, const char *user,
                  const char *password, const char *ca_pem);

/* Run one non-HTTP protocol exchange with the profile's fingerprint: SMTP,
 * IMAP, POP3, LDAP, MQTT or RTSP. The URL's scheme picks the protocol and its
 * TLS form (smtp:// / smtps://, imap:// / imaps://, and so on).
 *
 * action_json (NULL for defaults): SMTP {from,to[],subject,body,ehlo_name};
 * IMAP/POP3 {command}; others {}. Any protocol accepts timeout_ms and sni.
 * ca_pem (NULL for none) is extra PEM trust roots.
 * Returns {status, version, lines?, ...} or {"error":"..."}. */
/* @since ABI 6 (2026-12-04) */
char *rci_protocol_run(const char *profile, const char *url,
                       const char *action_json, const char *ca_pem);

/* ====================================================================== */
/* Errors and memory                                                       */
/* ====================================================================== */

/* An error object is {"error":"<text>","kind":"<category>"}. `error` is the
 * human-readable text; `kind` is one of:
 *   "timeout"            the request exceeded timeout_ms / connect_timeout_ms
 *   "connection"         connect/send/recv failed (refused, reset, unreachable)
 *   "dns"                the host name did not resolve
 *   "proxy"              the proxy could not be reached or spoke no HTTP
 *   "ssl"                TLS handshake, certificate or hostname verification
 *   "too_many_redirects" the redirect cap was hit
 *   "incomplete_read"    the body ended before Content-Length
 *   "content_decoding"   a gzip/br/zstd body failed to decode
 *   "invalid_url"        the URL could not be parsed (bad host, bad idna)
 *   "invalid_schema"     the scheme is not served by this call
 *   "unknown_provider"   no provider has the id (ABI 12)
 *   "builtin_locked"     the embedded library cannot be unregistered (ABI 12)
 *   "unknown_name"       no record has that name (ABI 12)
 *   "unknown_library"    no record names that request library (ABI 12)
 *   "unknown_rule"       the pool rule is not one of the four (ABI 12)
 *   "no_candidates"      the version pool is empty under that rule and range (ABI 12)
 *   "invalid"            a settings/option value was rejected
 *   "request" / "other"  anything else
 * A binding written for curl_cffi maps these onto its exception classes
 * (Timeout, ConnectionError, DNSError, ProxyError, SSLError,
 * TooManyRedirects, IncompleteRead, ...). The key is additive: code that
 * reads only `error` keeps working. */

/* Last client-construction error on this thread. The pointer stays valid
 * until the next call on the same thread. */
/* @since ABI 1 (2026-11-12) */
const char *rci_last_error(void);

/* Append a JSON document to the process's fingerprint library. `json` is a
 * document in the library schema (docs/design/provider-protocol.md): a bare record,
 * an array of records, or {"fingerprints":[...]}. Records become selectable
 * with rci_client_new immediately; a name they share with a built-in record
 * resolves to the document's version for this process. The document is
 * validated before anything is kept.
 * Returns the provider the document landed in and the records it added, or an
 * error:
 *   {"provider":"user-1","records":1,"names":["my-record"]}
 * The id is what rci_provider_remove() takes to undo this registration. */
/* @since ABI 2 (2026-11-25) */
char *rci_load_fingerprints(const char *json);

/* Every registered provider, in registration order, with the names each one
 * takes over from a lower-priority provider:
 *   {"providers":[{"id":"builtin","description":"","priority":0,
 *                  "records":312,"overrides":[]},
 *                 {"id":"user-1","description":"","priority":100,
 *                  "records":1,"overrides":["chrome150"]}]} */
/* @since ABI 12 (2026-12-28) */
char *rci_provider_list(void);

/* Remove a provider by the id rci_load_fingerprints or rci_provider_list
 * reported, then rebuild the merged view. Names it alone supplied stop
 * resolving. Returns "{}" on success; {"error":"...","kind":"unknown_provider"}
 * for an id that is not registered, and kind "builtin_locked" for the embedded
 * library, which cannot be removed. */
/* @since ABI 12 (2026-12-28) */
char *rci_provider_remove(const char *id);

/* Reload every provider except the embedded library, applying the records
 * that changed. A provider that fails keeps its previous records and is
 * reported:
 *   {"refreshed":["user-1"],"errors":[{"id":"user-2","error":"..."}]} */
/* @since ABI 12 (2026-12-28) */
char *rci_provider_refresh(void);

/* The provider whose records win `name` right now, in the same object
 * rci_provider_list reports, or {"error":"unknown name <name>",
 * "kind":"unknown_name"}. This is how a caller confirms which provider
 * supplied a record after a clash was resolved by priority. */
/* @since ABI 12 (2026-12-28) */
char *rci_provider_of(const char *name);

/* Release a string returned by this library; NULL is a no-op. */
/* @since ABI 1 (2026-11-12) */
void rci_string_free(char *text);

/* Install a caller-written profile record from a JSON document.
 *
 * The document names the fields a browser capture would. Every key is a
 * ProfileSpec builder field:
 *
 *   name, cipher_list, curves, sigalgs, grease, permute_extensions,
 *   session_ticket, ech_grease, alps, new_alps_codepoint, cert_compression,
 *   extension_order, record_size_limit, signed_cert_timestamps,
 *   ocsp_stapling, delegated_credentials, preserve_tls13_cipher_list,
 *   http2_settings, http2_pseudo_order, http2_window_update,
 *   http2_initial_window_size, http2_streams, http2_no_priority, headers,
 *   header_order, http3_curves, http3_settings, initial_packet_number,
 *   http3_sigalgs, http3_ciphers, http3_transport_parameters,
 *   http3_pseudo_order, http3_extension_order, http3_grease,
 *   http3_session_ticket, http3_permute_extensions, http3_ech_grease,
 *   http3_signed_cert_timestamps, http3_new_alps,
 *   http3_delegated_credentials, http3_record_size_limit, http3_cert_compression
 *
 * `headers` is [{"name":"...","value":"..."}, ...] or {"name":"value", ...}.
 * A field left out or null stays unset instead of being copied from a preset.
 * An unknown key is an error, so a typo cannot install a quieter record than
 * the caller wrote. A built-in target name is refused. The record is
 * selectable with rci_client_new immediately:
 *
 *   {"name":"chrome153","wire":"chrome153","family":"chrome","platform":"",
 *    "fidelity":null,"has_http3":false}
 *
 * `fidelity` is null: the record was written by the caller, not captured. */
/* @since ABI 14 (2026-12-28) */
char *rci_profile_install(const char *document);

/* Register `name` as another way to select `base`.
 *
 * The wire settings stay `base`'s, so a caller can give a version number the
 * name its own code uses without copying the capture. `base` resolves the way
 * rci_client_new resolves a profile, so a record installed by
 * rci_profile_install works as a base too. A built-in target name, a built-in
 * fingerprint name and a name already registered are refused:
 *
 *   {"name":"chrome-153-anchor","wire":"chrome152"} */
/* @since ABI 14 (2026-12-28) */
char *rci_profile_register(const char *name, const char *base);

/* ===================== an open protocol session ===================== */
/*
 * rci_protocol_run runs one action per connection. A crawler that needs the
 * second command on the same connection — a second SMTP message, a paged
 * IMAP search, an MQTT subscribe — speaks the protocol through a session:
 * it opens the socket once, writes lines, reads lines or arbitrary bytes,
 * and upgrades a plain conversation with STARTTLS midway.
 *
 * Every function returning `char *` returns a JSON object the caller frees
 * with rci_string_free. Errors are `{"error":"...","kind":"..."}`.
 */

/* Open an SMTP/IMAP/POP3/LDAP/MQTT/RTSP session and keep it open.
 *
 * `kind` is "smtp", "imap", "pop3", "ldap", "mqtt" or "rtsp"; the URL's
 * scheme names the same protocol and its TLS form: smtp://host:port is plain
 * text a later rci_session_starttls upgrades, smtps:// is TLS from the first
 * byte (imaps, pop3s, ldaps, mqtts, rtsps likewise). mqtt and rtsp have no
 * plain form, so their URL must be mqtts:// / rtsps://. The URL may carry
 * user info; the port defaults to the protocol's registered one.
 *
 * `options_json` is {"sni":"...","ca_pem":"..."} or NULL: `sni` is the name
 * the certificate is checked against (the URL's host otherwise) and `ca_pem`
 * is PEM text of extra trust roots, not a path. Nothing is read at open —
 * the greeting is the first thing rci_session_recv returns.
 *
 * Returns an RciSession *, or NULL with the reason in rci_last_error(). */
/* @since ABI 14 (2026-12-28) */
RciSession *rci_session_open(const char *profile, const char *kind, const char *url, const char *options_json);

/* Write one line and read the next line the server sends.
 *
 * A NULL `line` reads without writing: the reply to an earlier
 * rci_session_send_nl. Returns {"line":"...","length":N}, N being the bytes
 * written. A multi-line reply (250-... / 250 ...) needs one call per line. */
/* @since ABI 14 (2026-12-28) */
char *rci_session_send(RciSession *session, const char *line);

/* Write one line without reading the reply, for a command whose answer comes
 * later. Returns {"sent":"...","length":N}. */
/* @since ABI 14 (2026-12-28) */
char *rci_session_send_nl(RciSession *session, const char *line);

/* Read the next bytes the server sends, whatever they are.
 *
 * `timeout_ms` is -1 to wait indefinitely, 0 to return only what is already
 * buffered, anything else to wait that long. Returns
 * {"bytes":"<hex>","length":N,"hex":"<the same hex>","text":"..."} — `text`
 * is the UTF-8 view and empty when the chunk is not text — or an error when
 * the peer closed or the wait ran out. */
/* @since ABI 14 (2026-12-28) */
char *rci_session_recv(RciSession *session, int64_t timeout_ms);

/* Read exactly `length` bytes, waiting for the rest of the frame. Returns the
 * same chunk object rci_session_recv returns; a close mid-read is an error
 * naming how many bytes did arrive. `length` 0 answers with what the channel
 * holds right now. */
/* @since ABI 14 (2026-12-28) */
char *rci_session_take(RciSession *session, uint32_t length);

/* Take what the server pushed past the last consumed byte, terminators
 * intact (* 1 EXISTS\r\n before an IMAP tagged OK). Nothing is read from the
 * socket: an empty chunk means nothing was pushed. */
/* @since ABI 14 (2026-12-28) */
char *rci_session_take_line(RciSession *session);

/* Upgrade a plain session to TLS in place, speaking the protocol's own ask:
 * SMTP STARTTLS/220, IMAP a000 STARTTLS/+OK, POP3 STLS/+OK, LDAP's BER
 * ExtendedRequest with the StartTLS OID and a success LDAPResult.
 *
 * A refusal or a rejected certificate is an error, and the session stays as
 * it was — still plain, still usable. `sni` is the name checked against the
 * certificate; NULL keeps the one open used. Returns {"tls":true,"sni":...}. */
/* @since ABI 14 (2026-12-28) */
char *rci_session_starttls(RciSession *session, const char *sni);

/* Close a session and free it: a close_notify when it was inside TLS, then
 * the socket and the handle. NULL is a no-op and a second close of the same
 * pointer is a no-op too. The pointer is invalid afterwards; every other
 * rci_session_* call on it answers "null session". */
/* @since ABI 14 (2026-12-28) */
void rci_session_close(RciSession *session);

#ifdef __cplusplus
}
#endif

#endif /* RUST_CURL_IMPERSONATE_FFI_H */
