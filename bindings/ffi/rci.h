/* C ABI for rust-curl-impersonate.
 *
 * Link against librust_curl_impersonate_ffi.so (or the platform equivalent).
 * Every request call is synchronous; the calling thread blocks until the
 * response arrives. Strings returned by this library are owned by it and must
 * be released with rci_string_free.
 *
 * ABI version 5. `rci_version()` returns it. Every function present in
 * versions 1 to 4 keeps its signature and its JSON shape, so an older
 * caller keeps working; ABI 5 only appends functions.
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
 *                                  returns the first 3xx response as-is,
 *     "follow_safe": false,         with follows enabled, true also refuses a
 *                                  redirect whose target is private/loopback,
 *     "max_redirects": 30,         cap a followed chain at this many hops,
 *     "pool_max_idle_per_host": 4,
 *     "headers": [["name","value"], ...],   added to every request; a null
 *                                  value removes that preset header, as an
 *                                  empty string does (curl_cffi's None),
 *     "split_cookies": false,
 *     "http1_only": false,
 *     "http_version": "2.0",       "1.1", "2.0", "2tls" (https only) or
 *                                  "2_prior_knowledge" (h2c); wins over http1_only.
 *                                  HTTP/1.0 and "3" are refused here.
 *     "insecure": false,           skip TLS certificate and hostname checks
 *     "connect_timeout_ms": 5000,  bound connection establishment alone,
 *     "interface": "eth0",         bind outbound sockets to this interface,
 *     "dns": "1.1.1.1,8.8.8.8",    DNS servers for lookups (string or array;
 *                                  "ip:port" accepted, port 53 otherwise),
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
 *     "http3_extension_order": "0-5-10-...",
 *     "quic_cid": "webkit"|"firefox", "initial_packet_number": 1,
 *     "quic_transport_parameters": "...",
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
 *     "curl_options": {"10018":"agent"},  numeric CURLOPT_* codes; unsupported
 *                                  codes are an error. Supported at handle
 *                                  level: 13/155 timeout, 78/156 connect
 *                                  timeout, 52 follow, 68 max redirects,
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
 *    "text":null,          body decoded with "encoding" when that differs from
 *                          the plain "body" (a non-UTF-8 charset),
 *    "encoding":"utf-8",   charset used for "text",
 *    "cached":false,       true when served from the handle's "cache",
 *    "infos":{},           values for the CURLINFO_* codes a request asked for,
 *    "debug":[]}           verbose trace when "debug" is on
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
 * `body` is a NUL-terminated UTF-8 string, NULL for no body. */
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
 * Returns "{}" when the response completed, {"aborted":true} when the chunk
 * callback asked to stop, or {"error":"..."}. Redirects are followed before
 * `head` runs, so the reported status and URL are those of the final
 * response. Free the returned string with rci_string_free. */
/* @since ABI 3 (2026-12-03) */
char *rci_request_stream(RciClient *handle, const char *method, const char *url,
                         const char *headers_json, const char *body,
                         RciHeadCallback head, RciChunkCallback chunk,
                         void *userdata);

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
 * "body":"...","body_is_text":true|false}. The body follows the same rule as
 * rci_request: UTF-8 text inline, anything else as lowercase hex.
 * Failure: {"error":"..."}. */
/* @since ABI 2 (2026-11-25) */
char *rci_http3_get(const char *profile,
                    const char *addr,
                    const char *host,
                    const char *path);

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

/* Send one frame. `payload` is `length` bytes: a text frame must be valid
 * UTF-8, a binary frame is sent verbatim. `binary` non-zero sends a binary
 * message, 0 a text one (an empty text frame is allowed).
 * Returns "{}" on success or {"error":"..."}. */
/* @since ABI 3 (2026-12-03) */
char *rci_websocket_send(RciClient *handle, void *payload, size_t length, int binary);

/* Receive the next frame, blocking until one arrives.
 * Returns {"kind":"text"|"binary"|"ping"|"pong"|"close","body":"...",
 * "body_is_text":true|false}; the body follows rci_request's rule (UTF-8 text
 * inline, anything else as lowercase hex). A closed stream is reported as
 * {"kind":"close","body":"","body_is_text":true}. Failure: {"error":"..."}. */
/* @since ABI 3 (2026-12-03) */
char *rci_websocket_recv(RciClient *handle);

/* Close the socket, if any, and drop it. Returns "{}" or {"error":"..."}. */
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
 *    "params":[["k","v"], ...],          appended to the URL query
 *    "json":{...},                       body + Content-Type: application/json
 *    "form":[["k","v"], ...],            urlencoded body
 *    "auth":["user","pass"],             Authorization: Basic
 *    "cookies":[["k","v"], ...],         merged over the handle's jar for this
 *                                        request (a same-named jar cookie is
 *                                        replaced); the jar itself is unchanged,
 *    "discard_cookies":true,             record Set-Cookie without keeping it
 *                                        (builds a derived client),
 *    "timeout_ms":30000,
 *    "allow_redirects":true|false|"safe",  overrides the handle's policy; "safe"
 *                                        follows GET/HEAD only (curl_cffi's mode)
 *    "max_redirects":10,                 a redirect cap (wins over the boolean)
 *    "http1_only":true,                  force HTTP/1.1 for this request
 *    "http_version":"2.0",               "1.1", "2.0" (h2c over cleartext),
 *                                        "2tls" (https only) or
 *                                        "2_prior_knowledge" for this request
 *    "accept_encoding":"gzip, br",
 *    "referer":"https://example.com/",
 *    "max_recv_speed":1024,      cap the download rate in bytes per second,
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
 *    "files":[["name","v",null], ["f","<base64>",["a.txt","text/plain"]]],
 *                                        multipart form (curl_cffi's files=)
 *    "ciphers":"...", "curves":"...", "extension_order":"...",  TLS lists
 *    "ech_config":"<base64 ECHConfigList>",  real Encrypted ClientHello for
 *                                        this request's next handshake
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
 *    "quic_cid":"8", "initial_packet_number":7,
 *    "quic_transport_parameters":"ff00...",
 *    "http3":{"addr":"ip:port","host":null,"path":null,"fallback":false}}
 *                                one exchange over QUIC. "fallback":true is
 *                                curl's CURL_HTTP_VERSION_V3 (curl_cffi's `v3`):
 *                                when the QUIC attempt fails the same request is
 *                                sent over the handle's normal HTTP/2-or-1.1
 *                                path. Unset/false is the strict form
 *                                (CURL_HTTP_VERSION_V3ONLY, `v3only`).
 * HTTP/3 carries the request's method, field set, cookies and body: `headers`
 * (a null value removes an emulated header), `body`/`body_hex`, `json`,
 * `form`, `cookies`, `auth`, `accept_encoding` and `referer` all apply. A
 * multipart `files` list and a per-request `ech_config` are rejected: send the
 * encoded body through `body`, and set ECH on the handle. `allow_redirects`
 * does not apply, because HTTP/3 answers one exchange.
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
 * Over HTTP/3 the response carries `status`, `version` ("HTTP/3.0"), `url`,
 * `headers`, `body`/`body_is_text`, `ok`/`reason`, `elapsed_ms`, `upload_size`,
 * `download_size`, `header_size`, `redirect_count` (0), `primary_ip` and
 * `primary_port`; a response `Set-Cookie` reaches the handle's jar. Failure:
 * {"error":"..."}. */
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

/* ====================================================================== */
/* Errors and memory                                                       */
/* ====================================================================== */

/* Last client-construction error on this thread. The pointer stays valid
 * until the next call on the same thread. */
/* @since ABI 1 (2026-11-12) */
const char *rci_last_error(void);

/* Append a JSON document to the process's fingerprint library. `json` is a
 * document in the library schema (docs/provider-protocol.md): a bare record,
 * an array of records, or {"fingerprints":[...]}. Records become selectable
 * with rci_client_new immediately; a name they share with a built-in record
 * resolves to the document's version for this process. The document is
 * validated before anything is kept.
 * Returns "{}" on success or {"error":"..."}. */
/* @since ABI 2 (2026-11-25) */
char *rci_load_fingerprints(const char *json);

/* Release a string returned by this library; NULL is a no-op. */
/* @since ABI 1 (2026-11-12) */
void rci_string_free(char *text);

#ifdef __cplusplus
}
#endif

#endif /* RUST_CURL_IMPERSONATE_FFI_H */
