/* C ABI for rust-curl-impersonate.
 *
 * Link against librust_curl_impersonate_ffi.so (or the platform equivalent).
 * Every request call is synchronous; the calling thread blocks until the
 * response arrives. Strings returned by this library are owned by it and must
 * be released with rci_string_free.
 *
 * ABI version 4. `rci_version()` returns it. Every function present in
 * versions 1, 2 and 3 keeps its signature and its JSON shape, so an older
 * caller keeps working; ABI 4 only appends functions.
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

/* Receives one response chunk. `length` is 0 for an empty body. Return 0 to
 * keep reading, 1 to abort the transfer. */
typedef int (RciChunkCallback)(void *userdata, const uint8_t *bytes, size_t length);

/* Receives the response head once, before any chunk. All strings are owned by
 * the library and valid only for the duration of the call. */
typedef void (RciHeadCallback)(void *userdata, uint16_t status,
                               const char *version, const char *url,
                               const char *headers_json);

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
 *     "follow_redirects": true,     kept for compatibility; the policy below decides,
 *     "follow_safe": false,         set it to follow: true refuses private targets,
 *     "pool_max_idle_per_host": 4,
 *     "headers": [["name","value"], ...],   added to every request,
 *     "split_cookies": false,
 *     "http1_only": false,
 *     "insecure": false,           skip TLS certificate and hostname checks
 *     "connect_timeout_ms": 5000,  bound connection establishment alone,
 *     "interface": "eth0",         bind outbound sockets to this interface,
 *     "pkcs12_base64": "...",      client certificate (mTLS), PKCS#12 bytes
 *     "pkcs12_password": "...",    as standard base64, with this passphrase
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
 *     "alps": true,
 *     "new_alps_codepoint": true,
 *     "cert_compression": "brotli:zstd",
 *     "session_ticket": false,
 *     "pre_shared_key": false,
 *     "signed_cert_timestamps": true,
 *     "status_request": true,
 *     "trust_anchors": "2.16.840.1.101.3.4.1.1,...",
 *     "record_size_limit": 16385,
 *     "delegated_credentials": "...",
 *     "key_shares_limit": 1,
 *     "form_boundary": "webkit"|"firefox",
 *     "header_order": "x-a,x-b",
 *     "http3_settings": "...", "http3_curves": "...", "http3_sigalgs": "...",
 *     "http3_pseudo_order": "masp", "http3_header_order": "x-a,x-b",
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
 *     "retry": 2,                  retry transient protocol errors this many times,
 *     "retry_statuses": [429,503], also retry these status codes,
 *     "ca_pem": "<PEM>",           extra trust roots (curl_cffi verify=<path>),
 *
 *     // raw fingerprint strings (curl_cffi's ja3= / akamai=):
 *     "ja3": "771,4865-4866-...,0-23-...,29-23,0",
 *     "akamai": "1:65536;2:0;4:6291456|15663105|m,a,s,p"
 *   }
 * Redirects are followed only when `follow_safe` is set (true also refuses a
 * target that resolves to a private/loopback address); unset returns the 3xx
 * response as-is, even with "follow_redirects": true.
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
 *    "body":"<utf-8 text>","body_is_text":true}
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
 *   {"headers":[["name","value"], ...],
 *    "body":"...", "body_hex":false,     body as text, or lowercase hex bytes
 *    "params":[["k","v"], ...],          appended to the URL query
 *    "json":{...},                       body + Content-Type: application/json
 *    "form":[["k","v"], ...],            urlencoded body
 *    "auth":["user","pass"],             Authorization: Basic
 *    "timeout_ms":30000,
 *    "allow_redirects":true|false,       overrides the handle's policy
 *    "max_redirects":10,                 a redirect cap (wins over the boolean)
 *    "http1_only":true,                  force HTTP/1.1 for this request
 *    "accept_encoding":"gzip, br",
 *    "referer":"https://example.com/",
 *    "max_recv_speed":1024,      cap the download rate in bytes per second,
 *    "files":[["name","v",null], ["f","<base64>",["a.txt","text/plain"]]],
 *                                        multipart form (curl_cffi's files=)
 *    "ciphers":"...", "curves":"...", "extension_order":"...",  TLS lists
 *    "ja3":"771,...",                    a JA3 string for this request
 *    "http3":{"addr":"ip:port","host":null,"path":null}}
 * HTTP/3 takes a GET: `headers`, `body`, `json` and `form` are rejected with
 * it. over HTTP/3.
 *
 * The response object is the rci_request shape plus
 *   "ok":true|false, "reason":"OK", "elapsed_ms":12,
 *   "download_size":34, "upload_size":0, "header_size":120, "redirect_count":0,
 *   "primary_ip":"1.2.3.4", "primary_port":443
 * Over HTTP/3 it is the rci_http3_get shape (no `version`/`url`/`headers`)
 * with the same extra keys. Failure: {"error":"..."}. */
/* @since ABI 4 (2026-12-03) */
char *rci_request_with_options(RciClient *handle,
                               const char *method,
                               const char *url,
                               const char *options_json);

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
