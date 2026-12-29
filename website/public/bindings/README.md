# rust-curl-impersonate C ABI

The C ABI exposing `rust-curl-impersonate` to other languages, in both a
shared library (`cdylib`) and a static one (`staticlib`). It is the entry
point for Python/Node/Go/Java/C++/C#/Swift bindings; the Rust crate stays the
single source of fingerprint logic.

## Build

```sh
cargo build -p rust-curl-impersonate-ffi --release
```

The artifacts are, per platform:

- shared: `librust_curl_impersonate_ffi.so` / `.dylib` / `.dll` (with a
  `.lib` import library on MSVC)
- static: `librust_curl_impersonate_ffi.a` / `rust_curl_impersonate_ffi.lib`

`rci.h` is the matching C header. The static archive bundles BoringSSL, which
is C++, so link it with a C++ driver or add `-lstdc++` (details in
`USING_THIS_ARCHIVE.md`).

## Prebuilt platforms

Every `v*` tag publishes one archive per target, each with `rci.h`, both
library forms, `SHA256SUMS`, and a `USING_THIS_ARCHIVE.md`:

| OS | Architectures |
|---|---|
| Linux (glibc) | x86_64, aarch64, armv7 (hard-float), i686 |
| Linux (musl) | x86_64, aarch64 |
| macOS | x86_64, arm64 |
| Windows | x86_64, arm64, i686 |
| Android | arm64-v8a, armeabi-v7a, x86_64, x86 |
| iOS | arm64 (device), arm64 + x86_64 (simulator) |

Two gaps are deliberate: armv7-musl and i686-musl. The `btls` crate passes
an `i64` where `time_t` is expected, and musl on 32-bit targets has a 32-bit
`time_t`, so it does not compile there. armv7 and i686 are covered by their
glibc builds. Linux musl builds are dynamically linked against musl
(Alpine-compatible); the Android builds expect `libc++_shared.so` from the
NDK at runtime when the shared form is used (the static form does not).

## Use from C

```c
#include "rci.h"

RciClient *client = rci_client_new("chrome150");
char *reply = rci_request(client, "GET", "https://tls.peet.ws/api/all", NULL, 0);
puts(reply);              /* {"status":200,"version":"HTTP/2.0",...,"body":"..."} */
rci_string_free(reply);
rci_client_free(client);
```

## Use from Python

```sh
python3 bindings/ffi/python/demo.py chrome150 https://tls.peet.ws/api/all
```

`python/demo.py` uses `ctypes`; copy its wrapper into your project rather than
shelling out. `python/smoke.py` exercises every function and is what CI runs.

### Already using `curl_cffi`? Change nothing else

`python/curl_cffi/` is a facade with curl_cffi's API — `Session`,
`AsyncSession`, `Response`, `Headers`, `Cookies`, `WebSocket`, the exception
hierarchy, `CurlHttpVersion`/`CurlFollow`, `is_pro`, the module-level
`get`/`post`/`request`. Put `python/` on `PYTHONPATH` ahead of a real
curl_cffi install and an existing script runs against this library unchanged:

```python
from curl_cffi import requests

s = requests.Session(impersonate="chrome150")
r = s.get("https://tls.peet.ws/api/all", params={"a": "1"}, timeout=20)
print(r.status_code, r.http_version, r.json()["tls"]["ja4"])
```

Every error object the ABI returns now carries a `kind`
(`timeout`, `connection`, `dns`, `proxy`, `ssl`, `too_many_redirects`, ...),
which the facade maps onto curl_cffi's exception classes, so `except Timeout:`
and friends behave the same. `python/tests_cffi/` holds the facade's tests;
`test_dual_run` runs one body of curl_cffi code on both implementations and
compares the results field by field.

Coverage is checked by comparing `dir()` against a real curl_cffi: every public
member of the top-level module and of `Session`/`Response`/`WebSocket`/
`Headers`/`Cookies` exists here. The low-level `Curl`/`AsyncCurl` constructors
raise `NotImplementedError` (this project does not link libcurl) rather than
pretending; `CurlOpt`/`CurlInfo`/`CurlECode` enumerate the codes the ABI accepts.

## API (version 14, 73 functions)

The complete per-function reference — prototype, ownership, `options_json`
keys, callback typedefs, and the JSON keys each call returns — is
[`docs/guides/native-api.md`](../../docs/guides/native-api.md), generated from `rci.h` and
kept current by CI. This table is the one-line summary.

| Function | Purpose |
|---|---|
| `rci_version()` | ABI version (14) |
| `rci_option_keys()` | the option keys each entry point accepts (`{"handle":[...],"request":[...]}`, ABI 11), so a binding routes a keyword without copying the list |
| `rci_targets()` | the 48 preset names, JSON array |
| `rci_profiles()` | every selectable name (presets + library records) |
| `rci_libraries()` | the request-library names the records distinguish (`webkit`, `webkit-macos`, `cfnetwork`, ...; ABI 12) |
| `rci_library_records(library)` | one library's versions and every entry that names a profile (captures + presets), newest first (ABI 12) |
| `rci_library_version(library, version)` | the entry covering a version, and the captures sharing its shape (ABI 12) |
| `rci_client_new_from_pool(library, rule, min, max)` | create a handle from a version pool under `newest`/`random_shape`/`random_version`/`fixed` (ABI 12) |
| `rci_profile_register(name, base)` | name an alias of an installed record or a built-in target; it becomes selectable beside its base (ABI 14) |
| `rci_profile_install(document)` | add a profile record from a JSON document (every `ProfileSpec` field) as a user-priority record; the reply names it and what it carries (ABI 14) |
| `rci_profile_headers_after_negotiation(profile, http3)` | the header set the profile would really send after a handshake (HTTP/2 or /3, capture order; ABI 14) |
| `rci_profile_info(profile)` | family/platform/fidelity/http1_only/has_http3/deviation for one name |
| `rci_client_new(profile)` | create a handle (runtime + client, 30 s timeout) |
| `rci_client_new_with_options(profile, json)` | same, with timeout/proxy/headers/redirect/split-cookie/`insecure` settings |
| `rci_request(handle, method, url, body, body_len)` | one buffered request; since ABI 13 the reply carries the same `ok`/`reason`/`elapsed_ms`/sizes/peer address as `rci_request_with_options` |
| `rci_request_with(handle, method, url, headers_json, body)` | send one request with per-request headers; the reply is the same document `rci_request` returns |
| `rci_request_with_options(handle, method, url, options_json)` | one request with query params, JSON/form bodies, Basic auth, timeout, redirect override or HTTP/3, and `ok`/`reason`/`elapsed_ms`/sizes in the response |
| `rci_get(profile, url)` | one-shot GET |
| `rci_http3_get(profile, addr, host, path)` | GET over HTTP/3 with a profile that carries an H3 record |
| `rci_http3_stream(handle, addr, method, host, path, headers_json, body, head, chunk, userdata)` | one HTTP/3 request with a caller-supplied method/body and a streaming read (the path `rci_request_with_options` refuses): the head once, the body per chunk, the ABI 13 statistics, and a non-zero `chunk` return aborts |
| `rci_request_stream(handle, method, url, headers_json, body, head, chunk, userdata)` | send one request, report the head once and the body per 64 KiB chunk; the reply carries `elapsed_ms`/`download_size`/`upload_size`/`header_size`/`response_size`/`redirect_count` (ABI 13) |
| `rci_request_stream_with_options(handle, method, url, options_json, head, chunk, userdata)` | the same streaming model, carrying `rci_request_with_options`'s per-request options (ABI 7) |
| `rci_cookie_header(handle, url, options_json)` | the `Cookie` header values curl_cffi would send (jar scoped, request cookies laid over, last-in-first-out wire order; ABI 8) |
| `rci_form_boundary(profile, style)` | the multipart boundary the profile's browser would use (`------WebKitFormBoundary…` or `------geckoformboundary…`), so a binding that encodes a multipart body itself does not invent one; ABI 9 |
| `rci_request_upload(handle, method, url, options_json, read, userdata)` | send one request whose body the `read` callback produces; a positive return is a byte count, 0 ends it, negative fails |
| `rci_request_start(handle, method, url, options_json)` | start a request on a background thread, return a job |
| `rci_request_poll(job)` | `NULL` while the job runs, the response JSON once finished |
| `rci_request_wait(job, timeout_ms)` | block on a condition variable until the job finishes (`NULL` on timeout), the single wait a binding used to poll for |
| `rci_request_job_free(job)` | release a job; freeing a running one detaches it |
| `rci_websocket_open(handle, url, headers_json)` | upgrade to a WebSocket with the handle's emulated handshake |
| `rci_websocket_open_with_options(handle, url, headers_json, options_json)` | upgrade with the full connection-level option set (headers, cookies, auth, bearer, params, timeout, interface, proxy, protocols, frame/message limits; unknown keys rejected; ABI 5) |
| `rci_websocket_open_with_callbacks(handle, url, headers_json, options_json, on_open, on_message, on_error, on_close, userdata)` | the same handshake with a callback set stored on the handle, driven by `rci_websocket_run` (ABI 5) |
| `rci_websocket_run(handle)` | drive the callback loop until the peer closes (`curl_cffi`'s `run_forever`); a callback may send on the same handle, and must not call `rci_websocket_recv` (ABI 5) |
| `rci_websocket_send(handle, payload, len, binary)` | send one frame |
| `rci_websocket_recv(handle)` | receive the next frame (blocking); a close frame carries `close:{code,reason}` |
| `rci_websocket_send_kind(handle, payload, len, kind_json)` | send a text, binary, ping or pong frame |
| `rci_websocket_close_with(handle, code, reason)` | close with an RFC 6455 code and reason |
| `rci_websocket_close(handle)` | close the socket |
| `rci_client_profile(handle)` | the preset whose bytes the handle sends |
| `rci_client_last_headers(handle)` | headers of the most recent response |
| `rci_client_activity(handle)` | cookie changes and redirect history |
| `rci_client_direct_queries(handle)` | the host names the handle passed to the system resolver (empty behind a proxy; ABI 12) |
| `rci_client_cookies(handle)` | the cookie jar with name/value/domain/path/secure/http_only/expires |
| `rci_client_set_cookie(handle, json)` | add or replace one cookie in the jar |
| `rci_client_delete_cookies(handle, json)` | remove one cookie by name (or an exact key), or every cookie; `{"removed":n}` |
| `rci_client_options(handle)` | the options a handle was built from (`{"options": {...}}`) |
| `rci_load_fingerprints(json)` | add a JSON document to the library as a user provider; the reply names the provider id and the records it added (ABI 12 widens the reply) |
| `rci_provider_list()` | every registered provider with its priority, record count and the names it overrides (ABI 12) |
| `rci_provider_remove(id)` | unregister a user provider; the embedded library answers `kind:"builtin_locked"` (ABI 12) |
| `rci_provider_refresh()` | reload every provider but the embedded library, reporting each id and each failure (ABI 12) |
| `rci_provider_of(name)` | the provider whose records currently win a name (ABI 12) |
| `rci_client_terminate(handle)` | stop a request running on another thread; the call in flight reports `{"error":"terminated"}` (ABI 4) |
| `rci_client_reset_terminate(handle)` | clear the terminate flag so the handle sends again (ABI 4) |
| `rci_client_free(handle)` | release a handle |
| `rci_tls_connect(profile, host, port, sni, alpn_json)` | a TCP socket carrying the profile's TLS handshake, for a protocol this library does not implement |
| `rci_tls_connect_with_ca(profile, host, port, sni, alpn_json, ca_pem)` | same, with extra PEM trust roots |
| `rci_tls_read(stream, buffer, len)` / `rci_tls_write(stream, buffer, len)` | decrypted bytes through that socket |
| `rci_tls_info(stream)` | what the handshake negotiated on that socket: `version`, `alpn`, `cipher`, `sni`, `verified`, and the SHA-256 of the peer certificate and its chain (ABI 14) |
| `rci_tls_shutdown(stream)` / `rci_tls_free(stream)` | send `close_notify` / release the stream |
| `rci_ftp_get(profile, url, user, password, ca_pem)` | download over FTP/FTPS with the fingerprint on both channels |
| `rci_protocol_run(profile, url, action_json, ca_pem)` | one SMTP/IMAP/POP3/LDAP/MQTT/RTSP exchange over the profile's TLS |
| `rci_session_open(profile, kind, url, options_json)` | keep a protocol conversation open across calls — `kind` is `smtp`/`imap`/`pop3`/`ldap`/`mqtt`/`rtsp`, `url` its scheme (`smtps://` is TLS from the start); `options_json` takes `sni`/`ca_pem`; `NULL` plus `rci_last_error()` on failure (ABI 14) |
| `rci_session_send(session, line)` / `rci_session_send_nl(session, line)` | write a line, the second appending `\r\n`: `{"line":...,"length":n}` / `{"sent":...,"length":n}` (ABI 14) |
| `rci_session_recv(session, timeout_ms)` | read whatever arrived (a negative timeout waits as long as the socket allows): `{"bytes","length","hex","text","is_text"}` (ABI 14) |
| `rci_session_take(session, length)` / `rci_session_take_line(session)` | drain buffered bytes without touching the socket: a chunk, or up to a line ending (ABI 14) |
| `rci_session_starttls(session, sni)` | upgrade a clear-text conversation to TLS mid-stream (`STARTTLS`/`stunnel` for IMAP, POP3, LDAP, SMTP): `{"tls":true,"sni":...}` (ABI 14) |
| `rci_session_close(session)` | release the session; idempotent, and every later call on it answers `"null session: the handle is closed"` (ABI 14) |
| `rci_last_error()` | last handle-construction error on this thread |
| `rci_string_free(text)` | release a returned string |

Responses are JSON objects:

```json
{
  "status": 200,
  "version": "HTTP/2.0",
  "url": "https://example.com/",
  "headers": [["content-type", "text/html"], ...],
  "body": "...",
  "body_is_text": true,
  "cookies": [{"name":"sid","value":"abc","domain":"example.com","path":"/",
               "secure":false,"http_only":true,"host_only":true,"expires":0}, ...]
}
```

A body that is not valid UTF-8 comes back as lowercase **hex** with
`body_is_text: false`, so no byte is lost through a `char *`. `cookies` is the
response's own `Set-Cookie` fields parsed with the library's RFC 6265 code
(`expires` is Unix time, `0` for a session cookie, `host_only` means no
`Domain=`), so a binding need not re-implement the parse. Errors are
`{"error":"..."}`.

## Notes for binding authors

- Every call except `rci_request_start`/`poll` blocks on the calling thread. Reuse one `RciClient` per
  thread/task; do not call `rci_get` in a hot loop.
- All returned strings are owned by the library; free them with
  `rci_string_free`. A handle must be freed with `rci_client_free`.
- The `options_json` key sets are both documented (`docs/guides/native-api.md`'s
  two tables) and machine-readable: `rci_option_keys()` reports them from the
  library's own structs, and `tools/render_api_reference.py` fails when the
  prose tables and that report disagree, so a key cannot ship undocumented.
- `rci_load_fingerprints` registers a user-priority provider, so a record it
  adds can shadow a built-in one of the same name for the life of the process,
  without waiting for a new release. Its reply names the provider
  (`{"provider":"user-1","records":2,"names":[...]}`), which
  `rci_provider_remove` takes back; `rci_provider_list` and `rci_provider_of`
  answer what is registered and who supplies a name (ABI 12).
- No registry patch is needed. `rust-curl-impersonate` depends on the modified
  `wreq`/`quinn`/`quinn-proto` sources inside this repository, so a binding crate
  in a separate project can use a plain path or git dependency.
- HTTP/3 is available only for profiles whose record carries an `http3`
  block (currently the QUIC-era Chrome/Firefox/Safari presets and `chrome160`).
  A profile without one returns `{"error":"HTTP/3 is unavailable"}` from
  `rci_http3_get`. The handle's `timeout_ms`, `insecure`/`ca_pem`, `interface`
  and `max_filesize`, the request's `timeout_ms`/`max_filesize`/`curl_infos`/
  `debug`, and the response's `trailers` all apply to the QUIC path, as they do
  to HTTP/1.1 and /2. 0-RTT/QUIC session resumption is not implemented.

## Embedding guide

`docs/guides/embedding.md` is the per-language walkthrough: the full function table,
the response shapes, and working examples for C, C++, Python, Node, Go,
Java/Kotlin, PHP, C# and Swift. This file keeps the function list; that one
shows how to call it from each language.

Nine ready-made bindings ship with every release archive, so a consumer does not
have to write the glue. Each carries its own tests and a README in the
repository:

- `python/rci_bindings.py` — ctypes; reads `rci.h` at load time and applies every
  declared signature, so it cannot drift from the header. Besides the sync
  `Client` it ships a `Job` (`Client.start()`), an `AsyncClient` (`await
  client.get(...)`, driven by `rci_request_poll` in an executor), an
  `AsyncWebSocket`, a `WebSocket` (`Client.ws_connect()`), and `Client.stream()`
  (a `StreamResponse` whose chunks are real network reads). `python/tests/` has
  `63 passed, 3 skipped` offline (`RCI_NETWORK=1` gives `64 passed, 2 skipped`
  by running the TLS case for real); two of the skips are the `RCI_H3=1`
  HTTP/3 cases.
- `java/` — a standalone Maven project with a JNA binding (`RciLibrary`, a
  `RustCurlImpersonate` facade, a dependency-free JSON reader) and 23 JUnit 4
  tests (one network test skips offline). JNA rather than Panama because Panama is still preview on JDK 21 and
  needs `--enable-native-access`.
- `go/` — a cgo binding (`rci.Library`-style API: `NewClient`, `Get`,
  `RequestWithHeaders`, `Close`, `OpenSession`, `Session`) whose tests cover
  errors, binary bodies, redirect policy, the cookie jar, the ABI 12 runtime
  registry, the ABI 14 sessions and the TLS report. 26 tests.
- `node/rci.js` — koffi (prebuilt FFI, no native build tools). `node --test`
  runs 35 tests (33 pass; the two skips wait for an HTTP/3 build and the network
  opt-in); `Rci.load({ ffi })` swaps in ffi-napi.
- `php/rci.php` — PHP 7.4+ FFI. `tests.php` runs 75 checks, and its first block
  compares the inline `FFI::cdef` declarations against `rci.h`; PHP is the one
  language whose declarations are hand-held, so that comparison is its gate.
- `include/rci.hpp` (`c/` in the repository) — a header-only C++17 layer:
  move-only handle and owned strings, `{"error": ...}` as exceptions, no JSON
  dependency. `tests.cpp` runs 47 checks and compiles with `-Wall -Wextra
  -Werror`. It covers the C API through ABI 11; the ABI 12–14 entry points are
  reachable through `rci.h` but have no C++ convenience wrappers yet.

- `ruby/rci.rb` — Fiddle from the standard library, no gem. `tests/test_rci.rb`
  runs 86 checks; Fiddle has no typed declarations, so the binding carries the
  argument counts and its first check compares them against `rci.h`.
- `csharp/Rci.cs` — P/Invoke, no NuGet. `tests/` runs 85 checks. The native
  handle is an `IntPtr` with an interlocked release flag; a `SafeHandle` was
  tried and removed because its finalizer could free the client while the
  library was still finishing a request that threw, which the C allocator
  reported as an intermittent "double free" at process exit.
- `dart/lib/rci.dart` — `dart:ffi` plus `package:ffi`. `test/rci_test.dart`
  runs 69 checks; `package:ffi` must be imported without `show`, because the
  UTF-8 helpers are extension methods.

All of them run against the offline server (`python/testserver.py`, or
`local_echo_server.py` in the skill) in CI as well as locally; the Go, Node,
PHP, C++, Ruby, C# and Dart ones are new on 2026-11-29 and were exercised from
both the repository and a packed archive. Every suite was last run against the
locally built ABI 14 library on 2026-12-29. `tools/gen_signatures.py --check`
is the gate that keeps `rci.h`, the Go cgo declarations and the Java
declarations in step.

## Binding matrix

Two numbers per binding. **Named** is the count of public, non-constructor
methods and properties a caller can actually use from the language; **reflected**
is how many of the 73 `rci_*` functions the binding's text references, so 73/73
means it can reach the whole ABI. The numbers come from
`python3 -I tools/binding_surface.py`, which reads the binding sources, and
should be regenerated whenever the surface changes.

| Binding | Named | Reflected | ABI 14 |
|---|---|---|---|
| Python | 121 | 73 | `tls_info`, `ProtocolSession`, `install_profile`, `register_profile`, `profile_headers_after_negotiation` |
| Node | 64 | 73 | `tlsInfo`, `Session`, `installProfile`, `registerProfile`, `profileHeadersAfterNegotiation` |
| PHP | 59 | 73 | `RciSession`, `tlsInfo`, `installProfile`, `registerProfile`, `profileHeadersAfterNegotiation` |
| Ruby | 77 | 73 | `tls_info`, `Session` (via `session_open`), `install_profile`, `register_profile`, `profile_headers_after_negotiation` |
| Go | 24 | 73 | `TlsStream.Info`, `OpenSession`, `Session`, `InstallProfile`, `RegisterProfile`, `ProfileHeadersAfterNegotiation` |
| C# | 46 | 73 | `TlsInfo`, `SessionOpen`, `Session`, `InstallProfile`, `RegisterProfile`, `ProfileHeadersAfterNegotiation` |
| Dart | 57 | 73 | `Session`, `tlsInfo`, `installProfile`, `registerProfile`, `profileHeadersAfterNegotiation` |
| Java | 9 | 73 | `RustCurlImpersonate` facade only: calls go through `RciLibrary`'s 73 declarations, no per-feature wrapper yet |
| C / C++ | — | 73 (`rci.h` itself) | `rci.hpp` stops at ABI 11; `rci.h` reaches everything |

Named-count note: Java's facade is deliberately thin (a handful of typed calls
over a `Map`), so the low named count is a design choice, not missing coverage.
C/C++ has no named layer over `rci.h` — `rci.hpp` is a convenience wrapper that
currently references 31 of the 73 entry points, all ≤ ABI 11.

Startup checks: Python (`Library.check_named_option_keys`), C#
(`Rci.CheckOptionKeys`), Dart (`Rci.checkOptionKeys`), Node
(`Rci.checkOptionKeys`), PHP (`Rci::checkOptionKeys`), Ruby
(`Rci#check_option_keys`) and Go (`checkNativeOptionKeys`, called from
`Load`) each read `rci_option_keys("handle")` at load time and throw if a key
their named options bind to has disappeared. That keeps a named option from
silently becoming a pass-through `Extra`.
