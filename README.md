# any-requests-rust-curl-impersonate

[简体中文](README.zh-CN.md) · [Docs site](https://any-requests.github.io/any-requests-rust-curl-impersonate/)

A Rust rewrite of [lexiforest/curl-impersonate](https://github.com/lexiforest/curl-impersonate):
send a **real client's handshake** — the TLS ClientHello, the HTTP/2 settings,
the QUIC transport parameters — instead of the ones your HTTP library happens
to default to.

```rust
use rust_curl_impersonate::{Client, Profile};

let client = Client::new(Profile::find("chrome150")?)?;
let response = client.get("https://example.com").send().await?;
```

A fingerprint is not a User-Agent string. The server reads cipher order,
extension order, GREASE positions, ECH, ALPS, certificate compression and
signature algorithm order from the TLS handshake; SETTINGS values,
pseudo-header order and window updates from HTTP/2; the transport parameters
and initial packet number from QUIC. rustls deliberately exposes none of
these, so a browser's handshake can only be assembled on BoringSSL. This
crate keeps curl-impersonate's BoringSSL half, puts the transport on
[`wreq`](https://crates.io/crates/wreq) (which links BoringSSL), and rewrites
curl's layer on top: choose a preset or a captured record, apply its TLS,
HTTP/2 and HTTP/3 parameters, send the request. No `[patch.crates-io]` is
needed — the modified `wreq`/`quinn`/`quinn-proto` sources live in this
repository's `vendor/`, and a path or git dependency carries them along.

| Number | What it is |
|---|---|
| **48** | curl-impersonate browser presets, all usable — including Chrome 150–152, Firefox 153–155, Safari 260/270, OkHttp and Tor |
| **243** | captured client records + 69 aliases across 28 client families (Chrome 58–161, Firefox 55–162, Safari, iOS, Android and language runtimes) |
| **186** | of those records reproduce their capture byte for byte (`exact`); every other one names the field it cannot send |
| **52** | functions in the C ABI shared library, prebuilt for 18 platforms |
| **9** | ready-made language bindings shipped in every release archive: Python, Java, Go, Node, PHP, C++, Ruby, C#/.NET, Dart |

## Contents

- [Install](#install)
- [Usage](#usage)
- [The fingerprint library](#the-fingerprint-library)
  - [Providers: add records at runtime](#providers-add-records-at-runtime)
  - [Cloud provider](#cloud-provider)
  - [Records and their fidelity](#records-and-their-fidelity)
  - [Where the records come from](#where-the-records-come-from)
  - [Reproducing a capture](#reproducing-a-capture)
- [BoringSSL patch: a handshake identical to the browser](#boringssl-patch-a-handshake-identical-to-the-browser)
- [Fields the transport cannot send](#fields-the-transport-cannot-send)
- [Verified](#verified)
- [Other languages](#other-languages)
- [For AI agents](#for-ai-agents)
- [Coverage against the reference project](#coverage-against-the-reference-project)
- [Build, test, release](#build-test-release)
- [About the docs](#about-the-docs)
- [License](#license)

## Install

Rust:

```toml
[dependencies]
rust-curl-impersonate = { git = "https://github.com/any-requests/any-requests-rust-curl-impersonate" }
```

Other languages download an archive from
[Releases](https://github.com/any-requests/any-requests-rust-curl-impersonate/releases)
— 18 platforms, each with both the shared and the static library,
`include/rci.h`, `python/demo.py` and `USING_THIS_ARCHIVE.md`:

```bash
cargo build -p rust-curl-impersonate-ffi --release   # or download an archive
python3 bindings/ffi/python/demo.py chrome150 https://tls.peet.ws/api/all
```

The Python `ctypes` demo returns HTTP 200, `h2`, the `Chrome/150.0.0.0` UA and
the JA4. `rci.h` is the contract; the C ABI is at version 11 and every
caller from versions 1 through 10 keeps working.

## Usage

```rust
use rust_curl_impersonate::{Client, Profile};

let profile = Profile::find("chrome150").expect("known target");
let client = Client::new(profile)?;
let response = client.get("https://example.com").send().await?;
println!("{}", response.status());
```

`Profile::find` accepts any name in `profile::TARGETS` (the 48 presets) and any
record name from the fingerprint library. `Client::get` uses HTTP/2. Presets
with a QUIC profile send over HTTP/3 with `Client::http3_get` (or
`Client::http3_request` for any method, with headers, cookies and a body), and
`Client::http3_endpoint` is the endpoint that path binds: HTTP/3 SETTINGS,
transport parameters, HTTP/3 headers, connection-id length, and the initial
packet number policy (Chrome 145/146/150 use 1; Firefox 147 uses Neqo's
1..=1024 distribution). After HTTP/3 is negotiated,
`Client::headers_after_negotiation` uses that preset's own HTTP/3 default
headers; on fallback the regular headers apply. Firefox 153–155 has no separate
HTTP/3 fingerprint, so a caller that requires HTTP/3 only gets an error rather
than a silent fallback.

**Proxies.** `ClientBuilder::proxy_url` accepts `http://`, `https://`,
`socks5://` and `socks5h://`. An HTTP/3 request through `socks5://` or
`socks5h://` switches to UDP ASSOCIATE (command byte `0x03`). When origin DNS is
delegated to an HTTP proxy or to SOCKS4a/SOCKS5h, the client does not make a
direct HTTPS DNS-record lookup for the origin.
`ClientBuilder::proxy_credential_no_reuse` stops a later request with different
proxy credentials from reusing the earlier proxy connection or TLS session.

**WebSocket.** `Client::websocket_deflate` offers
`permessage-deflate; client_max_window_bits` in the handshake. Once the peer
accepts, `WebSocketUpgrade::accepted_codec` compresses text and binary payloads
and inflates them back to the original bytes; control frames stay uncompressed.
Deflate combined with raw mode is an argument error.
`Client::try_websocket_deflate` returns `WsError::NotBuilt` when zlib is not
linked and does not offer the extension. `ClientBuilder::ws_header` and `ws_header_order` merge over the preset's
handshake headers the way ordinary request headers merge — a matching name
replaces it, an empty value removes it, any other name is appended — and
`Client::websocket_with_headers` lays one connection's list over the same set;
`ws_disable_ticket` and `ws_cert_compression` change only the WebSocket path's
TLS.

**Headers, cookies, forms.** Each preset sends its default request headers in
the order `lib/impersonate.c` uses. A caller's header with the same name
replaces the default, an empty value suppresses it, and every other default
stays. `Client::multipart` uses the preset's `form_boundary`: WebKit is
`------WebKitFormBoundary` plus 16 alphanumeric characters, Firefox is
`------geckoformboundary` plus 32 hex characters; `okhttp4_android` sets none,
so `multipart` returns `None`. `ClientBuilder::form_boundary` switches to
`webkit` or `firefox`. `Client::request_cookies` and
`Client::request_cookies_for` send one `Cookie` header on HTTP/1.1 and split
per cookie on HTTP/2 and HTTP/3; all 48 presets enable `split_cookies` today.
The HTTP/2 pseudo-header order is applied only when a preset sets
`http2_pseudo_headers_order` — Chrome 150 has none and does not gain an
invented one.

**Activity.** `Client::cookie_changes` records `SET` or `DELETE`, a tab, then a
Netscape cookie line. `Client::redirect_history` records the status, a tab,
then the request URL that returned it, excluding the final response.
`ClientBuilder::follow_safe` follows redirects but refuses a connection whose
resolved address is loopback, private or link-local; the initial URL is not
filtered.

## The fingerprint library

The `fingerprint` module turns captures of real clients into data records. The
embedded library holds **243 base records and 69 aliases** across 28 families:
Go, Python (`requests`/`urllib`/`aiohttp`/`httpx`/`http.client`), libcurl +
OpenSSL, the JDK `HttpClient`/`HttpsURLConnection`, Node.js
(`https`/`http2`/`fetch`), Bun, Deno, PHP (curl/streams), Ruby `Net::HTTP`,
GNU Wget (GnuTLS), Perl LWP, OpenSSL `s_client`, Erlang/OTP `ssl`, Dart
`dart:io`, .NET `HttpClient`, Rust reqwest + rustls; Chromium 156/157,
Chrome 158–161 (Canary included) and Firefox 158–162 from real browser
processes on this machine; Chrome 103–152, Firefox 102–148, Safari 15–26
(macOS/iOS/iPad), the Cloudflare profile, Brave, Opera, Android apps/OkHttp
(Android 7–13, Mesh, ConfirmedAndroid, Nike, Zalando) and iOS apps (Confirmed,
MMS, Mesh, Nike, Zalando) from `bogdanfinn/tls-client` definitions, captured
for real; old Chrome 58–133, Firefox 55–120, Safari 16/iOS 11–14, Edge 85/106,
360 Browser 7.5/11.0, QQ Browser 11.1 and Android 11 OkHttp from
`refraction-networking/utls`; and runtimes captured from official Docker images
(Go 1.20–1.26, Node 24, PHP 7.4/8.1/8.2, Python 3.8/3.9/3.11, Java 8/11/17,
.NET 8, curl 7.88.1/8.10.1, Ruby 3.3, Deno 2.9, Dart 3.13, Erlang OTP 27,
OpenSSL s_client 1.1.1/3.1/3.3, Debian wget 1.21.3).

```rust
let client = Client::new(Profile::find("go1.26")?)?;      // or "golang"
let client = Client::new(Profile::find("python")?)?;      // python3.12_requests
let client = Client::new(Profile::find("chrome")?)?;      // chromium156
let client = Client::new(Profile::find("firefox")?)?;     // firefox158
let client = Client::new(Profile::find("ios")?)?;         // ios_safari26
let client = Client::new(Profile::find("android")?)?;     // android_okhttp13
```

`Profile::family()`, `Profile::platform()`, `Profile::fidelity()` and
`Profile::deviation_note()` report what a record describes; `fingerprint::find`,
`names`, `families` and `by_family` enumerate the library. One record can
express a **complete** browser profile — TLS + HTTP/2 + headers + HTTP/3 +
multipart boundary + cookie splitting are all record fields (`http3` /
`form_boundary` / `split_cookies`), with no `extends` into a preset required.

### Providers: add records at runtime

Records are not one hard-coded `include_str!` blob. `src/fingerprint/provider.rs`
makes them pluggable:

```rust
use rust_curl_impersonate::fingerprint::{register_provider, JsonProvider};

// One JSON document (or from_path() pointing at a file, re-read on refresh)
// is a whole new set of records.
let json = r#"[{"name":"acme_client","tls":{"ciphers":"TLS_AES_128_GCM_SHA256"}}]"#;
register_provider(JsonProvider::new("acme", json)).unwrap();
let profile = Profile::find("acme_client").expect("no install step needed");
```

- `FingerprintProvider`: `id` / `description` / `priority` /
  `load() -> Vec<Fingerprint>`. It is object-safe, so an external crate can
  implement it.
- Built-in implementations: `BuiltinProvider` (id `builtin`, cannot be
  unregistered), `JsonProvider` (in-memory JSON or a file), `DirProvider`
  (every `*.json` in a directory), `FnProvider` (a closure, called on every
  load), `RemoteProvider` (fetches a cloud record library from a URL).
- `register_provider` / `register_provider_with_priority` /
  `unregister_provider` / `refresh_providers` / `providers()` /
  `provider_of(name)`.
- Priority `PRIORITY_BUILTIN` (0) < `PRIORITY_CLOUD` (50) < `PRIORITY_USER`
  (100): a higher priority wins a name clash and a tie goes to the provider
  registered later. An application can patch an embedded record at runtime (a
  bug fix, a paid record set) without waiting for a crate release; a replaced
  name keeps its position and the embedded order is unchanged.
- Registration validates the whole provider first. A duplicate name inside the
  provider, an empty name, a reserved or already registered id, or an `extends`
  target that points at itself or does not resolve rolls the entire provider
  back, leaving no half-set of records. A non-alias record's TLS/HTTP/3 inputs
  are built at registration and a client is constructed once, so a cipher,
  curve or signature name BoringSSL does not know is rejected then — e.g.
  `{"error":"record: tls error: [NO_CIPHER_MATCH]"}` — rather than at the first
  request. A BoringSSL cipher list needs at least one TLS 1.2 suite: the three
  `TLS_AES_*` suites alone produce `NO_CIPHER_MATCH`. `Profile::find` bounds the
  `extends` chain, so an alias cycle fails to resolve instead of looping.
- `load()` runs outside the registry lock (in `register_provider` and in
  `refresh_providers`), so a blocking provider (a network fetch, say) never
  stalls `find` / `providers()` on another thread. A provider implementation
  must therefore not call the registry functions.
- `builtin()` is the embedded library itself; `records()` is the merged view;
  `find` / `names` / `families` / `by_family` read the merged view.
  `load_json` / `load_json_file` / `to_json` are unchanged.

The 48 curl-impersonate presets are in scope too: a provider record named
`chrome150` replaces the preset's wire/HTTP/3/behaviour entirely (verified by
`a_provider_record_can_override_a_builtin_preset` in `tests/providers.rs`), and
unregistering restores the `generated.rs` definition — `generated.rs` is a
default, not the single authority.

The whole extension contract is written down in
[docs/design/provider-protocol.md](docs/design/provider-protocol.md): the trait's four
methods, priority and shadowing, the `load()` lifetime guarantees, the full
field table a record can express, and the three ways to plug in a source (an
embedded file, a remote load with the ETag/304 protocol, or something custom
such as `examples/custom_provider.rs`).

### Cloud provider

`RemoteProvider` is the seam for a paid or extended library: give it a URL that
serves the library schema as JSON, register it, and cloud records resolve
through `Profile::find` like embedded ones, with no install step and no wait
for a release:

```rust
use rust_curl_impersonate::fingerprint::provider::{PRIORITY_CLOUD, RemoteProvider};
use rust_curl_impersonate::fingerprint::{register_provider, refresh_providers};

let provider = RemoteProvider::new("cloud-acme", "https://fingerprints.acme.example/v2/library")
    .with_description("premium records from acme")   // shown in providers()
    .with_priority(PRIORITY_CLOUD)                   // the default: over builtin, under user
    .with_bearer_token(secret)                       // Authorization: Bearer <token>
    .with_header("X-Subscription", sub_id)           // a custom subscription header
    .with_profile("chrome150")                       // the download itself impersonates too
    .with_timeout(Duration::from_secs(10));
register_provider(provider).unwrap();                // first fetch at registration; rollback on error

let premium = Profile::find("cloud_premium").unwrap(); // cloud-only records resolve at once
refresh_providers().unwrap();                        // revalidates with If-None-Match
```

The first `load` caches the response's `ETag`, and `refresh_providers` resends
it as `If-None-Match`: a `304 Not Modified` returns the cached records, so a
refresh never empties the library. The fetch uses this crate's own `Client`
(a private tokio runtime in a synchronous context) and puts the bearer token,
custom headers and impersonation profile on the same request.

The repository ships an end-to-end path: `tools/cloud_api.py` is a mock cloud
service (ETag + 304 + optional Bearer), `goal-evidence/cloud-library.json` is a
sample cloud library, and `examples/cloud_provider.rs` demonstrates the full
integration (the mock log shows the first `-> 200` and the refresh `-> 304`
rounds). The sample library's `cloud_chrome_full` is a complete profile record
that depends on no preset, demonstrating "a cloud serves a whole profile", not
only a patch. A real backend only has to serve the same schema and return the
`ETag` correctly.

### Records and their fidelity

Fidelity says how closely a record reproduces its capture: **exact** means
every cipher, extension, signature algorithm and HTTP/2 or QUIC parameter
matches; **close** means something this build cannot send was dropped and the
record names it; **partial** means enough is missing that the shape is visibly
different. Across the library 186 base records are exact, 17 close and 40
partial.

| Record | Client | fidelity |
|---|---|---|
| `go1.26` / `go1.26_http1` | Go net/http | close |
| `python3.12_requests` / `_urllib` / `_aiohttp` / `_httpx` / `_httpclient` | Python 3.12 | partial |
| `curl8.5_h2` / `curl8.5_http1` | libcurl + OpenSSL 8.5 | partial |
| `java21_httpclient` / `java21_urlconn` | JDK 21 | partial |
| `node22_https` / `node22_http2` / `node22_fetch` | Node.js 22 | partial |
| `bun1.3.14` | Bun fetch (BoringSSL) | exact |
| `php8.3_curl` / `php8.3_streams` | PHP 8.3 (libcurl / GnuTLS) | partial |
| `wget1.21.4` | GNU Wget + GnuTLS | partial |
| `perl5_lwp` | Perl LWP::UserAgent | partial |
| `openssl3_sclient` | OpenSSL 3.0 s_client | partial |
| `rust_reqwest_rustls` | reqwest + rustls | close |
| `chromium156` / `chromium157` | Chromium (headless, real build) | close |
| `chrome158` / `chrome159` / `chrome160` / `chrome161` | Chrome for Testing (Beta/Canary) | exact |
| `firefox158` … `firefox162` | Firefox stable/candidate/beta/nightly | exact |
| `android_confirmed` / `android_confirmed2` | Android app (TLS 1.2, tls-client) | exact |
| `android_mesh` / `android_mesh1` | Mesh Android (HTTP/2 and HTTP/1.1) | exact |
| `android_okhttp7` | OkHttp 4 / Android 7 (NIST curves) | close |
| `android_okhttp8` … `android_okhttp13` | OkHttp 4 / Android 8–13 | exact |
| `android_nike` | Nike Android app (GREASE key share only) | close |
| `android_zalando` | Zalando Android app (with the SCT extension) | exact |
| `ios_confirmed` / `ios_safari18_5` / `ios_safari26` | iOS apps and Safari on iOS | exact |
| `swiftnio_ssl` | SwiftNIO / NIOSSL 2.36 (the BoringSSL stack AsyncHTTPClient uses) | exact |
| `cronet_android100` | Cronet 100 (Chromium network stack, Android 13) | close |
| `tlsclient_safari27_2` | Safari 27.2 (tls-client master, real capture) | exact |
| `tlsclient_chrome103` … `_chrome152` | Chrome 103–152 (tls-client) | mostly exact |
| `tlsclient_firefox102` … `_firefox148` | Firefox 102–148 (tls-client) | mostly exact |
| `tlsclient_safari15_6_1` / `_safari16` / iOS 15.5–18 | Safari on macOS and iOS | exact |
| `tlsclient_ios_mms/mesh/nike/zalando`, `tlsclient_opera89/90`, `_brave146`, `_cloudflare` | iOS apps, Opera, Brave, Cloudflare | exact / partial |
| `utls_chrome58` … `_chrome133` (15), `utls_firefox55` … `_firefox120` (8) | old browsers (uTLS, HTTP/1.1) | mostly exact |
| `utls_safari16`, `utls_ios11` … `_ios14`, `utls_edge85/106`, `utls_360_7_5/11_0`, `utls_qq11_1`, `utls_android11okhttp` | Safari, Edge, 360, QQ, OkHttp (uTLS) | exact / close |
| `go1.20` … `go1.24`, `node24_*`, `python3.8/3.9/3.11_*`, `java8/11/17_*`, `curl7.88.1/8.10.1_*`, `openssl1.1/3.3_sclient`, `ruby3.3_nethttp`, `deno_fetch`, `dart_httpclient`, `erlang_ssl`, `dotnet8_http1/http2`, `wget1.21_bookworm`, `php8.1_streams` | runtimes from official images | exact / partial |

Aliases include `golang`, `python`, `httpx`, `curl`, `java`, `node`, `bun`,
`php`, `wget`, `perl`, `rust`, `openssl`, `ruby`, `deno`, `dart`, `erlang`,
`dotnet`, `chrome`, `firefox`, `android`, `android7` … `android12`, `nike`,
`zalando`, `ios`, `opera`, `chrome_android`, `safari_ios`, `okhttp_android`.

External records use the same JSON schema and can be read from a file or a
string; a single record, an array or `{"fingerprints":[...]}` all work, and
`extends` reuses another name's wire settings:

```rust
let profiles = rust_curl_impersonate::fingerprint::load_json_file("my-clients.json")?;
// or fingerprint::load_json(text)?;  fingerprint::to_json(&records)?;
```

```json
{
  "name": "my-client",
  "family": "custom",
  "client": "My HTTP client",
  "platform": "linux",
  "fidelity": "close",
  "tls": {
    "ciphers": "TLS_AES_128_GCM_SHA256:TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
    "curves": "X25519:P-256",
    "extension_order": "0-10-16-43-51",
    "alpn": ["h2", "http/1.1"],
    "cert_compression": "brotli",
    "record_size_limit": 16385,
    "delegated_credentials": "ecdsa_secp256r1_sha256:ecdsa_secp384r1_sha384"
  },
  "http2": { "settings": "2:0;4:4194304", "pseudo_order": "a,m,p,s", "window_update": 1048576 },
  "headers": [["user-agent", "my-client/1.0"]]
}
```

`validate()` checks fields offline and rejects an invalid ALPN, TLS version,
extension id or key share. An alias changes only metadata; the wire settings
always come from the record it points at.

### Where the records come from

Every record's `source` points at the raw echo that produced it
(`tls.peet.ws capture, tools/capture/raw/chromium157.json`, for instance).
`tools/gen_fingerprints.py` reads only captures under `tools/capture/raw/`, and
re-running reproduces the same library. `python3 -I tools/audit_provenance.py`
reports **243 base records, 0 problems**, all 243 records checked against their
capture, and every alias resolving to a capture or a preset. 31 records were
measured from a local socket rather than a server and say so. The per-record
audit is `goal-evidence/real-provenance.txt`.

Different versions of one language send different ClientHellos, and the
versions installed locally do not cover them. `tools/capture/docker_capture.sh`
fills the gap with official images: Go 1.19–1.26, Node 18/20/24 (OpenSSL 3.5's
X25519MLKEM768 + ML-DSA), Python 3.8–3.13, Java 8 `HttpsURLConnection` and
Java 11/17 on both stacks, curl 7.88.1 (OpenSSL 1.1.1) and 8.10.1, OpenSSL
`s_client` 1.1.1w/3.1/3.3, PHP 7.4/8.1/8.2 streams, Ruby 3.3 `Net::HTTP`, Deno
(rustls), Dart `dart:io`, Erlang/OTP 27 `ssl`, .NET 8 `HttpClient` (HTTP/1.1
and HTTP/2), and Debian bookworm's GnuTLS wget. The image runs the upstream
runtime itself, so what is captured is the ClientHello a production server
sees; `Capture8.java` writes its status line to stderr so it does not spoil the
JSON, and `dotnet_capture.cs` requests h2 or h1 with an explicit
`VersionPolicy`.

Captures come from `tools/capture/capture.sh`, which recaptures each client —
browsers by `chromium_capture.py` (headless `--dump-dom`, an optional second
argument points at any official build such as Chrome for Testing) and
`firefox_capture.py` (geckodriver plus the JSON viewer's Raw Data tab), all
tls-client records by `tlsclient_capture/`, uTLS records by `utls_capture/`
(pulling the spec out with `UTLSIdToSpec` and sending it through
`HelloCustom`), runtimes by `docker_capture.sh` (separate from `capture.sh`, so
a full recapture does not pull images every time). `tools/compare_echo.py`
compares the echo with the capture and `tools/check_subset.py` checks the
sendable subset. httpx's h2 capture needs `h2`; point `CAPTURE_PYTHON` at an
interpreter that has it.

Chrome 157 on up come from real browser processes, not hand-editing or a bumped
version string: Chrome 157 from Chrome for Testing's Stable channel
(157.0.8103.78), Chrome 158/159 from Google's official **Chrome for Testing**
(Beta/Dev builds), Chrome 160 from its **Canary** channel (160.0.8167.0), and
Firefox 159–162 from Mozilla's official Snap channels (stable/candidate/beta/
edge: 159.0.1 / 160.0 / 161.0b1 / 162.0a1). Each version runs one real request
and takes back the ClientHello it actually sent from an echo service.
`tools/compare_echo.py` compares each new record online: Firefox 159–162 match
the capture exactly in TLS structure and JA4; Chrome's extension 4832
(server padding request), ML-DSA signature algorithms and
signature_algorithms GREASE now go out — the vendored `btls-sys` carries a
BoringSSL patch that every build applies (see below). `pre_shared_key`
is still sent only when a cached ticket exists. Chrome 160 also carries an
HTTP/3 fingerprint: running the same binary with `--enable-quic` against
`quic.nginx.org`, the real QUIC transport parameters and H3 SETTINGS are read
out of NetLog into the record's `http3` block, and
`cargo run --example h3probe -- chrome160 quic.nginx.org /` returns
`x-quic: h3` (evidence in `goal-evidence/chrome160-http3.txt`).

The Chromium and Firefox records are newer than the 48 curl-impersonate presets
(which stop at Chrome 152 / Firefox 155). Chromium reshuffles its extension
list on every connection, so a record's `extension_order` is only the captured
set; with `permute_extensions` on, BoringSSL shuffles it per connection.
Firefox's order is fixed and sent as is.

### Reproducing a capture

`cargo run --example echo <record>` measures every record against
`tls.peet.ws`: HTTP/2 SETTINGS, WINDOW_UPDATE, pseudo-header order, regular
header order, HTTP/1.1 request headers, ALPN, the relative order of
ciphers/curves/signature algorithms, the extension set and key shares all match
the capture (Chromium's extension order is reshuffled per connection and the
rest follow the capture). The remaining differences are only fields BoringSSL
cannot send, listed per record in `deviations`. The stored full-library report
(`goal-evidence/full-library.txt`) was generated when the library held 195
records, before the latest expansion; it summarises identical 94/195, JA4
identical 98/195 and supported subset 162/195. `tools/library_report.py`
regenerates the table over the whole library. The online verification of the
newest records is in `goal-evidence/real-versions-echo.txt` and
`goal-evidence/latest-chrome.txt`; Chrome 160's online JA4 is
`t13d1517h2_8daaf6152771_dcad5a053991` against the capture
`t13d1518h2_8daaf6152771_4980c97edce0`.

The 34 `utls_` records: 23 match the capture item by item (extension
set/order, ciphers, curves, signature algorithms, JA4). The rest are in
`deviations`: Chrome 58/62/70 and 360 11.0's ChannelID extension 30032 cannot be
sent; 360 7.5 also has the old ChannelID 30031, RC4/DHE-DSS ciphers and DSA
signature algorithms and lacks the EMS extension BoringSSL always sends, so it
is `partial`; Chrome 115/120 PQ's X25519Kyber768 key share cannot be sent, so
they are `close`.

The 53 `tlsclient_` records: 48 match the capture's JA4 exactly. Four differ —
`tlsclient_chrome146/150/152` send extension 51764 and ML-DSA signature
algorithms BoringSSL does not support; `tlsclient_cloudflare`'s TLS 1.2 ciphers
and `encrypt_then_mac` cannot be sent, so it is `partial`. Several
`tlsclient_firefox*` records share the JA4 but the capture has six PRIORITY
frames the measurement lacks, so fidelity is `close`.

Fifteen of the seventeen mobile/Opera records match the capture's JA4 exactly,
including `android_okhttp10/11/12/13` `t13d1513h2_8daaf6152771_eca864cca44a`,
`android_zalando` `t13d1514h2_8daaf6152771_43ade6aba3df`, `ios_safari18_5`
`t13d2014h2_a09f3c656075_e42f34c56612` and `ios_safari26`
`t13d2013h2_a09f3c656075_7f0f34a4126d`. The rest are again capability gaps:
`android_confirmed2`'s padding extension appears only when the hello is
256–511 bytes; `android_okhttp7`'s two SHA-224 signature algorithms cannot be
sent; `android_nike` GREASEs only its key share while BoringSSL's GREASE switch
moves ciphers, curves, versions, key shares and extensions together.

The transport sends `accept-encoding` only when the record itself has one.
Clients whose capture has none (curl, JDK `HttpClient`, Node `http2`,
`HttpsURLConnection`, Node `https`) turn off automatic decompression. ALPN is
sent exactly too: a client with no ALPN does not gain `http/1.1` from an
HTTP/1.1 preference, and an `h2` client keeps both `h2,http/1.1`.

## BoringSSL patch: a handshake identical to the browser

Chrome's ClientHello from 153 on (and some earlier builds) contains three things stock BoringSSL cannot send:

| Item | Note |
|---|---|
| Extension 4832 | Chromium's private server padding request, absent upstream |
| `mldsa44/65/87` | ML-DSA signature algorithms, no name for their code points |
| signature_algorithms GREASE | BoringSSL rejects unknown code points by default |

Chrome 58–70 also send the deprecated ChannelID extension (30032) with an empty
payload, and Chromium pads the ClientHello with extension 21 only when the
message falls inside a 256–511 byte window — a capture outside it has no
padding, which stock BoringSSL cannot express either.

The patch that adds all of this (about 120 lines) lives in the vendored
`btls-sys` as `vendor/btls-sys/patches/boringssl-chrome-extensions.patch` and is
**applied by every `cargo build`**: CI, the release archives and a downstream
`path`/`git` consumer all link a BoringSSL that sends what Chrome sends. No
environment variable, no build script to run first:

```bash
cargo build --release --example echo
target/release/examples/echo chrome160 https://tls.peet.ws/api/all
```

`echo chrome160` then reports the capture's JA4 and signature algorithms:

```
ours: t13d1518h2_8daaf6152771_4980c97edce0
cap : t13d1518h2_8daaf6152771_4980c97edce0
18 non-GREASE extensions, same signature algorithms
(GREASE 0x2a2a + three ML-DSA + eight ECDSA/RSA), same Akamai h2
```

`scripts/boringssl/chrome4832.patch` is the same diff as a standalone file, and
`scripts/boringssl/build.sh` reproduces the source tree it applies to (proving
it still applies to a fresh BoringSSL). Those two are for a project that links
an **untouched crates.io btls-sys** instead of the vendored copy:
`eval "$(scripts/boringssl/build.sh --env)"` exports the `BORING_BSSL_*`
variables btls-sys reads, and the crate's `build.rs` then detects the symbol in
the bindings. A build that lacks it compiles with `cfg(chrome_extensions)` off,
extension 4832 simply is not sent, and the record's deviation says so instead
of the record claiming `exact`. The evidence is
`goal-evidence/4832-gap-closed.txt`, `goal-evidence/echo-patched/`.

## Fields the transport cannot send

`profile::deviation` lists, per preset, the fields that still cannot be sent:

- **Only the three ML-DSA signature algorithms are dropped** (Chrome 150 and
  later presets put them at the front of the signature algorithm list; BoringSSL
  rejects those names). Every other signature algorithm is kept.
- **X448, ffdhe4096+ and brainpool** groups are not in BoringSSL's group table,
  so Python, Go and some OpenSSL-lineage records are `close` or `partial`.
- **Real ECH needs the caller's ECHConfig.** `ech_config()` and the
  `ech_config` option take a serialized `ECHConfigList` (the `ech=` value of an
  HTTPS DNS record, base64-decoded) and offer a genuinely encrypted
  ClientHello; without it the library sends a random-length GREASE placeholder.
  It does not fetch the `ech=` value itself — the caller (or a DoH layer) looks
  it up and passes it in. The HTTP/3 path offers the same real ECH: the
  handle's `ech_config` and a per-request one both reach the QUIC handshake
  (BoringSSL installs the list on the QUIC `SSL`), so the outer SNI becomes the
  config's public name there too; a list that is not an `ECHConfigList` is
  rejected when the endpoint is bound.
- **`pre_shared_key`** goes out only on a resumed connection, when a cached
  ticket exists.
- **`signature_algorithms_cert`, `status_request_v2`, `encrypt_then_mac`** and
  the OpenSSL-lineage RC4/DHE-DSS/CCM suites are not sent.
- **Node's `:authority` port**: the capture carries the default `:443`, the
  transport omits the default port. Node HTTP/2's empty SETTINGS frame cannot be
  sent, so `INITIAL_WINDOW_SIZE=65535` approximates it. Firefox 102–123 captures
  have six RFC 7540 PRIORITY frames before HEADERS that the transport does not
  send.
- **Padding (21)**: the vendored patch pins it to the capture's own length
  (`omit` included), so a record keeps its captured shape. Only a build that
  swaps in a stock BoringSSL falls back to BoringSSL's 256–511 byte rule, and
  the deviation says so.
- **HTTP/3** is sent by `Client::http3_get` / `Client::http3_request`. The first Initial's packet
  number is the preset's policy: Chrome 145/146/150 use 1, Firefox 147's `-1`
  lands in 1..=1024. `15:AUTO`'s source connection ID is the same bytes as the
  header's. `active_connection_id_limit` (0x0e) is sent at the preset value and
  quinn's connection-id queue grows to match (Firefox 147 advertises 8, Safari
  270 advertises 64). The handle's `timeout`, `insecure`/`ca_pem`, `interface`
  and `max_filesize`, plus the response's `trailers`, apply to the QUIC path
  too: a peer that accepts UDP and never answers times out instead of hanging.

## Verified

`cargo run --example echo <target>` sends one request to
`https://tls.peet.ws/api/all`, and the echo's handshake matches the preset:

| Preset | Echo check |
|---|---|
| `chrome150` | JA4 `t13d1516h2`, first cipher is GREASE, curves `X25519MLKEM768:X25519:P-256:P-384`, extensions 65037 (ECH), 17613 (new ALPS codepoint) and Chrome's `m,a,s,p` pseudo-header order, HTTP/2 SETTINGS `1:65536;2:0;4:6291456;6:262144`. UA `Chrome/150.0.0.0` |
| `firefox133` | Extension order `0-23-65281-10-11-35-16-5-34-51-43-13-45-28-27-65037` matches item by item, including delegated credentials (34), record_size_limit (28) and compress_certificate (27); curves include `X25519MLKEM768`, `P-521`, `ffdhe2048`, `ffdhe3072`; HTTP/2 SETTINGS `1:65536;2:0;4:131072;5:16384`, pseudo-headers `m,p,a,s` |
| `safari180` | HTTP/2 SETTINGS `2:0;3:100;4:2097152;8:1;9:1`, including `ENABLE_CONNECT_PROTOCOL` and `NO_RFC7540_PRIORITIES`, pseudo-headers `m,s,a,p`, curves `X25519:P-256:P-384:P-521` |

A downstream project needs no `[patch.crates-io]`: measured with an independent
path consumer and a git consumer, both send a real request and echo the preset's
JA4 and Akamai fingerprint (`goal-evidence/external-consumers.txt`).

### Every record, every extension, every build

A spot check cannot find a gap that lives in one record's extension list. The
regression that shipped (Chrome 153's 4832) appeared as one missing id in one
JA4 and nothing else, so the gates now sweep the whole library:

| Gate | Runs | What it catches |
|---|---|---|
| `tests/extensions.rs::every_record_reproduces_its_captures_extension_set` | `cargo test` | opens a local socket for **each** record and compares the ClientHello's extension ids with the capture; a build that loses an extension fails by record name and id |
| `REQUIRED_EXTENSIONS` (same file) | `cargo test` | 4832 / 30032 / 51764 must be on the wire even when a deviation says they cannot be; its list is asserted equal to the set of records that declare them |
| `python3 -I tools/check_extensions.py` | CI + release | a captured extension that the record neither declares nor explains — the "new Chrome version added something" signal |
| `python3 -I tools/check_regression_baseline.py` | CI + release | any silent change to a record's declared shape, field by field, against `tools/regression-baseline.json` |
| `python3 -I tools/capture/check_new_versions.py` | schedule | official Chrome for Testing / Firefox listings newer than any record, with the capture command to run |
| `python3 -I tools/check_escape_hatches.py` | CI + release | exemption lists (required ids, capture-difference allow-list, generator's supported set) cannot grow without an explicit `--update` |
| `python3 -I tools/test_check_extensions.py` | CI + release | proves each gate above actually fails on mutated data |

## Other languages

`bindings/ffi` exposes the crate as a C ABI shared library (`cdylib` + `rci.h`),
which Python/Node/Go/Java/C++ and others link directly. The ABI is version 14,
**73 functions** — the complete, per-function reference a wrapper implements
against is [docs/guides/native-api.md](docs/guides/native-api.md), generated from `rci.h`,
`abi-lock.json`, `abi-shapes.json` and the Rust docs and kept current by CI.

| Group | Functions |
|---|---|
| library | `rci_version()`, `rci_targets()`, `rci_profiles()`, `rci_profile_info(profile)`, `rci_option_keys()` |
| library catalogue (ABI 12) | `rci_libraries()`, `rci_library_records(library)`, `rci_library_version(library, version)`, `rci_client_new_from_pool(library, rule, min_version, max_version)` |
| providers (ABI 12) | `rci_provider_list()`, `rci_provider_remove(id)`, `rci_provider_refresh()`, `rci_provider_of(name)` |
| handle | `rci_client_new(profile)`, `rci_client_new_with_options(profile, json)`, `rci_client_free(handle)`, `rci_client_profile(handle)`, `rci_last_error()` |
| requests | `rci_request(handle, method, url, body, len)`, `rci_request_with(...)`, `rci_request_with_options(...)`, `rci_request_stream(...)`, `rci_get(profile, url)`, `rci_http3_get(profile, addr, host, path)` |
| upload, background jobs | `rci_request_upload(handle, method, url, options_json, read, userdata)`, `rci_request_start(...)`, `rci_request_poll(job)`, `rci_request_job_free(job)` |
| cookie jar writes | `rci_client_set_cookie(handle, cookie_json)`, `rci_client_delete_cookies(handle, selector_json)`, `rci_cookie_header(handle, url, options_json)` |
| WebSocket frames | `rci_websocket_send_kind(handle, payload, len, kind_json)`, `rci_websocket_close_with(handle, code, reason)`; `rci_websocket_recv` now reports the close code and reason |
| WebSocket | `rci_websocket_open(handle, url, headers_json)`, `rci_websocket_send(handle, payload, len, binary)`, `rci_websocket_recv(handle)`, `rci_websocket_close(handle)` |
| introspection | `rci_client_last_headers(handle)`, `rci_client_activity(handle)`, `rci_client_cookies(handle)`, `rci_client_options(handle)`, `rci_client_direct_queries(handle)` |
| FTP / FTPS | `rci_ftp_get(profile, url, user, password, ca_pem)` — download over FTP (`ftp://`), implicit TLS (`ftps://`) or explicit TLS (`ftpes://`), with the profile's ClientHello on both channels |
| non-HTTP protocols | `rci_protocol_run(profile, url, action_json, ca_pem)` — `smtp(s)://`, `imap(s)://`, `pop3(s)://`, `ldap(s)://`, `mqtt(s)://`, `rtsp(s)://` (STARTTLS or implicit TLS), plus `rci_tls_connect`/`_read`/`_write`/`_shutdown`/`_free` for a protocol of your own |
| custom targets (ABI 14) | `rci_profile_install(document)`, `rci_profile_register(name, base)`, `rci_profile_headers_after_negotiation(profile, http3)` |
| protocol sessions (ABI 14) | `rci_session_open(profile, kind, url, options_json)`, `rci_session_send`, `rci_session_send_nl`, `rci_session_recv`, `rci_session_take`, `rci_session_take_line`, `rci_session_starttls(session, sni)`, `rci_session_close(session)` — SMTP/IMAP/POP3/LDAP/MQTT/RTSP kept open across calls, STARTTLS mid-stream |
| handshake report (ABI 14) | `rci_tls_info(stream)` — version, ALPN, cipher, SNI, verified, peer certificate and chain SHA-256 |
| registration, memory | `rci_load_fingerprints(json)`, `rci_string_free(text)` |

Responses are JSON objects (`status`, `version`, `url`, `headers`, `body`,
`body_is_text`). ABI 13 gave `rci_request`, `rci_request_with` and
`rci_request_upload` the same statistics keys `rci_request_with_options`
already reported (`ok`, `reason`, `elapsed_ms`, `download_size`, `upload_size`,
`header_size`, `response_size`, `redirect_count`, peer/local addresses,
`trailers`), and the streaming entries the six `elapsed_ms`/sizes/
`redirect_count` keys, so every entry point has one response shape. A body that is not valid UTF-8 comes back as lowercase **hex**
with `body_is_text: false`, so no byte is lost through a `char *`. Errors are
`{"error":"..."}`. Every call blocks; reuse one handle per thread and do not
call `rci_get` in a hot loop. All returned strings are owned by the library and
must be freed with `rci_string_free`; a handle with `rci_client_free`.

Nine ready-made bindings ship in every release archive, each with its own tests:
`python/rci_bindings.py` (ctypes, reads `rci.h` at load time and applies every
signature it declares; also ships `Job`, `AsyncClient`, `WebSocket` and `stream()`), `java/` (standalone Maven project, JNA, 23 JUnit tests), `go/` (cgo,
23 tests), `node/rci.js` (koffi, 26 checks), `php/rci.php` (PHP 7.4+ FFI, 45
checks), `include/rci.hpp` (header-only C++17, 47 checks), `ruby/rci.rb` (Fiddle,
55 checks), `csharp/Rci.cs` (P/Invoke, 53 checks) and `dart/lib/rci.dart`
(`dart:ffi` + `package:ffi`, 43 checks). All run against the offline test server
in CI. Function-level detail: [bindings/ffi/README.md](bindings/ffi/README.md), the full
reference: [docs/guides/native-api.md](docs/guides/native-api.md);
per-language walkthrough: [docs/guides/embedding.md](docs/guides/embedding.md); writing a
wrapper on top of this library: [docs/guides/wrapper-guide.md](docs/guides/wrapper-guide.md).

## For AI agents

The entry point is a URL:
**<https://any-requests.github.io/any-requests-rust-curl-impersonate/agent.md>**
(machine-readable index:
<https://any-requests.github.io/any-requests-rust-curl-impersonate/agent.openapi.yaml>).
It collects the C ABI contract, per-language steps, downloadable binding files
and verification methods in one place, with no login required. The same skill is
also published as a plugin marketplace on the site:

```sh
claude plugin marketplace add https://any-requests.github.io/any-requests-rust-curl-impersonate/.claude-plugin/marketplace.json
claude plugin install rust-curl-impersonate-native@any-requests-rust-curl-impersonate
```

Once installed the agent downloads the archive for its platform, checks the ABI,
generates declarations from the header, reuses the shipped bindings, and proves
the integration with a real fingerprint. The git source of the skills repository
works too:

```sh
claude plugin marketplace add any-requests/any-requests-rust-curl-impersonate-skills
claude plugin install rust-curl-impersonate-native@any-requests-rust-curl-impersonate-skills
```

## Coverage against the reference project

The reference project [lexiforest/curl-impersonate](https://github.com/lexiforest/curl-impersonate)
2.3.0's 47 browser targets are all covered (this repository's `TARGETS` has 48,
one more: `okhttp4_android`), its 10 HTTP/3-only fingerprints map one to one,
and every controllable TLS/HTTP2/HTTP3 field has a matching method. The real
gaps are only curl's non-HTTP protocol families (real ECH is configurable
through `ech_config()`, with the matching `ech=` lookup left to the caller) —
though ABI 6's raw TLS calls let a fingerprint
carry an FTP or SMTP STARTTLS connection too, so what is missing is curl's
protocol *implementations*, not the fingerprint. The reference project's curl command line, libcurl
C ABI, prebuilt binaries and official Python/Node bindings are delivery forms
that this repository does not ship — the C ABI shared library here covers that
role. The item-by-item matrix is in
[docs/audits/reference-coverage.md](docs/audits/reference-coverage.md).

## Build, test, release

```bash
cargo test --workspace
cargo run --example echo chrome150                          # TLS + HTTP/2 measurement
cargo run --example h3probe -- chrome160 quic.nginx.org /   # HTTP/3 measurement
```

`h3probe`'s first argument is any preset in `TARGETS` or a record with an
`http3` block (such as `chrome160`); both resolve through `Profile::find`. On
success it prints `x-quic: h3` and the body length. `quic.nginx.org` rate-limits
one source IP for short windows, so consecutive requests may see
`260 H3_REQUEST_REJECTED` or an eight-second silence; retrying after a few tens
of seconds is enough. `wreq` builds BoringSSL at compile time, so the first build
needs a C compiler and cmake and takes a few minutes.

The repository has two GitHub Actions workflows:

- **CI** (`.github/workflows/ci.yml`): `cargo test --workspace` on Linux plus
  rustfmt, `scripts/check_structure.py` (module graph and per-file budget),
  clippy with `-D warnings`, `tools/audit_provenance.py` (every record against
  its capture) and the agent-entry checks; a separate job runs the
  line-coverage gate (`scripts/coverage.sh`); another builds a fresh external
  consumer that uses only a path dependency and no `[patch.crates-io]` and
  runs it; another runs the Ruby, C# and Dart bindings; and a last one checks
  that every declared `rci_*` function is exported from the cdylib and
  exercises the ABI from Python against a local HTTP server.
- **Release** (`.github/workflows/release.yml`): on a `v*` tag (or manually),
  builds the C ABI shared and static libraries plus the `echo` smoke binary for
  18 targets — Linux glibc (x86_64/aarch64/armv7/i686), Linux musl
  (x86_64/aarch64), macOS (x86_64/arm64), Windows (x86_64/arm64/i686),
  Android (arm64-v8a, armeabi-v7a, x86_64, x86) and iOS (arm64, simulator
  arm64/x86_64) — packs
  `rust-curl-impersonate-ffi-<version>-<target>.tar.gz` (`.zip` for Windows,
  containing `lib/`, `include/rci.h`, `bin/echo`, LICENSE and the binding
  README), and publishes with `SHA256SUMS` only when every target builds. The
  latest is `v0.7.0`:
  <https://github.com/any-requests/any-requests-rust-curl-impersonate/releases>.

Reproduce one platform's artefact locally:

```bash
cargo build --release -p any-requests-rust-curl-impersonate --example echo --target <triple>
cargo build --release -p rust-curl-impersonate-ffi --target <triple>
python3 -I scripts/package_artifact.py --target <triple> --version 0.7.0 --out dist
```

`btls-sys` builds BoringSSL with CMake at compile time, so every target needs a
matching C/C++ toolchain: `gcc/g++-aarch64-linux-gnu` for Linux aarch64, Zig
(`zig cc`/`zig c++`, `crt-static` off) for Linux musl, the NDK for Android,
and each platform's native toolchain for macOS/Windows.

**For downstream users**: a Rust project depends with
`rust-curl-impersonate = { path = "..." }` or
`{ git = "https://github.com/any-requests/any-requests-rust-curl-impersonate" }`, with no
patch or extra vendor configuration; other languages download the release
archive for their platform, link the library in `lib/` and `#include "rci.h"`.
crates.io is a separate matter: the registry does not accept path dependencies,
so publishing there would mean upstreaming the `vendor/` changes; the GitHub
Releases binary distribution is unaffected.

## About the docs

This README has a Chinese twin, [README.zh-CN.md](README.zh-CN.md). The deeper
documents are written in Chinese today: [docs/design/architecture.md](docs/design/architecture.md)
(module layout, the 900-product-line budget per file, the one permitted module
cycle), [docs/guides/testing.md](docs/guides/testing.md) (the coverage gate and its
denominator), [docs/guides/embedding.md](docs/guides/embedding.md) (how to call the C ABI from
each language), [docs/guides/wrapper-guide.md](docs/guides/wrapper-guide.md) (how to build a
wrapper on top), [docs/design/provider-protocol.md](docs/design/provider-protocol.md) (the
extension contract) and [docs/audits/reference-coverage.md](docs/audits/reference-coverage.md)
(the matrix against curl-impersonate). [docs/README.md](docs/README.md) is the
index over every document; the versioning and release procedure is
[docs/ops/versioning-and-releases.md](docs/ops/versioning-and-releases.md).

## License

MIT. The BoringSSL tree that `btls-sys` builds keeps its own license; the patch
in `scripts/boringssl/` is MIT like the rest of this repository.
