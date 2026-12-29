# any-requests-rust-curl-impersonate — for AI agents

You are reading this because you need to **use or integrate** `any-requests-rust-curl-impersonate`:
browser TLS / HTTP/2 / HTTP/3 fingerprints in Rust, reachable from every other
language through one C ABI.

This file is the entry point. It is served at

```
https://any-requests.github.io/any-requests-rust-curl-impersonate/agent.md
```

with the same links as an OpenAPI document at
`https://any-requests.github.io/any-requests-rust-curl-impersonate/agent.openapi.yaml`
if you prefer machine-readable. Every URL here resolves without a login. Read it
top to bottom; do not guess an API, a signature, or an ownership rule — every
fact you need is behind one of the links below.

---

## What the project is, in three lines

- A Rust crate that reproduces real clients' wire behaviour: 48 curl-impersonate
  presets plus 312 captured fingerprints (360 selectable names), with TLS cipher
  order, extension order, GREASE, ALPS, HTTP/2 SETTINGS and HTTP/3 transport
  parameters taken from actual captures.
- Every other language reaches it through **one C ABI**: `rci.h` plus a shared
  library (`.so` / `.dylib` / `.dll`) or a static one (`.a` / `.lib`).
  **ABI version 14, 73 exported functions.** One family — `rci_request_start` /
  `rci_request_poll` / `rci_request_job_free` — runs a request off the calling
  thread; `rci_request_upload` streams the body from a callback. The rest block.
  ABI 12 added the library catalogue (`rci_libraries`/`rci_library_records`/
  `rci_library_version`), pool-built handles (`rci_client_new_from_pool`) and
  provider lifecycle (`rci_provider_list`/`remove`/`refresh`/`of`); ABI 13 gave
  every entry point one response shape; ABI 14 adds custom target records
  (`rci_profile_install`/`rci_profile_register`), the negotiated header set
  (`rci_profile_headers_after_negotiation`), `rci_tls_info`, and the eight
  `rci_session_` calls that keep SMTP/IMAP/POP3/LDAP/MQTT/RTSP open across calls.
- `char *` results are owned by the library (`rci_string_free`); a handle is owned
  by the caller (`rci_client_free`); `rci_last_error()` is borrowed. Getting this
  backwards compiles and then crashes.

## Install it as a skill (recommended for Claude Code)

Verified 2026-11-27 against this deployed catalog: `marketplace add` then
`install` succeed, and `plugin details` reports one skill.

One URL is enough — this site publishes a plugin marketplace manifest, and
the plugin archive it points at is a static file next to it:

```sh
claude plugin marketplace add https://any-requests.github.io/any-requests-rust-curl-impersonate/.claude-plugin/marketplace.json
claude plugin install rust-curl-impersonate-native@any-requests-rust-curl-impersonate
```

The same plugin is also on the skills repository, if you prefer a git source:

```sh
claude plugin marketplace add any-requests/any-requests-rust-curl-impersonate-skills
claude plugin install rust-curl-impersonate-native@any-requests-rust-curl-impersonate-skills
```

The plugin ships the procedure, the C ABI contract, four scripts and two working
bindings (ctypes and JNA). After it is installed, a request like *"use
any-requests-rust-curl-impersonate from Java"* triggers it. The plugin registry is read at
session start, so the skill appears in the session after the install.

No plugin support (another agent runtime, or git is unreachable)? The same
skill is published as plain files on this site, so fetch the procedure and
the contract directly:

```sh
$ mkdir -p rci-skill
$ curl -fsSL https://any-requests.github.io/any-requests-rust-curl-impersonate/skills/rust-curl-impersonate-native/SKILL.md \
    -o rci-skill/SKILL.md
$ curl -fsSL https://any-requests.github.io/any-requests-rust-curl-impersonate/skills/rust-curl-impersonate-native/references/api.md \
    -o rci-skill/api.md
```

Read `SKILL.md`, follow its five steps, and pull any script or binding it names
from the table below with the same `curl`. Nothing in that path needs a git
checkout or a login.

## The contract, without the skill

Read these in order. Each is plain text or markdown served by this site, so a
network that blocks raw.githubusercontent.com or github.com still works.

| What | URL |
|---|---|
| The marketplace manifest (for `plugin marketplace add`) | `https://any-requests.github.io/any-requests-rust-curl-impersonate/.claude-plugin/marketplace.json` |
| The plugin archive the manifest installs (static file) | `https://any-requests.github.io/any-requests-rust-curl-impersonate/rust-curl-impersonate-native.zip` |
| The plugin manifest | `https://any-requests.github.io/any-requests-rust-curl-impersonate/skills/rust-curl-impersonate-native/.claude-plugin/plugin.json` |
| The procedure (5 steps, decisions, hard rules) | `https://any-requests.github.io/any-requests-rust-curl-impersonate/skills/rust-curl-impersonate-native/SKILL.md` |
| The native API reference: every function, prototype, ownership, options, JSON keys | `https://any-requests.github.io/any-requests-rust-curl-impersonate/docs/guides/native-api.md` |
| The C ABI contract: 73 functions, JSON shapes, ownership | `https://any-requests.github.io/any-requests-rust-curl-impersonate/skills/rust-curl-impersonate-native/references/api.md` |
| Symptom → cause | `https://any-requests.github.io/any-requests-rust-curl-impersonate/skills/rust-curl-impersonate-native/references/troubleshooting.md` |
| Per-language notes (python, java, go, node, php, csharp, swift, android, c, rust) | `https://any-requests.github.io/any-requests-rust-curl-impersonate/skills/rust-curl-impersonate-native/references/languages/<language>.md` |
| Authoritative C header | `https://any-requests.github.io/any-requests-rust-curl-impersonate/rci.h` |
| Full per-language walkthrough (C, C++, Python, Node, Go, Java, PHP, C#, Swift) | `https://any-requests.github.io/any-requests-rust-curl-impersonate/docs/guides/embedding.md` |
| Building a wrapper library on top of this one | `https://any-requests.github.io/any-requests-rust-curl-impersonate/docs/guides/wrapper-guide.md` |
| Rust API overview | `https://any-requests.github.io/any-requests-rust-curl-impersonate/README.md` |

Ready-made bindings, downloadable as single files:

| What | URL |
|---|---|
| ctypes binding (reads `rci.h` at load, applies every declared signature) | `https://any-requests.github.io/any-requests-rust-curl-impersonate/skills/rust-curl-impersonate-native/assets/python/rci_bindings.py` |
| The binding's test suite | `https://any-requests.github.io/any-requests-rust-curl-impersonate/skills/rust-curl-impersonate-native/assets/python/tests/test_rci_bindings.py` |
| Offline test server | `https://any-requests.github.io/any-requests-rust-curl-impersonate/skills/rust-curl-impersonate-native/assets/python/testserver.py` |
| JNA binding, entry point (standalone Maven project) | `https://any-requests.github.io/any-requests-rust-curl-impersonate/skills/rust-curl-impersonate-native/assets/java/README.md` |
| JNA binding, declarations | `https://any-requests.github.io/any-requests-rust-curl-impersonate/skills/rust-curl-impersonate-native/assets/java/src/main/java/io/github/crawlerrequests/impersonate/RciLibrary.java` |

Nine bindings ship in every release archive — Python, Java, Go, Node, PHP,
C++, Ruby, C#/.NET and Dart — each with its own tests. If you are writing the first wrapper for a
language that is not in that list, the four things every one of them does are
worth copying: free every `char *`, turn `{"error": ...}` into your language's
exception or error, hex-decode when `body_is_text` is false, and tie the handle
to a scope.

The tests in those six are the fastest way to check a new wrapper: every one
runs against the offline server and asserts the same list — 48 presets,
profile metadata, a 200 with its version, a binary body decoded, per-request
headers, an unknown option refused, a 302 returned rather than followed,
`follow_safe` refusing a loopback hop, the cookie jar carrying between two
requests on one handle, the wire profile, and a record registered at run time.
Copy that list before writing code; it is also the list in
`docs/guides/wrapper-guide.md` §9.

## Get the library

Prebuilt for 18 targets, each archive carrying `include/rci.h`, the shared and the
static library, the Python binding, the Java project and `EMBEDDING.md`:

```
https://github.com/any-requests/any-requests-rust-curl-impersonate/releases
```

The skill's `fetch_library.py` resolves the newest release through the GitHub API,
picks the target from the host (musl vs glibc included), resumes the download,
checks it against `SHA256SUMS`, and unpacks to `rci/`:

```sh
$ curl -fsSLO https://any-requests.github.io/any-requests-rust-curl-impersonate/skills/rust-curl-impersonate-native/scripts/fetch_library.py
$ python3 fetch_library.py                    # this host, newest release
$ python3 fetch_library.py --target aarch64-linux-android
$ python3 fetch_library.py --target aarch64-apple-ios
```

Do not invent a target name. The 18 targets are listed in `SKILL.md`; armv7-musl
and i686-musl do not exist upstream.

Rust callers skip the ABI entirely:

```toml
[dependencies]
rust-curl-impersonate = { git = "https://github.com/any-requests/any-requests-rust-curl-impersonate" }
```

No registry patch is needed: the modified `wreq` / `quinn` sources live inside
that repository.

## Prove it worked (do not skip this)

A binding that compiles is not an integration. Offline first:

```sh
$ curl -fsSLO https://any-requests.github.io/any-requests-rust-curl-impersonate/skills/rust-curl-impersonate-native/scripts/verify_abi.py
$ python3 rci/python/testserver.py 8765 &
$ python3 verify_abi.py --lib rci/lib            # 18 checks: 31 exports (ABI 5+), 48 presets, error paths
$ python3 -m pytest rci/python/tests -q          # the shipped binding
```

Then against the public echo service, with the `chrome150` preset:

```sh
$ python3 verify_abi.py --lib rci/lib --echo
```

```text
ja4:    t13d1516h2_8daaf6152771_d8a2da3f94cd
akamai: 1:65536;2:0;4:6291456;6:262144|15597570|0|m,s,a,p
```

If those two values do not match, the profile's bytes are not leaving the
machine. Fix that before writing any wrapper code.

## Five behaviours that break wrappers

1. `char *` results are library-owned (`rci_string_free`); only
   `rci_client_new*` returns `NULL`; every other call returns JSON, errors as
   `{"error": "..."}`.
2. Non-UTF-8 bodies come back as **lowercase hex** with `body_is_text: false`.
   Decode them; never treat them as text.
3. Redirects are **not** followed by default (a 302 comes back as a 302). Only
   `follow_safe` follows; `follow_redirects` currently changes nothing.
4. Reuse a handle. It owns the connection pool and the cookie jar;
   `rci_get` builds and frees one per call, so it keeps nothing. HTTPS with a
   fresh handle per request medians ~582 ms against ~149 ms reused.
5. `version` in the response is what the server negotiated, not what the profile
   can do. A profile's HTTP/3 capability is
   `rci_profile_info(name).has_http3`.

## If you are writing an SDK on top of this

Read
[`docs/guides/wrapper-guide.md`](https://any-requests.github.io/any-requests-rust-curl-impersonate/docs/guides/wrapper-guide.md)
before choosing a design: it covers which path to take, what a wrapper has to
add (handle lifetime, binary-safe bodies, one error model, ownership), where
cross-request state lives, how to widen the ABI, and an acceptance checklist.
