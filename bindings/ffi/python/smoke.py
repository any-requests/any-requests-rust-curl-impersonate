"""Exercise every function of the C ABI with ctypes.

Run against a locally built library and a local HTTP server:

    cargo build -p rust-curl-impersonate-ffi --release
    python3 bindings/ffi/python/testserver.py 8765 &
    python3 bindings/ffi/python/smoke.py

Set RCI_LIB to load the library from a release archive; RCI_BASE is the local
server base URL (default http://127.0.0.1:8765). Set RCI_H3_ADDR=host:port to
include the HTTP/3 path (against a public QUIC server), with RCI_H3_PROFILE
choosing the QUIC preset (default chrome152).

The script fails loudly (exit 1) when an assertion does not hold, so CI uses
it as a gate.
"""

import ctypes
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
# In the repository this file sits at bindings/ffi/python/, so the build output
# is three levels up. In a release archive it sits at <root>/python/, next to
# lib/ and include/, so the archive root is one level up. Pick whichever
# layout actually exists instead of assuming the repository one.
_ARCHIVE_ROOT = os.path.abspath(os.path.join(HERE, ".."))
if os.path.isdir(os.path.join(HERE, "..", "lib")) or os.path.isdir(
    os.path.join(HERE, "..", "include")
):
    ROOT = _ARCHIVE_ROOT
else:
    ROOT = os.path.abspath(os.path.join(HERE, "..", "..", ".."))

if sys.platform == "darwin":
    LIB_NAME = "librust_curl_impersonate_ffi.dylib"
elif os.name == "nt":
    LIB_NAME = "rust_curl_impersonate_ffi.dll"
else:
    LIB_NAME = "librust_curl_impersonate_ffi.so"


def _default_library():
    """The library inside a release archive, or the build output.

    Trying the build-output path first made the script fail from an archive
    unless RCI_LIB was set by hand, which is the one thing a smoke test in an
    archive should not require.
    """
    archive = os.path.join(ROOT, "lib", LIB_NAME)
    if os.path.exists(archive):
        return archive
    return os.path.join(ROOT, "target", "release", LIB_NAME)


LIB = os.environ.get("RCI_LIB") or _default_library()
BASE = os.environ.get("RCI_BASE", "http://127.0.0.1:8765")

if not os.path.exists(LIB):
    sys.exit(f"build the library first: {LIB} is missing")

lib = ctypes.CDLL(LIB)

P = ctypes.c_void_p

lib.rci_version.restype = ctypes.c_uint32
lib.rci_targets.restype = P
lib.rci_profiles.restype = P
lib.rci_profile_info.argtypes = [ctypes.c_char_p]
lib.rci_profile_info.restype = P
lib.rci_client_new.argtypes = [ctypes.c_char_p]
lib.rci_client_new.restype = P
lib.rci_client_new_with_options.argtypes = [ctypes.c_char_p, ctypes.c_char_p]
lib.rci_client_new_with_options.restype = P
lib.rci_client_free.argtypes = [P]
lib.rci_client_profile.argtypes = [P]
lib.rci_client_profile.restype = P
lib.rci_request.argtypes = [P, ctypes.c_char_p, ctypes.c_char_p, P, ctypes.c_size_t]
lib.rci_request.restype = P
lib.rci_request_with.argtypes = [P, ctypes.c_char_p, ctypes.c_char_p, ctypes.c_char_p, ctypes.c_char_p]
lib.rci_request_with.restype = P
lib.rci_get.argtypes = [ctypes.c_char_p, ctypes.c_char_p]
lib.rci_get.restype = P
lib.rci_http3_get.argtypes = [ctypes.c_char_p, ctypes.c_char_p, ctypes.c_char_p, ctypes.c_char_p]
lib.rci_http3_get.restype = P
lib.rci_client_last_headers.argtypes = [P]
lib.rci_client_last_headers.restype = P
lib.rci_client_activity.argtypes = [P]
lib.rci_client_activity.restype = P
lib.rci_load_fingerprints.argtypes = [ctypes.c_char_p]
lib.rci_load_fingerprints.restype = P
lib.rci_last_error.restype = ctypes.c_char_p
lib.rci_string_free.argtypes = [P]
lib.rci_string_free.restype = None


def take(pointer):
    """Read a JSON string the library returned, then release it."""
    if not pointer:
        return {"error": "null pointer"}
    try:
        return json.loads(ctypes.string_at(pointer).decode())
    finally:
        lib.rci_string_free(pointer)


failures = []


def take_raw(pointer):
    """Read a bare string the library returned, then release it."""
    if not pointer:
        return None
    try:
        return ctypes.string_at(pointer).decode()
    finally:
        lib.rci_string_free(pointer)


def check(label, condition):
    if condition:
        print(f"ok   {label}")
    else:
        print(f"FAIL {label}")
        failures.append(label)


def expect(label, value):
    check(label, bool(value))


print("abi version:", lib.rci_version())
check("abi version is 14", lib.rci_version() == 14)

targets = take(lib.rci_targets())
expect("48 targets", len(targets) == 48)
profiles = take(lib.rci_profiles())
expect("profiles exceed presets", len(profiles) > 48)
check("every target is a profile", all(t in profiles for t in targets))

info = take(lib.rci_profile_info(b"chrome150"))
check("chrome150 has http3", info.get("has_http3") is True)
check("chrome150 fidelity is null", info.get("fidelity") is None)
info_go = take(lib.rci_profile_info(b"go1.23"))
check("a library record reports a family", bool(info_go.get("family")))
expect("unknown profile errors", take(lib.rci_profile_info(b"nope")).get("error"))

# Syscall-level default client.
handle = lib.rci_client_new(b"chrome150")
check("client_new returns a handle", bool(handle))
expect("client_new profile", take_raw(lib.rci_client_profile(handle)) == "chrome150")
reply = take(lib.rci_request(handle, b"GET", BASE.encode() + b"/index.html", None, 0))
check("GET status 200", reply.get("status") == 200)
check("GET body is text", reply.get("body_is_text") is True)
check("GET reports a version", reply.get("version") in ("HTTP/1.1", "HTTP/2.0"))
check("GET headers captured", isinstance(reply.get("headers"), list) and reply["headers"])
last = take(lib.rci_client_last_headers(handle))
check("last_headers matches", last == reply.get("headers"))

binary = os.path.join(ROOT, "target", "rci-smoke.bin")
# A release archive has no target/ directory: the file is only a fixture the
# test server reads, so put it beside the script when that directory is absent.
if not os.path.isdir(os.path.dirname(binary)):
    binary = os.path.join(os.path.dirname(os.path.abspath(__file__)), "rci-smoke.bin")
with open(binary, "wb") as handle_out:
    handle_out.write(b"\x00\x01\x02\xff\xfe binary")
try:
    reply = take(lib.rci_request(handle, b"GET", BASE.encode() + b"/rci-smoke.bin", None, 0))
    check("non-utf8 body is hex", reply.get("body_is_text") is False)
    check("hex decodes back", bytes.fromhex(reply["body"]) == b"\x00\x01\x02\xff\xfe binary")
finally:
    os.unlink(binary)

reply = take(
    lib.rci_request_with(
        handle,
        b"POST",
        BASE.encode() + b"/echo",
        json.dumps([["content-type", "text/plain"], ["x-rci", "1"]]).encode(),
        b"hello-body",
    )
)
check("POST status 200", reply.get("status") == 200)
activity = take(lib.rci_client_activity(handle))
check("activity has cookies/redirects", "cookies" in activity and "redirects" in activity)
lib.rci_client_free(handle)

# Options-driven client: custom headers, no redirects, short timeout.
options = json.dumps(
    {
        "timeout_ms": 5000,
        "follow_redirects": False,
        "headers": [["x-rci-client", "options"]],
    }
)
handle = lib.rci_client_new_with_options(b"chrome150", options.encode())
check("options client created", bool(handle))
reply = take(lib.rci_request(handle, b"GET", BASE.encode() + b"/redirect", None, 0))
check("follow_redirects=false stops at 302", reply.get("status") == 302)
lib.rci_client_free(handle)

check("bad options rejected", not lib.rci_client_new_with_options(b"chrome150", b'{"nope":1}'))
check("bad profile rejected", not lib.rci_client_new(b"nope"))
error = lib.rci_last_error()
check("last_error is set", bool(error))

# ABI 4: per-request options and the cookie jar.
lib.rci_request_with_options.argtypes = [P, ctypes.c_char_p, ctypes.c_char_p, ctypes.c_char_p]
lib.rci_request_with_options.restype = P
lib.rci_client_cookies.argtypes = [P]
lib.rci_client_cookies.restype = P
client = lib.rci_client_new(b"chrome150")
check("per-request options client builds", bool(client))
options = json.dumps({"json": {"a": 1}, "params": [["q", "two words"]], "timeout_ms": 5000})
reply = take(lib.rci_request_with_options(client, b"POST", (BASE + "/echo").encode(), options.encode()))
check("request_with_options status 200", reply.get("status") == 200)
check("request_with_options reports ok/reason", reply.get("ok") is True and isinstance(reply.get("reason"), str))
check("request_with_options reports sizes", isinstance(reply.get("download_size"), int))
check("request_with_options encodes the query", "q=two+words" in json.loads(reply["body"]).get("path", ""))
bad = take(lib.rci_request_with_options(client, b"GET", (BASE + "/").encode(), b'{"nope":1}'))
check("request_with_options rejects unknown keys", "invalid request options" in str(bad.get("error")))
jar = take(lib.rci_client_cookies(client))
check("cookies is a list", isinstance(jar.get("cookies"), list))
lib.rci_client_free(client)

# ABI 4: the full option surface and the recorded options.
lib.rci_client_terminate.argtypes = [P]
lib.rci_client_terminate.restype = P
lib.rci_client_reset_terminate.argtypes = [P]
lib.rci_client_reset_terminate.restype = P
base_client = lib.rci_client_new_with_options(b"chrome150", ('{"base_url":"%s"}' % BASE).encode())
check("base_url client builds", bool(base_client))
resp = take(lib.rci_request(base_client, b"GET", b"/index.html", None, 0))
check("a relative url resolves against base_url", resp.get("status") == 200)
take(lib.rci_client_terminate(base_client))
resp = take(lib.rci_request(base_client, b"GET", b"/index.html", None, 0))
check("terminate makes the next call fail at once", resp.get("error") == "terminated")
take(lib.rci_client_reset_terminate(base_client))
check("reset lets the handle send again", take(lib.rci_request(base_client, b"GET", b"/index.html", None, 0)).get("status") == 200)
lib.rci_client_free(base_client)

lib.rci_client_options.argtypes = [P]
lib.rci_client_options.restype = P
full = json.dumps({
    "ja3": "771,4865-49199,0-23-65281-10-11,29-23,0",
    "akamai": "1:65536;2:0|15663105|m,a,s,p",
    "perk": "1:9;6:3|m,a,s,p|ff00",
    "base_headers": True,
    "grease": True,
})
client = lib.rci_client_new_with_options(b"chrome150", full.encode())
check("ja3/akamai/perk plus knobs build a client", bool(client))
recorded = take(lib.rci_client_options(client))
check("the handle records its expanded options", recorded["options"]["ciphers"].startswith("TLS_AES_128_GCM"))
check("the handle records the akamai expansion", recorded["options"]["http2_pseudo_order"] == "masp")
check("the handle records the perk expansion", recorded["options"]["http3_pseudo_order"] == "masp")
files = json.dumps({"files": [["note", "text", None]]})
resp = take(lib.rci_request_with_options(client, b"POST", (BASE + "/echo").encode(), files.encode()))
check("files builds a multipart body", resp.get("status") == 200)
switched = take(lib.rci_request_with_options(client, b"GET", (BASE + "/index.html").encode(), b'{"impersonate":"firefox162"}'))
check("a request can switch profile", switched.get("status") == 200)
sized = take(lib.rci_request_with_options(client, b"POST", (BASE + "/echo").encode(), b'{"body":"abc"}'))
check("the response reports upload_size", sized.get("upload_size") == 3)
check("the response reports header_size", isinstance(sized.get("header_size"), int) and sized["header_size"] > 0)
lib.rci_client_free(client)
bad = lib.rci_client_new_with_options(b"chrome150", b'{"ja3":"771,TLS_NOT_A_CIPHER,0-23,29,0"}')
check("a bad ja3 cipher is rejected", not bad)

# curl_cffi-shaped helpers: elapsed, history, raise_for_status.
client = lib.rci_client_new_with_options(b"chrome150", b'{"follow_safe":false}')
resp_p = lib.rci_request(client, b"GET", (BASE + "/redirect").encode(), None, 0)
import ctypes as _ct
raw = json.loads(_ct.string_at(resp_p).decode()); lib.rci_string_free(resp_p)
check("a followed redirect is 200", raw.get("status") == 200)
act = take(lib.rci_client_activity(client))
check("the redirect was recorded", len(act.get("redirects") or []) >= 1)
lib.rci_client_free(client)

# One-shot helper.
reply = take(lib.rci_get(b"chrome150", BASE.encode() + b"/index.html"))
check("rci_get status 200", reply.get("status") == 200)

# HTTP/3 against a QUIC server when RCI_H3_ADDR is provided.
# RCI_H3_PROFILE defaults to chrome152. chrome160 reproduces its capture
# exactly now that the vendored BoringSSL patch (ML-DSA, extension 4832) is in
# the default build; a peer that rejects the draft ML-DSA code points is why
# chrome152 stays the default.
h3_addr = os.environ.get("RCI_H3_ADDR")
if h3_addr:
    profile = os.environ.get("RCI_H3_PROFILE", "chrome152")
    reply = take(lib.rci_http3_get(profile.encode(), h3_addr.encode(), b"quic.nginx.org", b"/"))
    check("http3 status 200", reply.get("status") == 200)
    check("http3 returns headers", bool(reply.get("headers")))
    check("http3 returns a body", bool(reply.get("body")))
    # The error text lets a CI step tell "peer unreachable" from a real
    # transport bug, so it is printed even on success.
    print(f"     http3 profile={profile} status={reply.get('status')} "
          f"headers={len(reply.get('headers') or [])} error={reply.get('error')}")
else:
    print("skip http3 (set RCI_H3_ADDR=ip:port to include it)")

# ABI 5: streaming upload and background jobs.
READ = ctypes.CFUNCTYPE(ctypes.c_longlong, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t)
lib.rci_request_upload.argtypes = [P, ctypes.c_char_p, ctypes.c_char_p, ctypes.c_char_p, READ, ctypes.c_void_p]
lib.rci_request_upload.restype = P
lib.rci_request_start.argtypes = [P, ctypes.c_char_p, ctypes.c_char_p, ctypes.c_char_p]
lib.rci_request_start.restype = P
lib.rci_request_poll.argtypes = [P]
lib.rci_request_poll.restype = P
lib.rci_request_job_free.argtypes = [P]
lib.rci_request_job_free.restype = None
uploader = lib.rci_client_new(b"chrome150")
check("upload client builds", bool(uploader))
pieces = [b"hello ", b"", b"streamed ", b"body"]
position = [0]


def next_piece(_userdata, buffer, capacity):
    if position[0] >= len(pieces):
        return 0
    piece = pieces[position[0]]
    position[0] += 1
    if not piece:
        return 0  # an empty piece ends the body here; the binding skips them instead
    ctypes.memmove(buffer, piece, len(piece))
    return len(piece)


read = READ(next_piece)
uploaded = take(lib.rci_request_upload(uploader, b"POST", (BASE + "/echo").encode(), None, read, None))
check("upload status 200", uploaded.get("status") == 200)
check("upload reports upload_size", uploaded.get("upload_size") == 6)
lib.rci_client_free(uploader)

lib.rci_request_poll.argtypes = [P]
lib.rci_request_poll.restype = P
lib.rci_request_wait.argtypes = [P, ctypes.c_uint64]
lib.rci_request_wait.restype = P
jobbed = lib.rci_client_new(b"chrome150")
job = lib.rci_request_start(jobbed, b"GET", (BASE + "/index.html").encode(), None)
check("a job starts", bool(job))
# `rci_request_wait` blocks on the library's condition variable; a bare
# `for _ in range(5000): poll()` loop spins through all 5000 iterations faster
# than one local request completes (2 ms), so the old loop failed at random
# once the request took even a few milliseconds. A 30 s wait has no such race.
finished = lib.rci_request_wait(job, 30_000) if job else None
check("the job finishes", bool(finished))
check("a finished job keeps answering its poll", bool(finished) and bool(lib.rci_request_poll(job)))
if finished:
    reply = take(finished)
    check("the job's reply has the body", reply.get("body") == "hello from rust-curl-impersonate")
lib.rci_request_job_free(job)
lib.rci_client_free(jobbed)

# Provider registration.
document = json.dumps(
    {
        "fingerprints": [
            {
                "name": "rci_smoke",
                "family": "test",
                "platform": "linux",
                "extends": "chrome150",
                "source": "smoke",
            }
        ]
    }
)
registry = take(lib.rci_load_fingerprints(document.encode()))
check("load_fingerprints names the provider", isinstance(registry.get("provider"), str) and registry.get("records") == 1)
info = take(lib.rci_profile_info(b"rci_smoke"))
check("loaded record resolves", info.get("wire") == "chrome150")
bad = take(lib.rci_load_fingerprints(b'[{"name":""}]'))
check("bad document rejected", bool(bad.get("error")))

if failures:
    print(f"\n{len(failures)} failure(s):")
    for label in failures:
        print(" -", label)
    sys.exit(1)
print("\nall C ABI v14 checks passed")
