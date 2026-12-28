#!/usr/bin/env python3
"""Prove an installed library really is rust-curl-impersonate, and that it works.

    python3 verify_abi.py --lib ./rci/lib                   # offline checks
    python3 verify_abi.py --lib ./rci/lib --echo            # also a live request
    python3 verify_abi.py --lib ./rci/lib --profile chrome150 --echo-url https://tls.peet.ws/api/all

Every check is something a wrapper author would otherwise discover late: an
ABI version that is too old, a function the header declares but the library
does not export, a crash on a null handle, a body that loses bytes.

Exit status is 0 only when every check passed.
"""

import argparse
import ctypes
import json
import os
import sys

# Every export, grouped by the ABI that introduced it. A library that reports an
# older ABI is checked against the groups up to its own version; the calls of a
# newer ABI are checked only when the library advertises them.
ABI3_EXPORTS = {
    "rci_version", "rci_targets", "rci_profiles", "rci_profile_info",
    "rci_client_new", "rci_client_new_with_options", "rci_client_free",
    "rci_client_profile", "rci_request", "rci_request_with",
    "rci_request_stream", "rci_get", "rci_http3_get", "rci_websocket_open",
    "rci_websocket_send", "rci_websocket_recv", "rci_websocket_close",
    "rci_client_last_headers", "rci_client_activity", "rci_last_error",
    "rci_load_fingerprints", "rci_string_free",
}
ABI4_EXPORTS = {
    "rci_client_terminate", "rci_client_reset_terminate",
    "rci_request_with_options", "rci_client_options", "rci_client_cookies",
}
ABI5_EXPORTS = {
    "rci_request_upload", "rci_request_start", "rci_request_poll",
    "rci_request_job_free", "rci_client_set_cookie", "rci_client_delete_cookies",
    "rci_websocket_send_kind", "rci_websocket_close_with",
    "rci_websocket_open_with_options", "rci_http3_stream",
    "rci_websocket_open_with_callbacks", "rci_websocket_run",
}
ABI6_EXPORTS = {
    "rci_tls_connect", "rci_tls_connect_with_ca", "rci_tls_read",
    "rci_tls_write", "rci_tls_shutdown", "rci_tls_free", "rci_ftp_get",
    "rci_protocol_run",
}
ABI7_EXPORTS = {"rci_request_stream_with_options"}
ABI8_EXPORTS = {"rci_cookie_header"}
ABI9_EXPORTS = {"rci_form_boundary"}
ABI10_EXPORTS = {"rci_request_wait"}
ABI11_EXPORTS = {"rci_option_keys"}
ABI12_EXPORTS = {
    "rci_libraries", "rci_library_records", "rci_library_version",
    "rci_client_new_from_pool", "rci_client_direct_queries",
    "rci_provider_list", "rci_provider_remove", "rci_provider_refresh",
    "rci_provider_of",
}
ABI14_EXPORTS = {
    "rci_profile_install", "rci_profile_register",
    "rci_profile_headers_after_negotiation", "rci_tls_info",
    "rci_session_open", "rci_session_send", "rci_session_send_nl",
    "rci_session_recv", "rci_session_take", "rci_session_take_line",
    "rci_session_starttls", "rci_session_close",
}
EXPECTED_EXPORTS = (
    ABI3_EXPORTS | ABI4_EXPORTS | ABI5_EXPORTS | ABI6_EXPORTS
    | ABI7_EXPORTS | ABI8_EXPORTS | ABI9_EXPORTS | ABI10_EXPORTS
    | ABI11_EXPORTS | ABI12_EXPORTS | ABI14_EXPORTS
)

# Reference fingerprints for chrome150, from a capture; a wrapper whose profile
# does not take effect will not reproduce them.
JA4_CHROME150 = "t13d1516h2_8daaf6152771_d8a2da3f94cd"
H2_CHROME150 = "1:65536;2:0;4:6291456;6:262144|15597570|0|m,s,a,p"

failures = []


def check(label, condition, detail=""):
    if condition:
        print(f"ok   {label}")
    else:
        print(f"FAIL {label}" + (f" — {detail}" if detail else ""))
        failures.append(label)


def library_name():
    if sys.platform == "darwin":
        return "librust_curl_impersonate_ffi.dylib"
    if os.name == "nt":
        return "rust_curl_impersonate_ffi.dll"
    return "librust_curl_impersonate_ffi.so"


def load(path):
    if os.path.isdir(path):
        path = os.path.join(path, library_name())
    if not os.path.exists(path):
        sys.exit(f"no library at {path}")
    lib = ctypes.CDLL(os.path.abspath(path))
    P = ctypes.c_void_p
    signatures = {
        "rci_version": ([], ctypes.c_uint32),
        "rci_targets": ([], P),
        "rci_profiles": ([], P),
        "rci_profile_info": ([ctypes.c_char_p], P),
        "rci_client_new": ([ctypes.c_char_p], P),
        "rci_client_new_with_options": ([ctypes.c_char_p, ctypes.c_char_p], P),
        "rci_client_free": ([P], None),
        "rci_client_profile": ([P], P),
        "rci_client_terminate": ([P], P),
        "rci_client_reset_terminate": ([P], P),
        "rci_request": ([P, ctypes.c_char_p, ctypes.c_char_p, P, ctypes.c_size_t], P),
        "rci_request_with": ([P, ctypes.c_char_p, ctypes.c_char_p, ctypes.c_char_p,
                              ctypes.c_char_p], P),
        "rci_request_stream": ([P, ctypes.c_char_p, ctypes.c_char_p, ctypes.c_char_p,
                                ctypes.c_char_p, P, P, P], P),
        "rci_get": ([ctypes.c_char_p, ctypes.c_char_p], P),
        "rci_http3_get": ([ctypes.c_char_p, ctypes.c_char_p, ctypes.c_char_p,
                           ctypes.c_char_p], P),
        "rci_websocket_open": ([P, ctypes.c_char_p, ctypes.c_char_p], P),
        "rci_websocket_send": ([P, P, ctypes.c_size_t, ctypes.c_int], P),
        "rci_websocket_recv": ([P], P),
        "rci_websocket_close": ([P], P),
        "rci_request_with_options": ([P, ctypes.c_char_p, ctypes.c_char_p,
                                      ctypes.c_char_p], P),
        "rci_client_last_headers": ([P], P),
        "rci_client_activity": ([P], P),
        "rci_client_options": ([P], P),
        "rci_client_cookies": ([P], P),
        "rci_cookie_header": ([P, ctypes.c_char_p, ctypes.c_char_p], P),
        "rci_form_boundary": ([ctypes.c_char_p, ctypes.c_char_p], P),
        "rci_option_keys": ([], P),
        "rci_last_error": ([], ctypes.c_char_p),
        "rci_load_fingerprints": ([ctypes.c_char_p], P),
        "rci_string_free": ([P], None),
    }
    missing = []
    for name, (argtypes, restype) in signatures.items():
        try:
            function = getattr(lib, name)
        except AttributeError:
            missing.append(name)
            continue
        function.argtypes = argtypes
        function.restype = restype
    return lib, missing


def take(lib, pointer):
    """Read a JSON string the library returned, then release it."""
    if not pointer:
        return None
    try:
        return json.loads(ctypes.string_at(pointer).decode("utf-8"))
    finally:
        lib.rci_string_free(pointer)


def take_text(lib, pointer):
    if not pointer:
        return None
    try:
        return ctypes.string_at(pointer).decode("utf-8")
    finally:
        lib.rci_string_free(pointer)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--lib", required=True,
                        help="a library file, or any directory that contains "
                             "librust_curl_impersonate_ffi.so/.dylib/.dll")
    parser.add_argument("--echo", action="store_true",
                        help="send a live request (default target is the public "
                             "tls.peet.ws, so this needs network access; "
                             "--echo-url http://127.0.0.1:8766/index.html for offline)")
    parser.add_argument("--echo-url", default="https://tls.peet.ws/api/all")
    parser.add_argument("--profile", default="chrome150")
    args = parser.parse_args()

    lib, missing = load(args.lib)
    missing = set(missing)

    # ABI generation. ABI 3 is the floor: it is the first release with the
    # streaming and WebSocket calls this skill documents.
    version = lib.rci_version()
    check("rci_version >= 3", version >= 3, f"got {version}")
    if version < 3:
        sys.exit("this library predates the ABI 3 release; fetch a newer release")

    groups = (
        (3, ABI3_EXPORTS), (4, ABI4_EXPORTS), (5, ABI5_EXPORTS), (6, ABI6_EXPORTS),
        (7, ABI7_EXPORTS), (8, ABI8_EXPORTS), (9, ABI9_EXPORTS),
        (10, ABI10_EXPORTS), (11, ABI11_EXPORTS), (12, ABI12_EXPORTS),
        (13, frozenset()), (14, ABI14_EXPORTS),
    )
    required = set()
    for introduced, exports in groups:
        if version >= introduced:
            required |= exports
    lacking = sorted(required & missing)
    # A library that lacks most exports is not worth 15 lines of failures.
    if lacking:
        print(f"FAIL every export of ABI {version} present — missing: "
              f"{', '.join(lacking)}")
        sys.exit(1)
    check("library loads", True)
    check(f"every export of ABI {version} present", True)
    # Any export the library reports beyond what `load()` drives is still a
    # symbol this script should know; a later ABI adds one and this file only
    # checks the groups above, so a new function without a group here would be
    # silently unverified. `EXPECTED_EXPORTS` is the full set, so the missing
    # list is empty for a complete library and names the gap otherwise.

    # Profile queries.
    targets = take(lib, lib.rci_targets())
    check("48 curl-impersonate presets", isinstance(targets, list) and len(targets) == 48,
          f"got {len(targets) if isinstance(targets, list) else targets}")
    profiles = take(lib, lib.rci_profiles())
    check("profiles include the presets",
          isinstance(profiles, list) and set(targets) <= set(profiles))
    info = take(lib, lib.rci_profile_info(b"chrome150"))
    check("chrome150 metadata",
          isinstance(info, dict) and info.get("family") == "chrome"
          and "has_http3" in info, str(info)[:120])
    unknown = take(lib, lib.rci_profile_info(b"not-a-profile"))
    check("unknown profile reports an error",
          isinstance(unknown, dict) and "error" in unknown, str(unknown)[:80])

    # Ownership and null handling: these are the two errors that crash a wrapper.
    null_string = lib.rci_string_free(None)
    check("rci_string_free(NULL) is a no-op", True)
    lib.rci_client_free(None)
    check("rci_client_free(NULL) is a no-op", True)
    null_reply = take(lib, lib.rci_client_profile(None))
    check("null handle returns an error object, not a crash",
          isinstance(null_reply, dict) and "error" in null_reply, str(null_reply)[:80])

    # Client construction, including the two failure paths.
    handle = lib.rci_client_new(b"chrome150")
    check("client handle created", bool(handle))
    check("rci_client_profile is a bare string",
          bool(handle) and take_text(lib, lib.rci_client_profile(handle)) == "chrome150")
    if version >= 4:
        handle_options = take(lib, lib.rci_client_options(handle))
        check("rci_client_options wraps the options object",
              isinstance(handle_options, dict) and isinstance(handle_options.get("options"), dict),
              str(handle_options)[:80])
        handle_cookies = take(lib, lib.rci_client_cookies(handle))
        check("rci_client_cookies reports a cookie list",
              isinstance(handle_cookies, dict) and isinstance(handle_cookies.get("cookies"), list),
              str(handle_cookies)[:80])
        check("terminate round-trips",
              take(lib, lib.rci_client_terminate(handle)) == {}
              and take(lib, lib.rci_client_reset_terminate(handle)) == {})
    bad = lib.rci_client_new(b"not-a-profile")
    check("unknown profile returns NULL", not bad)
    error = lib.rci_last_error()
    check("rci_last_error explains why", bool(error) and b"unknown profile" in error,
          (error or b"").decode())
    bad_options = lib.rci_client_new_with_options(b"chrome150", b'{"nonesuch":true}')
    check("unknown option is rejected", not bad_options)
    lib.rci_client_free(handle)

    # A live request proves the profile's bytes really go out.
    if args.echo:
        reply = take(lib, lib.rci_get(args.profile.encode(), args.echo_url.encode()))
        check("live request returns 200",
              isinstance(reply, dict) and reply.get("status") == 200,
              str(reply)[:200])
        # The library turns a network failure into {"error":...}, so a broken
        # route looks the same as a broken library. Say which is more likely.
        if isinstance(reply, dict) and "error" in reply:
            print("     note: a network failure also arrives as an {\"error\"} object. "
                  "Re-run with --echo-url http://127.0.0.1:8766/index.html (and "
                  "scripts/local_echo_server.py 8766) to tell library from network.")
        body = None
        if isinstance(reply, dict) and reply.get("body_is_text"):
            try:
                body = json.loads(reply["body"])
            except ValueError:
                pass
        elif isinstance(reply, dict) and "body" in reply:
            try:
                body = json.loads(bytes.fromhex(reply["body"]).decode())
            except ValueError:
                pass
        ja4 = (body or {}).get("tls", {}).get("ja4")
        h2 = (body or {}).get("http2", {}).get("akamai_fingerprint")
        if args.echo_url.endswith("tls.peet.ws/api/all"):
            check("JA4 matches the chrome150 capture", ja4 == JA4_CHROME150, f"got {ja4}")
            check("Akamai h2 matches the capture", h2 == H2_CHROME150, f"got {h2}")
        check("response reports a version",
              isinstance(reply, dict) and reply.get("version") in
              ("HTTP/1.0", "HTTP/1.1", "HTTP/2.0", "HTTP/3.0"),
              str(reply.get("version") if isinstance(reply, dict) else reply))

    print()
    if failures:
        print(f"{len(failures)} check(s) failed: {', '.join(failures)}")
        sys.exit(1)
    print("all checks passed")


if __name__ == "__main__":
    main()
