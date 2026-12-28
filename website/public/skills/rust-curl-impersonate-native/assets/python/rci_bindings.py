"""ctypes binding for the rust-curl-impersonate C ABI (ABI version 14).

Copy this file into your project next to the library archive, or install it
from the archive's ``python/`` directory. It has no third-party dependencies.

    from rci_bindings import Client

    with Client("chrome150") as client:
        reply = client.get("https://tls.peet.ws/api/all")
        print(reply.status, reply.version, reply.headers["server"])

Design notes, all of them forced by the C ABI:

- Every ``char *`` the library returns is owned by it and is released with
  ``rci_string_free``. Those returns are declared ``c_void_p`` here, never
  ``c_char_p``: ctypes copies a ``c_char_p`` result and drops the original
  pointer, so freeing it would release an address the library never handed out.
- ``rci_last_error`` returns ``const char *`` that the caller must *not*
  release, so it stays ``c_char_p``.
- The client handle is an opaque ``RciClient *``; one handle per thread.
"""

from __future__ import annotations

import asyncio
import base64
import ctypes
import json
import os
import re
import sys
import weakref
import time
from urllib.parse import urljoin
from dataclasses import dataclass
from typing import Any, Callable, Iterable, Iterator, Mapping, Sequence, Optional

ABI_VERSION = 14

# The `handle` option keys this binding spells by name (in `Client` and the
# module helpers). `Library.check_named_option_keys()` proves each one is in
# the library's own `rci_option_keys()` list at load, so a rename in the ABI
# fails once at startup instead of as a silently ignored setting per call.
NAMED_OPTION_KEYS = (
    "timeout_ms", "read_timeout_ms", "local_address", "follow_redirects",
    "follow_safe", "split_cookies", "http1_only", "no_system_proxy",
    "default_headers", "base_headers", "ech_config", "pool_max_idle_per_host",
    "http2_pseudo_order", "retry_delay_ms", "proxies", "proxy",
)

# File name of the shared library per platform.
LIB_NAMES = {
    "linux": "librust_curl_impersonate_ffi.so",
    "darwin": "librust_curl_impersonate_ffi.dylib",
    "win32": "rust_curl_impersonate_ffi.dll",
}


class RciError(RuntimeError):
    """An operation the C ABI reported as ``{"error": "..."}``.

    `kind` carries the ABI's error category (`timeout`, `connection`, `dns`,
    `ssl`, ...); a curl_cffi-shaped wrapper maps it to its own exception class.
    """

    def __init__(self, message: str = "", kind: Optional[str] = None) -> None:
        super().__init__(message)
        self.kind = kind


def _raise_error(reply: Mapping[str, Any]) -> None:
    """Raise `RciError` for an error object, keeping its `kind`."""
    kind = reply.get("kind")
    raise RciError(str(reply.get("error", "request failed")), kind if isinstance(kind, str) else None)


class CookieConflict(RciError):
    """Two cookies share a name on different domains (curl_cffi's exception)."""


# ---------------------------------------------------------------------------
# Signature parsing: read rci.h so the ctypes declarations cannot drift.
# ---------------------------------------------------------------------------

# C spelling -> ctypes type, used for both arguments and results. Pointers are
# handled by the rules in `_argument_type` / `_result_type` because ownership
# differs between an argument and a result.
_CTYPES = {
    "void": None,
    "uint32_t": ctypes.c_uint32,
    "uint16_t": ctypes.c_uint16,
    "int": ctypes.c_int,
    "unsigned short": ctypes.c_ushort,
    "int64_t": ctypes.c_int64,
    "uint64_t": ctypes.c_uint64,
    "unsigned long long": ctypes.c_ulonglong,
    "size_t": ctypes.c_size_t,
    "bool": ctypes.c_bool,
}

_PROTOTYPE = re.compile(
    r"^\s*"                                   # start of a declaration
    # Return type: "uint32_t", "char *", "RciClient *", "const char *", ...
    # `char *rci_targets` has no space between the star and the name, so the
    # separator after the star has to be optional.
    r"(?P<ret>(?:const\s+)?\w+(?:\s+\w+)*\s*\*?)"
    r"(?:\s+|\s*)"
    r"(?P<name>rci_[a-z0-9_]+)"                # function name
    r"\s*\((?P<params>[^;{}]*)\)\s*;",        # parameter list
    re.MULTILINE,
)


def _split_params(params: str) -> list[str]:
    params = params.strip()
    if not params or params == "void":
        return []
    return [part.strip() for part in params.split(",")]


_PARAM_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]*\s*$")


def _parameter_spelling(part: str) -> str:
    """Drop the parameter name from a C parameter declaration.

    `RciClient *handle` becomes `RciClient *`; `const uint8_t *body` becomes
    `const uint8_t *`. The pointer star belongs to the type.
    """
    spelling = " ".join(part.split())
    match = _PARAM_NAME.search(spelling)
    if match is None:
        raise ValueError(f"cannot read parameter {part!r}")
    return spelling[: match.start()].strip()


def _argument_type(spelling: str) -> Any:
    spelling = " ".join(spelling.split())
    if spelling in _CTYPES:
        return _CTYPES[spelling]
    if spelling in ("RciHeadCallback", "RciChunkCallback", "RciReadCallback"):
        return ctypes.c_void_p  # a nullable function pointer
    if spelling in ("RciEventCallback", "RciMessageCallback", "RciTextCallback", "RciCloseCallback"):
        return ctypes.c_void_p  # WebSocket event callbacks
    if spelling.startswith("const ") and spelling.endswith(" *"):
        inner = spelling[len("const "): -2].strip()
        if inner == "char":
            return ctypes.c_char_p
        if inner in ("uint8_t", "unsigned char"):
            return ctypes.c_void_p          # a buffer; pass an array or a void*
        return ctypes.c_void_p
    if spelling.endswith(" *"):
        return ctypes.c_void_p              # RciClient *, char * (input)
    raise ValueError(f"unsupported C parameter type {spelling!r}")


def _result_type(spelling: str) -> Any:
    spelling = " ".join(spelling.split())
    if spelling in _CTYPES:
        return _CTYPES[spelling]
    if spelling.startswith("const ") and spelling.endswith(" *"):
        # `const char *rci_last_error` is borrowed by the caller and must not
        # be freed, so a c_char_p result (a copy) is the right type here.
        return ctypes.c_char_p
    if spelling.endswith(" *"):
        # `char *` results are owned by the library: keep the raw pointer.
        return ctypes.c_void_p
    raise ValueError(f"unsupported C return type {spelling!r}")


def parse_header(text: str) -> dict[str, tuple[Any, list[Any], bool]]:
    """Return {name: (restype, argtypes, returns_owned_string)} from rci.h.

    `returns_owned_string` is true for `char *` results, which a caller must
    release with ``rci_string_free``.
    """
    functions: dict[str, tuple[Any, list[Any], bool]] = {}
    for match in _PROTOTYPE.finditer(text):
        name = match.group("name")
        ret = " ".join(match.group("ret").split())
        argtypes = [
            _argument_type(_parameter_spelling(part))
            for part in _split_params(match.group("params"))
        ]
        owned = ret == "char *" or ret.startswith("char ")
        functions[name] = (_result_type(ret), argtypes, owned)
    return functions


# Fallback table, identical to rci.h. Used only when the header is not next to
# the library (a copied .so with no include/ directory). `_check_header` in the
# tests keeps the two in step.
_BUILTIN_SIGNATURES = {
    "rci_version": (ctypes.c_uint32, [], False),
    "rci_targets": (ctypes.c_void_p, [], True),
    "rci_profiles": (ctypes.c_void_p, [], True),
    "rci_profile_info": (ctypes.c_void_p, [ctypes.c_char_p], True),
    "rci_client_new": (ctypes.c_void_p, [ctypes.c_char_p], False),
    "rci_client_new_with_options": (
        ctypes.c_void_p,
        [ctypes.c_char_p, ctypes.c_char_p],
        False,
    ),
    "rci_client_free": (None, [ctypes.c_void_p], False),
    "rci_client_profile": (ctypes.c_void_p, [ctypes.c_void_p], True),
    "rci_option_keys": (ctypes.c_void_p, [], True),
    "rci_request": (
        ctypes.c_void_p,
        [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_char_p, ctypes.c_void_p, ctypes.c_size_t],
        True,
    ),
    "rci_request_with": (
        ctypes.c_void_p,
        [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_char_p, ctypes.c_char_p, ctypes.c_char_p],
        True,
    ),
    "rci_get": (ctypes.c_void_p, [ctypes.c_char_p, ctypes.c_char_p], True),
    "rci_http3_get": (
        ctypes.c_void_p,
        [ctypes.c_char_p, ctypes.c_char_p, ctypes.c_char_p, ctypes.c_char_p],
        True,
    ),
    "rci_client_last_headers": (ctypes.c_void_p, [ctypes.c_void_p], True),
    "rci_client_activity": (ctypes.c_void_p, [ctypes.c_void_p], True),
    "rci_load_fingerprints": (ctypes.c_void_p, [ctypes.c_char_p], True),
    "rci_last_error": (ctypes.c_char_p, [], False),
    "rci_string_free": (None, [ctypes.c_void_p], False),
    # ABI 3
    "rci_request_stream": (
        ctypes.c_void_p,
        [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_char_p, ctypes.c_char_p, ctypes.c_char_p,
         ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p],
        True,
    ),
    # ABI 7
    "rci_request_stream_with_options": (
        ctypes.c_void_p,
        [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_char_p, ctypes.c_char_p,
         ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p],
        True,
    ),
    "rci_websocket_open": (ctypes.c_void_p, [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_char_p], True),
    "rci_websocket_send": (ctypes.c_void_p, [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t, ctypes.c_int], True),
    "rci_websocket_recv": (ctypes.c_void_p, [ctypes.c_void_p], True),
    "rci_websocket_close": (ctypes.c_void_p, [ctypes.c_void_p], True),
    # ABI 5
    "rci_websocket_send_kind": (
        ctypes.c_void_p,
        [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t, ctypes.c_char_p],
        True,
    ),
    "rci_websocket_close_with": (
        ctypes.c_void_p,
        [ctypes.c_void_p, ctypes.c_uint16, ctypes.c_char_p],
        True,
    ),
    "rci_http3_stream": (
        ctypes.c_void_p,
        [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_char_p, ctypes.c_char_p, ctypes.c_char_p,
         ctypes.c_char_p, ctypes.c_char_p, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p],
        True,
    ),
    "rci_websocket_open_with_callbacks": (
        ctypes.c_void_p,
        [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_char_p, ctypes.c_char_p,
         ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p],
        True,
    ),
    "rci_websocket_run": (ctypes.c_void_p, [ctypes.c_void_p], True),
    "rci_websocket_open_with_options": (
        ctypes.c_void_p,
        [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_char_p, ctypes.c_char_p],
        True,
    ),
    # ABI 4
    "rci_request_with_options": (
        ctypes.c_void_p,
        [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_char_p, ctypes.c_char_p],
        True,
    ),
    "rci_client_cookies": (ctypes.c_void_p, [ctypes.c_void_p], True),
    "rci_client_set_cookie": (ctypes.c_void_p, [ctypes.c_void_p, ctypes.c_char_p], True),
    "rci_client_delete_cookies": (ctypes.c_void_p, [ctypes.c_void_p, ctypes.c_char_p], True),
    "rci_cookie_header": (ctypes.c_void_p, [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_char_p], True),
    "rci_form_boundary": (ctypes.c_void_p, [ctypes.c_char_p, ctypes.c_char_p], True),
    "rci_client_options": (ctypes.c_void_p, [ctypes.c_void_p], True),
    "rci_client_terminate": (ctypes.c_void_p, [ctypes.c_void_p], True),
    "rci_client_reset_terminate": (ctypes.c_void_p, [ctypes.c_void_p], True),
    # ABI 5
    "rci_request_upload": (
        ctypes.c_void_p,
        [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_char_p, ctypes.c_char_p,
         ctypes.c_void_p, ctypes.c_void_p],
        True,
    ),
    "rci_request_start": (
        ctypes.c_void_p,
        [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_char_p, ctypes.c_char_p],
        False,
    ),
    "rci_request_poll": (ctypes.c_void_p, [ctypes.c_void_p], True),
    "rci_request_wait": (ctypes.c_void_p, [ctypes.c_void_p, ctypes.c_uint64], True),
    "rci_request_job_free": (None, [ctypes.c_void_p], False),
    # ABI 6
    "rci_tls_connect": (
        ctypes.c_void_p,
        [ctypes.c_char_p, ctypes.c_char_p, ctypes.c_ushort, ctypes.c_char_p, ctypes.c_char_p],
        False,
    ),
    "rci_tls_connect_with_ca": (
        ctypes.c_void_p,
        [ctypes.c_char_p, ctypes.c_char_p, ctypes.c_ushort, ctypes.c_char_p,
         ctypes.c_char_p, ctypes.c_char_p],
        False,
    ),
    "rci_tls_read": (
        ctypes.c_int64,
        [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t],
        False,
    ),
    "rci_tls_write": (
        ctypes.c_int64,
        [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t],
        False,
    ),
    "rci_tls_shutdown": (None, [ctypes.c_void_p], False),
    "rci_tls_free": (None, [ctypes.c_void_p], False),
    "rci_ftp_get": (
        ctypes.c_void_p,
        [ctypes.c_char_p, ctypes.c_char_p, ctypes.c_char_p, ctypes.c_char_p, ctypes.c_char_p],
        True,
    ),
    "rci_protocol_run": (
        ctypes.c_void_p,
        [ctypes.c_char_p, ctypes.c_char_p, ctypes.c_char_p, ctypes.c_char_p],
        True,
    ),
    # ABI 12
    "rci_provider_list": (ctypes.c_void_p, [], True),
    "rci_provider_remove": (ctypes.c_void_p, [ctypes.c_char_p], True),
    "rci_provider_refresh": (ctypes.c_void_p, [], True),
    "rci_provider_of": (ctypes.c_void_p, [ctypes.c_char_p], True),
    "rci_libraries": (ctypes.c_void_p, [], True),
    "rci_library_records": (ctypes.c_void_p, [ctypes.c_char_p], True),
    "rci_library_version": (
        ctypes.c_void_p,
        [ctypes.c_char_p, ctypes.c_char_p],
        True,
    ),
    "rci_client_direct_queries": (ctypes.c_void_p, [ctypes.c_void_p], True),
    "rci_client_new_from_pool": (
        ctypes.c_void_p,
        [ctypes.c_char_p, ctypes.c_char_p, ctypes.c_char_p, ctypes.c_char_p],
        False,
    ),
    # ABI 14
    "rci_profile_install": (ctypes.c_void_p, [ctypes.c_char_p], True),
    "rci_profile_register": (ctypes.c_void_p, [ctypes.c_char_p, ctypes.c_char_p], True),
    "rci_session_open": (
        ctypes.c_void_p,
        [ctypes.c_char_p, ctypes.c_char_p, ctypes.c_char_p, ctypes.c_char_p],
        False,
    ),
    "rci_session_send": (ctypes.c_void_p, [ctypes.c_void_p, ctypes.c_char_p], True),
    "rci_session_send_nl": (ctypes.c_void_p, [ctypes.c_void_p, ctypes.c_char_p], True),
    "rci_session_recv": (ctypes.c_void_p, [ctypes.c_void_p, ctypes.c_int64], True),
    "rci_session_take": (ctypes.c_void_p, [ctypes.c_void_p, ctypes.c_uint32], True),
    "rci_session_take_line": (ctypes.c_void_p, [ctypes.c_void_p], True),
    "rci_session_starttls": (ctypes.c_void_p, [ctypes.c_void_p, ctypes.c_char_p], True),
    "rci_session_close": (None, [ctypes.c_void_p], False),
    "rci_tls_info": (ctypes.c_void_p, [ctypes.c_void_p], True),
    "rci_profile_headers_after_negotiation": (
        ctypes.c_void_p,
        [ctypes.c_char_p, ctypes.c_int64],
        True,
    ),
}


def library_name() -> str:
    if sys.platform == "darwin":
        return LIB_NAMES["darwin"]
    if os.name == "nt":
        return LIB_NAMES["win32"]
    return LIB_NAMES["linux"]


def _candidate_dirs() -> list[str]:
    here = os.path.abspath(os.path.dirname(__file__))
    # In a release archive this file sits at <root>/python/, next to lib/ and
    # include/. Inside the repository it sits at bindings/ffi/python/, so the
    # build output is three levels up.
    return [
        os.path.join(here, "..", "lib"),
        os.path.join(here, "lib"),
        os.path.join(here, "..", "..", "..", "target", "release"),
        here,
    ]


def find_library(path: Optional[str] = None) -> tuple[str, Optional[str]]:
    """Locate the shared library. Returns (library path, rci.h path or None).

    `path` wins; then $RCI_LIB; then the release-archive layout, then a
    `cargo build` inside the repository.
    """
    name = library_name()
    explicit = path or os.environ.get("RCI_LIB")
    if explicit:
        if os.path.isdir(explicit):
            explicit = os.path.join(explicit, name)
        if not os.path.exists(explicit):
            raise FileNotFoundError(f"no shared library at {explicit}")
        header = _header_next_to(explicit)
        return explicit, header
    for directory in _candidate_dirs():
        candidate = os.path.join(directory, name)
        if os.path.exists(candidate):
            return candidate, _header_next_to(candidate)
    raise FileNotFoundError(
        f"{name} not found; set RCI_LIB or pass Library(path=...). Searched: "
        + ", ".join(_candidate_dirs())
    )


def _header_next_to(library: str) -> Optional[str]:
    root = os.path.dirname(os.path.abspath(library))
    here = os.path.abspath(os.path.dirname(__file__))
    for candidate in (
        os.path.join(root, "include", "rci.h"),
        os.path.join(root, "..", "include", "rci.h"),
        os.path.join(root, "rci.h"),
        os.path.join(root, "..", "rci.h"),
        # A `cargo build` inside the repository: the header is next to the
        # binding crate, not next to target/release/.
        os.path.join(here, "..", "rci.h"),
        os.path.join(here, "..", "..", "..", "include", "rci.h"),
    ):
        if os.path.exists(candidate):
            return os.path.normpath(candidate)
    return None


# ---------------------------------------------------------------------------
# Library
# ---------------------------------------------------------------------------


class Library:
    """The loaded shared library, with ctypes signatures applied to every declared function.

    `path` accepts a library file, the archive's `lib/` directory, or a
    directory containing both the library and `include/rci.h`.
    """

    def __init__(self, path: Optional[str] = None, loader: Any = None) -> None:
        library_path, header = find_library(path)
        self.path = library_path
        self.header = header
        self.dll = (loader or ctypes.CDLL)(library_path)
        self.signatures = parse_header(open(header, encoding="utf-8").read()) \
            if header else dict(_BUILTIN_SIGNATURES)
        self._bind()
        self.check_abi()
        self.check_named_option_keys()

    def _bind(self) -> None:
        """Apply a signature to every function the header declares.

        The header is the source of truth, so a function it declares but the
        loaded library does not export is a version mismatch worth refusing
        now, not an AttributeError on the caller's first request.
        """
        missing = []
        for name, (restype, argtypes, _owned) in self.signatures.items():
            try:
                function = getattr(self.dll, name)
            except AttributeError:
                missing.append(name)
                continue
            function.restype = restype
            function.argtypes = argtypes
        if missing:
            raise RciError(
                f"library at {self.path} does not export: {', '.join(sorted(missing))}"
            )

    def check_abi(self) -> None:
        """Refuse to run against a library with a different ABI generation."""
        version = self.dll.rci_version()
        if version < ABI_VERSION:
            raise RciError(
                f"library at {self.path} has ABI {version}, this binding needs "
                f"{ABI_VERSION} or newer"
            )

    # -- string ownership ---------------------------------------------------
    def _take(self, pointer: Optional[int]) -> Any:
        """Read a JSON string the library returned, then release it."""
        if not pointer:
            raise RciError("library returned a null string")
        try:
            return json.loads(ctypes.string_at(pointer).decode("utf-8"))
        finally:
            self.dll.rci_string_free(pointer)

    def _take_text(self, pointer: Optional[int]) -> str:
        if not pointer:
            raise RciError("library returned a null string")
        try:
            return ctypes.string_at(pointer).decode("utf-8")
        finally:
            self.dll.rci_string_free(pointer)

    def _last_error(self) -> str:
        text = self.dll.rci_last_error()
        return text.decode("utf-8") if text else "unknown error"

    # -- library-wide queries ----------------------------------------------
    @property
    def version(self) -> int:
        return int(self.dll.rci_version())

    def targets(self) -> list[str]:
        """The 48 curl-impersonate preset names."""
        return self._take(self.dll.rci_targets())

    def profiles(self) -> list[str]:
        """Every selectable name: presets plus fingerprint-library records."""
        return self._take(self.dll.rci_profiles())

    def profile_info(self, name: str) -> dict[str, Any]:
        reply = self._take(self.dll.rci_profile_info(name.encode()))
        if "error" in reply:
            raise RciError(reply["error"])
        return reply

    def option_keys(self) -> dict[str, list[str]]:
        """The option keys each entry point accepts (ABI 11).

        ``"handle"`` is what ``rci_client_new_with_options`` reads;
        ``"request"`` is what the options-carrying request entries read. A
        one-shot module call routes a keyword to the handle when it is in
        ``handle`` and not in ``request``. Both lists come from the ABI's own
        structs, so a key added to the library reaches a module call without
        this binding being updated.
        """
        return self._take(self.dll.rci_option_keys())

    def check_named_option_keys(self) -> None:
        """Refuse to run when the `handle` keys no longer include one this
        binding names.

        A rename in the ABI then fails here, at load, and not as a setting
        that is silently ignored on every request. `NAMED_OPTION_KEYS` is the
        set the constructor validates; `Client` and the module helpers spell
        these names, so a stale one is caught once rather than per call.
        """
        known = set(self.option_keys().get("handle", []))
        stale = [key for key in NAMED_OPTION_KEYS if key not in known]
        if stale:
            raise RciError(
                f"this binding names {', '.join(stale)}, which the library "
                f"(ABI {self.version}) does not accept"
            )

    def form_boundary(self, profile: str, style: Optional[str] = None) -> str:
        """The multipart boundary the profile's browser would use (ABI 9).

        `style` is `"webkit"`, `"firefox"`, or None for the profile's own
        `form_boundary`. Use this when a caller builds a `multipart/form-data`
        body itself: the boundary is part of the bytes a fingerprint sees.
        """
        reply = self._take(
            self.dll.rci_form_boundary(
                profile.encode(), style.encode() if style is not None else None
            )
        )
        if "error" in reply:
            raise RciError(reply["error"])
        return str(reply["boundary"])

    def profile(self, name: str) -> "Profile":
        return Profile(name, self.profile_info(name))

    # -- clients ------------------------------------------------------------
    def client(self, profile: str, **options: Any) -> "Client":
        return Client(profile, library=self, **options)

    def get(self, profile: str, url: str) -> "Response":
        return Response(self._take(self.dll.rci_get(profile.encode(), url.encode())), self)

    def http3_get(self, profile: str, addr: str, host: str, path: str) -> "Response":
        reply = self._take(
            self.dll.rci_http3_get(
                profile.encode(), addr.encode(), host.encode(), path.encode()
            )
        )
        return Response(reply, self)

    # -- ABI 6: non-HTTP protocols with the profile's ClientHello -----------
    def ftp_get(self, profile: str, url: str, user: Optional[str] = None,
                password: Optional[str] = None, ca_pem: Optional[str] = None) -> "Response":
        """Download a file over FTP/FTPS with the profile's fingerprint on both
        channels (curl_cffi has no equivalent: it inherits curl's FTP)."""
        reply = self._take(
            self.dll.rci_ftp_get(
                profile.encode(), url.encode(),
                user.encode() if user is not None else None,
                password.encode() if password is not None else None,
                ca_pem.encode() if ca_pem is not None else None,
            )
        )
        return Response(reply, self)

    def protocol_run(self, profile: str, url: str, action: Optional[Mapping[str, Any]] = None,
                     ca_pem: Optional[str] = None) -> "Response":
        """Run one SMTP/IMAP/POP3/LDAP/MQTT/RTSP exchange over the profile's TLS.

        `action` is the protocol's parameter object: SMTP
        `{"from":...,"to":[...],"subject":...,"body":...,"ehlo_name":...}`,
        IMAP/POP3 `{"command":"..."}`, everything else `{}` or None.
        """
        payload = json.dumps(dict(action)) if action else None
        reply = self._take(
            self.dll.rci_protocol_run(
                profile.encode(), url.encode(),
                payload.encode() if payload is not None else None,
                ca_pem.encode() if ca_pem is not None else None,
            )
        )
        return Response(reply, self)

    def tls_connect(self, profile: str, host: str, port: int, sni: Optional[str] = None,
                    alpn: Optional[Sequence[str]] = None,
                    ca_pem: Optional[str] = None) -> "TlsStream":
        """A bare TCP socket with the profile's TLS handshake on it.

        `alpn` is the ALPN list (`["smtp"]`); None keeps the profile's own
        browsers list, `[]` sends none. `ca_pem` (full PEM text) adds trust
        roots on top of the system store. Use it to speak a protocol this
        library does not implement (NNTP, DICT, ...) while keeping the
        ClientHello the preset sends.
        """
        alpn_json = json.dumps(list(alpn)) if alpn is not None else None
        if ca_pem is not None:
            pointer = self.dll.rci_tls_connect_with_ca(
                profile.encode(), host.encode(), port,
                (sni or host).encode(), alpn_json.encode() if alpn_json else None,
                ca_pem.encode(),
            )
        else:
            pointer = self.dll.rci_tls_connect(
                profile.encode(), host.encode(), port,
                (sni or host).encode(), alpn_json.encode() if alpn_json else None,
            )
        if not pointer:
            raise RciError(self._last_error())
        return TlsStream(self, pointer)  # type: ignore[arg-type]

    def load_fingerprints(self, document: Any) -> None:
        """Register a library-schema document for this process.

        `document` is JSON text, one record (dict), or a list of records.
        """
        if isinstance(document, (dict, list)):
            text = json.dumps(document)
        else:
            text = str(document)
        reply = self._take(self.dll.rci_load_fingerprints(text.encode()))
        if "error" in reply:
            raise RciError(reply["error"])

    # -- ABI 12: the fingerprint-library catalogue --------------------------
    def libraries(self) -> list[str]:
        """The fingerprint libraries this build embeds (`rci_libraries`, ABI 12)."""
        reply = self._take(self.dll.rci_libraries())
        return [str(name) for name in reply["libraries"]]

    def library_records(self, library: str) -> dict[str, Any]:
        """Every entry a library supplies, with the versions each one covers.

        The reply is `{"library","versions":[names],"entries":[...]}`; an
        unknown library is an error object with `kind == "unknown_library"`.
        """
        reply = self._take(self.dll.rci_library_records(library.encode()))
        if "error" in reply:
            _raise_error(reply)
        return reply

    def library_version(self, library: str, version: str) -> dict[str, Any]:
        """The entry covering `version` (`rci_library_version`, ABI 12)."""
        reply = self._take(self.dll.rci_library_version(library.encode(), version.encode()))
        if "error" in reply:
            _raise_error(reply)
        return reply

    # -- ABI 12: the provider registry ---------------------------------------
    def providers(self) -> list[dict[str, Any]]:
        """Every registered provider in priority order (`rci_provider_list`)."""
        return list(self._take(self.dll.rci_provider_list())["providers"])

    def provider_of(self, name: str) -> dict[str, Any]:
        """The provider a name resolves through (`rci_provider_of`, ABI 12)."""
        reply = self._take(self.dll.rci_provider_of(name.encode()))
        if "error" in reply:
            _raise_error(reply)
        return reply

    def remove_provider(self, provider_id: str) -> None:
        """Drop a run-time provider; a built-in one is locked and refused."""
        reply = self._take(self.dll.rci_provider_remove(provider_id.encode()))
        if "error" in reply:
            _raise_error(reply)

    def refresh_providers(self) -> dict[str, Any]:
        """Reload every run-time provider; the reply names what refreshed.

        `{"refreshed":[...],"errors":[...]}`
        """
        return self._take(self.dll.rci_provider_refresh())

    # -- ABI 12: a handle picked out of a version pool -----------------------
    def client_from_pool(self, library: str, rule: str = "newest",
                         min_version: Optional[str] = None,
                         max_version: Optional[str] = None) -> "Client":
        """A client whose profile is picked from `library`'s versions.

        `rule` is `"newest"`, `"random_shape"`, `"random_version"` or
        `"fixed"`. A None bound is "no bound"; an empty string is a bound no
        version satisfies, exactly as `rci.h` reads a NULL.
        """
        handle = self.dll.rci_client_new_from_pool(
            library.encode(), rule.encode(),
            min_version.encode() if min_version is not None else None,
            max_version.encode() if max_version is not None else None,
        )
        if not handle:
            raise RciError(self._last_error() or "rci_client_new_from_pool returned NULL")
        return Client.from_handle(self, handle, library)

    # -- ABI 14: caller-written records --------------------------------------
    def install_profile(self, document: Any) -> dict[str, Any]:
        """Install a caller-written ProfileSpec document (`rci_profile_install`).

        `document` is JSON text or a dict. The installed name is selectable
        with `client()`, `profile_info()` and `load_fingerprints()`'s
        `extends`. Returns the installed record.
        """
        text = json.dumps(document) if isinstance(document, Mapping) else str(document)
        reply = self._take(self.dll.rci_profile_install(text.encode()))
        if "error" in reply:
            _raise_error(reply)
        return reply

    def register_profile(self, name: str, base: str) -> dict[str, Any]:
        """Register `name` as another way to select `base` (`rci_profile_register`).

        The wire settings stay `base`'s; a built-in name or a registered one
        is refused.
        """
        reply = self._take(self.dll.rci_profile_register(name.encode(), base.encode()))
        if "error" in reply:
            _raise_error(reply)
        return reply

    def profile_headers_after_negotiation(self, profile: str,
                                          http3: bool = False) -> dict[str, Any]:
        """The header set a profile sends once a protocol is negotiated.

        `http3=True` asks for the HTTP/3 list; the reply's `http3` field is
        true only when one was actually returned. `{"http3":bool,
        "headers":[[name,value],...]}`
        """
        reply = self._take(self.dll.rci_profile_headers_after_negotiation(
            profile.encode(), 1 if http3 else 0))
        if "error" in reply:
            _raise_error(reply)
        return reply

    # -- ABI 14: a protocol session that stays open --------------------------
    def session_open(self, profile: str, kind: str, url: str,
                     sni: Optional[str] = None, ca_pem: Optional[str] = None) -> "ProtocolSession":
        """An SMTP/IMAP/POP3/LDAP/MQTT/RTSP conversation kept open across calls.

        Nothing is read at open: the server's greeting is the first `recv`.
        `sni` is the name the certificate is checked against (the URL's host
        otherwise); `ca_pem` adds trust roots on top of the system store.
        `kind` must be one the URL's scheme speaks (`smtp`/`imaps`/`pop3s`/
        `ldap`/`mqtts`/`rtsps` too), or the call is refused before a socket.
        """
        options: dict[str, Any] = {}
        if sni is not None:
            options["sni"] = sni
        if ca_pem is not None:
            options["ca_pem"] = ca_pem
        encoded = json.dumps(options) if options else None
        handle = self.dll.rci_session_open(
            profile.encode(), kind.encode(), url.encode(),
            encoded.encode() if encoded is not None else None,
        )
        if not handle:
            raise RciError(self._last_error() or "rci_session_open returned NULL")
        return ProtocolSession(self, handle, kind, url)


# ---------------------------------------------------------------------------
# Client
# ---------------------------------------------------------------------------


@dataclass
class RetryStrategy:
    """curl_cffi's `RetryStrategy`: how many times, how long, and how to grow.

    `delay` and `jitter` are seconds, as in curl_cffi. The binding expands the
    object into the ABI's `retry`, `retry_delay_ms`, `retry_jitter_ms` and
    `retry_backoff` keys.
    """

    count: int = 0
    delay: float = 0.0
    jitter: float = 0.0
    backoff: str = "linear"


class Client:
    """One profile's handle. Not thread-safe: one handle per thread.

    Keyword arguments become `rci_client_new_with_options` options and are
    validated by the library (an unknown key raises `RciError`):

        Client("chrome150", timeout_ms=10_000,
               headers=[("accept-language", "zh-CN")],
               follow_safe=True, proxy="socks5://127.0.0.1:1080")

    Any key `rci_client_new_with_options` accepts works here, including the
    fingerprint knobs (`ciphers`, `http2_settings`, `grease`, ...), `ja3`,
    `akamai`, `perk`, `retry`, `ca_pem` and `discard_cookies`.
    """

    def __init__(self, profile: str = "chrome", library: Optional[Library] = None,
                 raise_for_status: bool = False, **options: Any) -> None:
        """`profile` is the preset name; `impersonate=` is curl_cffi's name for
        the same argument and wins when both are given."""
        self._lib = library or default_library()
        if alias := options.pop("impersonate", None):
            profile = alias
        if profile is None:
            profile = "chrome"
        # curl_cffi's `Session(raise_for_status=True)`: every response raises
        # on a non-ok status. It is a client-side policy, so it is not sent to
        # the library.
        self._raise_for_status = raise_for_status
        self.profile = profile
        options = dict(options)
        retry = options.get("retry")
        if isinstance(retry, RetryStrategy):
            # curl_cffi's `_normalize_retry` raises `ValueError` for a bad
            # strategy; keep that exception class (policy, not translation),
            # then hand the strategy object to the ABI, which does the
            # expansion (`retry`/`retry_delay_ms`/`retry_jitter_ms`/`retry_backoff`).
            if retry.count < 0 or retry.delay < 0 or retry.jitter < 0:
                raise ValueError("retry count, delay and jitter must be >= 0")
            if retry.backoff not in ("linear", "exponential"):
                raise ValueError("retry backoff must be 'linear' or 'exponential'")
            options["retry"] = {
                "count": retry.count, "delay": retry.delay,
                "jitter": retry.jitter, "backoff": retry.backoff,
            }
        # curl_cffi accepts a callable for default_encoding too; the ABI takes
        # a label, so it is applied on the response side when the callable is
        # given (see Response.text).
        if callable(options.get("default_encoding")):
            self._encoding = options.pop("default_encoding")
        else:
            self._encoding = None
        # curl_cffi's `Session(verify=True)` reads REQUESTS_CA_BUNDLE; the ABI
        # takes the PEM, so the binding reads the variable here when the caller
        # named neither `ca_pem` nor an obvious opt-out.
        if "ca_pem" not in options:
            bundle = os.environ.get("REQUESTS_CA_BUNDLE") or os.environ.get("CURL_CA_BUNDLE")
            if bundle and os.path.isfile(bundle):
                with open(bundle, encoding="utf-8") as pem:
                    options["ca_pem"] = pem.read()
        options = _translate_curl_cffi_options(options, at_handle=True)
        self._ca_pem = options.get("ca_pem")
        payload = _options_json(options)
        handle = self._lib.dll.rci_client_new_with_options(
            profile.encode(), payload.encode() if payload else None
        )
        if not handle:
            raise RciError(self._lib._last_error())
        self._handle: Optional[int] = handle

    # -- requests -----------------------------------------------------------
    def request(
        self,
        method: str,
        url: str,
        headers: Optional[Iterable[Sequence[str]]] = None,
        body: Optional[bytes | str] = None,
        *,
        content: Any = None,
        **options: Any,
    ) -> "Response":
        """Send one request. `headers` is an iterable of (name, value) pairs
        (a mapping also works; a `None` value removes the header).

        `rci_request` takes a length-delimited byte body without per-request
        headers; when headers and a binary body come together this routes
        through `rci_request_with_options` (`body` + `body_hex: true`), which
        carries both, so no combination is refused.

        `content=` is curl_cffi's streaming upload: a binary file object or an
        iterable of bytes, sent while it is produced (see `request_upload`).
        Any other keyword (`params=`, `allow_redirects=`, `timeout_ms=`, ...)
        is a `rci_request_with_options` key, so curl_cffi's
        `client.get(url, params={...})` works unchanged. `stream=True` returns
        a `StreamResponse` over network chunks, exactly as curl_cffi's does.
        """
        self._check()
        stream = options.pop("stream", None)
        if stream:
            return self.stream(method, url, headers=headers, body=body, **options)
        if content is not None:
            if body is not None:
                raise ValueError("pass either body or content, not both")
            options = {"headers": headers, **options} if headers else dict(options)
            return self.request_upload(method, url, content, **options)
        if options:
            if body is not None:
                if isinstance(body, (bytes, bytearray, memoryview)):
                    options["body"] = bytes(body).hex()
                    options["body_hex"] = True
                else:
                    options["body"] = body
            if headers:
                options["headers"] = headers
            return self.request_options(method, url, **options)
        if headers and isinstance(body, (bytes, bytearray)) and body:
            # The ABI carries a binary body and per-request headers together
            # only through the options call.
            return self.request_options(method, url, body=bytes(body).hex(), body_hex=True, headers=headers)
        if headers or isinstance(body, str):
            return self.request_with_headers(method, url, headers, body)
        raw = body
        buffer = None
        if raw:
            buffer = ctypes.create_string_buffer(raw, len(raw))
        pointer = self._lib.dll.rci_request(
            self._handle,
            method.encode(),
            url.encode(),
            ctypes.cast(buffer, ctypes.c_void_p) if buffer else None,
            len(raw) if raw else 0,
        )
        return self._response(Response(self._lib._take(pointer), self._lib))

    def get(self, url: str, headers: Optional[Iterable[Sequence[str]]] = None,
            **options: Any) -> "Response":
        """curl_cffi's `client.get(url, params=...)`; `options` are the
        `rci_request_with_options` keys."""
        return self.request("GET", url, headers=headers, **options)

    def post(
        self,
        url: str,
        body: bytes | str | None = None,
        headers: Optional[Iterable[Sequence[str]]] = None,
        **options: Any,
    ) -> "Response":
        return self.request("POST", url, headers=headers, body=body, **options)

    def request_with_headers(
        self, method: str, url: str, headers: Optional[Iterable[Sequence[str]]],
        body: Optional[bytes | str] = None,
    ) -> "Response":
        """`rci_request_with`: per-request headers, NUL-terminated string body."""
        headers_json = json.dumps(_header_pairs(headers)) if headers else None
        text = body.decode("utf-8") if isinstance(body, (bytes, bytearray)) else body
        self._check()
        pointer = self._lib.dll.rci_request_with(
            self._handle, method.encode(), url.encode(),
            headers_json.encode() if headers_json is not None else None,
            text.encode() if text is not None else None,
        )
        return self._response(Response(self._lib._take(pointer), self._lib))

    def request_options(
        self, method: str, url: str, content: Any = None, **options: Any
    ) -> "Response":
        """`rci_request_with_options`: query params, JSON/form bodies, Basic auth,
        a per-request timeout or a redirect override.

            client.request_options("POST", url, json={"a": 1}, params=[("q", "x")])
            client.request_options("GET", url, params=[("page", "2")])

        `params`, `form` and `cookies` take a mapping or a sequence of pairs.
        A binary body is `body=` (lowercase hex) with `body_hex=True`, as
        curl_cffi's `data=` takes bytes. The response carries `ok`, `reason`,
        `elapsed_ms` and sizes in addition to the usual fields.
        `content=` takes bytes, text, a file object or an iterable of bytes and
        streams the body, so a large upload is never held in memory.

        curl_cffi's own spellings are translated here so the same call works:
        `timeout=` (seconds, or a `(connect, read)` pair), `data=` (dict, list,
        str or bytes), a dict `files=` / `extra_fp=`, `verify=` (a bool or a CA
        file path), `cert=` (a path or `(cert, key)` paths), and `quote=`.
        """
        if content is not None:
            if isinstance(content, (bytes, bytearray, memoryview)):
                options["body"] = bytes(content).hex()
                options["body_hex"] = True
            elif isinstance(content, str):
                options["body"] = content
            else:
                return self.request_upload(method, url, content, **options)
        # ABI 10: a `curl_cffi=` kwarg is the caller's raw curl_cffi arguments,
        # and the ABI translates them itself; otherwise translate here so the
        # historical per-kwarg spelling still works.
        if "curl_cffi" in options:
            self._check()
            payload = _options_json({key: value for key, value in options.items() if value is not None})
            pointer = self._lib.dll.rci_request_with_options(
                self._handle, method.encode(), url.encode(), payload.encode()
            )
            return self._response(Response(self._lib._take(pointer), self._lib))
        options = _translate_curl_cffi_options(options)
        self._check()
        payload = _options_json({key: value for key, value in options.items() if value is not None})
        pointer = self._lib.dll.rci_request_with_options(
            self._handle, method.encode(), url.encode(), payload.encode()
        )
        return self._response(Response(self._lib._take(pointer), self._lib))

    def request_upload(self, method: str, url: str, content: Any, **options: Any) -> "Response":
        """Upload `content` while it is produced (curl_cffi's iterable `content=`).

        `content` may be a binary file object (read with `.read(size)`), an
        iterable of bytes-like chunks, or a generator. Each piece is pulled on
        demand by `rci_request_upload`, so the body is never assembled in
        memory; HTTP/1.1 sends it chunked. `options` are the
        `request_options` keys, except a second body source (`body`, `json`,
        `form`, `files`, `http3`), which is refused.

        An async iterable cannot drive this synchronous callback; pass bytes
        from a worker thread instead.
        """
        if hasattr(content, "__aiter__"):
            raise TypeError(
                "an async iterable cannot drive a synchronous upload; "
                "collect it in a thread or pass a file object"
            )
        self._check()
        # `headers` may arrive as a mapping, including `None` values; the ABI
        # wants the sequence form.
        if own_headers := options.get("headers"):
            options["headers"] = _header_pairs(own_headers)
        clash = {"body", "body_hex", "json", "form", "files", "http3"} & options.keys()
        if clash:
            raise ValueError(
                f"{', '.join(sorted(clash))} cannot be combined with a streaming upload: "
                "the body comes from content"
            )
        read = getattr(content, "read", None)
        if callable(read):
            chunk_size = 64 * 1024

            def file_chunks():
                while True:
                    piece = read(chunk_size)
                    if not piece:
                        return
                    yield piece

            chunks: Iterator[Any] = file_chunks()
        else:
            chunks = iter(content)

        failure: list[BaseException] = []

        def next_chunk(_userdata, buffer, capacity):
            # ctypes calls this synchronously on the thread inside the C ABI.
            try:
                while True:
                    piece = next(chunks)
                    if isinstance(piece, str):
                        piece = piece.encode("utf-8")
                    piece = bytes(piece)
                    if not piece:
                        continue
                    if len(piece) > capacity:
                        raise ValueError(
                            f"an upload chunk is {len(piece)} bytes, over the "
                            f"{capacity}-byte callback buffer"
                        )
                    ctypes.memmove(buffer, piece, len(piece))
                    return len(piece)
            except StopIteration:
                return 0
            except BaseException as error:  # noqa: BLE001 - reported to the caller
                failure.append(error)
                return -1

        callback = _READ_CALLBACK(next_chunk)
        payload = _options_json({key: value for key, value in options.items() if value is not None})
        pointer = self._lib.dll.rci_request_upload(
            self._handle,
            method.encode(),
            url.encode(),
            payload.encode() if payload else None,
            callback,
            None,
        )
        reply = self._lib._take(pointer)
        if failure:
            raise failure[0]
        return self._response(Response(reply, self._lib))

    # -- introspection -------------------------------------------------------
    def last_headers(self) -> list[list[str]]:
        self._check()
        return self._lib._take(self._lib.dll.rci_client_last_headers(self._handle))

    def activity(self) -> dict[str, list[str]]:
        self._check()
        return self._lib._take(self._lib.dll.rci_client_activity(self._handle))

    def terminate(self) -> None:
        """Stop an in-flight request (curl_cffi's `Session.terminate`)."""
        self._check()
        self._lib._take(self._lib.dll.rci_client_terminate(self._handle))

    def reset_terminate(self) -> None:
        """Clear the terminate flag so the handle can send again."""
        self._check()
        self._lib._take(self._lib.dll.rci_client_reset_terminate(self._handle))

    def head(self, url: str, **options: Any) -> "Response":
        """curl_cffi's `Session.head`."""
        return self.request_options("HEAD", url, **options)

    def put(self, url: str, content: Any = None, **options: Any) -> "Response":
        return self._body_call("PUT", url, content, options)

    def delete(self, url: str, content: Any = None, **options: Any) -> "Response":
        return self._body_call("DELETE", url, content, options)

    def patch(self, url: str, content: Any = None, **options: Any) -> "Response":
        return self._body_call("PATCH", url, content, options)

    def options_http(self, url: str, **options: Any) -> "Response":
        """The HTTP OPTIONS verb; `options()` is the handle's recorded options."""
        return self.request_options("OPTIONS", url, **options)

    def _body_call(self, method: str, url: str, content: Any, options: dict[str, Any]) -> "Response":
        if isinstance(content, (bytes, bytearray, memoryview)):
            options["body"] = bytes(content).hex()
            options["body_hex"] = True
        elif isinstance(content, str):
            options["body"] = content
        return self.request_options(method, url, **options)

    def stream(self, method: str, url: str, headers: Optional[Iterable[Sequence[str]]] = None,
               body: Optional[str] = None, **options: Any) -> "StreamResponse":
        """Send one request and hand the response to the caller piece by piece
        (curl_cffi's `stream=True`).

        `rci_request_stream` reports the head once and then the body in 64 KiB
        chunks. This binding drives it synchronously and buffers each piece
        as it arrives; the chunks are real network reads, not a slice of an
        already-buffered body. Use `iter_content`/`iter_lines` or `content`.

        `options` beyond the head/body pair (`params=`, `timeout_ms=`, ...) go
        through the ABI 7 streaming entry, which carries them while still
        handing each network chunk straight back; a stream never falls back to
        buffering the whole body. `RequestOptions.headers` may carry a `None`
        value, so a dict works too.
        """
        self._check()
        headers_json = json.dumps(_header_pairs(headers)) if headers else None
        chunks: list[bytes] = []
        head: dict[str, Any] = {}
        failure: list[BaseException] = []

        def on_head(_userdata: Any, status: int, version: bytes, url_text: bytes, headers_text: bytes) -> None:
            head.update(status=status, version=(version or b"").decode(), url=(url_text or b"").decode())
            if headers_text:
                try:
                    head["headers"] = json.loads(headers_text)
                except json.JSONDecodeError:
                    head["headers"] = []
            else:
                head["headers"] = []

        def on_chunk(_userdata: Any, pointer: Any, length: int) -> int:
            if length:
                chunks.append(ctypes.string_at(pointer, length))
            return 0

        head_callback = _HEAD_CALLBACK(on_head)
        chunk_callback = _CHUNK_CALLBACK(on_chunk)
        try:
            if options:
                # Per-request options (params, json/form, timeout, ...) ride the
                # ABI 7 streaming entry, so the chunks are still the network's.
                payload = _options_json({key: value for key, value in options.items() if value is not None})
                if headers:
                    merged = json.loads(payload) if payload else {}
                    merged["headers"] = json.loads(headers_json)
                    payload = json.dumps(merged)
                if body is not None:
                    merged = json.loads(payload) if payload else {}
                    merged["body"] = body
                    payload = json.dumps(merged)
                reply = self._lib._take(self._lib.dll.rci_request_stream_with_options(
                    self._handle, method.encode(), url.encode(),
                    payload.encode() if payload else None,
                    head_callback, chunk_callback, None,
                ))
            else:
                reply = self._lib._take(self._lib.dll.rci_request_stream(
                    self._handle, method.encode(), url.encode(),
                    headers_json.encode() if headers_json else None,
                    body.encode() if body is not None else None,
                    head_callback, chunk_callback, None,
                ))
        except BaseException as error:  # noqa: BLE001 - re-raised below
            failure.append(error)
            reply = {}
        if failure:
            raise failure[0]
        if "error" in reply:
            _raise_error(reply)
        return StreamResponse(
            head, chunks, self._lib, parsed_cookies=reply.get("cookies"), statistics=reply,
        )

    def http3_stream(self, addr: str, method: str, host: str, path: str,
                     headers: Optional[Iterable[Sequence[str]]] = None,
                     body: Optional[str] = None) -> "StreamResponse":
        """Send an HTTP/3 request and hand the response to the caller as it
        arrives (curl_cffi's `http_version="v3"` with `stream=True`)."""
        self._check()
        headers_json = json.dumps([[str(n), str(v)] for n, v in headers]) if headers else None
        chunks: list[bytes] = []
        head: dict[str, Any] = {}

        def on_head(_userdata: Any, status: int, version: bytes, url_text: bytes, headers_text: bytes) -> None:
            head.update(status=status, version=(version or b"").decode(), url=(url_text or b"").decode())
            try:
                head["headers"] = json.loads(headers_text) if headers_text else []
            except json.JSONDecodeError:
                head["headers"] = []

        def on_chunk(_userdata: Any, pointer: Any, length: int) -> int:
            if length:
                chunks.append(ctypes.string_at(pointer, length))
            return 0

        head_callback = _HEAD_CALLBACK(on_head)
        chunk_callback = _CHUNK_CALLBACK(on_chunk)
        reply = self._lib._take(self._lib.dll.rci_http3_stream(
            self._handle, addr.encode(), method.encode(), host.encode(), path.encode(),
            headers_json.encode() if headers_json else None,
            body.encode() if body is not None else None,
            head_callback, chunk_callback, None,
        ))
        if "error" in reply:
            _raise_error(reply)
        head.update(reply)
        head.setdefault("chunks", chunks)
        return StreamResponse(
            head, chunks, self._lib, parsed_cookies=reply.get("cookies"), statistics=reply,
        )

    def start(self, method: str, url: str, **options: Any) -> "Job":
        """Start a request on the library's own thread (rci_request_start).

        Returns a `Job`; `job.wait()` blocks, `job.poll()` is `None` while it
        runs. This is the primitive an async wrapper drives without blocking.
        """
        self._check()
        payload = _options_json(options)
        job = self._lib.dll.rci_request_start(
            self._handle, method.encode(), url.encode(), payload.encode() if payload else None
        )
        if not job:
            raise RciError("rci_request_start returned NULL")
        return Job(self._lib, job)

    def ws_connect(
        self,
        url: str,
        headers: Optional[Iterable[Sequence[str]]] = None,
        on_open: Optional[Callable[[], None]] = None,
        on_message: Optional[Callable[["Message"], None]] = None,
        on_error: Optional[Callable[[str], None]] = None,
        on_close: Optional[Callable[[int, str], None]] = None,
        on_data: Optional[Callable[[str, bytes], None]] = None,
        **options: Any,
    ) -> "WebSocket":
        """curl_cffi's `ws_connect`: open a WebSocket through the handle's
        emulated client, so the upgrade carries the profile's ClientHello.

        `options` are the connection-level keys `rci_websocket_open_with_options`
        accepts: `cookies`, `auth`, `bearer`, `params`, `timeout_ms`,
        `interface`, `proxy`, `proxy_auth`, `protocols`, `max_message_size`,
        `max_frame_size`, and the buffer-size and `accept_unmasked_frames` knobs.
        The `on_*` callbacks are registered with the handshake and run by
        `WebSocket.run_forever()`; they fire on the thread that calls it.
        """
        self._check()
        headers_json = json.dumps([[str(n), str(v)] for n, v in headers]) if headers else None
        options_json = json.dumps({key: value for key, value in options.items() if value is not None}) if options else None
        socket = WebSocket(self, url, on_data)
        has_callbacks = any(callback is not None for callback in (on_open, on_message, on_error, on_close, on_data))
        if has_callbacks:
            # The callables and the ctypes wrappers must outlive the call:
            # the ABI stores the raw function pointers on the handle, and a
            # collected CFUNCTYPE object leaves a dangling pointer.
            socket._callbacks = (on_open, on_message, on_error, on_close, on_data)
            callbacks = socket._make_callbacks(on_open, on_message, on_error, on_close)
            socket._ctypes_callbacks = callbacks
            reply = self._lib._take(self._lib.dll.rci_websocket_open_with_callbacks(
                self._handle, url.encode(),
                headers_json.encode() if headers_json else None,
                options_json.encode() if options_json else None,
                *callbacks, None,
            ))
        else:
            reply = self._lib._take(self._lib.dll.rci_websocket_open_with_options(
                self._handle, url.encode(),
                headers_json.encode() if headers_json else None,
                options_json.encode() if options_json else None,
            ))
        if reply:
            raise RciError(str(reply.get("error", "the handshake failed")))
        return socket

    def options(self) -> dict[str, Any]:
        """The options this handle was built from (`rci_client_options`)."""
        self._check()
        return self._lib._take(self._lib.dll.rci_client_options(self._handle))["options"]

    def cookies(self) -> list[dict[str, Any]]:
        """The cookie jar: name/value/domain/path/secure/http_only/expires."""
        self._check()
        return self._lib._take(self._lib.dll.rci_client_cookies(self._handle))["cookies"]

    @property
    def cookie_jar(self) -> "ClientCookies":
        """curl_cffi's `session.cookies`: a mapping from name to value.

        `session.cookies["sid"]` is the value; `get(name, domain=, path=)`
        narrows to one scope, as curl_cffi's `Cookies.get` does. The full
        attribute rows stay available through `cookies()`.
        """
        return ClientCookies(self)

    def cookie(self, name: str, default: Any = None, domain: Optional[str] = None,
               path: Optional[str] = None) -> Any:
        """curl_cffi's `Cookies.get(name, default, domain, path)`."""
        return self.cookie_jar.get(name, default, domain=domain, path=path)

    def set_cookie(
        self,
        name: str,
        value: str,
        *,
        domain: str = "",
        path: str = "/",
        secure: bool = False,
        http_only: bool = False,
        expires: int = 0,
    ) -> None:
        """Add or replace one cookie in the jar (curl's COOKIELIST write form)."""
        self._check()
        payload = {
            "name": name, "value": value, "domain": domain, "path": path,
            "secure": secure, "http_only": http_only, "expires": expires,
        }
        self._lib._take(self._lib.dll.rci_client_set_cookie(self._handle, json.dumps(payload).encode()))

    def cookie_header(self, url: str, cookies: Any = None,
                      protocol: Optional[str] = None) -> list[str]:
        """The `Cookie` header values curl_cffi would send for `url` (ABI 8).

        The jar is scoped the RFC 6265 way, `cookies` (a mapping or pairs) is
        laid over it, and the whole set is in libcurl's last-in-first-out wire
        order (`c=3; b=2; a=1` for `{"a": 1, "b": 2, "c": 3}`). `protocol` is
        `"1.1"`, `"2"` or `"3"`; HTTP/2 and HTTP/3 split when the handle's
        `split_cookies` says so, and the default keeps one combined header.
        """
        self._check()
        options: dict[str, Any] = {}
        if cookies is not None:
            if isinstance(cookies, Mapping):
                options["cookies"] = [[str(k), str(v)] for k, v in cookies.items()]
            else:
                options["cookies"] = [[str(k), str(v)] for k, v in cookies]
        if protocol is not None:
            options["protocol"] = str(protocol)
        payload = json.dumps(options) if options else None
        reply = self._lib._take(self._lib.dll.rci_cookie_header(
            self._handle, url.encode(), payload.encode() if payload else None))
        return list(reply.get("headers", []))

    def delete_cookies(self, name: str | None = None, *, domain: str | None = None, path: str | None = None) -> int:
        """Remove cookies: one by name (all scopes, or an exact domain/path),
        or every cookie when `name` is None. Returns the count removed."""
        self._check()
        selector = {"all": True} if name is None else {"name": name}
        if name is not None and domain is not None:
            selector["domain"] = domain
        if name is not None and path is not None:
            selector["path"] = path
        reply = self._lib._take(self._lib.dll.rci_client_delete_cookies(self._handle, json.dumps(selector).encode()))
        return int(reply.get("removed", 0))

    def wire_profile(self) -> str:
        """The preset whose bytes this handle sends."""
        self._check()
        return self._lib._take_text(self._lib.dll.rci_client_profile(self._handle))

    def direct_queries(self) -> list[str]:
        """The names this handle handed to the system resolver (`rci_client_direct_queries`).

        A name here was resolved by the caller's own resolver, not through a
        DoH endpoint, which is what a fingerprint-aware resolver reports.
        """
        self._check()
        return list(self._lib._take(self._lib.dll.rci_client_direct_queries(self._handle))["names"])

    @classmethod
    def from_handle(cls, library: "Library", handle: Any, profile: str) -> "Client":
        """Wrap a handle a library entry point returned (`rci_client_new_from_pool`).

        The caller keeps every method; `profile` is the name the entry point
        reported, which for a pool pick is the entry it chose.
        """
        client = cls.__new__(cls)
        client._lib = library
        client.profile = profile
        client._raise_for_status = False
        client._encoding = None
        client._ca_pem = None
        client._handle = handle
        return client

    # -- lifecycle ------------------------------------------------------------
    def _response(self, response: "Response") -> "Response":
        """Apply the client's response-side policies (`raise_for_status`,
        a callable `default_encoding`)."""
        if self._encoding is not None:
            response._encoding_callable = self._encoding
        if self._raise_for_status:
            response.raise_for_status()
        return response

    def _check(self) -> None:
        if not self._handle:
            raise RciError("client is closed")

    def close(self) -> None:
        if self._handle:
            self._lib.dll.rci_client_free(self._handle)
            self._handle = None

    def __enter__(self) -> "Client":
        return self

    def __exit__(self, *_exc: Any) -> None:
        self.close()

    def __del__(self) -> None:
        # Best effort: a handle outliving the interpreter is not worth crashing over.
        try:
            self.close()
        except Exception:
            pass


# The six counters a streamed reply reports (ABI 13). `Response.elapsed_ms`,
# `download_size` and `response_size` read them through `StreamResponse.raw`,
# so a `stream=True` caller sees the same numbers a buffered one does.
_STREAM_STATISTICS = (
    "elapsed_ms", "download_size", "upload_size", "header_size",
    "response_size", "redirect_count",
)


def _is_utf8(body: bytes) -> bool:
    try:
        body.decode("utf-8")
    except UnicodeDecodeError:
        return False
    return True


def _json_path(value: Any, path: str) -> Any:
    """The subset of JSONPath curl_cffi accepts: `$`, `.key`, `["key"]`, `[n]`."""
    rest = path.strip()
    if rest.startswith("$"):
        rest = rest[1:]
    while rest:
        if rest.startswith("."):
            rest = rest[1:]
        if rest.startswith("["):
            end = rest.index("]")
            token = rest[1:end]
            key: Any = int(token) if token.isdigit() else token.strip("\"'")
            value = value[key]
            rest = rest[end + 1:]
            continue
        stop = len(rest)
        for mark in (".", "["):
            at = rest.find(mark)
            if at != -1:
                stop = min(stop, at)
        value = value[rest[:stop]]
        rest = rest[stop:]
    return value


def _options_json(options: Mapping[str, Any]) -> str:
    if not options:
        return ""
    payload = {}
    for key, value in options.items():
        if key == "curl_cffi":
            # ABI 10: the ABI translates the curl_cffi spellings itself, so a
            # binding passes the raw object through instead of pre-translating.
            payload["curl_cffi"] = value
        else:
            # `headers`/`params`/`form`/`cookies` travel as whatever the caller
            # gave (a dict, a pair list, or curl_cffi's `"Name: value"` lines);
            # the ABI (ABI 11) accepts all three shapes, so no flattening here.
            payload[key] = value
    return json.dumps(payload)


def _header_pairs(headers: Any) -> list[list[str]]:
    """`{"Name": "v"}`, `[("Name", "v")]` or `["Name: v"]` -> `[["Name", "v"]]`.

    A `None` value stays `None`, which the ABI reads as "remove this header"
    (curl_cffi's `headers={"Name": None}`).
    """
    if isinstance(headers, Mapping):
        return [[str(name), None if value is None else str(value)] for name, value in headers.items()]
    pairs: list[list[Any]] = []
    for item in headers:
        if isinstance(item, str):
            name, _, value = item.partition(":")
            pairs.append([name.strip(), value.strip()])
        else:
            name, value = item
            pairs.append([str(name), None if value is None else str(value)])
    return pairs


def _pair_list(value: Any) -> list[list[str]]:
    """A mapping or a sequence of pairs -> `[[name, value], ...]`."""
    if isinstance(value, Mapping):
        return [[str(name), str(item)] for name, item in value.items()]
    return [[str(name), str(item)] for name, item in value]


def _translate_curl_cffi_options(options: Mapping[str, Any], at_handle: bool = False) -> dict[str, Any]:
    """Reduce the Python-only parts of curl_cffi's arguments, then leave the
    rest to the ABI.

    ABI 10/11 translates curl_cffi's own spellings itself — `timeout` (seconds,
    or a `(connect, read)` pair), `verify` (bool or CA path), `cert` (a path or a
    `(cert, key)` pair), `http_version` (curl numbers or `"v1"` names),
    `form_boundary` (a bool), `quote`, `allow_redirects`/`follow`, and
    `extra_fp`'s field names — on both a handle and a request, whether they are
    top-level keys or nested under `curl_cffi`. So the binding only has to deal
    with the types a JSON boundary cannot carry:

    * `data=` / `files=` whose payload is Python `bytes` -> base64 / hex;
    * an `ExtraFingerprints` dataclass -> a plain dict;
    * a `CurlMime` multipart builder -> the ABI's `files` triples.

    Everything else passes through unchanged; the ABI is the authority on the
    keys and reports a typo as an error rather than a silent default.
    """
    out: dict[str, Any] = dict(options)

    # data=: curl_cffi takes a mapping / pair list (a urlencoded form), a str
    # (a text body), or bytes (a binary body). The type is Python's to know, so
    # the shape is decided here; the ABI's `curl_cffi` object has no `data` for
    # the top-level spelling.
    if "data" in out:
        data = out.pop("data")
        if isinstance(data, Mapping) or (isinstance(data, (list, tuple)) and data and isinstance(data[0], (list, tuple))):
            out.setdefault("form", _pair_list(data))
        elif isinstance(data, str):
            out.setdefault("body", data)
        elif isinstance(data, (bytes, bytearray, memoryview)):
            out.setdefault("body", bytes(data).hex())
            out.setdefault("body_hex", True)

    # files=: the ABI reads curl_cffi's `{"name": (file_name, bytes)}` mapping,
    # but a Python `bytes` payload has to travel as base64.
    if "files" in out and isinstance(out["files"], Mapping):
        converted = _translate_files(out["files"])
        if converted is not None:
            out["files"] = converted

    # extra_fp=: the ABI expands the field names; a dataclass is a Python type
    # it cannot see, so listener it to a dict here.
    if "extra_fp" in out:
        extra = out["extra_fp"]
        if extra is not None and not isinstance(extra, Mapping):
            out["extra_fp"] = {name: getattr(extra, name) for name in dir(extra) if not name.startswith("_")}

    # quote="": curl_cffi's default `""` means "encode params"; `False` means
    # the caller already did. An empty string and None are the ABI's default.
    if "quote" in out and out["quote"] is not False:
        out.pop("quote")

    # impersonate= is handled by Client(); a `default_headers` request key is
    # the ABI's `base_headers` inverse and is already accepted by name.
    return out


def _translate_files(files: Any) -> Any:
    if not isinstance(files, Mapping):
        return files  # already the ABI's triples
    triples: list[list[Any]] = []
    for name, value in files.items():
        if isinstance(value, (tuple, list)):
            file_name, payload = value[0], value[1]
            triples.append([str(name), _base64_bytes(payload), [str(file_name), "application/octet-stream"]])
        elif isinstance(value, str) and value.startswith("@"):
            triples.append([str(name), value, None])  # an @path the ABI streams
        elif isinstance(value, (bytes, bytearray)):
            triples.append([str(name), _base64_bytes(bytes(value)), [str(name), "application/octet-stream"]])
        else:
            triples.append([str(name), value, None])
    return triples


def _base64_bytes(payload: bytes) -> str:
    import base64
    return base64.b64encode(payload).decode("ascii")


# ---------------------------------------------------------------------------
# Profile and Response
# ---------------------------------------------------------------------------


class AsyncClient:
    """A `Client` whose requests do not block the event loop (curl_cffi's
    `AsyncSession`).

    The ABI's three-state job is the primitive: `rci_request_start` runs the
    request on the library's thread and `await request()` parks the coroutine
    on `rci_request_poll`, polled in an executor, so the loop keeps serving
    other tasks. The rest of the surface is the same as `Client`.
    """

    def __init__(self, profile: str = "chrome", library: Optional[Library] = None, **options: Any) -> None:
        self._client = Client(profile, library=library, **options)

    async def __aenter__(self) -> "AsyncClient":
        return self

    async def __aexit__(self, *_exc: Any) -> None:
        self.close()

    def close(self) -> None:
        self._client.close()

    async def stream(self, method: str, url: str, **options: Any) -> "StreamResponse":
        """`await client.stream(...)`: the same streamed response, in a thread."""
        loop = asyncio.get_running_loop()
        return await loop.run_in_executor(None, lambda: self._client.stream(method, url))

    async def ws_connect(self, url: str, headers: Optional[Iterable[Sequence[str]]] = None) -> "AsyncWebSocket":
        """curl_cffi's `AsyncSession.ws_connect`; the handshake runs in a thread."""
        loop = asyncio.get_running_loop()
        socket = await loop.run_in_executor(None, self._client.ws_connect, url, headers)
        return AsyncWebSocket(self, socket)

    async def request(self, method: str, url: str, **options: Any) -> "Response":
        """`await client.request("GET", url, ...)` — curl_cffi's `AsyncSession.request`."""
        client = self._client
        client._check()
        payload = _options_json(options)
        loop = asyncio.get_running_loop()
        job = client._lib.dll.rci_request_start(
            client._handle, method.encode(), url.encode(), payload.encode() if payload else None
        )
        if not job:
            raise RciError("rci_request_start returned NULL")

        def wait_once() -> "Response":
            # `rci_request_wait` blocks on a condition variable in the library,
            # so it runs in the executor: the event loop stays free, and there
            # is no 1 ms poll/sleep loop per request.
            pointer = client._lib.dll.rci_request_wait(job, 30_000)
            if pointer is None or pointer == 0:
                raise RciError("the job did not finish within 30 s")
            return Response(client._lib._take(pointer), client._lib)

        try:
            return await loop.run_in_executor(None, wait_once)
        finally:
            client._lib.dll.rci_request_job_free(job)

    async def request_options(self, method: str, url: str, content: Any = None, **options: Any) -> "Response":
        if content is not None:
            raise TypeError("an async client streams content in a thread; pass the body through options")
        return await self.request(method, url, **options)

    async def get(self, url: str, **options: Any) -> "Response":
        return await self.request("GET", url, **options)

    async def post(self, url: str, content: Any = None, **options: Any) -> "Response":
        if isinstance(content, (bytes, bytearray, memoryview)):
            options["body"] = bytes(content).hex()
            options["body_hex"] = True
        elif isinstance(content, str):
            options["body"] = content
        elif content is not None:
            raise TypeError("an async client takes a str or bytes body; use request_upload for streams")
        return await self.request("POST", url, **options)

    def cookies(self) -> list[dict[str, Any]]:
        return self._client.cookies()

    def set_cookie(self, name: str, value: str, **attributes: Any) -> None:
        self._client.set_cookie(name, value, **attributes)

    def delete_cookies(self, name: Optional[str] = None, **attributes: Any) -> int:
        return self._client.delete_cookies(name, **attributes)


class AsyncWebSocket:
    """A `WebSocket` whose blocking calls run in an executor (curl_cffi's
    `AsyncWebSocket`).

    `await ws.recv()` runs `rci_websocket_recv` in a worker thread, so the
    event loop keeps serving; the frame types are the same as `WebSocket`.
    """

    def __init__(self, client: "AsyncClient", socket: "WebSocket") -> None:
        self._client = client
        self._socket = socket

    async def _call(self, function: Any, *args: Any) -> Any:
        loop = asyncio.get_running_loop()
        return await loop.run_in_executor(None, function, *args)

    async def send(self, payload: str | bytes) -> None:
        await self._call(self._socket.send, payload)

    async def send_str(self, text: str) -> None:
        await self._call(self._socket.send_str, text)

    async def send_binary(self, payload: bytes) -> None:
        await self._call(self._socket.send_binary, bytes(payload))

    async def send_json(self, value: Any) -> None:
        await self._call(self._socket.send_json, value)

    async def ping(self, payload: bytes = b"") -> None:
        await self._call(self._socket.ping, bytes(payload))

    async def pong(self, payload: bytes = b"") -> None:
        await self._call(self._socket.pong, bytes(payload))

    async def recv(self) -> tuple[str, bytes]:
        return await self._call(self._socket.recv)

    async def recv_str(self) -> str:
        return await self._call(self._socket.recv_str)

    async def recv_json(self) -> Any:
        return await self._call(self._socket.recv_json)

    async def close(self, code: int = 1000, reason: str = "") -> None:
        await self._call(self._socket.close, code, reason)

    @property
    def close_code(self) -> Optional[int]:
        return self._socket.close_code

    @property
    def close_reason(self) -> Optional[str]:
        return self._socket.close_reason

    async def __aenter__(self) -> "AsyncWebSocket":
        return self

    async def __aexit__(self, *_exc: Any) -> None:
        await self.close()


class StreamResponse:
    """A `Response` whose body arrived as network chunks.

    It exposes the same helpers as `Response`; `chunks` keeps the pieces as
    they came off the wire, so `iter_content(chunk_size=0)` yields them
    without re-slicing.
    """

    def __init__(self, head: Mapping[str, Any], chunks: list[bytes], library: "Library",
                 parsed_cookies: Optional[list[dict[str, Any]]] = None,
                 statistics: Optional[Mapping[str, Any]] = None) -> None:
        body = b"".join(chunks)
        self.raw = {
            "status": head.get("status", 0),
            "version": head.get("version", ""),
            "url": head.get("url", ""),
            "headers": head.get("headers", []),
            "body": body,
            # The ABI's text rule applies here too: valid UTF-8 is text.
            "body_is_text": _is_utf8(body),
            "chunks": list(chunks),
            # ABI 11: the response's parsed `Set-Cookie` rows, when the
            # streaming entry reported them; the binding does not re-split.
            "cookies": parsed_cookies,
        }
        # ABI 13: the streamed entries report the same size and timing
        # counters the buffered ones do, so `Response.elapsed_ms` and
        # `response_size` read here exactly as they do after a whole-body
        # call.
        for key in _STREAM_STATISTICS:
            if statistics is not None and key in statistics:
                self.raw[key] = statistics[key]
        self._lib = library

    @property
    def chunks(self) -> list[bytes]:
        return list(self.raw["chunks"])

    def iter_content(self, chunk_size: int = 0, decode_unicode: bool = False) -> "Iterator[bytes]":
        """The chunks as they arrived; `chunk_size` re-slices them."""
        if chunk_size <= 0:
            yield from self.raw["chunks"]
        else:
            for chunk in self.raw["chunks"]:
                for start in range(0, len(chunk), chunk_size):
                    yield chunk[start:start + chunk_size]

    def iter_lines(self, chunk_size: int = 0, decode_unicode: bool = False, delimiter: Optional[bytes] = None) -> "Iterator[Any]":
        separator = delimiter if delimiter is not None else b"\n"
        for line in self.content.split(separator):
            yield line.decode("utf-8", "replace") if decode_unicode else line

    @property
    def body_is_text(self) -> bool:
        return bool(self.raw["body_is_text"])

    @property
    def content(self) -> bytes:
        return b"".join(self.raw["chunks"])

    @property
    def text(self) -> str:
        if self.body_is_text:
            return self.content.decode("utf-8")
        return self.content.decode("utf-8", "replace")

    def json(self, **kw: Any) -> Any:
        return json.loads(self.text, **kw)

    def header(self, name: str) -> Optional[str]:
        lowered = name.lower()
        for key, value in self.raw["headers"]:
            if key.lower() == lowered:
                return value
        return None

    status = property(lambda self: int(self.raw["status"]))
    version = property(lambda self: str(self.raw["version"]))
    url = property(lambda self: str(self.raw["url"]))

    # The same curl_cffi names `Response` carries.
    status_code = property(lambda self: int(self.raw["status"]))
    http_version = property(lambda self: {"HTTP/1.0": 10, "HTTP/1.1": 11, "HTTP/2.0": 20, "HTTP/3.0": 30}.get(str(self.raw["version"]), 0))

    # ABI 13 statistics, read exactly as `Response` reports them: `elapsed_ms`
    # is the same integer curl_cffi turns into `elapsed`, and `response_size`
    # is curl_cffi's `header_size + download_size`.
    elapsed_ms = property(lambda self: int(self.raw.get("elapsed_ms", 0)))
    download_size = property(lambda self: int(self.raw.get("download_size", 0)))
    upload_size = property(lambda self: int(self.raw.get("upload_size", 0)))
    header_size = property(lambda self: int(self.raw.get("header_size", 0)))
    response_size = property(
        lambda self: int(self.raw.get("response_size", 0))
        or int(self.raw.get("header_size", 0)) + int(self.raw.get("download_size", 0))
    )
    redirect_count = property(lambda self: int(self.raw.get("redirect_count", 0)))

    @property
    def elapsed(self) -> Any:
        """curl_cffi's `Response.elapsed` as a `timedelta`."""
        import datetime

        return datetime.timedelta(milliseconds=self.elapsed_ms)

    @property
    def headers(self) -> "ResponseHeaders":
        return ResponseHeaders(self.raw["headers"])

    @property
    def cookies(self) -> "ResponseCookies":
        return ResponseCookies(self.raw["headers"], self.raw.get("cookies"))

    @property
    def ok(self) -> bool:
        return 200 <= self.status < 400

    def __iter__(self) -> "Iterator[bytes]":
        return iter(self.raw["chunks"])

    def close(self) -> None:
        """curl_cffi's `Response.close()`. The stream is already fully read,
        so there is nothing to release; this keeps `with client.stream(...)`
        working."""
        return None

    def __enter__(self) -> "StreamResponse":
        return self

    def __exit__(self, *_exc: Any) -> None:
        self.close()


class Job:
    """A request running off the calling thread (`rci_request_start`)."""

    def __init__(self, library: "Library", handle: Any) -> None:
        self._lib = library
        self._handle = handle
        self._reply: Optional[Response] = None

    def poll(self) -> Optional["Response"]:
        """`None` while the request runs, the `Response` once it finished."""
        if self._reply is not None:
            return self._reply
        pointer = self._lib.dll.rci_request_poll(self._handle)
        if pointer is None or pointer == 0:
            return None
        self._reply = Response(self._lib._take(pointer), self._lib)
        return self._reply

    def wait(self, timeout: float = 30.0) -> "Response":
        """Block until the response is ready (ABI 10's `rci_request_wait`).

        The library does the waiting on a condition variable, so this binding
        no longer polls: a missed notify, a timer and a sleep are all gone.
        """
        if self._reply is not None:
            return self._reply
        deadline_ms = max(1, int(float(timeout) * 1000))
        pointer = self._lib.dll.rci_request_wait(self._handle, deadline_ms)
        if pointer is None or pointer == 0:
            raise RciError("the job did not finish within %.1f s" % timeout)
        self._reply = Response(self._lib._take(pointer), self._lib)
        return self._reply

    def free(self) -> None:
        """Release the job; a running request detaches and finishes unseen."""
        if self._handle is not None:
            self._lib.dll.rci_request_job_free(self._handle)
            self._handle = None

    def __enter__(self) -> "Job":
        return self

    def __exit__(self, *_exc: Any) -> None:
        self.free()


class WebSocket:
    """A WebSocket opened by `Client.ws_connect` (curl_cffi's `WebSocket`).

    The frames and the close code/reason come from the ABI's recv JSON; a
    close frame arrives as `{"kind":"close","close":{"code":...,"reason":...}}`.
    """

    def __init__(self, client: "Client", url: str = "", on_data: Optional[Callable[[str, bytes], None]] = None) -> None:
        self._client = client
        self._url = url
        self._on_data = on_data
        self.close_code: Optional[int] = None
        self.close_reason: Optional[str] = None
        # Kept alive for the socket's lifetime; see Client.ws_connect.
        self._callbacks: Any = None
        self._ctypes_callbacks: Any = None

    def _make_callbacks(
        self,
        on_open: Optional[Callable[[], None]],
        on_message: Optional[Callable[["Message"], None]],
        on_error: Optional[Callable[[str], None]],
        on_close: Optional[Callable[[int, str], None]],
    ) -> "tuple[Any, Any, Any, Any, Any, Any, Any, Any]":
        """The four ctypes callbacks the ABI stores on the handle."""
        names = {1: "text", 2: "binary", 3: "ping", 4: "pong", 5: "close"}

        def _on_open(_userdata: Any) -> None:
            if on_open is not None:
                on_open()

        def _on_message(_userdata: Any, kind: int, pointer: Any, length: int) -> None:
            payload = ctypes.string_at(pointer, length) if length else b""
            name = names.get(kind, "unknown")
            if on_message is not None:
                on_message(Message(name, payload))
            if self._on_data is not None:
                self._on_data(name, payload)

        def _on_error(_userdata: Any, text: Any) -> None:
            message = (text or b"").decode("utf-8", "replace")
            if on_error is not None:
                on_error(message)

        def _on_close(_userdata: Any, code: int, reason: Any) -> None:
            text = (reason or b"").decode("utf-8", "replace")
            self.close_code, self.close_reason = code, text
            if on_close is not None:
                on_close(code, text)

        return (
            _EVENT_CALLBACK(_on_open),
            _MESSAGE_CALLBACK(_on_message),
            _TEXT_CALLBACK(_on_error),
            _CLOSE_CALLBACK(_on_close),
        )

    def _recv(self) -> dict[str, Any]:
        reply = self._client._lib._take(self._client._lib.dll.rci_websocket_recv(self._client._handle))
        if "error" in reply:
            _raise_error(reply)
        if reply.get("kind") == "close" and isinstance(reply.get("close"), dict):
            self.close_code = int(reply["close"].get("code", 0))
            self.close_reason = reply["close"].get("reason")
        return reply

    def send(self, payload: str | bytes) -> None:
        """Send a text frame (`str`) or a binary one (`bytes`)."""
        binary = not isinstance(payload, str)
        data = payload.encode() if isinstance(payload, str) else bytes(payload)
        self._send_kind("binary" if binary else "text", data)

    def send_str(self, text: str) -> None:
        self._send_kind("text", text.encode())

    def send_binary(self, payload: bytes) -> None:
        self._send_kind("binary", bytes(payload))

    def send_json(self, value: Any) -> None:
        self.send_str(json.dumps(value))

    def ping(self, payload: bytes = b"") -> None:
        self._send_kind("ping", bytes(payload))

    def pong(self, payload: bytes = b"") -> None:
        self._send_kind("pong", bytes(payload))

    def _send_kind(self, kind: str, data: bytes) -> None:
        buffer = ctypes.create_string_buffer(data) if data else None
        pointer = ctypes.cast(buffer, ctypes.c_void_p) if buffer is not None else None
        reply = self._client._lib._take(self._client._lib.dll.rci_websocket_send_kind(
            self._client._handle, pointer, len(data), json.dumps({"kind": kind}).encode()))
        if reply:
            raise RciError(str(reply.get("error", "the frame was not sent")))

    def recv(self) -> tuple[str, bytes]:
        """The next `(kind, payload)`; kind is text, binary, ping, pong or close."""
        record = self._recv()
        body = record.get("body", "")
        payload = body.encode() if record.get("body_is_text", True) else bytes.fromhex(body)
        return str(record.get("kind", "unknown")), payload

    def recv_str(self) -> str:
        kind, payload = self.recv()
        if kind != "text":
            raise RciError(f"the next frame is {kind}, not text")
        return payload.decode()

    def recv_json(self) -> Any:
        return json.loads(self.recv_str())

    def close(self, code: int = 1000, reason: str = "") -> None:
        """Close with an RFC 6455 code and reason (curl_cffi's `close(code, reason)`)."""
        reply = self._client._lib._take(self._client._lib.dll.rci_websocket_close_with(
            self._client._handle, code, reason.encode() if reason else None))
        if reply:
            raise RciError(str(reply.get("error", "the close frame was not sent")))

    def run_forever(self) -> None:
        """Drive the socket until the peer closes (curl_cffi's `run_forever`).

        The `on_*` callbacks were registered by `ws_connect`; this runs the
        ABI's callback loop, so no Python polling thread is involved.
        """
        ran = self._client._lib._take(self._client._lib.dll.rci_websocket_run(self._client._handle))
        if ran and "error" in ran:
            raise RciError(str(ran["error"]))

    def __enter__(self) -> "WebSocket":
        return self

    def __exit__(self, *_exc: Any) -> None:
        self.close()


class Message:
    """One WebSocket frame, as `run_forever` reports it."""

    __slots__ = ("type", "data")

    def __init__(self, type_name: str, data: bytes) -> None:
        self.type = type_name
        self.data = data

    def __repr__(self) -> str:
        return f"Message({self.type!r}, {self.data!r})"

    def __eq__(self, other: object) -> bool:
        return isinstance(other, Message) and (self.type, self.data) == (other.type, other.data)

    def __hash__(self) -> int:
        return hash((self.type, self.data))

    def __enter__(self) -> "WebSocket":
        return self

    def __exit__(self, *_exc: Any) -> None:
        self.close()


class ResponseCookie:
    """One `Set-Cookie` cookie, with the attributes the header carried."""

    __slots__ = ("name", "value", "domain", "path", "secure", "http_only", "expires", "raw")

    def __init__(self, name: str, value: str, domain: str = "", path: str = "/", secure: bool = False,
                 http_only: bool = False, expires: Optional[int] = None, raw: str = "") -> None:
        self.name = name
        self.value = value
        self.domain = domain
        self.path = path
        self.secure = secure
        self.http_only = http_only
        self.expires = expires
        self.raw = raw

    @classmethod
    def parse(cls, header: str) -> "ResponseCookie":
        parts = [part.strip() for part in header.split(";")]
        name, _, value = parts[0].partition("=")
        cookie = cls(name.strip(), value.strip(), raw=header)
        for attribute in parts[1:]:
            key, _, val = attribute.partition("=")
            key = key.strip().lower()
            val = val.strip()
            if key == "domain":
                cookie.domain = val
            elif key == "path":
                cookie.path = val or "/"
            elif key == "secure":
                cookie.secure = True
            elif key == "httponly":
                cookie.http_only = True
            elif key in ("max-age", "expires"):
                # Max-Age wins; an HTTP-date is left as 0 (a session cookie)
                # unless it parses, because the ABI reports Unix time.
                try:
                    cookie.expires = int(val)
                except ValueError:
                    cookie.expires = cookie.expires or 0
        return cookie

    def __repr__(self) -> str:
        return f"ResponseCookie({self.name!r}, domain={self.domain!r}, path={self.path!r})"


class ResponseHeaders:
    """curl_cffi's `Response.headers`: a case-insensitive multi-dict view.

    `headers["content-type"]` is the first value with repeated values joined
    by `", "` (RFC 7230 §3.2.2, curl_cffi's rule); `get_list` returns every
    value; `multi_items` returns the pairs in arrival order.
    """

    __slots__ = ("_pairs",)

    def __init__(self, pairs: Iterable[Sequence[str]]) -> None:
        self._pairs = [(str(name), "" if value is None else str(value)) for name, value in pairs]

    def __getitem__(self, name: str) -> str:
        values = self.get_list(name)
        if not values:
            raise KeyError(name)
        return ", ".join(values)

    def get(self, name: str, default: Any = None) -> Any:
        values = self.get_list(name)
        return ", ".join(values) if values else default

    def get_list(self, name: str) -> list[str]:
        lowered = name.lower()
        return [value for key, value in self._pairs if key.lower() == lowered]

    def multi_items(self) -> list[tuple[str, str]]:
        return list(self._pairs)

    def keys(self) -> list[str]:
        seen: dict[str, None] = {}
        for key, _ in self._pairs:
            seen.setdefault(key, None)
        return list(seen)

    def items(self) -> list[tuple[str, str]]:
        return [(key, self[key]) for key in self.keys()]

    def __contains__(self, name: Any) -> bool:
        return bool(self.get_list(str(name)))

    def __iter__(self) -> "Iterator[str]":
        return iter(self.keys())

    def __len__(self) -> int:
        return len(self._pairs)

    def __eq__(self, other: Any) -> bool:
        if isinstance(other, ResponseHeaders):
            return self._pairs == other._pairs
        if isinstance(other, Mapping):
            return dict(self.items()) == dict(other.items())
        return NotImplemented

    def __repr__(self) -> str:
        return f"ResponseHeaders({dict(self.items())!r})"

    def as_dict(self) -> dict[str, str]:
        return dict(self.items())


class ClientCookies:
    """curl_cffi's `Session.cookies`: the handle's jar as a mapping.

    `session.cookies["sid"]` is the value; `get(name, domain=, path=)` picks
    one scope and raises `CookieConflict` (as curl_cffi does) when two
    different domains hold different values for the same name.
    """

    __slots__ = ("_client",)

    def __init__(self, client: "Client") -> None:
        self._client = client

    def _rows(self) -> list[dict[str, Any]]:
        return self._client.cookies()

    def __getitem__(self, name: str) -> str:
        value = self.get(name)
        if value is None:
            raise KeyError(name)
        return value

    def get(self, name: str, default: Any = None, domain: Optional[str] = None,
            path: Optional[str] = None) -> Any:
        value: Any = None
        matched_domain = ""
        for row in self._rows():
            if row.get("name") != name:
                continue
            if domain is not None and row.get("domain") != domain:
                continue
            if path is not None and row.get("path") != path:
                continue
            if (
                value is not None
                and not matched_domain.endswith(str(row.get("domain") or ""))
                and not str(row.get("domain") or "").endswith(matched_domain)
                and value != row.get("value")
            ):
                raise CookieConflict(
                    f"multiple cookies named {name!r} on {matched_domain!r} and "
                    f"{row.get('domain')!r}; pass domain="
                )
            value = row.get("value")
            matched_domain = str(row.get("domain") or "")
        return default if value is None else value

    def get_dict(self, domain: Optional[str] = None, path: Optional[str] = None) -> dict[str, str]:
        out: dict[str, str] = {}
        for row in self._rows():
            if domain is not None and row.get("domain") != domain:
                continue
            if path is not None and row.get("path") != path:
                continue
            out[row["name"]] = row["value"]
        return out

    def keys(self) -> list[str]:
        return [row["name"] for row in self._rows()]

    def __contains__(self, name: Any) -> bool:
        return self.get(str(name)) is not None

    def __iter__(self) -> "Iterator[str]":
        return iter(self.keys())

    def __len__(self) -> int:
        return len(self._rows())

    def __repr__(self) -> str:
        return f"ClientCookies({self.get_dict()!r})"


class ResponseCookies:
    """curl_cffi's `Response.cookies`: a mapping from name to cookie value.

    `cookies["sid"]` is the decoded value, as with curl_cffi's `Cookies`;
    `cookies.jar` is every `ResponseCookie` with its attributes.
    """

    __slots__ = ("jar",)

    def __init__(self, headers: Iterable[Sequence[str]], parsed: Optional[Iterable[Mapping[str, Any]]] = None) -> None:
        collected: dict[str, ResponseCookie] = {}
        if parsed is not None:
            # The native layer already parsed the Set-Cookie fields with its
            # RFC 6265 code (correct default path, Unix expiry, host_only);
            # prefer it so the binding does not re-implement the parse.
            for row in parsed:
                name = str(row.get("name", ""))
                if not name:
                    continue
                collected[name] = ResponseCookie(
                    name, str(row.get("value", "")),
                    domain=str(row.get("domain", "")), path=str(row.get("path", "/")),
                    secure=bool(row.get("secure", False)), http_only=bool(row.get("http_only", False)),
                    expires=int(row.get("expires", 0) or 0),
                )
        else:
            for key, value in headers:
                if str(key).lower() != "set-cookie":
                    continue
                cookie = ResponseCookie.parse("" if value is None else str(value))
                if cookie.name:
                    collected[cookie.name] = cookie
        self.jar = collected

    def __getitem__(self, name: str) -> str:
        return self.jar[name].value

    def get(self, name: str, default: Any = None) -> Any:
        cookie = self.jar.get(name)
        return default if cookie is None else cookie.value

    def cookie_of(self, name: str) -> Optional[ResponseCookie]:
        return self.jar.get(name)

    def get_dict(self) -> dict[str, str]:
        return {name: cookie.value for name, cookie in self.jar.items()}

    def keys(self) -> list[str]:
        return list(self.jar)

    def __contains__(self, name: Any) -> bool:
        return name in self.jar

    def __iter__(self) -> "Iterator[str]":
        return iter(self.jar)

    def __len__(self) -> int:
        return len(self.jar)

    def __repr__(self) -> str:
        return f"ResponseCookies({self.get_dict()!r})"


class TlsStream:
    """A TCP socket carrying the profile's TLS handshake (`rci_tls_connect`).

    A file-like object, so a caller can drive any protocol over it with
    `read`/`write`/`readline`. Iterating yields lines. `close()` sends
    `close_notify`; the socket is released either way.
    """

    def __init__(self, library: "Library", pointer: Any) -> None:
        self._lib = library
        self._pointer = pointer
        self._closed = False

    def read(self, size: int = -1) -> bytes:
        """Read up to `size` bytes; `-1` reads until the peer closes."""
        pieces: list[bytes] = []
        if size is None or size < 0:
            while True:
                piece = self._read_once(65536)
                if not piece:
                    break
                pieces.append(piece)
        else:
            remaining = size
            while remaining > 0:
                piece = self._read_once(min(remaining, 65536))
                if not piece:
                    break
                pieces.append(piece)
                remaining -= len(piece)
        return b"".join(pieces)

    def _read_once(self, capacity: int) -> bytes:
        buffer = ctypes.create_string_buffer(capacity)
        got = int(self._lib.dll.rci_tls_read(self._pointer, buffer, capacity))
        if got < 0:
            raise RciError(self._lib._last_error() or "TLS read failed")
        return buffer.raw[:got]

    def readline(self, limit: int = -1) -> bytes:
        """Read through the next `\\n` (or `limit` bytes)."""
        line = bytearray()
        while limit < 0 or len(line) < limit:
            piece = self._read_once(1)
            if not piece:
                break
            line += piece
            if piece == b"\n":
                break
        return bytes(line)

    def write(self, data: bytes | str) -> int:
        """Write all of `data`; a large write is sent in pieces."""
        payload = data.encode("utf-8") if isinstance(data, str) else bytes(data)
        sent = 0
        while sent < len(payload):
            chunk = payload[sent:]
            written = int(self._lib.dll.rci_tls_write(self._pointer, chunk, len(chunk)))
            if written < 0:
                raise RciError(self._lib._last_error() or "TLS write failed")
            if written == 0:
                raise RciError("TLS write accepted no bytes")
            sent += written
        return sent

    def flush(self) -> None:
        return None

    def __iter__(self) -> "Iterator[bytes]":
        while True:
            line = self.readline()
            if not line:
                return
            yield line

    def info(self) -> dict[str, Any]:
        """What this handshake negotiated (`rci_tls_info`, ABI 14).

        `{"version","alpn","cipher","sni","verified",
        "peer_certificate_sha256","peer_certificate_chain_sha256"}`. A closed
        stream answers the library's "the TLS stream is closed" error.
        """
        if self._closed:
            raise RciError("the TLS stream is closed")
        reply = self._lib._take(self._lib.dll.rci_tls_info(self._pointer))
        if "error" in reply:
            _raise_error(reply)
        return reply

    def close(self) -> None:
        if not self._closed:
            self._closed = True
            self._lib.dll.rci_tls_shutdown(self._pointer)
            self._lib.dll.rci_tls_free(self._pointer)

    def __enter__(self) -> "TlsStream":
        return self

    def __exit__(self, *_exc: Any) -> None:
        self.close()

    def __del__(self) -> None:
        try:
            if not self._closed:
                self._lib.dll.rci_tls_free(self._pointer)
        except Exception:  # noqa: BLE001 - interpreter shutdown is not worth crashing over
            pass


# The protocols `rci_session_open` speaks. The URL's scheme picks the TLS
# half: `smtp` is plain (upgraded with `starttls()`), `smtps` is TLS from the
# first byte, and `imaps`/`pop3s`/`ldaps`/`mqtts`/`rtsps` likewise.
SESSION_KINDS = ("smtp", "imap", "pop3", "ldap", "mqtt", "rtsp")


class ProtocolSession:
    """An SMTP/IMAP/POP3/LDAP/MQTT/RTSP conversation kept open across calls.

    The counterpart of `rci_protocol_run`, which runs one action per
    connection: this handle keeps the socket, the buffer and the TLS state,
    so a caller can send the second command, a paginated search, a subscribe.
    One handle, one thread. `close()` is idempotent.

    `send`/`send_line` write a line (`CRLF` appended); `send(None)` reads the
    reply to an earlier `send_line` without writing. `recv`/`take`/`take_line`
    return the ABI's chunk object (`{"bytes","length","hex","text","is_text"}`);
    `take_line` reads nothing from the socket, it reports what the server
    pushed past the last consumed byte.
    """

    def __init__(self, library: "Library", pointer: Any, kind: str, url: str) -> None:
        self._lib = library
        self._pointer: Optional[int] = pointer
        self.kind = kind
        self.url = url

    def _check(self) -> None:
        if not self._pointer:
            raise RciError("rci: session is closed")

    def _take(self, pointer: Any, label: str) -> dict[str, Any]:
        reply = self._lib._take(pointer)
        if "error" in reply:
            raise RciError(str(reply["error"]), reply.get("kind") if isinstance(reply.get("kind"), str) else None)
        return reply

    def send(self, line: Optional[str] = None) -> dict[str, Any]:
        """Write one line and read exactly one reply line.

        `{"line":..., "length":<bytes written>}`; a line that arrives
        unasked (a multi-line reply) is buffered for `take_line`.
        """
        self._check()
        return self._take(
            self._lib.dll.rci_session_send(
                self._pointer, line.encode() if line is not None else None),
            "send")

    def send_line(self, line: str) -> dict[str, Any]:
        """Write one line without reading its reply (`rci_session_send_nl`).

        `{"sent":..., "length":<bytes written>}`. Read the reply with
        `send()` (no line) or `recv()`.
        """
        self._check()
        return self._take(
            self._lib.dll.rci_session_send_nl(self._pointer, line.encode()), "send_nl")

    def recv(self, timeout_ms: int = -1) -> dict[str, Any]:
        """The next bytes the server sends, whatever they are.

        `-1` waits indefinitely, `0` returns only what is buffered (an empty
        chunk when nothing is). The chunk is `{"bytes","length","hex","text",
        "is_text"}`.
        """
        self._check()
        return self._take(self._lib.dll.rci_session_recv(self._pointer, timeout_ms), "recv")

    def take(self, length: int) -> dict[str, Any]:
        """Exactly `length` bytes, waiting for the rest of the frame.

        `0` answers with what the channel holds right now; a close mid-way is
        an error that names how many bytes did arrive.
        """
        self._check()
        return self._take(self._lib.dll.rci_session_take(self._pointer, length), "take")

    def take_line(self) -> dict[str, Any]:
        """What the server pushed past the last consumed byte; nothing is read."""
        self._check()
        return self._take(self._lib.dll.rci_session_take_line(self._pointer), "take_line")

    def starttls(self, sni: Optional[str] = None) -> dict[str, Any]:
        """Upgrade a plain session in place with the protocol's own ask.

        SMTP sends `STARTTLS`, IMAP a tagged `STARTTLS`, POP3 `STLS`, LDAP a
        BER `ExtendedRequest`. A refusal leaves the session plain and usable.
        `{"tls":true,"sni":...}` once inside TLS.
        """
        self._check()
        return self._take(
            self._lib.dll.rci_session_starttls(
                self._pointer, sni.encode() if sni is not None else None),
            "starttls")

    def tls_info(self) -> dict[str, Any]:
        """`rci_tls_info` for this session's TLS channel, after `starttls()`."""
        self._check()
        return self._take(self._lib.dll.rci_tls_info(self._pointer), "tls_info")

    def close(self) -> None:
        """`close_notify` inside TLS, then the socket. A second call is a no-op."""
        if self._pointer:
            self._lib.dll.rci_session_close(self._pointer)
            self._pointer = None

    def __enter__(self) -> "ProtocolSession":
        return self

    def __exit__(self, *_exc: Any) -> None:
        self.close()

    def __repr__(self) -> str:
        state = "closed" if not self._pointer else "open"
        return f"ProtocolSession({self.kind!r}, {self.url!r}, {state})"


class Profile:
    """Metadata from `rci_profile_info`, with attributes for each field."""

    def __init__(self, name: str, info: Mapping[str, Any]) -> None:
        self.name = name
        self.info = dict(info)

    def __getattr__(self, item: str) -> Any:
        try:
            return self.info[item]
        except KeyError as error:
            raise AttributeError(item) from error

    def __repr__(self) -> str:
        return f"Profile({self.name!r}, family={self.info.get('family')!r})"


class Response:
    """A response JSON object. `content` decodes the hex form of a binary body."""

    def __init__(self, reply: Mapping[str, Any], library: Library) -> None:
        self.raw = dict(reply)
        self._lib = library
        if "error" in reply:
            _raise_error(reply)

    _FIELDS = (
        "status", "version", "url", "body", "body_is_text",
        # Present on every buffered entry since ABI 13 (was
        # `rci_request_with_options` only), so `response.elapsed_ms`, the
        # sizes and the peer/local address read on any of them.
        "ok", "reason", "elapsed_ms", "download_size", "upload_size",
        "header_size", "response_size", "redirect_count", "primary_ip",
        "primary_port", "local_ip", "local_port", "trailers",
    )

    def __getattr__(self, item: str) -> Any:
        if item in Response._FIELDS:
            if item not in self.raw:
                raise AttributeError(item)
            return self.raw[item]
        raise AttributeError(item)

    def __repr__(self) -> str:
        return f"Response(status={self.raw.get('status')}, version={self.raw.get('version')!r})"

    @property
    def ok(self) -> bool:
        """curl_cffi's `Response.ok`: 200 <= status < 400."""
        if "ok" in self.raw:
            return bool(self.raw["ok"])
        return 200 <= int(self.raw.get("status", 0)) < 400

    @property
    def reason(self) -> str:
        """The status reason phrase; "" when the ABI did not report one."""
        return str(self.raw.get("reason", ""))

    @property
    def body_is_text(self) -> bool:
        return bool(self.raw.get("body_is_text", True))

    @property
    def text(self) -> str:
        """The body as text, decoded the way curl_cffi's `Response.text` is.

        A response whose Content-Type names a non-UTF-8 charset (a GBK page,
        say) is decoded by the ABI into `"text"`, and that value is returned
        here, so `response.text` works exactly as with curl_cffi. A body that
        is not UTF-8 and named no charset is genuinely binary: this raises, and
        `content` returns the bytes.
        """
        # ABI 9's `decoded_text` is the final text, so the binding no longer
        # branches on the charset. It is authoritative when the body is text,
        # or when the charset is not UTF-8 (a GBK page); for a genuinely
        # binary body with the UTF-8 default it is a lossy rendering, and this
        # binding keeps its documented "binary body; use content" error, which
        # also lets a callable `default_encoding` decide the decode instead.
        encoding = str(self.raw.get("encoding", "utf-8")).lower()
        decoded = self.raw.get("decoded_text")
        if decoded is not None and not isinstance(decoded, (dict, list)):
            if self.body_is_text or encoding not in ("utf-8", "utf8"):
                return str(decoded)
        # An older library (ABI 8 or earlier) has no `decoded_text`; its
        # `text` is the non-UTF-8 decode, and `body` covers the rest.
        legacy = self.raw.get("text")
        if legacy is not None and encoding not in ("utf-8", "utf8"):
            return str(legacy)
        if self.body_is_text:
            return self.raw.get("body", "")
        callback = getattr(self, "_encoding_callable", None)
        if callback is not None:
            # curl_cffi's callable `default_encoding`: bytes -> text.
            return callback(self.content)
        raise ValueError("binary body; use Response.content")

    @property
    def content(self) -> bytes:
        """The body as bytes: `body_base64` (ABI 9), else the ABI 8 hex form."""
        encoded = self.raw.get("body_base64")
        if isinstance(encoded, str):
            return base64.b64decode(encoded)
        if self.body_is_text:
            return self.raw.get("body", "").encode("utf-8")
        return bytes.fromhex(self.raw.get("body", ""))

    def header(self, name: str) -> Optional[str]:
        """First value of `name` (case-insensitive), or None."""
        lowered = name.lower()
        for key, value in self.raw.get("headers", []):
            if key.lower() == lowered:
                return value
        return None

    @property
    def header_names(self) -> list[str]:
        return [key for key, _ in self.raw.get("headers", [])]

    def json(self, path: Optional[str] = None, **kw: Any) -> Any:
        """Parse the body as JSON (curl_cffi's `Response.json(path=None, **kw)`).

        `path` is a dotted key path (`"$.a.b"`, `"a.b"` or `"a[0]"`), which is
        the subset of JSONPath curl_cffi documents for this argument.
        """
        value = json.loads(self.text, **kw)
        if path is None:
            return value
        return _json_path(value, path)

    @property
    def is_redirect(self) -> bool:
        """curl_cffi's `Response.is_redirect`: 3xx with a `Location` header."""
        return 300 <= int(self.raw.get("status", 0)) < 400 and self.header("location") is not None

    @property
    def history(self) -> list[dict[str, Any]]:
        """The redirect hops of this response, each `{status, url}`."""
        return list(self.raw.get("history") or [])

    @property
    def redirect_url(self) -> Optional[str]:
        """curl_cffi's `redirect_url`: the URL a redirect points at.

        A followed redirect reports the ABI's `redirect_url` (the first
        `Location`); an unfollowed 3xx falls back to resolving this
        response's own `Location`.
        """
        if self.raw.get("redirect_url"):
            return str(self.raw["redirect_url"])
        if not self.is_redirect:
            return None
        location = self.header("location") or ""
        try:
            return urljoin(self.raw.get("url", ""), location)
        except ValueError:
            return location or None

    # -- curl_cffi attribute aliases ----------------------------------------
    # curl_cffi's `Response` is an object with these names. A binding written
    # against it reads `r.status_code`, `r.headers["x"]`, `r.cookies["sid"]`;
    # these aliases make the same code run here without a rewrite.

    @property
    def status_code(self) -> int:
        """curl_cffi's `Response.status_code`; the ABI's `status`."""
        return int(self.raw.get("status", 0))

    @property
    def http_version(self) -> int:
        """curl_cffi's `Response.http_version`: `10`, `11`, `20`, `30`."""
        version = str(self.raw.get("version", ""))
        return {"HTTP/1.0": 10, "HTTP/1.1": 11, "HTTP/2.0": 20, "HTTP/3.0": 30}.get(version, 0)

    @property
    def charset(self) -> str:
        """curl_cffi's `Response.charset`: an alias for `encoding`."""
        return str(self.raw.get("encoding", "utf-8"))

    @property
    def request(self) -> Any:
        """curl_cffi's `Response.request`: `{method, url, headers, body_size}`."""
        return self.raw.get("request")

    @property
    def headers(self) -> "ResponseHeaders":
        """curl_cffi's `Response.headers`: a case-insensitive multi-dict.

        `r.headers["content-type"]` joins repeated values with `", "` like
        curl_cffi; `get_list` returns every value.
        """
        return ResponseHeaders(self.raw.get("headers", []))

    @property
    def raw_headers(self) -> list[list[str]]:
        """The header pairs in arrival order, before the multi-dict view."""
        return [list(pair) for pair in self.raw.get("headers", [])]

    @property
    def cookies(self) -> "ResponseCookies":
        """curl_cffi's `Response.cookies`: the `Set-Cookie` cookies by name.

        `r.cookies["sid"]` is the cookie's value, as with curl_cffi; the full
        object (attributes included) is `r.cookies.cookie_of("sid")`.
        """
        return ResponseCookies(self.raw.get("headers", []), self.raw.get("cookies"))

    def iter_content(self, chunk_size: int = 0, decode_unicode: bool = False) -> "Iterator[bytes]":
        """Iterate the body in bytes (curl_cffi's `Response.iter_content`).

        The body is already in memory (the ABI returns it whole), so chunking
        here is a slice of it; `chunk_size` of 0 yields one chunk.
        """
        data = self.content
        if chunk_size <= 0:
            yield data
            return
        for start in range(0, len(data), chunk_size):
            yield data[start:start + chunk_size]

    def iter_lines(self, chunk_size: int = 0, decode_unicode: bool = False, delimiter: Optional[bytes] = None) -> "Iterator[Any]":
        """Iterate the body lines, split on `delimiter` (default `\n`).

        curl_cffi's `Response.iter_lines`; the body is buffered, so this is a
        split over `content`, not an incremental read.
        """
        separator = delimiter if delimiter is not None else b"\n"
        for line in self.content.split(separator):
            yield line.decode("utf-8", "replace") if decode_unicode else line

    def markdown(self) -> str:
        """curl_cffi's `Response.markdown`: text/plain or text/markdown passes
        through; an HTML body is reduced to text with a small tag stripper,
        because the binding has no Markdown dependency."""
        content_type = (self.header("content-type") or "").lower()
        if "text/plain" in content_type and self.body_is_text:
            return self.text
        if "markdown" in content_type and self.body_is_text:
            return self.text
        html = self.text
        # A deliberately small reduction: script/style bodies and tags out,
        # entities left as written, blank-line runs collapsed.
        import re
        html = re.sub(r"<script[^>]*>.*?</script>", "", html, flags=re.S | re.I)
        html = re.sub(r"<style[^>]*>.*?</style>", "", html, flags=re.S | re.I)
        html = re.sub(r"<[^>]+>", "", html)
        lines = [line.strip() for line in html.splitlines()]
        return "\n".join(line for line in lines if line)

    def __bool__(self) -> bool:
        """curl_cffi's `bool(Response)`: true when `ok`."""
        return self.ok

    def raise_for_status(self) -> "Response":
        """Raise `RciError` unless 200 <= status < 400 (curl_cffi's rule)."""
        if not self.ok:
            raise RciError(f"HTTP Error {self.raw.get('status')}: {self.reason}")
        return self

    @property
    def elapsed(self) -> Any:
        """curl_cffi's `Response.elapsed`: a `timedelta`. Every buffered entry
        reports `elapsed_ms` since ABI 13, so this is never a stand-in zero
        for a completed response."""
        import datetime

        return datetime.timedelta(milliseconds=int(self.raw.get("elapsed_ms", 0)))

    @property
    def history(self) -> list[dict[str, Any]]:
        """The redirects this response followed, as `{"status", "url"}` rows.

        The ABI reports only the hops this request made, so a later request on
        the same handle does not inherit an earlier one's history.
        """
        return list(self.raw.get("history") or [])


# ---------------------------------------------------------------------------
# Module-level convenience
# ---------------------------------------------------------------------------

_DEFAULT: Optional[Library] = None


def default_library(path: Optional[str] = None) -> Library:
    """The process-wide Library, loaded on first use (or `path`)."""
    global _DEFAULT
    if path is not None:
        return Library(path)
    if _DEFAULT is None:
        _DEFAULT = Library()
    return _DEFAULT


def version() -> int:
    return default_library().version


def profile_info(name: str) -> dict[str, Any]:
    return default_library().profile_info(name)


def load_fingerprints(document: Any) -> None:
    default_library().load_fingerprints(document)


def get(profile: str, url: str) -> Response:
    """One-shot GET: builds a client, sends, frees."""
    return default_library().get(profile, url)


# curl_cffi's one-shot module functions (`curl_cffi.requests.get(url,
# impersonate=...)`). They take an `impersonate=` keyword; the profile falls
# back to `chrome` when none is given. Each builds a handle, sends, frees.
def request(method: str, url: str, *, impersonate: Optional[str] = None,
            library: Optional[Library] = None, **options: Any) -> Response:
    """curl_cffi's module-level `request`: one request on a throwaway handle."""
    lib = library or default_library()
    handle_keys = {k for k, _ in options.items() if _is_handle_option(k, lib)}
    with Client(impersonate or "chrome", library=lib, **{k: v for k, v in options.items() if k in handle_keys}) as client:
        return client.request(method, url, **{k: v for k, v in options.items() if k not in handle_keys})


def get(url: str, *, impersonate: Optional[str] = None, library: Optional[Library] = None, **options: Any) -> Response:
    return request("GET", url, impersonate=impersonate, library=library, **options)


def post(url: str, *, body: Any = None, impersonate: Optional[str] = None,
         library: Optional[Library] = None, **options: Any) -> Response:
    return request("POST", url, impersonate=impersonate, library=library, body=body, **options)


# The option keys `rci_client_new_with_options` (a handle) accepts, so a
# module-level call can split them from the per-request ones.
# The option keys `rci_client_new_with_options` accepts are not copied here:
# `rci_option_keys()` (ABI 11) reports both entry points' sets from the ABI's
# own structs, so a key added to a release reaches a module call without this
# file being edited. The hand-copied set this replaces had drifted (a handle
# build refused `key_usage_no_check`, `curl_options` never arrived because the
# reflection lost the field serde named last); `library.option_keys()` is the
# one source now. `_handle_option_keys()` caches the answer per library so a
# module-level call does not pay for it twice.
_HANDLE_OPTION_KEYS: "weakref.WeakKeyDictionary[Library, frozenset]" = weakref.WeakKeyDictionary()


# A library older than ABI 11 predates `rci_option_keys`; this is the handle set
# as the last ABI that hand-listed it shipped them, used only on that path.
_FALLBACK_HANDLE_OPTION_KEYS = frozenset({
    "akamai", "allow_redirects", "alps", "auth", "base_headers", "base_url", "ca_pem", "cache",
    "cert", "cert_compression", "cert_pem_base64", "ciphers", "connect_timeout_ms", "cookies",
    "curl_cffi", "curl_options", "curves", "debug", "default_encoding", "default_headers", "delegated_credentials",
    "discard_cookies", "dns", "doh_url", "ech_config", "extension_order", "extra_fp", "follow",
    "follow_redirects", "follow_safe", "form_boundary", "grease", "header_order", "headers", "http1_only",
    "http2_initial_window_size", "http2_no_priority", "http2_pseudo_order", "http2_settings", "http2_stream_exclusive",
    "http2_stream_weight", "http2_streams", "http2_window_update", "http3_curves", "http3_extension_order",
    "http3_header", "http3_header_order", "http3_pseudo_order", "http3_settings", "http3_sigalgs",
    "http_version", "initial_packet_number", "insecure", "interface", "ja3", "key_pem_base64",
    "key_shares_limit", "key_usage_no_check", "local_address", "local_addresses", "max_filesize",
    "max_redirects", "new_alps_codepoint", "no_system_proxy", "params", "perk", "permute_extensions",
    "pkcs12_base64", "pkcs12_password", "pool_max_idle_per_host", "pre_shared_key", "proxies",
    "proxy", "proxy_auth", "proxy_credential_no_reuse", "quic_cid", "quic_transport_parameters",
    "read_timeout_ms", "record_size_limit", "retry", "retry_backoff", "retry_delay_ms", "retry_jitter_ms",
    "retry_statuses", "session_ticket", "sigalgs", "signed_cert_timestamps", "split_cookies", "status_request",
    "stream_buffer_chunks", "target_name", "timeout", "timeout_ms", "tls_min_version", "trust_anchors",
    "trust_env", "verify", "ws_cert_compression", "ws_disable_ticket", "ws_header", "ws_header_order",
})


def _handle_option_keys(library: "Library") -> frozenset:
    """The handle's key set, read once per loaded library."""
    cached = _HANDLE_OPTION_KEYS.get(library)
    if cached is None:
        try:
            cached = frozenset(library.option_keys()["handle"])
        except RciError:
            # A library older than ABI 11 has no `rci_option_keys`; fall back to
            # the request set's complement, which is the split these keys need.
            cached = frozenset(_FALLBACK_HANDLE_OPTION_KEYS)
        _HANDLE_OPTION_KEYS[library] = cached
    return cached


def _is_handle_option(key: str, library: Optional["Library"] = None) -> bool:
    return key in _handle_option_keys(library or default_library())


# curl_cffi's `Session` is this binding's `Client`: the same handle-backed
# object whose constructor takes the options, and the same verbs. The alias
# means `from rci_bindings import Session` runs curl_cffi-shaped code as is.
Session = Client
AsyncSession = AsyncClient


# ---------------------------------------------------------------------------
# ABI 3: streaming and WebSocket
# ---------------------------------------------------------------------------

# (userdata, bytes, length) -> int; 0 keeps reading.
_CHUNK_CALLBACK = ctypes.CFUNCTYPE(ctypes.c_int, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t)
# (userdata, status, version, url, headers_json) -> None.
_HEAD_CALLBACK = ctypes.CFUNCTYPE(None, ctypes.c_void_p, ctypes.c_uint16, ctypes.c_char_p, ctypes.c_char_p, ctypes.c_char_p)
# (userdata, buffer, capacity) -> bytes written; 0 is end of body, <0 aborts.
_READ_CALLBACK = ctypes.CFUNCTYPE(ctypes.c_longlong, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t)
# WebSocket events: on_open(), on_message(kind, bytes, len), on_error(text),
# on_close(code, reason).
_EVENT_CALLBACK = ctypes.CFUNCTYPE(None, ctypes.c_void_p)
_MESSAGE_CALLBACK = ctypes.CFUNCTYPE(None, ctypes.c_void_p, ctypes.c_int, ctypes.c_void_p, ctypes.c_size_t)
_TEXT_CALLBACK = ctypes.CFUNCTYPE(None, ctypes.c_void_p, ctypes.c_char_p)
_CLOSE_CALLBACK = ctypes.CFUNCTYPE(None, ctypes.c_void_p, ctypes.c_uint16, ctypes.c_char_p)


def _install_stream_types(library: Any) -> None:
    library.rci_request_stream.restype = ctypes.c_void_p
    library.rci_request_stream.argtypes = [
        ctypes.c_void_p, ctypes.c_char_p, ctypes.c_char_p, ctypes.c_char_p, ctypes.c_char_p,
        ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p]
    library.rci_websocket_open.restype = ctypes.c_void_p
    library.rci_websocket_open.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_char_p]
    library.rci_websocket_send.restype = ctypes.c_void_p
    library.rci_websocket_send.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t, ctypes.c_int]
    library.rci_websocket_recv.restype = ctypes.c_void_p
    library.rci_websocket_recv.argtypes = [ctypes.c_void_p]
    library.rci_websocket_close.restype = ctypes.c_void_p
    library.rci_websocket_close.argtypes = [ctypes.c_void_p]
    library.rci_websocket_open_with_callbacks.restype = ctypes.c_void_p
    library.rci_websocket_open_with_callbacks.argtypes = [
        ctypes.c_void_p, ctypes.c_char_p, ctypes.c_char_p, ctypes.c_char_p,
        _EVENT_CALLBACK, _MESSAGE_CALLBACK, _TEXT_CALLBACK, _CLOSE_CALLBACK, ctypes.c_void_p]
    library.rci_websocket_run.restype = ctypes.c_void_p
    library.rci_websocket_run.argtypes = [ctypes.c_void_p]
    library.rci_http3_stream.restype = ctypes.c_void_p
    library.rci_http3_stream.argtypes = [
        ctypes.c_void_p, ctypes.c_char_p, ctypes.c_char_p, ctypes.c_char_p, ctypes.c_char_p,
        ctypes.c_char_p, ctypes.c_char_p, _HEAD_CALLBACK, _CHUNK_CALLBACK, ctypes.c_void_p]
    library.rci_websocket_send_kind.restype = ctypes.c_void_p
    library.rci_websocket_send_kind.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t, ctypes.c_char_p]
    library.rci_websocket_close_with.restype = ctypes.c_void_p
    library.rci_websocket_close_with.argtypes = [ctypes.c_void_p, ctypes.c_uint16, ctypes.c_char_p]
    library.rci_websocket_open_with_options.restype = ctypes.c_void_p
    library.rci_websocket_open_with_options.argtypes = [
        ctypes.c_void_p, ctypes.c_char_p, ctypes.c_char_p, ctypes.c_char_p]
