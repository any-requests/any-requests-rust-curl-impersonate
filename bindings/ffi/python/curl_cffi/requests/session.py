"""A curl_cffi-shaped `Session`/`AsyncSession` over the rust-curl-impersonate
C ABI.

The goal is a drop-in migration: code written as

    from curl_cffi import requests
    s = requests.Session(impersonate="chrome")
    r = s.get("https://tls.peet.ws/api/all")

runs unchanged when this package shadows curl_cffi, because every argument
curl_cffi's `Session`/`Session.request` take is accepted here and translated
to the ABI's option names. The objects returned (`Response`, `Headers`,
`Cookies`, `WebSocket`) expose the curl_cffi attributes and helpers.

Only the C ABI is used, so this file has no dependency on curl_cffi or on
the Rust crate beyond the shared library `rci_bindings` already loads.
"""

from __future__ import annotations

import asyncio
import json
import os
from datetime import timedelta
from types import SimpleNamespace
from typing import Any, Callable, Iterable, Iterator, Mapping, Optional, Sequence, Union

from .._exceptions_impl import (
    CookieConflict,
    RequestException,
    SessionClosed,
    error_for,
)
from ..const import CurlFollow, CurlHttpVersion
from .models_mime import CurlMime

# `rci_bindings` sits one directory up (the python/ directory beside this
# package in a release archive, or the repository's bindings/ffi/python).
import rci_bindings as _rci

__all__ = [
    "Session",
    "AsyncSession",
    "Response",
    "Headers",
    "Cookies",
    "WebSocket",
    "AsyncWebSocket",
    "Request",
    "CurlMime",
    "request",
    "get",
    "post",
    "put",
    "patch",
    "delete",
    "head",
    "options",
]

DEFAULT_IMPERSONATE = "chrome"


# ---------------------------------------------------------------------------
# Errors
# ---------------------------------------------------------------------------


def _raise_from(reply: Mapping[str, Any], response: "Response | None" = None) -> None:
    """Raise the curl_cffi exception an ABI error object names."""
    message = str(reply.get("error", "request failed"))
    kind = reply.get("kind")
    raise error_for(kind if isinstance(kind, str) else _kind_from_text(message), message, response)


def _kind_from_text(message: str) -> str:
    text = message.lower()
    if "timed out" in text or "timeout" in text:
        return "timeout"
    if "international domain" in text or "invalid url" in text:
        return "invalid_url"
    if "scheme" in text:
        return "invalid_schema"
    if "certificate" in text or "tls" in text or "ssl" in text:
        return "ssl"
    if "connect" in text:
        return "connection"
    return "other"


# ---------------------------------------------------------------------------
# Headers / Cookies
# ---------------------------------------------------------------------------


class Headers(Mapping):
    """curl_cffi's `Headers`: a case-insensitive multi-dict.

    Constructed like curl_cffi's: from a mapping, a list of `(name, value)`
    pairs, or a list of `"Name: value"` lines. `__getitem__` joins repeated
    values with `", "`; `get_list` returns every value.
    """

    def __init__(self, headers: Any = None, encoding: Optional[str] = None) -> None:
        self._pairs: list[tuple[str, Optional[str]]] = []
        self._encoding = encoding or "utf-8"
        if headers is None:
            return
        if isinstance(headers, Headers):
            self._pairs = list(headers._pairs)
            return
        if isinstance(headers, Mapping):
            self._pairs = [(str(name), None if value is None else str(value)) for name, value in headers.items()]
            return
        for item in headers:
            if isinstance(item, (str, bytes)):
                text = item.decode("utf-8", "replace") if isinstance(item, bytes) else item
                name, _, value = text.partition(":")
                self._pairs.append((name.strip(), value.strip()))
            else:
                name, value = item
                self._pairs.append((str(name), None if value is None else str(value)))

    @property
    def encoding(self) -> str:
        return self._encoding

    @property
    def raw(self) -> list[tuple[bytes, Optional[bytes]]]:
        return [(name.encode(), None if value is None else value.encode()) for name, value in self._pairs]

    def keys(self) -> list[str]:
        seen: dict[str, None] = {}
        for name, _ in self._pairs:
            seen.setdefault(name, None)
        return list(seen)

    def get_list(self, key: str, split_commas: bool = False) -> list[Optional[str]]:
        lowered = key.lower()
        values = [value for name, value in self._pairs if name.lower() == lowered]
        if not split_commas:
            return values
        out: list[Optional[str]] = []
        for value in values:
            out.extend([part.strip() for part in (value or "").split(",")])
        return out

    def multi_items(self) -> list[tuple[str, Optional[str]]]:
        return list(self._pairs)

    def get(self, key: str, default: Any = None) -> Any:
        values = [value for value in self.get_list(key) if value is not None]
        return ", ".join(values) if values else default

    def copy(self) -> "Headers":
        return Headers(list(self._pairs))

    def update(self, headers: Any = None) -> None:
        """Add or replace headers in place (curl_cffi's `Headers.update`)."""
        index = {name.lower(): position for position, (name, _) in enumerate(self._pairs)}
        for name, value in _header_pairs(headers):
            key = name.lower()
            if key in index:
                self._pairs[index[key]] = (name, value)
            else:
                index[key] = len(self._pairs)
                self._pairs.append((name, value))

    def __setitem__(self, key: str, value: Optional[str]) -> None:
        self.update([(key, value)])

    def __delitem__(self, key: str) -> None:
        if key not in self:
            raise KeyError(key)
        self._pairs = [(name, value) for name, value in self._pairs if name.lower() != key.lower()]

    def __getitem__(self, key: str) -> Optional[str]:
        values = [value for name, value in self._pairs if name.lower() == key.lower()]
        if not values:
            raise KeyError(key)
        return ", ".join("" if value is None else value for value in values)

    def __contains__(self, key: Any) -> bool:
        return any(name.lower() == str(key).lower() for name, _ in self._pairs)

    def __iter__(self) -> Iterator[str]:
        return iter(self.keys())

    def __len__(self) -> int:
        return len(self._pairs)

    def clear(self) -> None:
        self._pairs.clear()

    def pop(self, key: str, default: Any = None) -> Any:
        value = self.get(key, default)
        for name, _ in list(self._pairs):
            if name.lower() == key.lower():
                self._pairs.remove((name, _))
                break
        return value

    def popitem(self) -> tuple[str, Optional[str]]:
        if not self._pairs:
            raise KeyError("popitem(): headers is empty")
        return self._pairs.pop()

    def setdefault(self, key: str, default: Optional[str] = None) -> Optional[str]:
        if key not in self:
            self[key] = default
        return self[key]

    def __eq__(self, other: Any) -> bool:
        if isinstance(other, Headers):
            return self._pairs == other._pairs
        if isinstance(other, Mapping):
            return {name.lower(): value for name, value in self._pairs} == {
                str(name).lower(): value for name, value in other.items()
            }
        return NotImplemented

    def __repr__(self) -> str:
        return f"Headers({dict(self.multi_items())!r})"


class Cookies(Mapping):
    """curl_cffi's `Cookies`: a jar-like mapping from name to value.

    It wraps the ABI's attribute rows. `set`/`delete`/`clear` write back to
    the handle when one is attached (a session); a response's `Cookies` is a
    read-only snapshot.
    """

    def __init__(self, cookies: Any = None, jar: Optional["_rci"] = None) -> None:
        self._rows: dict[tuple[str, str, str], dict[str, Any]] = {}
        self._jar = jar
        if cookies is None:
            return
        if isinstance(cookies, Cookies):
            self._rows = {key: dict(row) for key, row in cookies._rows.items()}
            return
        if isinstance(cookies, Mapping):
            for name, value in cookies.items():
                self._add(str(name), str(value))
            return
        for entry in cookies:
            # The ABI's `cookies` array is a list of `{name, value, domain, path,
            # secure, http_only, expires}` objects (RFC 6265, parsed in Rust), so
            # the response's Cookie jar keeps every attribute instead of only the
            # name/value a hand-written `Set-Cookie` split would recover.
            if isinstance(entry, Mapping):
                self._add(str(entry.get("name", "")), str(entry.get("value", "")),
                          str(entry.get("domain", "") or ""), str(entry.get("path", "/") or "/"),
                          bool(entry.get("secure", False)), bool(entry.get("http_only", False)),
                          int(entry.get("expires", 0) or 0))
            else:
                name, value = entry
                self._add(str(name), str(value))

    def _add(self, name: str, value: str, domain: str = "", path: str = "/",
             secure: bool = False, http_only: bool = False, expires: int = 0) -> None:
        row = {"name": name, "value": value, "domain": domain, "path": path,
               "secure": secure, "http_only": http_only, "expires": expires}
        self._rows[(name, domain, path)] = row
        if self._jar is not None:
            self._jar.set_cookie(name, value, domain=domain, path=path, secure=secure,
                                 http_only=http_only, expires=expires)

    def set(self, name: str, value: str, domain: str = "", path: str = "/",
            secure: bool = False, expires: Optional[int] = None, http_only: bool = False) -> None:
        self._add(name, value, domain, path, secure, http_only, expires or 0)

    def get(self, name: str, default: Any = None, domain: Optional[str] = None,
            path: Optional[str] = None) -> Any:
        value: Any = None
        matched = ""
        for row in self._rows.values():
            if row["name"] != name:
                continue
            if domain is not None and row["domain"] != domain:
                continue
            if path is not None and row["path"] != path:
                continue
            if value is not None and value != row["value"] and not _domain_related(matched, row["domain"]):
                raise CookieConflict(
                    f"multiple cookies named {name!r} on {matched!r} and {row['domain']!r}; pass domain=")
            value = row["value"]
            matched = row["domain"]
        return default if value is None else value

    def get_dict(self, domain: Optional[str] = None, path: Optional[str] = None) -> dict[str, str]:
        return {row["name"]: row["value"] for row in self._rows.values()
                if (domain is None or row["domain"] == domain) and (path is None or row["path"] == path)}

    def delete(self, name: str, domain: Optional[str] = None, path: Optional[str] = None) -> None:
        for key in list(self._rows):
            row = self._rows[key]
            if row["name"] != name:
                continue
            if domain is not None and row["domain"] != domain:
                continue
            if path is not None and row["path"] != path:
                continue
            del self._rows[key]
            if self._jar is not None:
                self._jar.delete_cookies(name, domain=domain, path=path)

    def clear(self, domain: Optional[str] = None, path: Optional[str] = None) -> None:
        if domain is None and path is None:
            self._rows.clear()
            if self._jar is not None:
                self._jar.delete_cookies()
            return
        for key in list(self._rows):
            row = self._rows[key]
            if (domain is None or row["domain"] == domain) and (path is None or row["path"] == path):
                del self._rows[key]

    def update(self, cookies: Any = None) -> None:
        other = Cookies(cookies)
        for row in other._rows.values():
            self._add(**row)

    def pop(self, name: str, default: Any = None) -> Any:
        value = self.get(name, default)
        if value is not default and value is not None:
            self.delete(name)
        return value

    def popitem(self) -> tuple[str, str]:
        if not self._rows:
            raise KeyError("popitem(): cookies is empty")
        key, row = self._rows.popitem()
        return row["name"], row["value"]

    def setdefault(self, name: str, default: str = "") -> str:
        value = self.get(name)
        if value is None:
            self.set(name, default)
            return default
        return value

    def get_cookies_for_curl(self, request: Any = None) -> list[Any]:
        """The jar as attribute rows (curl_cffi's internal accessor)."""
        return list(self._rows.values())

    def update_cookies_from_curl(self, morsels: Any) -> None:
        for morsel in morsels or ():
            row = morsel if isinstance(morsel, Mapping) else getattr(morsel, "__dict__", {})
            self._add(str(row.get("name", "")), str(row.get("value", "")),
                      str(row.get("domain", "") or ""), str(row.get("path", "/") or "/"),
                      bool(row.get("secure", False)), bool(row.get("http_only", False)),
                      int(row.get("expires", 0) or 0))

    def __getitem__(self, name: str) -> str:
        value = self.get(name)
        if value is None:
            raise KeyError(name)
        return value

    def __contains__(self, name: Any) -> bool:
        return self.get(str(name)) is not None

    def __iter__(self) -> Iterator[str]:
        return iter(self.get_dict())

    def __len__(self) -> int:
        return len(self._rows)

    def __repr__(self) -> str:
        return f"Cookies({self.get_dict()!r})"


def _json_path(value: Any, path: str) -> Any:
    """The subset of JSONPath curl_cffi documents: `$`, `.key`, `["key"]`, `[n]`.

    The parsing lives in the shipped binding (`_rci._json_path`), so this file
    does not carry a second copy of it.
    """
    return _rci._json_path(value, path)


def _domain_related(a: str, b: str) -> bool:
    return not a or not b or a.endswith(b) or b.endswith(a)


# ---------------------------------------------------------------------------
# Response / Request
# ---------------------------------------------------------------------------


class Request(SimpleNamespace):
    """curl_cffi's `Response.request`."""

    def __init__(self, url: str, headers: Headers, method: str, body: Optional[bytes] = None) -> None:
        super().__init__(url=url, headers=headers, method=method, body=body)


class Response:
    """curl_cffi's `Response`, populated from the ABI's response JSON."""

    def __init__(self, reply: Mapping[str, Any], encoding: str = "utf-8") -> None:
        self._reply = dict(reply)
        self.url = str(reply.get("url", ""))
        self.status_code = int(reply.get("status", 0))
        self.ok = 200 <= self.status_code < 400
        self.reason = str(reply.get("reason", ""))
        self.headers = Headers(reply.get("headers", []))
        # The ABI parses the response's `Set-Cookie` fields with its RFC 6265
        # code into `reply["cookies"]` (name, value, domain, path, secure, …),
        # so a response's jar is that array — no `Set-Cookie` split here.
        self.cookies = Cookies(reply.get("cookies") or [])
        # curl_cffi reports libcurl's `CURL_HTTP_VERSION_*` value here (2 =
        # HTTP/1.1, 3 = HTTP/2), not a `10`/`20` style number.
        self.http_version = {
            "HTTP/1.0": 1, "HTTP/1.1": 2, "HTTP/2.0": 3, "HTTP/3.0": 30,
        }.get(str(reply.get("version", "")), 0)
        self.history = list(reply.get("history") or [])
        self.redirect_count = int(reply.get("redirect_count", 0) or 0)
        self.redirect_url = reply.get("redirect_url") or ""
        self.primary_ip = str(reply.get("primary_ip") or "")
        self.primary_port = int(reply.get("primary_port") or 0)
        self.local_ip = str(reply.get("local_ip") or "")
        self.local_port = int(reply.get("local_port") or 0)
        self.download_size = int(reply.get("download_size", 0) or 0)
        self.upload_size = int(reply.get("upload_size", 0) or 0)
        self.header_size = int(reply.get("header_size", 0) or 0)
        self.request_size = int(reply.get("request_size", 0) or 0)
        self.response_size = self.download_size + self.header_size
        # libcurl's `CURLINFO_TOTAL_TIME_T` in milliseconds; `elapsed` below is
        # the same number as the `timedelta` curl_cffi reports. ABI 13 makes
        # both available on every entry point, streamed or buffered.
        self.elapsed_ms = int(reply.get("elapsed_ms", 0) or 0)
        self.elapsed = timedelta(milliseconds=self.elapsed_ms)
        self.infos = dict(reply.get("infos") or {})
        self.default_encoding = encoding
        sent = reply.get("request")
        self.request = (
            Request(str(sent.get("url", self.url)), Headers(sent.get("headers", [])),
                    str(sent.get("method", "")), None)
            if isinstance(sent, dict) else None
        )
        self.content: bytes = self._decode_content(reply)

    @staticmethod
    def _decode_content(reply: Mapping[str, Any]) -> bytes:
        if reply.get("body_is_text", True):
            return str(reply.get("body", "")).encode("utf-8")
        return bytes.fromhex(str(reply.get("body", "")))

    @property
    def charset_encoding(self) -> Optional[str]:
        content_type = self.headers.get("content-type")
        if not content_type:
            return None
        for part in content_type.split(";"):
            key, _, value = part.partition("=")
            if key.strip().lower() == "charset":
                return value.strip().strip('"')
        return None

    @property
    def encoding(self) -> str:
        return self.charset_encoding or (self.default_encoding if isinstance(self.default_encoding, str) else "utf-8")

    @encoding.setter
    def encoding(self, value: str) -> None:
        self.default_encoding = value

    @property
    def charset(self) -> str:
        return self.encoding

    def _decode(self) -> str:
        encoding = self.encoding
        if callable(self.default_encoding) and self.charset_encoding is None:
            return self.default_encoding(self.content)
        try:
            return self.content.decode(encoding, errors="replace")
        except (UnicodeDecodeError, LookupError):
            return self.content.decode("utf-8", errors="replace")

    @property
    def text(self) -> str:
        return self._decode()

    def json(self, path: Optional[str] = None, **kwargs: Any) -> Any:
        """Parse the body; `path` walks a dotted key path (`"$.a.b"`, `"a[0]"`)."""
        try:
            value = json.loads(self.text, **kwargs)
        except json.JSONDecodeError as error:
            from .._exceptions_impl import JSONDecodeError

            raise JSONDecodeError(str(error), self.text, error.pos) from error
        if path is None:
            return value
        return _json_path(value, path)

    @property
    def is_redirect(self) -> bool:
        return 300 <= self.status_code < 400 and "location" in self.headers

    def raise_for_status(self) -> "Response":
        if not self.ok:
            from .._exceptions_impl import HTTPError

            raise HTTPError(f"HTTP Error {self.status_code}: {self.reason}", 0, self)
        return self

    def iter_content(self, chunk_size: Optional[int] = None, decode_unicode: bool = False) -> Iterator[Any]:
        if decode_unicode:
            raise NotImplementedError()
        size = chunk_size or 0
        if size <= 0:
            yield self.content
        else:
            for start in range(0, len(self.content), size):
                yield self.content[start:start + size]

    def iter_lines(self, chunk_size: Optional[int] = None, decode_unicode: bool = False,
                   delimiter: Optional[bytes] = None) -> Iterator[Any]:
        separator = delimiter if delimiter is not None else b"\n"
        for line in self.content.split(separator):
            yield line.decode("utf-8", "replace") if decode_unicode else line

    def markdown(self) -> str:
        """curl_cffi's `Response.markdown`: an HTML body reduced to text."""
        import re

        content_type = (self.headers.get("content-type") or "").lower()
        if "text/plain" in content_type or "markdown" in content_type:
            return self.text
        html = self.text
        html = re.sub(r"<script[^>]*>.*?</script>", "", html, flags=re.S | re.I)
        html = re.sub(r"<style[^>]*>.*?</style>", "", html, flags=re.S | re.I)
        html = re.sub(r"<[^>]+>", "", html)
        lines = [line.strip() for line in html.splitlines()]
        return "\n".join(line for line in lines if line)

    @property
    def body_is_text(self) -> bool:
        """True when the body is UTF-8 text (curl_cffi has no such flag, but
        the ABI reports it and some code leans on it)."""
        return bool(self._reply.get("body_is_text", True))

    async def aiter_content(self, chunk_size: Optional[int] = None,
                             decode_unicode: bool = False) -> Any:
        """curl_cffi's `Response.aiter_content` over the buffered body."""
        for chunk in self.iter_content(chunk_size, decode_unicode):
            yield chunk

    async def acontent(self) -> bytes:
        return self.content

    async def atext(self) -> str:
        return self.text

    async def aiter_lines(self, chunk_size: Optional[int] = None, decode_unicode: bool = False,
                          delimiter: Optional[bytes] = None) -> Any:
        for line in self.iter_lines(chunk_size, decode_unicode, delimiter):
            yield line

    async def aclose(self) -> None:
        self.close()

    def __aiter__(self) -> "Response":
        return self

    async def __anext__(self) -> bytes:
        if getattr(self, "_body_yielded", False):
            raise StopAsyncIteration
        self._body_yielded = True
        return self.content

    def close(self) -> None:
        return None

    def __bool__(self) -> bool:
        return self.ok

    def __repr__(self) -> str:
        return f"<Response [{self.status_code}]>"

    def __enter__(self) -> "Response":
        return self

    def __exit__(self, *_exc: Any) -> None:
        self.close()


# ---------------------------------------------------------------------------
# Sessions
# ---------------------------------------------------------------------------

_SESSION_KEYS = _rci._HANDLE_OPTION_KEYS if hasattr(_rci, "_HANDLE_OPTION_KEYS") else frozenset()


def _extra_fp_dict(value: Any) -> Any:
    """A curl_cffi `ExtraFingerprints` dataclass or a dict, as a dict."""
    if value is None:
        return None
    if isinstance(value, Mapping):
        return dict(value)
    names = (
        "tls_grease", "tls_permute_extensions", "tls_cert_compression",
        "tls_signature_algorithms", "tls_delegated_credential", "tls_record_size_limit",
        "http2_stream_weight", "http2_stream_exclusive", "http2_no_priority",
        "split_cookies", "form_boundary", "http3_sig_hash_algs", "http3_tls_extension_order",
    )
    return {name: getattr(value, name) for name in names if hasattr(value, name)}


def _normalize_impersonate(value: Any) -> str:
    if value is None:
        return DEFAULT_IMPERSONATE
    if hasattr(value, "value"):
        return str(value.value)
    return str(value)


class _BaseSession:
    def __init__(self, *args: Any, **kwargs: Any) -> None:
        self._init(kwargs.pop("impersonate", None), kwargs)

    def _init(self, impersonate: Any, kwargs: dict[str, Any]) -> None:
        profile = _normalize_impersonate(impersonate)
        self.impersonate = profile
        # A non-curl_cffi keyword this layer uses to point at a specific build.
        library = kwargs.pop("library", None)
        # Everything whose name the ABI uses verbatim is a handle option; the
        # rest are curl_cffi names the binding translates per request.
        self._handle_options: dict[str, Any] = {}
        self._request_defaults: dict[str, Any] = {}
        for key, value in kwargs.items():
            if value is None:
                continue
            if key == "params":
                self._session_params = _pairs(value)
                continue
            if key == "headers":
                self._session_headers = _header_pairs(value)
                self._handle_options["headers"] = self._session_headers
                continue
            if key == "cookies":
                self._session_cookies = value
                self._handle_options["cookies"] = _pairs(value)
                continue
            if key == "auth":
                self._handle_options["auth"] = list(value)
                continue
            if key == "base_url":
                self._handle_options["base_url"] = value
                continue
            if key == "timeout":
                # The ABI (ABI 11) reads curl_cffi's seconds or a `(connect,
                # read)` pair on a handle (the pair's first element sets
                # `connect_timeout_ms`), so the raw value passes through.
                self._handle_options["timeout"] = value
                continue
            if key == "response_class":
                self._response_class = value
                continue
            if key == "raise_for_status":
                self._raise_for_status = bool(value)
                continue
            if key == "trust_env":
                self._handle_options["trust_env"] = value
                continue
            self._handle_options[key] = value
        self._session_params = getattr(self, "_session_params", [])
        self._session_headers = getattr(self, "_session_headers", [])
        self._response_class = getattr(self, "_response_class", Response)
        self._raise_for_status = getattr(self, "_raise_for_status", False)
        self._client = _rci.Client(profile, library=library, **self._handle_options)
        self._closed = False

    # curl_cffi's sessions expose these as plain attributes a caller may read
    # or replace; a later request picks the new value up (the handle keeps the
    # transport settings, the request carries headers/params/auth).
    @property
    def headers(self) -> Headers:
        # A live view: `session.headers.update({...})` mutates the session's
        # own pairs, which the next request merges in.
        return _SessionHeaders(self, self._session_headers)

    @headers.setter
    def headers(self, value: Any) -> None:
        self._session_headers = _header_pairs(value)

    @property
    def params(self) -> dict[str, str]:
        return dict(self._session_params)

    @params.setter
    def params(self, value: Any) -> None:
        self._session_params = _pairs(value)

    @property
    def auth(self) -> Any:
        return self._handle_options.get("auth")

    @auth.setter
    def auth(self, value: Any) -> None:
        if value is None:
            self._handle_options.pop("auth", None)
        else:
            self._handle_options["auth"] = list(value)

    @property
    def verify(self) -> Any:
        return not bool(self._handle_options.get("insecure"))

    @verify.setter
    def verify(self, value: Any) -> None:
        if value is False:
            self._handle_options["insecure"] = True
        else:
            self._handle_options.pop("insecure", None)

    def _check(self) -> None:
        if self._closed:
            raise SessionClosed("the session is closed")

    @property
    def cookies(self) -> Cookies:
        jar = Cookies(jar=self._client)
        for row in self._client.cookies():
            jar._rows[(row["name"], row.get("domain", ""), row.get("path", "/"))] = dict(row)
        return jar

    @cookies.setter
    def cookies(self, value: Any) -> None:
        for row in Cookies(value, jar=self._client)._rows.values():
            pass

    def close(self) -> None:
        if not self._closed:
            self._closed = True
            self._client.close()

    def __enter__(self) -> "_BaseSession":
        return self

    def __exit__(self, *_exc: Any) -> None:
        self.close()

    def _request_options(self, kwargs: dict[str, Any]) -> dict[str, Any]:
        options: dict[str, Any] = dict(kwargs)
        # Merge the session's params/headers/cookies the way curl_cffi does:
        # session first, request second, so the request wins on a shared key.
        params = _merge_pairs(self._session_params, options.pop("params", None))
        if params:
            options["params"] = params
        headers = _merge_headers(self._session_headers, options.pop("headers", None))
        if headers:
            options["headers"] = headers
        cookies = _pairs(options.get("cookies"))
        if cookies:
            options["cookies"] = cookies
        if "auth" not in options and self._handle_options.get("auth") is not None:
            options["auth"] = list(self._handle_options["auth"])
        if "verify" not in options and self._handle_options.get("insecure") is not None:
            options["verify"] = not self._handle_options["insecure"]
        if options.get("extra_fp") is not None:
            # ABI 10/11 translates curl_cffi's `ExtraFingerprints` names itself,
            # so only the dataclass -> dict step is left here (a Python type the
            # ABI cannot see). A plain dict, or the dataclass a caller passed,
            # is forwarded verbatim.
            options["extra_fp"] = _extra_fp_dict(options.pop("extra_fp"))
        # `http_version` (a CurlHttpVersion number or a "v1"-style name) and
        # `allow_redirects` (a bool, a CurlFollow name or its number) are
        # translated by the ABI, so their raw values pass through. A CurlFollow/
        # CurlHttpVersion enum is an int subclass and marshals unchanged.
        if isinstance(options.get("allow_redirects"), CurlFollow):
            options["allow_redirects"] = int(options["allow_redirects"])
        if "http_version" in options and hasattr(options["http_version"], "value"):
            options["http_version"] = int(options["http_version"])
        if isinstance(options.get("multipart"), CurlMime):
            # curl_cffi sends a `CurlMime` under `multipart=`; the ABI's `files`
            # triples carry the same parts.
            form = options.pop("multipart")
            options.setdefault("files", list(form._parts))
        if "content" in options:
            content = options.pop("content")
            if isinstance(content, (bytes, bytearray, memoryview)):
                options["body"] = bytes(content).hex()
                options["body_hex"] = True
            elif isinstance(content, str):
                options["body"] = content
            # A file object or iterable streams through `request_upload`, which
            # `Session.request` handles when the option is still present.
            else:
                options["_stream_body"] = content
        if options.get("impersonate") is not None:
            options["impersonate"] = _normalize_impersonate(options["impersonate"])
        if options.get("referer") is None:
            options.pop("referer", None)
        # `stream`/`content_callback`/`response_class` are Python-level, not ABI keys.
        stream = options.pop("stream", False)
        options.pop("content_callback", None)
        options.pop("raise_for_status", None)
        if stream:
            options["_stream"] = True
        return options

    def request(self, method: str, url: str, **kwargs: Any) -> Response:
        raise NotImplementedError

    def _build(self, response: Any) -> Response:
        built = self._response_class(response.raw, self._encoding())
        if self._raise_for_status:
            built.raise_for_status()
        return built

    def _encoding(self) -> Any:
        value = self._handle_options.get("default_encoding")
        return value if value is not None else "utf-8"


def _pairs(value: Any) -> list[list[str]]:
    if value is None:
        return []
    if isinstance(value, Mapping):
        return [[str(name), "" if item is None else str(item)] for name, item in value.items()]
    return [[str(name), "" if item is None else str(item)] for name, item in value]


def _header_pairs(value: Any) -> list[list[Any]]:
    if value is None:
        return []
    if isinstance(value, Mapping):
        return [[str(name), None if item is None else str(item)] for name, item in value.items()]
    return [[str(name), None if item is None else str(item)] for name, item in value]


class _SessionHeaders(Headers):
    """`Session.headers`: a `Headers` view whose writes land on the session."""

    def __init__(self, session: "_BaseSession", pairs: list[list[Any]]) -> None:
        super().__init__([tuple(pair) for pair in pairs])
        self._session = session

    def update(self, headers: Any = None) -> None:
        super().update(headers)
        self._session._session_headers = [[name, value] for name, value in self._pairs]

    def __setitem__(self, key: str, value: Optional[str]) -> None:
        super().__setitem__(key, value)
        self._session._session_headers = [[name, item] for name, item in self._pairs]

    def __delitem__(self, key: str) -> None:
        super().__delitem__(key)
        self._session._session_headers = [[name, item] for name, item in self._pairs]


def _merge_pairs(base: list[list[Any]], extra: Any) -> list[list[str]]:
    """Session params/cookies plus the request's, request wins on a shared key."""
    merged = [[str(name), "" if value is None else str(value)] for name, value in base]
    index = {name: position for position, (name, _) in enumerate(merged)}
    for name, value in _pairs(extra):
        if name in index:
            merged[index[name]] = [name, value]
        else:
            index[name] = len(merged)
            merged.append([name, value])
    return merged


def _merge_headers(base: list[list[Any]], extra: Any) -> list[list[Any]]:
    merged: list[list[Any]] = [list(pair) for pair in base]
    index = {name.lower(): position for position, (name, _) in enumerate(merged)}
    for name, value in _header_pairs(extra):
        key = name.lower()
        if key in index:
            merged[index[key]] = [name, value]
        else:
            index[key] = len(merged)
            merged.append([name, value])
    return merged


class Session(_BaseSession):
    """curl_cffi's `Session`: a persistent cookie jar and connection pool."""

    def request(self, method: str, url: str, **kwargs: Any) -> Response:  # type: ignore[override]
        self._check()
        options = self._request_options(kwargs)
        stream = bool(options.pop("_stream", False))
        upload = options.pop("_stream_body", None)
        try:
            if upload is not None:
                response = self._client.request_upload(method, url, upload, **options)
                return self._build(response)
            if stream:
                streamed = self._client.stream(method, url)
                chunks = streamed.chunks
                head = {"status": streamed.status, "version": streamed.version,
                        "url": streamed.url, "headers": streamed.raw["headers"]}
                reply = {
                    "status": streamed.status, "version": streamed.version,
                    "url": streamed.url, "headers": streamed.raw["headers"],
                    "body": b"".join(chunks), "body_is_text": streamed.body_is_text,
                    # ABI 11: the streaming entry parses Set-Cookie itself, so
                    # the response's jar is those rows rather than a re-split.
                    "cookies": streamed.raw.get("cookies"),
                }
                # ABI 13: the streamed reply reports the same size and timing
                # counters the buffered one does, so `response.elapsed_ms` and
                # `response_size` are populated under `stream=True` too.
                for key in ("elapsed_ms", "download_size", "upload_size",
                            "header_size", "response_size", "redirect_count"):
                    if key in streamed.raw:
                        reply[key] = streamed.raw[key]
                response = self._response_class(reply, self._encoding())
                response._chunks = chunks  # type: ignore[attr-defined]
                response.iter_content = lambda chunk_size=None, decode_unicode=False: _iter_chunks(chunks, chunk_size)
                return response
            if options:
                response = self._client.request_options(method, url, **options)
            else:
                response = self._client.request(method, url)
        except Exception as error:  # noqa: BLE001 - RciError, matched by name
            if not _is_rci_error(error):
                raise
            raise _curl_error(error) from error
        return self._build(response)

    def get(self, url: str, **kwargs: Any) -> Response:
        return self.request("GET", url, **kwargs)

    def post(self, url: str, **kwargs: Any) -> Response:
        return self.request("POST", url, **kwargs)

    def put(self, url: str, **kwargs: Any) -> Response:
        return self.request("PUT", url, **kwargs)

    def patch(self, url: str, **kwargs: Any) -> Response:
        return self.request("PATCH", url, **kwargs)

    def delete(self, url: str, **kwargs: Any) -> Response:
        return self.request("DELETE", url, **kwargs)

    def head(self, url: str, **kwargs: Any) -> Response:
        return self.request("HEAD", url, **kwargs)

    def options(self, url: str, **kwargs: Any) -> Response:
        return self.request("OPTIONS", url, **kwargs)

    def trace(self, url: str, **kwargs: Any) -> Response:
        return self.request("TRACE", url, **kwargs)

    def query(self, url: str, **kwargs: Any) -> Response:
        return self.request("QUERY", url, **kwargs)

    def ws_connect(self, url: str, **kwargs: Any) -> "WebSocket":
        return WebSocket(self._client, url, **kwargs)

    def stream(self, method: str, url: str, **kwargs: Any):
        return _StreamContext(self, method, url, kwargs)

    def terminate(self) -> None:
        self._client.terminate()

    @property
    def curl(self) -> Any:
        """curl_cffi's `Session.curl`: here, the ABI-backed client."""
        return self._client

    @property
    def executor(self) -> Any:
        """curl_cffi's stream executor; there is none here (the ABI blocks)."""
        return None

    def upkeep(self) -> int:
        """curl_cffi's `Session.upkeep`: reclaim idle connections. The
        transport pools them itself, so there is nothing to sweep."""
        return 0

    def __del__(self) -> None:
        try:
            self.close()
        except Exception:  # noqa: BLE001 - interpreter shutdown
            pass


class _StreamContext:
    """`with session.stream("GET", url, params=...) as r: r.iter_content()`."""

    def __init__(self, session: Session, method: str, url: str, kwargs: dict[str, Any]) -> None:
        self._response = session.request(method, url, stream=True, **kwargs)

    def __enter__(self) -> Response:
        return self._response

    def __exit__(self, *_exc: Any) -> None:
        self._response.close()


def _iter_chunks(chunks: list[bytes], chunk_size: Optional[int] = None) -> Iterator[bytes]:
    size = chunk_size or 0
    for chunk in chunks:
        if size <= 0:
            yield chunk
        else:
            for start in range(0, len(chunk), size):
                yield chunk[start:start + size]


def _is_rci_error(error: BaseException) -> bool:
    """True for the binding's `RciError`, by name.

    Matching by name rather than by class matters: the same module can be
    imported twice (once as `rci_bindings`, once through a path alias), and
    the two imports produce two distinct `RciError` classes. The name and the
    `kind` attribute are the stable contract.
    """
    return type(error).__name__ == "RciError" or "RciError" in {base.__name__ for base in type(error).__mro__}


def _curl_error(error: Exception) -> RequestException:
    """A binding-level `RciError` as the curl_cffi exception its `kind` names."""
    kind = getattr(error, "kind", None)
    if not isinstance(kind, str):
        kind = _kind_from_text(str(error))
    return error_for(kind, str(error))


# ---------------------------------------------------------------------------
# WebSocket
# ---------------------------------------------------------------------------


class WebSocket:
    """curl_cffi's `WebSocket`: text/binary frames, ping/pong, close code."""

    close_code: Optional[int] = None
    close_reason: Optional[str] = None

    def __init__(self, client: Any, url: str = "", headers: Any = None, **options: Any) -> None:
        self._client = client
        self.close_code: Optional[int] = None
        self.close_reason: Optional[str] = None
        if url:
            self.connect(url, headers=headers, **options)

    def connect(self, url: str, headers: Any = None, **options: Any) -> None:
        payload = {key: value for key, value in options.items() if value is not None}
        try:
            self._socket = self._client.ws_connect(url, headers=_header_pairs(headers) or None, **payload)
        except Exception as error:  # noqa: BLE001 - RciError, matched by name
            if not _is_rci_error(error):
                raise
            raise _curl_error(error) from error

    def send(self, payload: Union[str, bytes]) -> int:
        if isinstance(payload, str):
            self._socket.send_str(payload)
            return len(payload)
        self._socket.send_binary(bytes(payload))
        return len(payload)

    def send_str(self, payload: str) -> int:
        self._socket.send_str(payload)
        return len(payload)

    def send_bytes(self, payload: bytes) -> int:
        self._socket.send_binary(bytes(payload))
        return len(payload)

    def send_binary(self, payload: bytes) -> int:
        self._socket.send_binary(bytes(payload))
        return len(payload)

    def send_json(self, data: Any) -> int:
        text = json.dumps(data)
        self._socket.send_str(text)
        return len(text)

    def ping(self, payload: Union[str, bytes] = b"") -> int:
        data = payload.encode() if isinstance(payload, str) else bytes(payload)
        self._socket.ping(data)
        return len(data)

    def recv(self) -> tuple[bytes, int]:
        kind, payload = self._socket.recv()
        if kind == "close":
            self.close_code = self._socket.close_code
            self.close_reason = self._socket.close_reason
        flag = {"text": 1, "binary": 2, "ping": 16, "close": 8}.get(kind, 0)
        return payload, flag

    def recv_str(self) -> str:
        return self._socket.recv_str()

    def recv_json(self) -> Any:
        return self._socket.recv_json()

    def close(self, code: int = 1000, message: bytes = b"") -> None:
        reason = message.decode("utf-8", "replace") if isinstance(message, (bytes, bytearray)) else str(message)
        self._socket.close(code, reason)
        self.close_code = code

    def run_forever(self, url: str = "", **kwargs: Any) -> None:
        if url and not hasattr(self, "_socket"):
            self.connect(url, **kwargs)
        self._socket.run_forever()
        self.close_code = self._socket.close_code
        self.close_reason = self._socket.close_reason

    @property
    def closed(self) -> bool:
        return self.close_code is not None

    @property
    def keep_running(self) -> bool:
        return not self.closed

    @property
    def autoclose(self) -> bool:
        return True

    @property
    def curl(self) -> Any:
        return getattr(self, "_client", None)

    @property
    def debug(self) -> bool:
        return False

    @property
    def skip_utf8_validation(self) -> bool:
        return False

    def terminate(self) -> None:
        """Drop the socket without a close handshake (curl_cffi's
        `terminate`)."""
        try:
            self._client.terminate()
        finally:
            self.close_code = 1006

    def recv_fragment(self) -> tuple[bytes, int]:
        """curl_cffi's fragment reader; one frame is reported as its payload
        and flag (this transport does not expose frame boundaries)."""
        return self.recv()

    def __iter__(self) -> "WebSocket":
        return self

    def __next__(self) -> bytes:
        payload, _ = self.recv()
        return payload

    def __enter__(self) -> "WebSocket":
        return self

    def __exit__(self, *_exc: Any) -> None:
        self.close()


class AsyncWebSocket:
    """curl_cffi's `AsyncWebSocket`: the synchronous socket, in an executor."""

    def __init__(self, socket: WebSocket) -> None:
        self._socket = socket

    async def _call(self, function: Callable[..., Any], *args: Any) -> Any:
        loop = asyncio.get_running_loop()
        return await loop.run_in_executor(None, function, *args)

    async def send(self, payload: Union[str, bytes]) -> None:
        await self._call(self._socket.send, payload)

    async def send_str(self, payload: str) -> None:
        await self._call(self._socket.send_str, payload)

    async def send_bytes(self, payload: bytes) -> None:
        await self._call(self._socket.send_bytes, payload)

    async def send_json(self, data: Any) -> None:
        await self._call(self._socket.send_json, data)

    async def ping(self, payload: Union[str, bytes] = b"") -> None:
        await self._call(self._socket.ping, payload)

    async def recv(self) -> tuple[bytes, int]:
        return await self._call(self._socket.recv)

    async def recv_str(self) -> str:
        return await self._call(self._socket.recv_str)

    async def recv_json(self) -> Any:
        return await self._call(self._socket.recv_json)

    async def close(self, code: int = 1000, message: bytes = b"") -> None:
        await self._call(self._socket.close, code, message)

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


# ---------------------------------------------------------------------------
# AsyncSession
# ---------------------------------------------------------------------------


class AsyncSession(_BaseSession):
    """curl_cffi's `AsyncSession`: a request does not block the event loop."""

    async def request(self, method: str, url: str, **kwargs: Any) -> Response:  # type: ignore[override]
        self._check()
        options = self._request_options(kwargs)
        options.pop("_stream", None)
        upload = options.pop("_stream_body", None)

        def send() -> Any:
            if upload is not None:
                return self._client.request_upload(method, url, upload, **options)
            try:
                if not options:
                    return self._client.request(method, url)
                return self._client.request_options(method, url, **options)
            except Exception as error:  # noqa: BLE001 - RciError, matched by name
                if not _is_rci_error(error):
                    raise
                raise _curl_error(error) from error

        loop = asyncio.get_running_loop()
        response = await loop.run_in_executor(None, send)
        return self._build(response)

    async def stream(self, method: str, url: str, **kwargs: Any) -> Response:
        """curl_cffi's `AsyncSession.stream`: a response you `aiter_content`."""
        return await self.request(method, url, stream=True, **kwargs)

    async def ws_connect(self, url: str, **kwargs: Any) -> AsyncWebSocket:
        loop = asyncio.get_running_loop()
        socket = await loop.run_in_executor(None, lambda: WebSocket(self._client, url, **kwargs))
        return AsyncWebSocket(socket)

    async def get(self, url: str, **kwargs: Any) -> Response:
        return await self.request("GET", url, **kwargs)

    async def post(self, url: str, **kwargs: Any) -> Response:
        return await self.request("POST", url, **kwargs)

    async def put(self, url: str, **kwargs: Any) -> Response:
        return await self.request("PUT", url, **kwargs)

    async def patch(self, url: str, **kwargs: Any) -> Response:
        return await self.request("PATCH", url, **kwargs)

    async def delete(self, url: str, **kwargs: Any) -> Response:
        return await self.request("DELETE", url, **kwargs)

    async def head(self, url: str, **kwargs: Any) -> Response:
        return await self.request("HEAD", url, **kwargs)

    async def options(self, url: str, **kwargs: Any) -> Response:
        return await self.request("OPTIONS", url, **kwargs)

    async def __aenter__(self) -> "AsyncSession":
        return self

    async def __aexit__(self, *_exc: Any) -> None:
        self.close()

    def __del__(self) -> None:
        try:
            self.close()
        except Exception:  # noqa: BLE001 - interpreter shutdown
            pass


# ---------------------------------------------------------------------------
# Module-level one-shot calls
# ---------------------------------------------------------------------------


def request(method: str, url: str, *, impersonate: Any = None, **kwargs: Any) -> Response:
    """curl_cffi's module-level `request`: builds a session, sends, closes."""
    with Session(impersonate=impersonate) as session:
        return session.request(method, url, **kwargs)


def get(url: str, *, impersonate: Any = None, **kwargs: Any) -> Response:
    return request("GET", url, impersonate=impersonate, **kwargs)


def post(url: str, *, data: Any = None, json: Any = None, impersonate: Any = None,
         **kwargs: Any) -> Response:
    if data is not None:
        kwargs["data"] = data
    if json is not None:
        kwargs["json"] = json
    return request("POST", url, impersonate=impersonate, **kwargs)


def put(url: str, *, data: Any = None, json: Any = None, impersonate: Any = None,
        **kwargs: Any) -> Response:
    if data is not None:
        kwargs["data"] = data
    if json is not None:
        kwargs["json"] = json
    return request("PUT", url, impersonate=impersonate, **kwargs)


def patch(url: str, *, data: Any = None, json: Any = None, impersonate: Any = None,
          **kwargs: Any) -> Response:
    if data is not None:
        kwargs["data"] = data
    if json is not None:
        kwargs["json"] = json
    return request("PATCH", url, impersonate=impersonate, **kwargs)


def delete(url: str, *, impersonate: Any = None, **kwargs: Any) -> Response:
    return request("DELETE", url, impersonate=impersonate, **kwargs)


def head(url: str, *, impersonate: Any = None, **kwargs: Any) -> Response:
    return request("HEAD", url, impersonate=impersonate, **kwargs)


def options(url: str, *, impersonate: Any = None, **kwargs: Any) -> Response:
    return request("OPTIONS", url, impersonate=impersonate, **kwargs)
