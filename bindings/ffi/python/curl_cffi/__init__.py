"""A curl_cffi-compatible facade over rust-curl-impersonate.

Put the directory that contains this package on `PYTHONPATH` ahead of a real
`curl_cffi` install, and code written as `from curl_cffi import requests`
runs against the rust-curl-impersonate C ABI with no other change:

    from curl_cffi import requests
    s = requests.Session(impersonate="chrome")
    print(s.get("https://tls.peet.ws/api/all").json()["tls"]["ja4"])

What it re-implements, so a migration is a one-line import swap:
  * `Session` / `AsyncSession` with curl_cffi's constructor and request
    arguments (`impersonate`, `headers`, `cookies`, `auth`, `params`,
    `proxies`, `proxy`, `verify`, `cert`, `timeout`, `allow_redirects`,
    `max_redirects`, `retry`, `ja4`/`ja3`/`akamai`/`perk`, `extra_fp`,
    `default_headers`, `curl_options`, `curl_infos`, `http_version`,
    `interface`, `discard_cookies`, ...).
  * `Response` with curl_cffi's attributes and helpers (`status_code`,
    `text`, `content`, `json`, `headers`, `cookies`, `history`,
    `iter_content`, `iter_lines`, `raise_for_status`, `elapsed`,
    `http_version`, ...).
  * `Headers` and `Cookies` with curl_cffi's multi-dict semantics.
  * `WebSocket` / `AsyncWebSocket` (send/recv/ping/close/run_forever).
  * The exception hierarchy (`RequestException`, `Timeout`, `SSLError`, ...),
    so `except curl_cffi.requests.errors.RequestException` keeps working.
  * The module-level `get`/`post`/`request(...)` helpers.
  * `CurlHttpVersion` / `CurlFollow` / `BrowserType`, `is_pro`,
    `config_warnings`.

It is a reinterpretation, not a copy of curl_cffi: the bytes on the wire come
from this project's fingerprints and HTTP stack, not libcurl.
"""

from __future__ import annotations

from . import exceptions, requests
from ._exceptions_impl import (  # noqa: F401 - the exception names, at the top level too
    ConnectionError, ConnectTimeout, DNSError, HTTPError, ProxyError, RequestException,
    SSLError, Timeout, TooManyRedirects,
)
from .const import BrowserType, CurlFollow, CurlHttpVersion, CurlSslVersion
from .requests import (
    AsyncSession,
    AsyncWebSocket,
    Cookies,
    CurlMime,
    Headers,
    Request,
    Response,
    Session,
    WebSocket,
    delete,
    get,
    head,
    options,
    patch,
    post,
    put,
    request,
)
from .compat_names import (
    AsyncCurl,
    CurlWsFlag,
    Curl,
    CurlECode,
    CurlError,
    CurlInfo,
    CurlMOpt,
    CurlOpt,
    WebSocketClosed,
    WebSocketError,
    WebSocketRetryStrategy,
    WebSocketTimeout,
    __curl_version__,
)
from .types import (
    BrowserTypeLiteral,
    CookieTypes,
    ExtraFingerprints,
    HeaderTypes,
    ProxySpec,
    RetryStrategy,
    WsCloseCode,
    as_extra_fp,
)
from .utils import config_warnings, is_pro

__version__ = "0.1.0"

__all__ = [
    "Session", "AsyncSession", "Response", "Request", "Headers", "Cookies",
    "WebSocket", "AsyncWebSocket", "CurlMime", "request", "get", "post", "put", "patch",
    "delete", "head", "options", "CurlHttpVersion", "CurlFollow",
    "BrowserType", "BrowserTypeLiteral", "CookieTypes", "HeaderTypes", "ProxySpec",
    "ExtraFingerprints", "RetryStrategy", "WsCloseCode", "exceptions", "is_pro",
    "config_warnings", "__version__", "Curl", "AsyncCurl", "CurlError", "CurlInfo",
    "CurlOpt", "CurlMOpt", "CurlECode", "CurlWsFlag", "CurlSslVersion",
    "WebSocketError", "WebSocketClosed",
    "WebSocketTimeout", "WebSocketRetryStrategy", "__curl_version__",
]
