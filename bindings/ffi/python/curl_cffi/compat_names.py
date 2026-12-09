"""The remaining names curl_cffi exports at the top level.

curl_cffi is a binding to libcurl, so it also exports `Curl`, `AsyncCurl` and
the `CurlOpt`/`CurlInfo`/`CurlECode` enums. This project does not link libcurl;
these names exist so an import does not fail, and `Curl`/`AsyncCurl` raise a
clear error instead of pretending. The WebSocket exceptions are real, and are
raised by the facade's socket code.
"""

from __future__ import annotations

from enum import IntEnum
from typing import Any

from ._exceptions_impl import CurlError, RequestException

__curl_version__ = "rust-curl-impersonate (no libcurl)"


class WebSocketError(RequestException):
    pass


class WebSocketClosed(WebSocketError):
    pass


class WebSocketTimeout(WebSocketError):
    pass


class WebSocketRetryStrategy:
    def __init__(self, count: int = 0, delay: float = 0.0,
                 max_delay: float | None = None, backoff: str = "linear") -> None:
        self.count = count
        self.delay = delay
        self.max_delay = max_delay
        self.backoff = backoff


class CurlOpt(IntEnum):
    """A subset of libcurl's `CURLOPT_*` numbers this ABI also accepts by
    name; `curl_options=` takes the numeric codes the library documents."""

    URL = 10002
    TIMEOUT_MS = 155
    CONNECTTIMEOUT_MS = 156
    FOLLOWLOCATION = 52
    MAXREDIRS = 68
    SSL_VERIFYPEER = 64
    SSL_VERIFYHOST = 81
    HTTP_VERSION = 84
    PROXY = 10004
    INTERFACE = 10062
    USERAGENT = 10018
    REFERER = 10016
    ACCEPT_ENCODING = 10102
    USERNAME = 10005
    PASSWORD = 10006
    HTTPHEADER = 10023
    COOKIE = 10022


class CurlInfo(IntEnum):
    """The `CURLINFO_*` codes `curl_infos=` accepts."""

    EFFECTIVE_URL = 1048577
    RESPONSE_CODE = 2097154
    TOTAL_TIME = 3145731
    TOTAL_TIME_T = 6291506
    SIZE_UPLOAD_T = 6291463
    SIZE_DOWNLOAD_T = 6291464
    HEADER_SIZE = 2097163
    REQUEST_SIZE = 2097164
    REDIRECT_COUNT = 2097172
    REDIRECT_URL = 1048607
    PRIMARY_IP = 1048608
    PRIMARY_PORT = 2097192
    LOCAL_IP = 1048617
    LOCAL_PORT = 2097194
    HTTP_VERSION = 2097198


class CurlWsFlag(IntEnum):
    """`CURLWS_*` frame flags (curl's WebSocket API)."""

    TEXT = 1 << 0
    BINARY = 1 << 1
    CONT = 1 << 2
    CLOSE = 1 << 3
    PING = 1 << 4
    PONG = 1 << 5


class CurlMOpt(IntEnum):
    """`CURLMOPT_*` (multi handle); unused without libcurl, kept for import."""

    SOCKETFUNCTION = 20001


class CurlECode(IntEnum):
    """libcurl easy error codes; the facade raises typed exceptions instead."""

    OK = 0
    UNSUPPORTED_PROTOCOL = 1
    URL_MALFORMAT = 3
    COULDNT_RESOLVE_HOST = 6
    COULDNT_CONNECT = 7
    OPERATION_TIMEDOUT = 28
    SSL_CONNECT_ERROR = 35
    TOO_MANY_REDIRECTS = 47
    RECV_ERROR = 56
    PEER_FAILED_VERIFICATION = 60


class Curl:
    """Not available: this library does not link libcurl.

    Kept so `from curl_cffi import Curl` imports; constructing it says what to
    use instead rather than failing later with an AttributeError.
    """

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        raise NotImplementedError(
            "this backend does not expose libcurl's Curl object; use "
            "curl_cffi.requests.Session, or the per-request options for the "
            "same knobs (curl_options=, extra_fp=, ...)"
        )


class AsyncCurl(Curl):
    pass
