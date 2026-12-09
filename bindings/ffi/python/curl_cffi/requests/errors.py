"""curl_cffi.requests.errors: the exception classes (one definition).

curl_cffi ships the exceptions under `curl_cffi.exceptions`,
`curl_cffi.requests.exceptions` and `curl_cffi.requests.errors`; all three are
aliases of the same objects so an `except` catches the `raise` regardless of
which path each used.
"""

from .._exceptions_impl import *  # noqa: F401,F403
from .._exceptions_impl import (  # noqa: F401
    KIND_TO_ERROR,
    CertificateVerifyError,
    ChunkedEncodingError,
    ConnectionError,
    ConnectTimeout,
    ContentDecodingError,
    CookieConflict,
    CurlError,
    HTTPError,
    ImpersonateError,
    IncompleteRead,
    InterfaceError,
    InvalidHeader,
    InvalidJSONError,
    InvalidProxyURL,
    InvalidSchema,
    InvalidURL,
    JSONDecodeError,
    MissingSchema,
    ProxyError,
    ReadTimeout,
    RequestException,
    RetryError,
    SSLError,
    SessionClosed,
    StreamConsumedError,
    Timeout,
    TooManyRedirects,
    UnrewindableBodyError,
    URLRequired,
    error_for,
)
