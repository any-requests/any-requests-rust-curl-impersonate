"""The exception classes, defined once in `_exceptions_impl`.

curl_cffi lets these be imported as `curl_cffi.exceptions`,
`curl_cffi.requests.exceptions` and `curl_cffi.requests.errors`; all three
paths re-export the same class objects, so an `except` clause catches the
exception whichever path the `raise` used.
"""

from ._exceptions_impl import *  # noqa: F401,F403
from ._exceptions_impl import (  # noqa: F401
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
