"""curl_cffi's exception classes, verbatim in shape.

A program written against curl_cffi catches `RequestException` and its
subclasses; this module defines the same names with the same inheritance so
`except Timeout:` (and `except RequestException:`) behave identically. The
compatibility layer raises these instead of `RciError`.
"""

from __future__ import annotations

import json


class CurlError(Exception):
    """The base error curl_cffi's libcurl layer raises."""


class RequestException(CurlError, OSError):
    """The base of every request error; catch this to catch them all."""

    def __init__(self, *args, code: int = 0, response=None) -> None:
        super().__init__(*args)
        self.code = code
        self.response = response


class CookieConflict(RequestException):
    pass


class SessionClosed(RequestException):
    pass


class ImpersonateError(RequestException):
    pass


class InvalidJSONError(RequestException):
    pass


class JSONDecodeError(InvalidJSONError, json.JSONDecodeError):
    pass


class HTTPError(RequestException):
    pass


class IncompleteRead(HTTPError):
    pass


class ConnectionError(RequestException):  # noqa: A001 - curl_cffi's name
    pass


class DNSError(ConnectionError):
    pass


class ProxyError(RequestException):
    pass


class SSLError(ConnectionError):
    pass


class CertificateVerifyError(SSLError):
    pass


class Timeout(RequestException):  # noqa: A001 - curl_cffi's name
    pass


class ConnectTimeout(ConnectionError, Timeout):
    pass


class ReadTimeout(Timeout):
    pass


class URLRequired(RequestException):
    pass


class TooManyRedirects(RequestException):
    pass


class MissingSchema(RequestException, ValueError):
    pass


class InvalidSchema(RequestException, ValueError):
    pass


class InvalidURL(RequestException, ValueError):
    pass


class InvalidHeader(RequestException, ValueError):
    pass


class InvalidProxyURL(InvalidURL):
    pass


class ChunkedEncodingError(RequestException):
    pass


class ContentDecodingError(RequestException):
    pass


class StreamConsumedError(RequestException, TypeError):
    pass


class RetryError(RequestException):
    pass


class UnrewindableBodyError(RequestException):
    pass


class InterfaceError(RequestException):
    pass


class RequestsWarning(Warning):
    pass


class FileModeWarning(RequestsWarning, DeprecationWarning):
    pass


class RequestsDependencyWarning(RequestsWarning):
    pass


# The ABI's `kind` -> the class to raise, as curl_cffi's CODE2ERROR does for
# libcurl codes. `connection` also covers an unclassified send/recv failure.
KIND_TO_ERROR = {
    "timeout": Timeout,
    "connection": ConnectionError,
    "dns": DNSError,
    "proxy": ProxyError,
    "ssl": SSLError,
    "too_many_redirects": TooManyRedirects,
    "incomplete_read": IncompleteRead,
    "content_decoding": ContentDecodingError,
    "invalid_url": InvalidURL,
    "invalid_schema": InvalidSchema,
    "invalid": RequestException,
    "request": RequestException,
    "other": RequestException,
}


def error_for(kind: str | None, message: str, response=None):
    """Build the curl_cffi exception for an ABI error object."""

    cls = KIND_TO_ERROR.get(kind or "other", RequestException)
    return cls(message, code=0, response=response)
