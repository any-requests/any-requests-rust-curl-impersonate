"""curl_cffi's constants, so an import of `CurlHttpVersion`/`CurlFollow` works.

The ABI takes its HTTP version as a string and its redirect policy as a name
or bool, so these enums are translated at the edge; only the names and values
a caller passes in are reproduced.
"""

from enum import Enum, IntEnum


class CurlHttpVersion(IntEnum):
    """`CURL_HTTP_VERSION_*` values, as curl_cffi defines them."""

    NONE = 0
    V1_0 = 1
    V1_1 = 2
    V2_0 = 3
    V2TLS = 4
    V2_PRIOR_KNOWLEDGE = 5
    V3 = 30
    V3ONLY = 31


class CurlFollow(IntEnum):
    """`CURLFOLLOW_*` values for `allow_redirects`."""

    ALL = 1
    OBEYCODE = 2
    FIRSTONLY = 3
    SAFE = 4


class CurlSslVersion(IntEnum):
    """The TLS-version bits `extra_fp.tls_min_version` uses."""

    DEFAULT = 0
    TLSv1_0 = 0x0301
    TLSv1_1 = 0x0302
    TLSv1_2 = 0x0303
    TLSv1_3 = 0x0304
    MAX_DEFAULT = 0x40000000


class BrowserType(str, Enum):  # curl_cffi keeps this for compatibility
    """A few common profile names; any name `profiles()` lists also works."""

    chrome = "chrome"
    edge = "edge"
    safari = "safari"
    safari_ios = "safari_ios"
    firefox = "firefox"
    tor = "tor"
