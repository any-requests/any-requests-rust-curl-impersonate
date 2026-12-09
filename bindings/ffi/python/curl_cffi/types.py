"""The names curl_cffi exports for type annotations.

A program that imports these (for a signature or an `isinstance` check) should
not fail on import. They are plain Python types: `ExtraFingerprints` is a
dataclass the request layer reads; the aliases are the same names curl_cffi
gives them.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import IntEnum
from typing import Any, Optional

# The literal values curl_cffi documents; every name `profiles()` reports is
# also accepted, so this is a hint, not a whitelist.
BrowserTypeLiteral = str

CookieTypes = Any
HeaderTypes = Any
ProxySpec = dict[str, str]


class WsCloseCode(IntEnum):
    """RFC 6455 close codes (curl_cffi's enum)."""

    OK = 1000
    GOING_AWAY = 1001
    PROTOCOL_ERROR = 1002
    UNSUPPORTED_DATA = 1003
    ABNORMAL_CLOSURE = 1006
    INVALID_TEXT = 1007
    POLICY_VIOLATION = 1008
    MESSAGE_TOO_BIG = 1009
    MANDATORY_EXTENSION = 1010
    INTERNAL_ERROR = 1011
    SERVICE_RESTART = 1012
    TRY_AGAIN_LATER = 1013
    BAD_GATEWAY = 1014


@dataclass
class RetryStrategy:
    """curl_cffi's `RetryStrategy`; `count` retries after the first try."""

    count: int = 0
    delay: float = 0.0
    jitter: float = 0.0
    backoff: str = "linear"


@dataclass
class ExtraFingerprints:
    """The TLS/HTTP-2 knobs `extra_fp=` sets (curl_cffi's dataclass).

    The request layer reads these names and translates them into the ABI's
    `options_json` keys; defaults match curl_cffi.
    """

    tls_min_version: int = 0x0303
    tls_grease: bool = False
    tls_permute_extensions: bool = False
    tls_cert_compression: str = "brotli"
    tls_signature_algorithms: Optional[list[str]] = None
    tls_delegated_credential: str = ""
    tls_record_size_limit: int = 0
    http2_stream_weight: int = 256
    http2_stream_exclusive: int = 1
    http2_no_priority: bool = False
    split_cookies: Optional[bool] = None
    form_boundary: Optional[bool] = None
    http3_sig_hash_algs: Optional[str] = None
    http3_tls_extension_order: Optional[str] = None


def as_extra_fp(value: Any) -> Optional[dict[str, Any]]:
    """A dataclass or dict instance as the plain dict the request layer uses."""
    if value is None:
        return None
    if isinstance(value, dict):
        return dict(value)
    names = ExtraFingerprints.__dataclass_fields__.keys()
    return {name: getattr(value, name) for name in names if hasattr(value, name)}
