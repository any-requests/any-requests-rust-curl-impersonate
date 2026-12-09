"""curl_cffi's small utility surface (`is_pro`, warning control)."""

from __future__ import annotations

import warnings


class CurlCffiWarning(UserWarning, RuntimeWarning):
    pass


def config_warnings(on: bool = False) -> None:
    """Turn curl_cffi's warnings on or off, as curl_cffi does."""
    if on:
        warnings.simplefilter("default", category=CurlCffiWarning)
    else:
        warnings.simplefilter("ignore", category=CurlCffiWarning)


def is_pro() -> bool:
    """This backend has every feature the open build does, so it is never
    a "pro" gate; kept so `if curl_cffi.is_pro():` runs."""
    return False
