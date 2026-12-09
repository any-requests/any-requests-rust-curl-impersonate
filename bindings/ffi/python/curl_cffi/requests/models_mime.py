"""`CurlMime`: curl_cffi's multipart builder, as a data object.

curl_cffi's `CurlMime` wraps libcurl's `curl_mime_*` API. This project has no
libcurl, so the object collects parts and the transport encodes them; the
caller-facing API (`addpart`, `from_list`, `close`) is the same, and a
`multipart=` argument on a request is accepted as curl_cffi's is.
"""

from __future__ import annotations

import base64
import os
from pathlib import Path
from typing import Any


class CurlMime:
    """Collects multipart parts; pass it as `multipart=` on a request."""

    def __init__(self, curl: Any = None) -> None:
        self._parts: list[list[Any]] = []

    def addpart(
        self,
        name: str,
        *,
        content_type: str | None = None,
        filename: str | None = None,
        local_path: str | bytes | Path | None = None,
        data: bytes | None = None,
    ) -> None:
        """Add a part. Give `data` or `local_path`, not both."""
        if local_path is not None and data is not None:
            raise ValueError("Can not use local_path and data at the same time.")
        resolved = False
        if local_path is not None:
            path = os.fsdecode(str(local_path) if isinstance(local_path, Path) else local_path)
            if not os.path.exists(path):
                raise FileNotFoundError(f"File not found at {path}")
            to_send = f"@{path}"
            remote_name = filename or os.path.basename(path)
            resolved = True
        elif data is not None:
            if not isinstance(data, bytes):
                data = str(data).encode()
            to_send = base64.b64encode(data).decode("ascii")
            remote_name = filename
        else:
            to_send = ""
            remote_name = filename
        meta: list[str] | None = None
        if remote_name is not None or content_type is not None:
            meta = [remote_name or name, content_type or "application/octet-stream"]
        self._parts.append([str(name), to_send, meta])

        # for the analyser and the linter: `resolved` documents intent only.
        _ = resolved

    @classmethod
    def from_list(cls, files: list[dict]) -> "CurlMime":
        form = cls()
        for item in files:
            form.addpart(**item)
        return form

    def attach(self, curl: Any = None) -> None:
        """A no-op: this backend carries the parts on the request itself."""
        return None

    def close(self) -> None:
        """Drop the collected parts; there is no native handle to free."""
        self._parts.clear()

    def __enter__(self) -> "CurlMime":
        return self

    def __exit__(self, *_exc: Any) -> None:
        self.close()

    def __repr__(self) -> str:
        return f"CurlMime({len(self._parts)} parts)"
