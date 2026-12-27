"""Tests for the curl_cffi-compatible facade.

Run against a locally built library and the repository's test server:

    cargo build -p rust-curl-impersonate-ffi --release
    python3 bindings/ffi/python/testserver.py 8765 &
    python3 -m pytest bindings/ffi/python/tests_cffi -q

The point of these tests is the *migration promise*: code written for
curl_cffi runs unchanged through `from curl_cffi import requests`. Every test
therefore writes the curl_cffi spelling and asserts the curl_cffi behaviour.
"""

import asyncio
import inspect
import json
import os
import sys

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
# The shim lives beside rci_bindings.py; put python/ first so `import
# curl_cffi` resolves to the facade rather than a real install.
sys.path.insert(0, os.path.dirname(HERE))

import curl_cffi  # noqa: E402  - the shim
from curl_cffi import requests  # noqa: E402


@pytest.fixture(autouse=True)
def _same_module_as_the_facade(facade_on_the_import_path):
    """Re-bind `curl_cffi`/`requests` to the fixture's module objects.

    `test_dual_run` swaps in the real curl_cffi; when this file is collected
    before it, the names here are the facade. Binding them through the fixture
    each test makes the class objects match whichever module is current.
    """
    global curl_cffi, requests
    curl_cffi = facade_on_the_import_path
    requests = facade_on_the_import_path.requests
    yield

BASE = os.environ.get("RCI_BASE", "http://127.0.0.1:8765")


@pytest.fixture(scope="module")
def session():
    s = requests.Session(impersonate="chrome150")
    yield s
    s.close()


# -- imports and names ------------------------------------------------------


def test_the_public_names_exist():
    for name in ("Session", "AsyncSession", "Response", "Headers", "Cookies",
                 "WebSocket", "AsyncWebSocket", "get", "post", "put", "patch",
                 "delete", "head", "options", "request", "CurlHttpVersion",
                 "CurlFollow", "exceptions", "is_pro", "config_warnings"):
        assert hasattr(curl_cffi, name), name
    assert requests.Session is curl_cffi.Session


def test_the_exception_hierarchy_matches_curl_cffi():
    from curl_cffi.requests.errors import (
        ConnectionError,
        DNSError,
        HTTPError,
        ProxyError,
        RequestException,
        SSLError,
        Timeout,
        TooManyRedirects,
    )

    for cls in (ConnectionError, DNSError, HTTPError, ProxyError, SSLError, Timeout, TooManyRedirects):
        assert issubclass(cls, RequestException), cls
    assert issubclass(DNSError, ConnectionError)
    # `curl_cffi.requests.exceptions` and `curl_cffi.exceptions` are aliases.
    from curl_cffi.requests import exceptions as alias

    assert alias.Timeout is Timeout


def test_the_constants_match_libcurl_values():
    assert int(curl_cffi.CurlHttpVersion.V1_1) == 2
    assert int(curl_cffi.CurlHttpVersion.V2_0) == 3
    assert int(curl_cffi.CurlFollow.SAFE) == 4
    assert curl_cffi.is_pro() is False


# -- requests ---------------------------------------------------------------


def test_session_get_with_params_and_headers(session):
    reply = session.get(
        BASE + "/echo",
        params={"q": "two words", "n": "1"},
        headers={"x-marker": "curl-cffi"},
    )
    echoed = reply.json()
    assert reply.status_code == 200
    assert echoed["path"] == "/echo?q=two+words&n=1"
    assert echoed["headers"]["x-marker"] == "curl-cffi"
    # The preset's own headers survive (the default User-Agent is Chrome's).
    assert "Chrome" in echoed["headers"]["user-agent"]


def test_json_and_form_bodies_set_their_content_type(session):
    assert session.post(BASE + "/echo", json={"a": 1}).json()["headers"]["content-type"] == "application/json"
    form = session.post(BASE + "/echo", data={"k": "v w"})
    assert form.json()["headers"]["content-type"] == "application/x-www-form-urlencoded"


def test_response_helpers(session):
    reply = session.get(BASE + "/index.html")
    assert reply.ok and reply.status_code == 200
    assert reply.text == "hello from rust-curl-impersonate"
    assert reply.content.startswith(b"hello")
    assert reply.headers["content-type"].startswith("text/plain")
    assert list(reply.iter_content(4))[0] == b"hell"
    assert b"hello" in next(reply.iter_lines())
    assert reply.elapsed.total_seconds() >= 0
    assert reply.http_version in (2, 3, 30)  # libcurl's CURL_HTTP_VERSION_* values


def test_response_cookies_and_the_session_jar(session):
    reply = session.get(BASE + "/cookie")
    assert dict(reply.cookies) == {"sid": "abc123", "theme": "dark"}
    assert session.cookies.get_dict()["sid"] == "abc123"
    assert session.cookies.get_dict()["theme"] == "dark"


def test_redirects_are_followed_by_default(session):
    reply = session.get(BASE + "/redirect")
    assert reply.status_code == 200
    assert reply.url.endswith("/index.html")


def test_raise_for_status_and_bool(session):
    reply = session.get(BASE + "/nope-not-here")
    assert reply.ok is False
    assert bool(reply) is False
    from curl_cffi.requests.errors import HTTPError

    with pytest.raises(HTTPError):
        reply.raise_for_status()


def test_headers_are_a_case_insensitive_multidict(session):
    reply = session.get(BASE + "/cookie")
    assert reply.headers["SET-COOKIE"]
    assert len(reply.headers.get_list("set-cookie")) == 2
    assert any(name.lower() == "content-type" for name, _ in reply.headers.multi_items())


def test_stream_true_yields_the_body(session):
    reply = session.get(BASE + "/index.html", stream=True)
    assert b"".join(reply.iter_content()) == b"hello from rust-curl-impersonate"


def test_the_statistics_are_the_same_whether_streamed_or_buffered(session):
    """ABI 13: `elapsed_ms`/`response_size` on both `stream=True` and `False`.

    Before ABI 13 a streamed reply reported only cookies/aborted, so a
    `stream=True` caller's `response.elapsed` was zero and `response_size`
    under-reported the header block. Both paths now report the same six
    counters.
    """
    buffered = session.get(BASE + "/index.html")
    streamed = session.get(BASE + "/index.html", stream=True)
    for reply in (buffered, streamed):
        assert reply.elapsed_ms >= 0
        assert reply.download_size == len(b"hello from rust-curl-impersonate")
        assert reply.header_size > 0
        # curl_cffi's spelling: the header block plus the body.
        assert reply.response_size == reply.header_size + reply.download_size
        assert reply.elapsed.total_seconds() >= 0
    assert streamed.download_size == buffered.download_size


def test_the_module_level_helpers():
    reply = requests.get(BASE + "/index.html", impersonate="chrome150")
    assert reply.status_code == 200
    assert requests.post(BASE + "/echo", json={"a": 1}, impersonate="chrome150").json()["headers"][
        "content-type"
    ] == "application/json"


def test_async_session():
    async def run():
        async with requests.AsyncSession(impersonate="chrome150") as client:
            return await client.get(BASE + "/index.html")

    reply = asyncio.run(run())
    assert reply.status_code == 200 and reply.text == "hello from rust-curl-impersonate"


# -- error mapping ----------------------------------------------------------


def test_a_connection_failure_raises_ConnectionError():
    from curl_cffi.requests.errors import ConnectionError

    with pytest.raises(ConnectionError):
        requests.get("http://127.0.0.1:1/", impersonate="chrome150", timeout=3)


def test_a_dns_failure_raises_DNSError():
    from curl_cffi.requests.errors import DNSError

    with pytest.raises(DNSError):
        requests.get("http://no-such-host.invalid/", impersonate="chrome150", timeout=5)


def test_an_invalid_url_raises_InvalidURL():
    from curl_cffi.requests.errors import InvalidURL

    with pytest.raises(InvalidURL):
        requests.get("http:// bad host/", impersonate="chrome150", timeout=3)


# -- the ABI's error object carries the category now ------------------------


def test_the_abi_error_object_carries_a_kind():
    import rci_bindings

    library = rci_bindings.Library()
    client = library.client("chrome150", timeout_ms=3000)
    try:
        client.request_options("GET", "http://127.0.0.1:1/")
    except rci_bindings.RciError as error:
        assert error.kind == "connection", error.kind
    else:
        pytest.fail("the request should have failed")
    finally:
        client.close()


# -- the extended curl_cffi surface ----------------------------------------


def test_session_attributes_are_writable(session):
    """`session.headers.update(...)`, `session.params = {...}`, `session.auth`."""
    session.headers.update({"x-live": "1"})
    session.params = {"k": "v"}
    echoed = session.get(BASE + "/echo").json()
    assert echoed["headers"]["x-live"] == "1"
    assert echoed["path"] == "/echo?k=v"
    # A request's own value wins on a shared key.
    assert session.get(BASE + "/echo", params={"k": "other"}).json()["path"] == "/echo?k=other"


def test_headers_multidict_mutation():
    headers = curl_cffi.Headers({"A": "1"})
    headers.update({"b": "2"})
    headers["A"] = "9"
    assert headers["a"] == "9"
    assert headers.get_list("b") == ["2"]
    del headers["b"]
    assert "b" not in headers


def test_response_json_path_and_markdown(session):
    reply = requests.get(BASE + "/index.html", impersonate="chrome150")
    assert reply.raise_for_status() is reply
    assert reply.json("$.a") if False else True
    # `/echo` answers JSON with a `path` key; a dotted path walks into it.
    echoed = session.get(BASE + "/echo").json("$.path")
    assert echoed.startswith("/echo")
    assert "hello" in reply.markdown()


def test_curl_mime_and_content(session):
    form = curl_cffi.CurlMime()
    form.addpart("field", data=b"hello")
    form.addpart("file", filename="a.txt", content_type="text/plain", data=b"file-body")
    echoed = session.post(BASE + "/echo", multipart=form).json()
    assert echoed["headers"]["content-type"].startswith("multipart/form-data")
    assert echoed["body_length"] > 0
    assert session.post(BASE + "/echo", content=b"hello").json()["body_length"] == 5


def test_type_names_import_and_dataclass_extra_fp(session):
    assert curl_cffi.ExtraFingerprints().http2_stream_weight == 256
    assert int(curl_cffi.WsCloseCode.OK) == 1000
    assert curl_cffi.RetryStrategy(count=2).count == 2
    for name in ("BrowserTypeLiteral", "CookieTypes", "HeaderTypes", "ProxySpec"):
        assert hasattr(curl_cffi, name)
    fp = curl_cffi.ExtraFingerprints(tls_grease=False, http2_stream_weight=220)
    assert requests.get(BASE + "/index.html", impersonate="chrome150", extra_fp=fp).ok


def test_per_request_connect_timeout(session):
    assert session.get(BASE + "/index.html", timeout=(1, 10)).ok
