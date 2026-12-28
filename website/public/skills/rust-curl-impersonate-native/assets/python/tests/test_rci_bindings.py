"""Tests for rci_bindings, run against a locally built library and test server.

    cargo build -p rust-curl-impersonate-ffi --release
    python3 bindings/ffi/python/testserver.py 8765 &
    python3 -m pytest bindings/ffi/python/tests -q

Set RCI_LIB to test a release archive instead of the build output; RCI_BASE
points at the server (default http://127.0.0.1:8765).
"""

import json
import os
import sys

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))

import rci_bindings  # noqa: E402

BASE = os.environ.get("RCI_BASE", "http://127.0.0.1:8765")


@pytest.fixture(scope="module")
def lib():
    return rci_bindings.Library()


def test_signatures_match_the_header(lib):
    """The fallback table and the parsed rci.h cannot drift apart."""
    if not lib.header:
        pytest.skip("no rci.h next to the library")
    parsed = rci_bindings.parse_header(open(lib.header, encoding="utf-8").read())
    builtin = rci_bindings._BUILTIN_SIGNATURES
    assert set(parsed) == set(builtin), "header gained or lost a function"
    for name, (restype, argtypes, owned) in parsed.items():
        expected = builtin[name]
        assert restype is expected[0], name
        assert argtypes == expected[1], name
        assert owned == expected[2], name


def test_response_iteration_and_truthiness(lib):
    """curl_cffi's Response helpers over a buffered body."""
    import rci_bindings

    reply = {"status": 200, "headers": [], "body": "a\nb\nc", "body_is_text": True}
    response = rci_bindings.Response(reply, lib)
    assert list(response.iter_lines()) == [b"a", b"b", b"c"]
    assert list(response.iter_content(1)) == [b"a", b"\n", b"b", b"\n", b"c"]
    assert bool(response) is True


def test_abi_version(lib):
    assert lib.version == rci_bindings.ABI_VERSION


def test_targets_and_profiles(lib):
    targets = lib.targets()
    profiles = lib.profiles()
    assert len(targets) == 48
    assert set(targets) <= set(profiles)
    assert len(profiles) > len(targets)


def test_profile_info(lib):
    info = lib.profile_info("chrome150")
    assert info["family"] == "chrome"
    assert info["has_http3"] is True
    assert info["fidelity"] is None

    record = lib.profile_info("go1.26")
    assert record["family"] == "go"
    assert record["fidelity"] == "close"
    assert "BoringSSL" in record["deviation"]


def test_profile_missing(lib):
    with pytest.raises(rci_bindings.RciError, match="unknown profile"):
        lib.profile_info("definitely-not-a-profile")


def test_get_and_response_helpers(lib):
    reply = lib.get("chrome150", BASE + "/index.html")
    assert reply.status == 200
    assert reply.ok
    assert reply.body_is_text
    assert reply.text == "hello from rust-curl-impersonate"
    assert reply.content.startswith(b"hello")
    assert reply.header("Content-Type").startswith("text/plain")


def test_binary_body_is_decoded(lib):
    reply = lib.get("chrome150", BASE + "/rci-smoke.bin")
    assert not reply.body_is_text
    assert reply.content == b"\x00\x01\x02\xff\xfe binary"
    with pytest.raises(ValueError):
        reply.text


def test_client_post_and_headers(lib):
    with rci_bindings.Client("chrome150", headers=[("accept-language", "zh-CN")]) as client:
        reply = client.post(BASE + "/echo", '{"a":1}', headers=[("x-test", "yes")])
    echo = reply.json()
    assert echo["method"] == "POST"
    assert echo["body"] == '{"a":1}'
    assert echo["headers"]["accept-language"] == "zh-CN"
    assert echo["headers"]["x-test"] == "yes"
    assert "user-agent" in echo["headers"]  # the preset's own header survives


def test_client_blocks_default_headers(lib):
    with rci_bindings.Client("chrome150", headers=[("user-agent", "")]) as client:
        echo = client.post(BASE + "/echo", "x").json()
    assert "user-agent" not in echo["headers"]
    assert "accept-language" in echo["headers"]


def test_unknown_option_is_rejected(lib):
    with pytest.raises(rci_bindings.RciError, match="unknown field"):
        rci_bindings.Client("chrome150", nonesuch=True)


def test_unknown_profile_is_rejected(lib):
    with pytest.raises(rci_bindings.RciError, match="unknown profile"):
        rci_bindings.Client("definitely-not-a-profile")


def test_request_error_is_an_exception(lib):
    with rci_bindings.Client("chrome150", timeout_ms=2000) as client:
        with pytest.raises(rci_bindings.RciError):
            client.get("http://127.0.0.1:1/")


def test_a_redirect_is_followed_by_default(lib):
    reply = lib.get("chrome150", BASE + "/redirect")
    assert reply.status == 200
    assert reply.url.endswith("/index.html")
    assert "hello" in reply.text
    assert reply.history == [{"status": 302, "url": BASE + "/redirect"}]


def test_retry_strategy_expands_to_the_abi_keys(lib):
    strategy = rci_bindings.RetryStrategy(count=3, delay=0.5, jitter=0.25, backoff="exponential")
    with rci_bindings.Client("chrome150", retry=strategy) as client:
        recorded = client.options()
    assert recorded["retry"] == 3
    assert recorded["retry_delay_ms"] == 500
    assert recorded["retry_jitter_ms"] == 250
    assert recorded["retry_backoff"] == "exponential"
    with pytest.raises(ValueError, match="backoff"):
        rci_bindings.Client("chrome150", retry=rci_bindings.RetryStrategy(backoff="sometimes"))


def test_history_is_per_response_not_the_handles_log(lib):
    with rci_bindings.Client("chrome150") as client:
        first = client.get(BASE + "/redirect")
        assert [row["status"] for row in first.history] == [302]
        second = client.get(BASE + "/index.html")
        assert second.history == [], "a later request must not inherit redirects"
        assert client.activity()["redirects"], "the handle still logs them"


def test_follow_redirects_false_stops_at_the_first_response(lib):
    with rci_bindings.Client("chrome150", follow_redirects=False) as client:
        reply = client.get(BASE + "/redirect")
    assert reply.status == 302
    assert reply.url.endswith("/redirect")


def test_follow_safe_refuses_loopback(lib):
    with rci_bindings.Client("chrome150", follow_safe=True) as client:
        with pytest.raises(rci_bindings.RciError, match="redirect address is blocked"):
            client.get(BASE + "/redirect")
        assert client.activity()["redirects"], "the redirect was recorded"


def test_follow_safe_false_follows(lib):
    with rci_bindings.Client("chrome150", follow_safe=False) as client:
        reply = client.get(BASE + "/redirect")
    assert reply.status == 200
    assert reply.url.endswith("/index.html")


def test_last_headers_and_wire_profile(lib):
    with rci_bindings.Client("chrome150") as client:
        assert client.last_headers() == []
        assert client.activity() == {"cookies": [], "redirects": []}
        assert client.wire_profile() == "chrome150"
        client.get(BASE + "/index.html")
        headers = dict(client.last_headers())
        assert headers["content-type"].startswith("text/plain")


def test_load_fingerprints_overrides_a_builtin(lib):
    document = {
        "fingerprints": [
            {
                "name": "rci_pytest_record",
                "family": "test",
                "platform": "linux",
                "extends": "chrome150",
                "source": "pytest",
            }
        ]
    }
    lib.load_fingerprints(document)
    info = lib.profile_info("rci_pytest_record")
    assert info["wire"] == "chrome150"
    assert info["family"] == "test"

    with pytest.raises(rci_bindings.RciError):
        lib.load_fingerprints([{"name": ""}])


def test_http3_unavailable_reports_error(lib):
    with pytest.raises(rci_bindings.RciError, match="HTTP/3 is unavailable"):
        lib.http3_get("go1.26", "quic.nginx.org:443", "quic.nginx.org", "/")


@pytest.mark.skipif(
    os.environ.get("RCI_H3") != "1", reason="needs outbound UDP; set RCI_H3=1"
)
def test_http3_against_a_public_peer(lib):
    # quic.nginx.org rate-limits by source IP and closes streams intermittently
    # (error_code 260), so a single attempt fails often. Retry until one
    # succeeds; the point is that the HTTP/3 path yields a response at all.
    last = None
    for _ in range(6):
        try:
            reply = lib.http3_get("chrome152", "quic.nginx.org:443", "quic.nginx.org", "/")
        except rci_bindings.RciError as error:
            last = error
            continue
        assert reply.status == 200
        assert reply.header("x-quic") == "h3"
        return
    pytest.skip(f"no successful HTTP/3 exchange from this network: {last}")



def test_every_declared_function_is_reachable(lib):
    """Parsing rci.h and loading the library must agree on the same names."""
    imported = {name for name in dir(lib.dll) if name.startswith("rci_")}
    assert imported == set(lib.signatures)


# ---------------------------------------------------------------------------
# ABI 5: streaming upload
# ---------------------------------------------------------------------------


@pytest.fixture(scope="module")
def upload_server():
    """An in-process HTTP server, so the upload tests need no external one."""
    import threading

    from testserver import Handler, ThreadingHTTPServer

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield f"http://127.0.0.1:{server.server_address[1]}"
    server.shutdown()


def test_request_upload_streams_an_iterable(lib, upload_server):
    pieces = iter([b"hello ", b"", b"streamed ", b"body"])

    with rci_bindings.Client("chrome150", library=lib) as client:
        response = client.request("POST", upload_server + "/echo", content=pieces)

    reply = response.json()
    assert reply["method"] == "POST"
    assert reply["body"] == "hello streamed body"
    # HTTP/1.1 carries an unknown-length body chunked.
    assert reply["headers"]["transfer-encoding"] == "chunked"
    assert response.upload_size == 19
    assert response.raw["request_size"] > 19


def test_request_upload_streams_a_file_object(lib, upload_server):
    import io

    with rci_bindings.Client("chrome150", library=lib) as client:
        response = client.request_options(
            "POST", upload_server + "/echo", content=io.BytesIO(b"x" * (70 * 1024))
        )

    assert response.json()["body"] == "x" * (70 * 1024)
    assert response.upload_size == 70 * 1024


def test_request_upload_reports_a_generator_error(lib, upload_server):
    def broken():
        yield b"first"
        raise RuntimeError("the generator broke")

    with rci_bindings.Client("chrome150", library=lib) as client:
        with pytest.raises(RuntimeError, match="the generator broke"):
            client.request("POST", upload_server + "/echo", content=broken())


def test_request_files_stream_a_path_from_disk(lib, upload_server, tmp_path):
    payload = ("x" * 50_000).encode()
    path = tmp_path / "big.bin"
    path.write_bytes(payload)
    with rci_bindings.Client("chrome150", library=lib) as client:
        response = client.request_options(
            "POST",
            upload_server + "/echo",
            files=[["upload", "@" + str(path), ["big.bin", "application/octet-stream"]]],
        )
    echoed = response.json()
    assert "multipart/form-data" in echoed["headers"]["content-type"]
    # The wire body is the whole multipart form, so the file's bytes are a
    # part of it, and `upload_size` is the encoded length (header + file).
    wire = echoed["body"].encode()
    assert payload in wire, "the file's bytes reach the server whole"
    assert response.upload_size == len(wire), "upload_size reports the encoded form length"


def test_set_and_delete_cookies(lib, upload_server):
    with rci_bindings.Client("chrome150", library=lib) as client:
        client.set_cookie("sid", "manual")
        jar = client.cookies()
        assert any(row["name"] == "sid" and row["value"] == "manual" for row in jar)
        response = client.get(upload_server + "/echo")
        echoed = response.json()
        assert "sid=manual" in echoed["headers"].get("cookie", "")
        # A later Set-Cookie replaces the manual value rather than duplicating.
        client.get(upload_server + "/cookie")
        names = [row["name"] for row in client.cookies()]
        assert names.count("sid") == 1, names
        assert client.delete_cookies("sid") == 1
        assert not any(row["name"] == "sid" for row in client.cookies())
        # `/cookie` set `theme`, so the whole-jar delete removes that and both
        # manual cookies: the count is the jar's size, not just the manual ones.
        client.set_cookie("t1", "a")
        client.set_cookie("t2", "b")
        assert client.delete_cookies() == 3
        assert client.cookies() == []


def test_ws_connect_echoes_pings_and_reports_the_close_code(lib, upload_server):
    with rci_bindings.Client("chrome150", library=lib) as client:
        ws = client.ws_connect(upload_server + "/echo")
        ws.send_str("hello")
        assert ws.recv_str() == "hello"
        ws.send_binary(b"\x00\x01")
        assert ws.recv() == ("binary", b"\x00\x01")
        ws.ping(b"p")
        assert ws.recv()[0] == "pong"
        # A client-initiated close sends the frame and drops the socket; the
        # peer's code/reason are observable when the *server* closes.
        ws.close(4000, "bye")
        server_ws = client.ws_connect(upload_server + "/close-after-echo")
        server_ws.send_str("bye")
        assert server_ws.recv()[0] == "text"
        assert server_ws.recv()[0] == "close"
        assert server_ws.close_code == 4000 and server_ws.close_reason == "bye"


def test_a_background_job_runs_off_the_calling_thread(lib, upload_server):
    with rci_bindings.Client("chrome150", library=lib) as client:
        job = client.start("GET", upload_server + "/index.html")
        reply = job.wait()
        assert reply.status == 200
        assert reply.text == "hello from rust-curl-impersonate"
        job.free()


def test_async_client_awaits_the_job(lib, upload_server):
    import asyncio

    async def run():
        async with rci_bindings.AsyncClient("chrome150") as client:
            return await client.get(upload_server + "/index.html")

    reply = asyncio.run(run())
    assert reply.status == 200
    assert reply.text == "hello from rust-curl-impersonate"


def test_ws_connect_takes_connection_level_options(lib, upload_server):
    with rci_bindings.Client("chrome150", library=lib) as client:
        ws = client.ws_connect(
            upload_server.replace("http", "ws") + "/echo",
            cookies=[("a", "1")],
            auth=("user", "pass"),
            params=[("q", "ws")],
            timeout_ms=5000,
        )
        ws.send_str("hello")
        assert ws.recv_str() == "hello"
        ws.close()
    with rci_bindings.Client("chrome150", library=lib) as client:
        with pytest.raises(rci_bindings.RciError, match="invalid websocket options"):
            client.ws_connect(upload_server.replace("http", "ws") + "/echo", nosuch=True)


def test_async_websocket_echoes(lib, upload_server):
    import asyncio

    async def run():
        async with rci_bindings.AsyncClient("chrome150") as client:
            async with await client.ws_connect(upload_server.replace("http", "ws") + "/echo") as ws:
                await ws.send_str("hello")
                return await ws.recv_str()

    assert asyncio.run(run()) == "hello"


def test_a_ca_bundle_environment_variable_is_read(lib, monkeypatch):
    # The library validates the PEM, so a bogus file is the observable path:
    # without the read the handle builds and sends; with it, the build fails.
    import tempfile, os
    with tempfile.NamedTemporaryFile("w", suffix=".pem", delete=False) as pem:
        pem.write("-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n")
    try:
        monkeypatch.setenv("REQUESTS_CA_BUNDLE", pem.name)
        with pytest.raises(rci_bindings.RciError, match="ca_pem"):
            rci_bindings.Client("chrome150", library=lib)
    finally:
        os.unlink(pem.name)


def test_response_json_path_and_redirect_helpers(lib, upload_server):
    with rci_bindings.Client("chrome150", library=lib, follow_redirects=False) as client:
        redirect = client.get(upload_server + "/redirect")
        assert redirect.is_redirect
        assert redirect.redirect_url == upload_server + "/index.html"
        assert redirect.history == []

    with rci_bindings.Client("chrome150", library=lib) as client:
        echo = client.request_options("POST", upload_server + "/echo", json={"a": {"b": 7}})
        assert echo.json("$.method") == "POST"
        assert echo.json()["headers"]["content-type"].startswith("application/json")
        followed = client.request_options("GET", upload_server + "/redirect")
        assert followed.status == 200 and not followed.is_redirect
        assert followed.history and followed.history[0]["status"] == 302


def test_response_cookies_carry_their_attributes(lib, upload_server):
    with rci_bindings.Client("chrome150", library=lib) as client:
        response = client.get(upload_server + "/cookie")
    # curl_cffi's `response.cookies["sid"]` is the value ...
    assert response.cookies["sid"] == "abc123"
    # ... and the same mapping carries the attributes under `cookie_of`.
    assert response.cookies.cookie_of("sid").path == "/"
    assert response.cookies.cookie_of("theme").value == "dark"


def test_raise_for_status_policy_on_the_client(lib, upload_server):
    with rci_bindings.Client("chrome150", library=lib, raise_for_status=True) as client:
        client.get(upload_server + "/index.html")
        with pytest.raises(rci_bindings.RciError, match="HTTP Error 404"):
            client.get(upload_server + "/definitely-not-here")


def test_a_curl_cffi_object_is_translated_by_the_abi(lib, upload_server):
    """ABI 10: a `curl_cffi=` object carries curl_cffi's own spellings and the
    engine translates them, so the binding does not re-implement the mapping."""
    with rci_bindings.Client("chrome150", library=lib) as client:
        reply = client.request_options(
            "POST", upload_server + "/echo",
            curl_cffi={"timeout": 2, "verify": False, "data": {"a": "1", "b": "2"}},
        )
    # A mapping `data=` became a urlencoded form (a=1&b=2), which is what the
    # ABI's `data` translation does.
    echo = reply.json()
    assert echo["body"] == "a=1&b=2", echo


def test_max_filesize_is_enforced_by_the_abi(lib, upload_server):
    """ABI 10: `max_filesize` caps a body on the request or the handle."""
    with rci_bindings.Client("chrome150", library=lib) as client:
        with pytest.raises(rci_bindings.RciError, match="max_filesize"):
            client.request_options("GET", upload_server + "/rci-smoke.bin",
                                   curl_cffi={"max_filesize": 3})
    with rci_bindings.Client("chrome150", library=lib, max_filesize=4) as client:
        with pytest.raises(rci_bindings.RciError, match="max_filesize"):
            client.request_options("GET", upload_server + "/rci-smoke.bin")


def test_a_callable_default_encoding_decodes_a_binary_body(lib, upload_server):
    def latin1(body):
        return body.decode("latin-1")

    with rci_bindings.Client("chrome150", library=lib, default_encoding=latin1) as client:
        reply = client.get(upload_server + "/rci-smoke.bin")
    assert reply.text == "\x00\x01\x02\xff\xfe binary"


def test_stream_delivers_the_head_and_network_chunks(lib, upload_server):
    with rci_bindings.Client("chrome150", library=lib) as client:
        reply = client.stream("GET", upload_server + "/index.html")
    assert reply.status == 200
    assert reply.version.startswith("HTTP/1.")
    assert reply.text == "hello from rust-curl-impersonate"
    assert reply.chunks, "the body arrived as at least one chunk"
    assert reply.header("content-type").startswith("text/plain")

    with rci_bindings.Client("chrome150", library=lib) as client:
        binary = client.stream("GET", upload_server + "/rci-smoke.bin")
    assert not binary.body_is_text
    assert binary.content == b"\x00\x01\x02\xff\xfe binary"


def test_run_forever_delivers_messages_and_the_close_frame(lib, upload_server):
    seen = []
    closed = []
    with rci_bindings.Client("chrome150", library=lib) as client:
        ws = client.ws_connect(
            upload_server.replace("http", "ws") + "/close-after-echo",
            on_message=seen.append,
            on_close=lambda code, reason: closed.append((code, reason)),
        )
        ws.send_str("bye")
        ws.run_forever()
    assert [message.type for message in seen] == ["text", "close"], seen
    assert seen[0].data == b"bye"
    assert closed == [(4000, "bye")]
    assert ws.close_code == 4000 and ws.close_reason == "bye"


def test_async_client_streams(lib, upload_server):
    import asyncio

    async def run():
        async with rci_bindings.AsyncClient("chrome150") as client:
            return await client.stream("GET", upload_server + "/index.html")

    reply = asyncio.run(run())
    assert reply.status == 200 and reply.text == "hello from rust-curl-impersonate"


@pytest.mark.skipif(os.environ.get("RCI_H3") != "1", reason="needs outbound UDP; set RCI_H3=1")
def test_http3_stream_reports_the_head_and_chunks(lib):
    with rci_bindings.Client("chrome152", library=lib) as client:
        reply = client.http3_stream("quic.nginx.org:443", "GET", "quic.nginx.org", "/")
    assert reply.status == 200
    assert reply.version == "HTTP/3.0"
    assert reply.chunks


def test_request_upload_refuses_a_second_body_source(lib, upload_server):
    async def pieces():
        yield b"x"

    with rci_bindings.Client("chrome150", library=lib) as client:
        with pytest.raises(ValueError, match="streaming upload"):
            client.request_options(
                "POST", upload_server + "/echo", content=iter([b"x"]), json={"a": 1}
            )
        with pytest.raises(TypeError, match="async iterable"):
            client.request("POST", upload_server + "/echo", content=pieces())


# ---------------------------------------------------------------------------
# curl_cffi-shaped access
# ---------------------------------------------------------------------------


def test_response_exposes_curl_cffi_names(lib, upload_server):
    """`status_code`, `http_version`, `charset`, indexable headers and cookies.

    A binding written against curl_cffi reads these names; they are the same
    object model, so no rewrite is needed.
    """
    with rci_bindings.Client("chrome150", library=lib) as client:
        reply = client.get(upload_server + "/cookie")
    assert reply.status_code == 200
    assert reply.http_version in (10, 11, 20, 30)
    assert reply.charset
    assert reply.headers["content-type"].startswith("text/plain")
    # Two Set-Cookie lines, each kept separately by the multi-dict.
    assert len(reply.headers.get_list("set-cookie")) == 2
    assert reply.cookies["sid"] == "abc123"
    assert reply.cookies.cookie_of("sid").path == "/"


def test_session_alias_and_impersonate_keyword(lib, upload_server):
    """curl_cffi's `Session(impersonate=...)` runs unchanged."""
    assert rci_bindings.Session is rci_bindings.Client
    with rci_bindings.Session(impersonate="chrome150", library=lib) as session:
        assert session.wire_profile() == "chrome150"
        assert session.get(upload_server + "/index.html").text == "hello from rust-curl-impersonate"


def test_params_merge_like_curl_cffi(lib, upload_server):
    """An existing key is replaced, not duplicated (curl_cffi's rule)."""
    with rci_bindings.Client("chrome150", library=lib) as client:
        reply = client.get(upload_server + "/echo?q=old", params={"q": "new"})
    echoed = reply.json()
    assert echoed["path"] == "/echo?q=new", echoed


def test_binary_body_travels_with_per_request_headers(lib, upload_server):
    with rci_bindings.Client("chrome150", library=lib) as client:
        reply = client.request(
            "POST", upload_server + "/echo", headers=[("x-marker", "bin")], body=b"\x00\xff"
        )
    echoed = reply.json()
    assert echoed["headers"]["x-marker"] == "bin"
    assert echoed["body_length"] == 2


def test_a_charset_named_body_reads_as_text(lib, upload_server):
    """A non-UTF-8 body with a charset is text, as curl_cffi's `Response.text`."""
    with rci_bindings.Client("chrome150", library=lib) as client:
        reply = client.get(upload_server + "/gbk")
    assert not reply.body_is_text
    assert reply.text == "中文测试"
    assert reply.content == "中文测试".encode("gbk")


def test_stream_true_and_the_session_cookie_mapping(lib, upload_server):
    """curl_cffi's `stream=True` and `session.cookies[...]` both work."""
    with rci_bindings.Client("chrome150", library=lib) as client:
        streamed = client.request("GET", upload_server + "/index.html", stream=True)
        assert isinstance(streamed, rci_bindings.StreamResponse)
        assert streamed.status_code == 200
        assert streamed.headers["content-type"].startswith("text/plain")
        client.get(upload_server + "/cookie")
        assert client.cookie_jar["sid"] == "abc123"
        assert client.cookie_jar.get_dict()["theme"] == "dark"


def test_curl_cffi_argument_spellings_are_translated(lib, upload_server):
    """`timeout=`, `data=`, `files=`, `verify=`, `quote=` work as in curl_cffi."""
    with rci_bindings.Client("chrome150", library=lib) as client:
        assert client.request_options("POST", upload_server + "/echo", timeout=5).ok
        assert client.request_options("POST", upload_server + "/echo", timeout=(2, 5)).ok
        assert client.request_options("POST", upload_server + "/echo", verify=False).ok
        form = client.request_options("POST", upload_server + "/echo", data={"a": "1"})
        assert form.json()["headers"]["content-type"] == "application/x-www-form-urlencoded"
        raw = client.request_options("POST", upload_server + "/echo", data=b"\x00\xff")
        assert raw.json()["body_length"] == 2
        upload = client.request_options(
            "POST", upload_server + "/echo", files={"f": ("a.txt", b"abc")}
        )
        assert upload.json()["headers"]["content-type"].startswith("multipart/form-data")


def test_module_level_functions_match_curl_cffi(lib, upload_server):
    """`get(url, impersonate=...)` is curl_cffi's one-shot module call."""
    reply = rci_bindings.get(upload_server + "/index.html", impersonate="chrome150", library=lib)
    assert reply.status_code == 200
    assert rci_bindings.request("GET", upload_server + "/index.html", library=lib).ok


def test_handle_option_routing_covers_the_abi_key_set(lib):
    """A module-level call routes every key the ABI reports for a handle.

    The set used to be hand-copied here and drifted: a handle build refused
    `key_usage_no_check`, `pkcs12_password` fell into the request bucket, and
    `curl_options` was never seen at all because the reflection lost the field
    serde printed last. `rci_option_keys()` is the source now, so this asserts
    the binding agrees with it instead of with a list in this file.
    """
    import rci_bindings

    reported = lib.option_keys()
    handle = set(reported["handle"])
    request = set(reported["request"])
    routed = set(rci_bindings._handle_option_keys(lib))
    assert routed == handle, f"the binding routes {sorted(routed ^ handle)} incorrectly"
    # A handle build must accept the two keys the old copy never routed.
    assert "key_usage_no_check" in routed
    assert "curl_options" in routed
    assert "pkcs12_password" in routed
    # The request-only half stays out of the handle bucket.
    for key in ("json", "body_hex", "files", "curl_infos", "http3", "body"):
        assert key in request and key not in routed, key


def test_module_level_request_sends_every_key_to_the_right_layer(lib):
    """`rci_bindings.request` splits a keyword by the ABI's own sets."""
    seen = {}

    class Recorder(rci_bindings.Client):
        def __init__(self, profile="chrome", library=None, **options):
            seen["handle"] = set(options)
            super().__init__(profile, library=library, **options)

        def request(self, method, url, **options):
            seen["request"] = set(options)
            return super().request(method, url, **options)

    import rci_bindings as bindings

    original = bindings.Client
    bindings.Client = Recorder
    try:
        with pytest.raises(rci_bindings.RciError):
            bindings.request("GET", "http://127.0.0.1:1/", library=lib,
                             key_usage_no_check=True, json={"a": 1})
    finally:
        bindings.Client = original
    # It failed at the connect, so both buckets were already filled.
    assert "key_usage_no_check" in seen["handle"], seen
    assert "json" in seen["request"], seen
    assert "key_usage_no_check" not in seen["request"], seen


# ---------------------------------------------------------------------------
# ABI 12: the library catalogue, the provider registry, a pool client
# ---------------------------------------------------------------------------


def test_bindings_are_declared_with_the_header_count(lib):
    """The binding's own named surface is what the ABI 12/14 entries need."""
    for name in (
        "libraries", "library_records", "library_version", "client_from_pool",
        "providers", "provider_of", "remove_provider", "refresh_providers",
        "install_profile", "register_profile", "profile_headers_after_negotiation",
        "session_open", "check_named_option_keys",
    ):
        assert callable(getattr(lib, name)), name
    assert callable(getattr(rci_bindings.Client, "direct_queries"))


def test_named_option_keys_are_the_ones_the_library_accepts(lib):
    """The startup gate: every key this binding spells is in the ABI's list."""
    known = set(lib.option_keys()["handle"])
    for key in rci_bindings.NAMED_OPTION_KEYS:
        assert key in known, f"{key} is stale"
    # The constructor already ran the check once; calling it again proves the
    # gate is live rather than an unused helper.
    lib.check_named_option_keys()


def test_the_library_catalogue_resolves_a_version_to_its_entry(lib):
    libraries = lib.libraries()
    assert "webkit" in libraries, libraries
    records = lib.library_records("webkit")
    assert records["library"] == "webkit"
    assert len(records["versions"]) > 1, "a library with one version proves nothing"
    cover = lib.library_version("webkit", records["versions"][0])
    assert cover["name"], records["versions"][0]
    assert isinstance(cover["covering_versions"], list)
    with pytest.raises(rci_bindings.RciError) as refused:
        lib.library_records("no-such-library")
    assert refused.value.kind == "unknown_library"


def test_the_provider_registry_names_the_embedded_library_and_a_run_time_one(lib):
    providers = lib.providers()
    assert any(p["id"] == "builtin" for p in providers), providers
    # rci_provider_of takes a record *family* or a record a provider supplied
    # itself; a preset name like chrome150 is not a record in any registry.
    assert lib.provider_of("chrome")["id"] == "builtin"
    before = {p["id"] for p in lib.providers()}
    lib.load_fingerprints(
        [{"name": "py_pool_record", "extends": "chrome150", "family": "chrome", "platform": "linux"}]
    )
    # The id is assigned in order, so it is the one the before-set did not hold.
    added = [p["id"] for p in lib.providers() if p["id"] not in before]
    assert len(added) == 1, added
    assert lib.provider_of("py_pool_record")["id"] == added[0]
    assert added[0] in lib.refresh_providers()["refreshed"]
    # Removing the run-time provider undoes the registration.
    lib.remove_provider(added[0])
    with pytest.raises(rci_bindings.RciError):
        lib.provider_of("py_pool_record")
    assert not any(p["id"] == added[0] for p in lib.providers())
    with pytest.raises(rci_bindings.RciError) as locked:
        lib.remove_provider("builtin")
    assert locked.value.kind == "builtin_locked"


def test_a_client_from_a_library_pool_is_a_full_client(lib):
    client = lib.client_from_pool("webkit", "newest")
    try:
        assert client.profile == "webkit"
        assert client.wire_profile()
        assert isinstance(client.direct_queries(), list)
        assert client.request_options("GET", BASE + "/index.html").status_code == 200
        with pytest.raises(rci_bindings.RciError, match="rule|pool"):
            lib.client_from_pool("webkit", "no-such-rule")
        # A None bound is no bound; an empty string is a bound nothing meets.
        with pytest.raises(rci_bindings.RciError, match="no candidates"):
            lib.client_from_pool("webkit", "newest", "", "")
    finally:
        client.close()


# ---------------------------------------------------------------------------
# ABI 14: caller-written records, negotiated headers, sessions
# ---------------------------------------------------------------------------


def test_install_profile_and_register_profile_add_selectable_records(lib):
    installed = lib.install_profile(
        {"name": "py_installed", "cipher_list": "ECDHE-RSA-AES128-GCM-SHA256"}
    )
    assert installed["name"] == "py_installed"
    assert installed["fidelity"] is None
    # install_profile registers with rci_client_new, not with the profile list.
    with lib.client("py_installed") as client:
        assert client.profile == "py_installed"
        assert lib.profile_info("py_installed")["wire"] == "py_installed"
    with pytest.raises(rci_bindings.RciError, match="built-in"):
        lib.install_profile({"name": "chrome150"})
    registered = lib.register_profile("py_alias", "py_installed")
    assert registered["name"] == "py_alias"
    with lib.client("py_alias") as client:
        assert client.profile == "py_alias"


def test_the_negotiated_header_set_is_the_profiles_captured_order(lib):
    regular = lib.profile_headers_after_negotiation("chrome150", False)
    assert regular["http3"] is False
    names = [name for name, _value in regular["headers"]]
    assert "user-agent" in names, names
    assert "sec-ch-ua" in names, names
    h3 = lib.profile_headers_after_negotiation("chrome150", True)
    assert h3["http3"] is True, "chrome150 carries a QUIC list"
    assert len(h3["headers"]) > 0
    with pytest.raises(rci_bindings.RciError, match="unknown profile"):
        lib.profile_headers_after_negotiation("no-such-profile", False)


@pytest.fixture(scope="module")
def smtp_server():
    """An SMTP line fixture in a thread, so session_open's block_on can connect."""
    import socket
    import threading

    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind(("127.0.0.1", 0))
    server.listen(1)

    def talk(socket):
        socket.sendall(b"220 lab ESMTP\r\n")
        buffer = b""
        while True:
            chunk = socket.recv(4096)
            if not chunk:
                return
            buffer += chunk
            while b"\r\n" in buffer:
                line, _, buffer = buffer.partition(b"\r\n")
                if line == b"EHLO localhost":
                    # EHLO's reply is multi-line; a session reads one line per send.
                    socket.sendall(b"250-lab\r\n250 OK\r\n")
                elif line == b"QUIT":
                    socket.sendall(b"221 bye\r\n")
                    return
                else:
                    socket.sendall(b"250 ok\r\n")

    def serve():
        while True:
            try:
                connection, _addr = server.accept()
            except OSError:
                return
            with connection:
                try:
                    talk(connection)
                except OSError:
                    pass

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    yield server.getsockname()[1]
    server.close()


def test_a_session_keeps_an_smtp_conversation_open_across_calls(lib, smtp_server):
    with lib.session_open("chrome150", "smtp", f"smtp://127.0.0.1:{smtp_server}",
                          sni="localhost") as session:
        greeting = session.recv(-1)
        assert greeting["text"] == "220 lab ESMTP\r\n", greeting
        echoed = session.send("EHLO localhost")
        assert echoed["line"].startswith("250-"), echoed
        # The second line of the multi-line reply is buffered, not lost.
        pushed = session.take_line()
        assert pushed["text"] == "250 OK\r\n", pushed
        # `send(line)` writes the command and reads exactly one reply line.
        only = session.send("NOOP")
        assert only["line"] == "250 ok", only
        # Nothing buffered and nothing on the wire: recv(0) answers empty.
        assert session.recv(0)["length"] == 0
        assert session.take(0)["length"] == 0
        session.send_line("QUIT")
        assert session.recv(-1)["text"] == "221 bye\r\n"
    # Usage after close is an error, and a second close is a no-op.
    session.close()
    with pytest.raises(rci_bindings.RciError, match="closed"):
        session.recv(-1)


def test_session_open_refuses_a_kind_the_scheme_does_not_speak_and_an_unknown_option(lib):
    """Both are decided before a socket is opened, so no listener is needed."""
    with pytest.raises(rci_bindings.RciError, match="does not speak"):
        lib.session_open("chrome150", "imap", "smtp://127.0.0.1:1")
    with pytest.raises(rci_bindings.RciError, match="unknown profile"):
        lib.session_open("no-such-profile", "smtp", "smtp://127.0.0.1:1")


@pytest.mark.skipif(os.environ.get("RCI_NETWORK") != "1", reason="needs outbound TCP; set RCI_NETWORK=1")
def test_tls_info_reports_what_the_handshake_negotiated(lib):
    stream = lib.tls_connect("chrome150", "example.com", 443, alpn=["h2", "http/1.1"])
    try:
        info = stream.info()
        assert info["version"] in ("TLSv1.2", "TLSv1.3"), info["version"]
        assert info["sni"] == "example.com"
        assert info["verified"] is True
        assert len(info["peer_certificate_sha256"]) == 64
        assert isinstance(info["peer_certificate_chain_sha256"], list)
    finally:
        stream.close()
    with pytest.raises(rci_bindings.RciError, match="closed"):
        stream.info()
