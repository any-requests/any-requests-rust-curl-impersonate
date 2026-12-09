"""The migration promise, checked by running one body of user code twice.

The same function is executed with the real curl_cffi (when it is installed)
and with this facade, against the same local server, and the two results must
agree field for field. This is the test that says "changing the import is the
whole migration". It skips the comparison when curl_cffi is not installed, so
a plain checkout/CI still runs the rest.
"""

import importlib
import os
import sys

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
PYTHON_DIR = os.path.dirname(HERE)
BASE = os.environ.get("RCI_BASE", "http://127.0.0.1:8765")
PROFILE = "chrome146"

# Written in curl_cffi's own vocabulary, with no backend-specific call.
USER_CODE = r"""
def run(requests, base, profile):
    out = {}
    s = requests.Session(impersonate=profile, timeout=10)
    r = s.get(base + "/echo", params={"q": "two words"})
    out["status"] = r.status_code
    out["ok"] = r.ok
    out["path"] = r.json()["path"]
    out["content_type"] = r.headers["content-type"]
    out["text"] = r.text
    r2 = s.post(base + "/echo", json={"a": 1})
    out["post_content_type"] = r2.json()["headers"]["content-type"]
    r3 = s.get(base + "/cookie")
    out["response_cookies"] = dict(r3.cookies)
    out["session_cookies"] = s.cookies.get_dict()
    r4 = s.get(base + "/redirect")
    out["redirect_status"] = r4.status_code
    out["redirect_final"] = r4.url.endswith("/index.html")
    r5 = s.get(base + "/not-there")
    out["not_ok"] = r5.ok
    try:
        r5.raise_for_status()
        out["raised"] = None
    except Exception as error:  # noqa: BLE001 - the class name is the assertion
        out["raised"] = type(error).__name__
    s.close()
    return out
"""


def _load(package_root):
    """Import `curl_cffi` from `package_root`, clearing any earlier import."""
    for name in [name for name in sys.modules if name == "curl_cffi" or name.startswith("curl_cffi.")]:
        del sys.modules[name]
    sys.path.insert(0, package_root)
    try:
        module = importlib.import_module("curl_cffi")
    finally:
        sys.path.pop(0)
    return module


def _user_run():
    namespace: dict = {}
    exec(USER_CODE, namespace)  # noqa: S102 - this string is the test's own code
    return namespace["run"]


def _real_curl_cffi_root():
    """The installed curl_cffi's directory, or None when it is absent."""
    try:
        import importlib.util

        spec = importlib.util.find_spec("curl_cffi")
    except (ImportError, ValueError):
        return None
    if spec is None or spec.origin is None:
        return None
    root = os.path.dirname(os.path.dirname(spec.origin))
    # Our own facade also answers to `curl_cffi`; skip when that is what was
    # found so the comparison is real-vs-shim, not shim-vs-shim.
    if os.path.realpath(spec.origin).startswith(os.path.realpath(PYTHON_DIR)):
        return None
    return root


@pytest.mark.skipif(_real_curl_cffi_root() is None, reason="curl_cffi is not installed")
def test_the_same_user_code_gives_the_same_result_on_both():
    root = _real_curl_cffi_root()
    run = _user_run()

    real = _load(root)
    expected = run(real.requests, BASE, PROFILE)

    ours = _load(PYTHON_DIR)
    actual = run(ours.requests, BASE, PROFILE)

    assert set(actual) == set(expected)
    for key in expected:
        assert actual[key] == expected[key], f"{key}: facade={actual[key]!r} curl_cffi={expected[key]!r}"
