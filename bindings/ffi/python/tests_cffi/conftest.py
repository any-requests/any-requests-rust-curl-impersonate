"""Pin `curl_cffi` to the local facade for this test directory.

`test_dual_run` reloads the real curl_cffi to compare against it, which would
otherwise leave `sys.modules["curl_cffi"]` pointing at the real package for
every later test. This fixture restores the facade before each test, so the
order of files does not matter.
"""

import importlib
import os
import sys

import pytest

PYTHON_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _facade_root():
    return os.path.join(PYTHON_DIR, "curl_cffi")


def _already_the_facade(module) -> bool:
    origin = getattr(module, "__file__", "") or ""
    return os.path.realpath(origin).startswith(os.path.realpath(_facade_root()))


def load_facade():
    """Put the local facade in `sys.modules["curl_cffi"]`.

    Idempotent: when our facade is already loaded it is returned as-is, so the
    class objects the test modules imported stay the ones the code raises.
    Only a real curl_cffi left behind by `test_dual_run` is replaced.
    """
    existing = sys.modules.get("curl_cffi")
    if existing is not None and _already_the_facade(existing):
        return existing
    for name in [name for name in sys.modules if name == "curl_cffi" or name.startswith("curl_cffi.")]:
        del sys.modules[name]
    if PYTHON_DIR in sys.path:
        sys.path.remove(PYTHON_DIR)
    sys.path.insert(0, PYTHON_DIR)
    return importlib.import_module("curl_cffi")


@pytest.fixture(autouse=True)
def facade_on_the_import_path():
    module = load_facade()
    yield module
    load_facade()


@pytest.fixture(autouse=True)
def no_duplicate_binding_module():
    """One `rci_bindings` module, so one `RciError` class.

    A release archive loads it as `rci_bindings`; a repository checkout also
    reaches it through the package path. Whichever the test opened first, the
    other must not become a second module with a second `RciError`.
    """
    yield
    modules = {name for name in sys.modules if name.endswith("rci_bindings")}
    if len(modules) > 1:
        # Keep the one the facade imported; drop the rest so later tests share
        # the class with the facade.
        keep = next(iter(modules))
        for name in modules:
            if name != keep:
                del sys.modules[name]
