"""Tests for scripts/release_smoke.py.

The runner needs cross compilers, QEMU and a built archive to do its real
work, so CI covers `verify_release.py` instead. These tests pin the parts
that can drift silently: which targets the runner claims to execute must be
the Linux targets the release builds, the C drivers must keep the assertions
whose output the runner greps for, and an archive this host cannot execute
must be a skip, never a pass.

Run: python3 -I scripts/test_release_smoke.py
"""

import importlib.util
import os
import shutil
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


sys.path.insert(0, os.path.join(ROOT, "tools"))
smoke = load("release_smoke", os.path.join(HERE, "release_smoke.py"))
verify = load("verify_release", os.path.join(HERE, "verify_release.py"))


class Targets(unittest.TestCase):
    def test_every_linux_target_is_known(self):
        """A Linux target added to the release must not become an accidental skip."""
        linux = {
            target
            for target, facts in verify.TARGETS.items()
            if facts["kind"] == "elf" and facts.get("libc") in ("gnu", "musl")
        }
        self.assertEqual(linux, set(smoke.LINUX_TARGETS))

    def test_android_and_apple_are_not_claimed(self):
        for target, facts in verify.TARGETS.items():
            if facts["kind"] != "elf" or facts.get("libc") == "android":
                self.assertNotIn(target, smoke.LINUX_TARGETS)

    def test_every_runner_target_names_a_compiler(self):
        for target, spec in smoke.LINUX_TARGETS.items():
            self.assertTrue(spec.get("cc"), f"{target} has no cc")
            self.assertTrue(spec.get("cxx"), f"{target} has no cxx")

    def test_the_qemu_table_only_names_runner_targets(self):
        self.assertLessEqual(set(smoke.QEMU) - {"i686-unknown-linux-gnu"}, set(smoke.LINUX_TARGETS))
        for binary, sysroot in smoke.QEMU.values():
            self.assertTrue(binary.startswith("qemu-"))
            self.assertTrue(sysroot.startswith("/usr/"))


class Drivers(unittest.TestCase):
    def test_the_static_driver_greps_for_its_last_line(self):
        self.assertIn('printf("%s\\n", failures ? "runtime checks failed" : "all runtime checks passed")', smoke.DRIVER)
        self.assertIn('"hello from rust-curl-impersonate"', smoke.DRIVER)

    def test_the_shared_driver_greps_for_its_last_line(self):
        self.assertIn(
            'printf("%s\\n", failures ? "shared-library checks failed" : "all shared-library checks passed")',
            smoke.SHARED,
        )

    def test_the_placeholders_fit_the_driver(self):
        """`@BASE@` is a plain replace, not `%`-formatting (the C printf has `%s`)."""
        for template in (smoke.DRIVER, smoke.SHARED):
            self.assertIn("@BASE@", template)
            self.assertNotIn("%(", template)


class Unknown(unittest.TestCase):
    def test_a_target_this_host_cannot_run_is_a_skip(self):
        """An archive of a target this host cannot execute exits 0 after saying skip."""
        work = tempfile.mkdtemp(prefix="smoke-test-")
        path = os.path.join(work, "rust-curl-impersonate-ffi-0.7.0-armv7-linux-androideabi.tar.gz")
        open(path, "wb").close()
        original = sys.argv
        sys.argv = ["release_smoke.py", path]
        try:
            self.assertEqual(smoke.main(), 0)
        finally:
            sys.argv = original
            shutil.rmtree(work, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()
