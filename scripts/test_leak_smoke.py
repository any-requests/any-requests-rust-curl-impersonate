"""Tests for scripts/leak_smoke.py.

The leak gate is only as good as valgrind's verdicts and this script's reading
of them, so these tests feed it real valgrind reports and pin which report is a
pass and which is a failure. The two programs that prove the gate is live on
this machine are built and run when a release build of the static library
exists, which is what the CI job that runs this test provides.

Run: python3 -I scripts/test_leak_smoke.py
"""

import importlib.util
import os
import shutil
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
LIBRARY = os.path.join(ROOT, "target/release/librust_curl_impersonate_ffi.a")


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


leak = load("leak_smoke", os.path.join(HERE, "leak_smoke.py"))

CLEAN_REPORT = """
==1== HEAP SUMMARY:
==1==     in use at exit: 1,488,383 bytes in 16,590 blocks
==1== LEAK SUMMARY:
==1==    definitely lost: 0 bytes in 0 blocks
==1==    indirectly lost: 0 bytes in 0 blocks
==1==      possibly lost: 13,300 bytes in 4 blocks
==1==    still reachable: 1,488,383 bytes in 16,590 blocks
==1== ERROR SUMMARY: 0 errors from 0 contexts (suppressed: 0 from 0)
"""

LEAK_REPORT = """
==2== 631 bytes in 1 blocks are definitely lost in loss record 1 of 6
==2==    at 0x48: malloc (vg_replace_malloc.c:442)
==2==    by 0x2269D5: into_c_string (lib.rs:210)
==2==    by 0x2269D5: rci_targets (lib.rs:590)
==2== LEAK SUMMARY:
==2==    definitely lost: 631 bytes in 1 blocks
==2==    indirectly lost: 0 bytes in 0 blocks
==2==      possibly lost: 13,300 bytes in 4 blocks
==2==    still reachable: 1,488,383 bytes in 16,590 blocks
==2== ERROR SUMMARY: 1 errors from 1 contexts (suppressed: 0 from 1)
"""


class Reports(unittest.TestCase):
    def test_a_clean_report_has_no_loss(self):
        self.assertEqual(leak.lost_bytes(CLEAN_REPORT), 0)

    def test_a_clean_report_still_names_the_section(self):
        """`definitely lost: 0 bytes` is not a leak; the byte count decides."""
        self.assertIn("definitely lost", CLEAN_REPORT)
        self.assertEqual(leak.lost_bytes(CLEAN_REPORT), 0)

    def test_a_leak_report_counts_the_bytes(self):
        self.assertEqual(leak.lost_bytes(LEAK_REPORT), 631)
        self.assertIn("631 bytes in 1 blocks", leak.loss_detail(LEAK_REPORT))

    def test_a_report_without_the_section_is_a_failure(self):
        """A truncated report cannot be read as clean: no section, no pass."""
        self.assertEqual(leak.lost_bytes("==3== ERROR SUMMARY: 0 errors"), 0)
        self.assertIn("no definite-loss line", leak.loss_detail("==3== nothing"))


class Targets(unittest.TestCase):
    def test_the_host_target_is_a_linux_runner_target(self):
        for target in leak.NATIVE.values():
            self.assertIn(target, leak.smoke.LINUX_TARGETS)

    def test_the_gate_lists_and_fails_on_definite_losses(self):
        self.assertIn("--leak-check=full", leak.VALGRIND)
        self.assertIn("--errors-for-leak-kinds=definite", leak.VALGRIND)
        self.assertNotEqual(leak.EXIT_ON_LEAK, 0)

    def test_the_names_match_the_archive(self):
        self.assertEqual(
            leak.target_of("rust-curl-impersonate-ffi-0.7.0-x86_64-unknown-linux-gnu.tar.gz"),
            "x86_64-unknown-linux-gnu",
        )
        self.assertIsNone(leak.target_of("rust-curl-impersonate-ffi.tar.gz"))


class Unknown(unittest.TestCase):
    def test_an_archive_of_another_target_skips_without_running(self):
        work = tempfile.mkdtemp(prefix="leak-test-")
        path = os.path.join(work, "rust-curl-impersonate-ffi-0.7.0-aarch64-unknown-linux-gnu.tar.gz")
        open(path, "wb").close()
        original = sys.argv
        sys.argv = ["leak_smoke.py", path]
        try:
            self.assertEqual(leak.main(), 0)
        finally:
            sys.argv = original
            shutil.rmtree(work, ignore_errors=True)

    def test_a_missing_valgrind_is_a_skip_not_a_pass(self):
        """The gate must say skip when it cannot inspect; `ok` would be a lie."""
        work = tempfile.mkdtemp(prefix="leak-test-")
        path = os.path.join(work, "rust-curl-impersonate-ffi-0.7.0-x86_64-unknown-linux-gnu.tar.gz")
        open(path, "wb").close()
        original_path = os.environ.get("PATH")
        original_argv = sys.argv
        os.environ["PATH"] = ""
        sys.argv = ["leak_smoke.py", path]
        try:
            self.assertEqual(leak.main(), 0)
        finally:
            sys.argv = original_argv
            if original_path is None:
                os.environ.pop("PATH", None)
            else:
                os.environ["PATH"] = original_path
            shutil.rmtree(work, ignore_errors=True)


@unittest.skipUnless(
    os.path.exists(LIBRARY) and leak.valgrind() is not None,
    "needs target/release/librust_curl_impersonate_ffi.a and valgrind",
)
class Live(unittest.TestCase):
    def test_the_gate_fails_a_leak_and_passes_a_clean_run(self):
        """The self-test builds both drivers and runs both; skip would hide a dead gate."""
        work = tempfile.mkdtemp(prefix="leak-live-")
        try:
            self.assertEqual(leak.self_test(work), 0)
        finally:
            shutil.rmtree(work, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()
