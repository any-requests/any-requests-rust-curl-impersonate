"""Tests for scripts/verify_release.py.

The publish job trusts this script to stop a bad archive, so the tests build
real archives from the repository's own files plus the shared library
`target/release` already holds, then break exactly one fact each. A check
that silently passes a broken archive fails here.

Run: python3 -I scripts/test_verify_release.py
"""

import importlib.util
import os
import shutil
import struct
import subprocess
import sys
import tarfile
import tempfile
import unittest
import zipfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
LIBRARY = os.path.join(ROOT, "target/release/librust_curl_impersonate_ffi.so")
HEADER = os.path.join(ROOT, "bindings/ffi/rci.h")
SMOKE = os.path.join(ROOT, "bindings/ffi/python/smoke.py")
TARGET = "x86_64-unknown-linux-gnu"
SHARED = "lib/librust_curl_impersonate_ffi.so"


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


sys.path.insert(0, os.path.join(ROOT, "tools"))
verify = load("verify_release", os.path.join(HERE, "verify_release.py"))
check_abi = load("check_abi", os.path.join(ROOT, "tools/check_abi.py"))
LOCK = verify.read_lock()
FUNCTIONS = {
    name: {"returns": shape["returns"], "params": shape["params"]}
    for name, shape in LOCK["functions"].items()
}
TIMELINE = check_abi.render_timeline_text(LOCK)


def read(path):
    with open(path, encoding="utf-8") as handle:
        return handle.read()


class ArchiveTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if not os.path.isfile(LIBRARY):
            raise unittest.SkipTest(f"{LIBRARY} is not built; run cargo build --release first")
        cls.work = tempfile.mkdtemp(prefix="verify-test-")

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.work, ignore_errors=True)

    def archive(self, target=TARGET, pack="tar.gz", version="0.7.0", header=None,
                timeline=None, smoke=None, library=None, omit=None):
        """Write a real archive under cls.work; returns its path."""
        base = f"rust-curl-impersonate-ffi-{version}-{target}"
        root = os.path.join(self.work, base)
        shutil.rmtree(root, ignore_errors=True)
        os.makedirs(os.path.join(root, "python"))
        os.makedirs(os.path.join(root, "lib"))
        text = read(HEADER) if header is None else header
        os.makedirs(os.path.join(root, "include"))
        with open(os.path.join(root, "include/rci.h"), "w", encoding="utf-8") as handle:
            handle.write(text)
        with open(os.path.join(root, "python/smoke.py"), "w", encoding="utf-8") as handle:
            handle.write(read(SMOKE) if smoke is None else smoke)
        with open(os.path.join(root, "ABI_TIMELINE.md"), "w", encoding="utf-8") as handle:
            handle.write(TIMELINE if timeline is None else timeline)
        for name, body in (("README.md", "readme\n"), ("EMBEDDING.md", "embedding\n"), ("LICENSE", "license\n")):
            with open(os.path.join(root, name), "w", encoding="utf-8") as handle:
                handle.write(body)
        shutil.copy(library or LIBRARY, os.path.join(root, SHARED))
        if omit:
            os.remove(os.path.join(root, omit))
        path = os.path.join(self.work, f"{base}.{pack}")
        if os.path.exists(path):
            os.remove(path)
        if pack == "zip":
            with zipfile.ZipFile(path, "w") as handle:
                for directory, _, files in os.walk(root):
                    for file in files:
                        full = os.path.join(directory, file)
                        handle.write(full, os.path.relpath(full, self.work))
        else:
            with tarfile.open(path, "w:gz") as handle:
                handle.add(root, arcname=base)
        return path

    def check(self, archive, abi=None, functions=None):
        try:
            verify.check_archive(
                archive,
                LOCK["abi"] if abi is None else abi,
                FUNCTIONS if functions is None else functions,
                TIMELINE,
            )
        except verify.Failure as error:
            return str(error)
        return None

    def header_with(self, old, new):
        text = read(HEADER)
        self.assertIn(old, text)
        return text.replace(old, new, 1)


class Passes(ArchiveTest):
    def test_a_good_tarball_passes(self):
        self.assertIsNone(self.check(self.archive()), "a well-formed archive was rejected")

    def test_a_good_zip_passes(self):
        self.assertIsNone(self.check(self.archive(pack="zip")), "the Windows-style zip layout was rejected")


class HeaderFails(ArchiveTest):
    def test_another_abi_version(self):
        error = self.check(self.archive(header=self.header_with("ABI version 14", "ABI version 13")))
        self.assertIn("declares ABI 13", error)

    def test_a_prototype_is_dropped(self):
        # Remove the declaration of one exported function.
        broken = self.header_with("uint32_t rci_version(void);", "")
        error = self.check(self.archive(header=broken))
        self.assertIn("differ from abi-lock.json", error)

    def test_a_prototype_changes_shape(self):
        broken = self.header_with("uint32_t rci_version(void);", "int rci_version(void);")
        error = self.check(self.archive(header=broken))
        self.assertIn("differ from abi-lock.json", error)

    def test_a_missing_header(self):
        error = self.check(self.archive(omit="include/rci.h"))
        self.assertIn("no include/rci.h", error)


class ContentFails(ArchiveTest):
    def test_a_stale_timeline(self):
        error = self.check(self.archive(timeline=TIMELINE + "stale line\n"))
        self.assertIn("stale against the lock", error)

    def test_a_missing_library(self):
        error = self.check(self.archive(omit=SHARED))
        self.assertIn("no librust_curl_impersonate_ffi.so", error)

    def test_a_missing_document(self):
        error = self.check(self.archive(omit="EMBEDDING.md"))
        self.assertIn("no EMBEDDING.md", error)

    def test_the_smoke_script_pins_another_abi(self):
        smoke = read(SMOKE).replace("all C ABI v14 checks passed", "all C ABI v13 checks passed")
        error = self.check(self.archive(smoke=smoke))
        self.assertIn("does not assert ABI 14", error)


class TargetFails(ArchiveTest):
    def test_an_unknown_target(self):
        error = self.check(self.archive(target="mips-unknown-linux-gnu"))
        self.assertIn("unknown target", error)

    def test_a_file_that_is_not_an_archive_name(self):
        path = os.path.join(self.work, "release-notes.txt")
        with open(path, "w", encoding="utf-8") as handle:
            handle.write("x\n")
        self.assertIn("not a release archive", self.check(path))

    def test_a_library_for_another_architecture(self):
        """The target says 64-bit; the file's machine must be checked, not assumed."""
        facts = dict(verify.TARGETS[TARGET])
        original = verify.TARGETS[TARGET]
        verify.TARGETS[TARGET] = dict(facts, machine="Intel 80386", bits=32)
        try:
            error = self.check(self.archive())
        finally:
            verify.TARGETS[TARGET] = original
        self.assertIn("64-bit X86-64, target is 32-bit Intel 80386", error)

    def test_a_symbol_set_that_differs_from_the_lock(self):
        archive = self.archive()
        original = verify.symbols_in
        verify.symbols_in = lambda path, target: original(path, target)[:-1]
        try:
            error = self.check(archive)
        finally:
            verify.symbols_in = original
        self.assertIn("exports differ from the lock", error)

    def test_a_dropped_function_in_the_expected_set(self):
        archive = self.archive()
        shorter = dict(FUNCTIONS)
        shorter.pop("rci_version")
        # The archive now exports one function the lock does not list.
        error = self.check(archive, functions=shorter)
        # The header comparison fires first; both facts are the same drift.
        self.assertIn("differ from abi-lock.json", error)


class MachoTest(unittest.TestCase):
    """Apple archives are published from Ubuntu, where nm cannot read a dylib."""

    def setUp(self):
        self.work = tempfile.mkdtemp(prefix="verify-macho-")

    def tearDown(self):
        shutil.rmtree(self.work, ignore_errors=True)

    def macho(self, names):
        """A 64-bit Mach-O dylib whose symtab defines these external symbols.

        Laid out like the fixtures in test_machoexports.py: the string table
        starts with a NUL and each C name carries Mach-O's "_" prefix.
        """
        strings = [b"\x00"]
        nlists = []
        for name in names:
            strx = sum(len(part) for part in strings)
            strings.append(name.encode("ascii") + b"\x00")
            nlists.append(struct.pack("<IBBHQ", strx, 0x01 | 0x0E, 0, 0, 0x1000))
        strtab = b"".join(strings)
        body = b"".join(nlists)
        # mach_header_64 (32 bytes) + LC_SYMTAB (24 bytes), then symtab, strtab.
        symoff = 32 + 24
        command = struct.pack("<IIIIII", 0x2, 24, symoff, len(nlists), symoff + len(body), len(strtab))
        header = struct.pack("<IIIIIIII", 0xFEEDFACF, 0x0100000C, 0, 0x6, 1, 24, 0, 0)
        path = os.path.join(self.work, "librust_curl_impersonate_ffi.dylib")
        with open(path, "wb") as handle:
            handle.write(header + command + body + strtab)
        return path

    def test_symbols_come_from_the_symtab_not_nm(self):
        path = self.macho(["_rci_version", "_rci_string_free"])
        self.assertEqual(verify.symbols_in(path, "aarch64-apple-darwin"), ["rci_string_free", "rci_version"])

    def test_an_unnamed_entry_is_not_a_symbol(self):
        path = self.macho([])
        self.assertEqual(verify.symbols_in(path, "aarch64-apple-darwin"), [])


class MainFails(ArchiveTest):
    def test_main_exits_nonzero_on_a_bad_archive(self):
        """One good and one bad archive: the good one still prints ok, the run fails."""
        directory = tempfile.mkdtemp(prefix="verify-main-")
        try:
            good = self.archive(version="0.7.0")
            shutil.copy(good, directory)
            broken = self.archive(version="0.6.0", header=self.header_with("ABI version 14", "ABI version 13"))
            shutil.copy(broken, directory)
            result = subprocess.run(
                [sys.executable, "-I", os.path.join(HERE, "verify_release.py"), directory],
                capture_output=True, text=True,
            )
            self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
            self.assertIn("ok   x86_64-unknown-linux-gnu", result.stdout)
            self.assertIn("FAIL", result.stdout)
            self.assertIn("2 archive(s) checked, 1 failure(s)", result.stdout)
        finally:
            shutil.rmtree(directory, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()
