"""Tests for scripts/release_versions.py.

The updater path must work with no network and no token, because that is the
only way to test it, and because a machine that reaches GitHub slowly must
still fail closed: an archive is unpacked only after its SHA-256 matches
SHA256SUMS of the same release. These tests build a fake release directory
(real tarballs and zips, real checksums) and drive the script exactly as a
user would, `python3 -I scripts/release_versions.py <command>`.

Run: python3 -I scripts/test_release_versions.py
"""

import hashlib
import importlib.util
import json
import os
import shutil
import subprocess
import sys
import tarfile
import tempfile
import unittest
import zipfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
SCRIPT = os.path.join(HERE, "release_versions.py")
HEADER = "include/rci.h"


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


rv = load("release_versions", SCRIPT)


def digest(path):
    value = hashlib.sha256()
    with open(path, "rb") as handle:
        for block in iter(lambda: handle.read(1 << 20), b""):
            value.update(block)
    return value.hexdigest()


class Fixture:
    """A release directory shaped like the GitHub API, with real archives."""

    def __init__(self, root):
        self.root = root

    def archive(self, tag, target, version=None, abi=14, pack="tar.gz", extra=None):
        bare = tag.lstrip("v")
        version = version or bare
        stem = f"rust-curl-impersonate-ffi-{bare}-{target}"
        out = os.path.join(self.root, tag)
        os.makedirs(out, exist_ok=True)
        stage = os.path.join(self.root, ".stage-" + stem)
        shutil.rmtree(stage, ignore_errors=True)
        os.makedirs(os.path.join(stage, "include"))
        with open(os.path.join(stage, HEADER), "w", encoding="utf-8") as handle:
            handle.write(
                "/* rci.h -- ABI version %d */\n"
                "extern int rci_version(void);\n" % abi
            )
        with open(os.path.join(stage, "README.md"), "w", encoding="utf-8") as handle:
            handle.write(f"RCI_VERSION {version}\n")
        if extra:
            for name, body in extra.items():
                with open(os.path.join(stage, name), "w", encoding="utf-8") as handle:
                    handle.write(body)
        path = os.path.join(out, stem + "." + pack)
        if pack == "zip":
            with zipfile.ZipFile(path, "w") as handle:
                for directory, _, files in os.walk(stage):
                    for name in files:
                        full = os.path.join(directory, name)
                        handle.write(full, os.path.join(stem,
                                                        os.path.relpath(full, stage)))
        else:
            with tarfile.open(path, "w:gz") as handle:
                handle.add(stage, arcname=stem)
        shutil.rmtree(stage, ignore_errors=True)
        return stem + "." + pack

    def release(self, tag, published, targets=("x86_64-unknown-linux-gnu",),
                version=None, body=None, with_sums=True, abi=14, extra=None):
        bare = tag.lstrip("v")
        archives = []
        for target in targets:
            pack = "zip" if "windows" in target else "tar.gz"
            archives.append(self.archive(tag, target, version=version, abi=abi,
                                         pack=pack, extra=extra))
        assets = [
            {"name": name,
             "size": os.path.getsize(os.path.join(self.root, tag, name)),
             "browser_download_url": ""}
            for name in archives
        ]
        if with_sums:
            lines = "".join(
                f"{digest(os.path.join(self.root, tag, name))}  {name}\n"
                for name in archives
            )
            with open(os.path.join(self.root, tag, "SHA256SUMS"), "w",
                      encoding="utf-8") as handle:
                handle.write(lines)
            assets.append({"name": "SHA256SUMS", "size": 0, "browser_download_url": ""})
        notes = body if body is not None else (
            f"**Full Changelog**: https://github.com/x/y/compare/v0.0.0...{tag}\n\n"
            f"RCI_VERSION {version or bare}\n"
        )
        document = {
            "tag_name": tag,
            "name": tag,
            "body": notes,
            "published_at": published,
            "created_at": published,
            "html_url": f"https://github.com/x/y/releases/tag/{tag}",
            "assets": assets,
        }
        with open(os.path.join(self.root, tag + ".json"), "w", encoding="utf-8") as handle:
            json.dump(document, handle)
        return document


class Case(unittest.TestCase):
    def setUp(self):
        self.work = tempfile.mkdtemp(prefix="rci-release-test-")
        self.dir = os.path.join(self.work, "releases")
        os.makedirs(self.dir)
        self.fx = Fixture(self.dir)
        self.dest = os.path.join(self.work, "install")

    def tearDown(self):
        shutil.rmtree(self.work, ignore_errors=True)

    def run_script(self, *args, env=None):
        environment = dict(os.environ)
        environment.pop("GITHUB_TOKEN", None)
        environment.pop("GH_TOKEN", None)
        environment.update(env or {})
        return subprocess.run(
            [sys.executable, "-I", SCRIPT, *args],
            capture_output=True, text=True, env=environment,
        )

    def path(self, *parts):
        return os.path.join(self.dir, *parts)


class Offline(Case):
    def test_list_is_newest_first_and_names_the_latest(self):
        self.fx.release("v0.5.0", "2026-11-01T00:00:00Z")
        self.fx.release("v0.7.0", "2026-12-29T08:42:00Z")
        self.fx.release("v0.6.0", "2026-12-04T00:00:00Z")
        done = self.run_script("list", "--release-dir", self.dir)
        self.assertEqual(done.returncode, 0, done.stderr)
        lines = [line for line in done.stdout.splitlines()
                 if line.startswith("v") and " yes " in line]
        self.assertEqual(len(lines), 1, done.stdout)
        self.assertIn("v0.7.0", lines[0])
        tags = [line.split()[0] for line in done.stdout.splitlines()
                if line.startswith("v")]
        self.assertEqual(tags, ["v0.7.0", "v0.6.0", "v0.5.0"])
        self.assertIn("3 release(s)", done.stdout)

    def test_list_json_carries_counts_and_sums(self):
        self.fx.release("v0.5.0", "2026-11-01T00:00:00Z")
        self.fx.release("v0.7.0", "2026-12-29T08:42:00Z")
        done = self.run_script("list", "--release-dir", self.dir, "--json")
        rows = json.loads(done.stdout)
        self.assertEqual(rows[0]["tag"], "v0.7.0")
        self.assertEqual(rows[0]["archives"], 1)
        self.assertEqual(rows[0]["assets"], 2)
        self.assertTrue(rows[0]["has_sums"])
        self.assertEqual(rows[0]["version"], "0.7.0")

    def test_a_release_whose_notes_state_no_version_still_has_one(self):
        """`generate_release_notes` writes only a changelog link; the tag is then the answer."""
        text = "**Full Changelog**: https://github.com/x/y/compare/v0.6.0...v0.7.0\n"
        self.fx.release("v0.6.0", "2026-12-27T00:00:00Z")
        self.fx.release("v0.7.0", "2026-12-29T08:42:00Z", body=text)
        done = self.run_script("list", "--release-dir", self.dir)
        self.assertEqual(done.returncode, 0, done.stderr)
        row = next(line for line in done.stdout.splitlines() if line.startswith("v0.7.0"))
        self.assertIn("0.7.0", row.split()[1], row)
        self.assertNotIn("-", row.split()[1], row)
        document = json.loads(self.run_script("latest", "--release-dir", self.dir, "--json").stdout)
        self.assertEqual(document["version"], "0.7.0")

    def test_a_tag_that_is_not_a_version_stays_unreported(self):
        self.fx.release("nightly", "2026-12-29T08:42:00Z", body="no version here\n")
        done = self.run_script("list", "--release-dir", self.dir, "--json")
        self.assertEqual(json.loads(done.stdout)[0]["version"], None)

    def test_latest_names_the_host_archive_and_its_size(self):
        self.fx.release("v0.7.0", "2026-12-29T08:42:00Z",
                        targets=("x86_64-unknown-linux-gnu", "aarch64-apple-darwin"))
        done = self.run_script("latest", "--release-dir", self.dir)
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertIn("latest    v0.7.0", done.stdout)
        self.assertIn("rust-curl-impersonate-ffi-0.7.0-x86_64-unknown-linux-gnu.tar.gz",
                      done.stdout)
        self.assertIn("aarch64-apple-darwin", done.stdout)
        self.assertIn("MB", done.stdout)
        self.assertIn("sums      yes", done.stdout)
        self.assertIn("ABI       unknown", done.stdout)

    def test_latest_reads_the_abi_out_of_the_archive(self):
        self.fx.release("v0.7.0", "2026-12-29T08:42:00Z", abi=14)
        done = self.run_script("latest", "--release-dir", self.dir, "--abi")
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertIn("ABI       14", done.stdout)

    def test_latest_json_is_a_document_a_script_can_compare(self):
        self.fx.release("v0.7.0", "2026-12-29T08:42:00Z")
        done = self.run_script("latest", "--release-dir", self.dir, "--json", "--abi")
        self.assertEqual(done.returncode, 0, done.stderr)
        document = json.loads(done.stdout)
        self.assertEqual(document["tag"], "v0.7.0")
        self.assertEqual(document["abi"], 14)
        self.assertEqual(document["version"], "0.7.0")
        self.assertEqual(document["published"], "2026-12-29")
        self.assertTrue(document["has_sums"])
        self.assertEqual(document["archives"][0]["target"], "x86_64-unknown-linux-gnu")

    def test_one_file_holding_every_release_is_read(self):
        first = self.fx.release("v0.5.0", "2026-11-01T00:00:00Z")
        second = self.fx.release("v0.7.0", "2026-12-29T08:42:00Z")
        os.remove(self.path("v0.5.0.json"))
        os.remove(self.path("v0.7.0.json"))
        with open(self.path("all.json"), "w", encoding="utf-8") as handle:
            json.dump([first, second], handle)
        done = self.run_script("list", "--release-dir", self.dir, "--json")
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertEqual(len(json.loads(done.stdout)), 2)

    def test_missing_release_directory_says_so(self):
        done = self.run_script("list", "--release-dir", os.path.join(self.work, "nope"))
        self.assertNotEqual(done.returncode, 0)
        self.assertIn("not a directory", done.stderr.lower())


class Download(Case):
    def test_a_checked_download_unpacks_and_writes_version(self):
        self.fx.release("v0.6.0", "2026-12-04T00:00:00Z")
        done = self.run_script("download", "--release-dir", self.dir,
                               "--version", "0.6.0", "--dest", self.dest, "--unpack")
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertIn("sha256 ok", done.stdout)
        self.assertIn("ABI 14", done.stderr)
        with open(os.path.join(self.dest, "VERSION"), encoding="utf-8") as handle:
            self.assertEqual(handle.read().strip(), "v0.6.0")
        self.assertTrue(os.path.isfile(os.path.join(self.dest, HEADER)))
        self.assertTrue(os.path.isfile(
            os.path.join(self.dest, "rust-curl-impersonate-ffi-0.6.0-"
                         "x86_64-unknown-linux-gnu.tar.gz")))
        with open(os.path.join(self.dest, HEADER), encoding="utf-8") as handle:
            self.assertIn("ABI version 14", handle.read())

    def test_json_reports_the_digest_it_verified(self):
        self.fx.release("v0.6.0", "2026-12-04T00:00:00Z")
        done = self.run_script("download", "--release-dir", self.dir,
                               "--version", "0.6.0", "--dest", self.dest, "--json")
        self.assertEqual(done.returncode, 0, done.stderr)
        document = json.loads(done.stdout)
        name = "rust-curl-impersonate-ffi-0.6.0-x86_64-unknown-linux-gnu.tar.gz"
        self.assertEqual(document["archives"][0]["sha256"],
                         digest(self.path("v0.6.0", name)))
        self.assertEqual(document["abi"], 14)
        self.assertEqual(document["tag"], "v0.6.0")

    def test_a_corrupt_archive_never_reaches_the_destination(self):
        self.fx.release("v0.6.0", "2026-12-04T00:00:00Z")
        sums = self.path("v0.6.0", "SHA256SUMS")
        with open(sums, encoding="utf-8") as handle:
            text = handle.read()
        name = "rust-curl-impersonate-ffi-0.6.0-x86_64-unknown-linux-gnu.tar.gz"
        broken = text.replace(digest(self.path("v0.6.0", name)), "0" * 64)
        with open(sums, "w", encoding="utf-8") as handle:
            handle.write(broken)
        done = self.run_script("download", "--release-dir", self.dir,
                               "--version", "0.6.0", "--dest", self.dest, "--unpack")
        self.assertNotEqual(done.returncode, 0)
        self.assertIn("SHA-256 mismatch", done.stderr)
        self.assertFalse(os.path.exists(self.dest), "a failed download created the destination")

    def test_an_archive_with_no_entry_in_the_sums_file_is_refused(self):
        self.fx.release("v0.6.0", "2026-12-04T00:00:00Z")
        with open(self.path("v0.6.0", "SHA256SUMS"), "w", encoding="utf-8") as handle:
            handle.write("")
        done = self.run_script("download", "--release-dir", self.dir,
                               "--version", "0.6.0", "--dest", self.dest)
        self.assertNotEqual(done.returncode, 0)
        self.assertIn("no entry in SHA256SUMS", done.stderr)

    def test_an_unknown_version_lists_what_is_published(self):
        self.fx.release("v0.5.0", "2026-11-01T00:00:00Z")
        self.fx.release("v0.7.0", "2026-12-29T08:42:00Z")
        done = self.run_script("download", "--release-dir", self.dir,
                               "--version", "0.9.0", "--dest", self.dest)
        self.assertNotEqual(done.returncode, 0)
        self.assertIn("no release v0.9.0", done.stderr)
        self.assertIn("v0.7.0", done.stderr)
        self.assertIn("v0.5.0", done.stderr)

    def test_an_unknown_target_is_refused_before_downloading(self):
        self.fx.release("v0.7.0", "2026-12-29T08:42:00Z")
        done = self.run_script("download", "--release-dir", self.dir,
                               "--version", "0.7.0", "--target", "sparc-unknown-linux-gnu")
        self.assertNotEqual(done.returncode, 0)
        self.assertIn("18 targets", done.stderr)

    def test_a_target_the_release_does_not_carry_is_named(self):
        self.fx.release("v0.7.0", "2026-12-29T08:42:00Z")
        done = self.run_script("download", "--release-dir", self.dir,
                               "--version", "0.7.0", "--target", "aarch64-apple-ios-sim",
                               "--dest", self.dest)
        self.assertNotEqual(done.returncode, 0)
        self.assertIn("rust-curl-impersonate-ffi-0.7.0-aarch64-apple-ios-sim.tar.gz",
                      done.stderr)

    def test_a_windows_zip_downloads_and_unpacks_too(self):
        self.fx.release("v0.7.0", "2026-12-29T08:42:00Z",
                        targets=("x86_64-pc-windows-msvc",))
        done = self.run_script("download", "--release-dir", self.dir,
                               "--version", "0.7.0", "--dest", self.dest, "--unpack",
                               "--target", "x86_64-pc-windows-msvc")
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertTrue(os.path.isfile(os.path.join(self.dest, HEADER)))
        self.assertIn("ABI 14", done.stderr)

    def test_a_non_empty_destination_needs_force_or_keep_old(self):
        self.fx.release("v0.6.0", "2026-12-04T00:00:00Z")
        os.makedirs(self.dest)
        with open(os.path.join(self.dest, "mine.txt"), "w", encoding="utf-8") as handle:
            handle.write("keep me\n")
        done = self.run_script("download", "--release-dir", self.dir,
                               "--version", "0.6.0", "--dest", self.dest)
        self.assertNotEqual(done.returncode, 0)
        self.assertIn("is not empty", done.stderr)
        self.assertIn("--force", done.stderr)
        done = self.run_script("download", "--release-dir", self.dir,
                               "--version", "0.6.0", "--dest", self.dest, "--force")
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertFalse(os.path.exists(os.path.join(self.dest, "mine.txt")))

    def test_keep_old_rolls_forward_inside_one_directory(self):
        self.fx.release("v0.5.0", "2026-11-01T00:00:00Z",
                        extra={"LEGACY.txt": "old only\n"})
        self.fx.release("v0.7.0", "2026-12-29T08:42:00Z")
        done = self.run_script("download", "--release-dir", self.dir,
                               "--version", "0.5.0", "--dest", self.dest, "--unpack")
        self.assertEqual(done.returncode, 0, done.stderr)
        done = self.run_script("download", "--release-dir", self.dir,
                               "--version", "0.7.0", "--dest", self.dest, "--unpack",
                               "--keep-old")
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertTrue(os.path.isfile(os.path.join(self.dest, "LEGACY.txt")))
        with open(os.path.join(self.dest, "VERSION"), encoding="utf-8") as handle:
            self.assertEqual(handle.read().strip(), "v0.7.0")
        # And the way back: 0.7.0 -> 0.5.0 replaces what 0.5.0 owns.
        done = self.run_script("download", "--release-dir", self.dir,
                               "--version", "0.5.0", "--dest", self.dest, "--keep-old")
        self.assertEqual(done.returncode, 0, done.stderr)
        with open(os.path.join(self.dest, "VERSION"), encoding="utf-8") as handle:
            self.assertEqual(handle.read().strip(), "v0.5.0")

    def test_all_downloads_every_archive_of_a_release(self):
        self.fx.release("v0.7.0", "2026-12-29T08:42:00Z",
                        targets=("x86_64-unknown-linux-gnu", "aarch64-apple-darwin",
                                 "aarch64-pc-windows-msvc"))
        done = self.run_script("download", "--release-dir", self.dir,
                               "--version", "0.7.0", "--dest", self.dest, "--all")
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertIn("3 archive(s) of v0.7.0", done.stdout)
        names = [n for n in os.listdir(self.dest) if n.endswith((".tar.gz", ".zip"))]
        self.assertEqual(len(names), 3)


class Placement(unittest.TestCase):
    def test_host_target_names_this_machine(self):
        if sys.platform.startswith("linux"):
            self.assertEqual(rv.host_target(), "x86_64-unknown-linux-gnu")

    def test_an_explicit_target_overrides_the_host(self):
        os.environ["RCI_TARGET"] = "i686-unknown-linux-gnu"
        try:
            self.assertEqual(rv.host_target(), "i686-unknown-linux-gnu")
        finally:
            del os.environ["RCI_TARGET"]

    def test_archive_names_follow_the_release_layout(self):
        self.assertEqual(
            rv.archive_name("v0.7.1", "x86_64-unknown-linux-gnu"),
            "rust-curl-impersonate-ffi-0.7.1-x86_64-unknown-linux-gnu.tar.gz")
        self.assertEqual(
            rv.archive_name("v0.7.1", "aarch64-pc-windows-msvc"),
            "rust-curl-impersonate-ffi-0.7.1-aarch64-pc-windows-msvc.zip")

    def test_the_target_is_read_back_out_of_the_archive_name(self):
        self.assertEqual(
            rv.target_of("rust-curl-impersonate-ffi-0.7.1-i686-pc-windows-msvc.zip"),
            "i686-pc-windows-msvc")
        self.assertEqual(
            rv.target_of("rust-curl-impersonate-ffi-0.7.1-armv7-linux-androideabi.tar.gz"),
            "armv7-linux-androideabi")

    def test_every_known_target_is_in_the_release_matrix(self):
        with open(os.path.join(ROOT, ".github/workflows/release.yml"),
                  encoding="utf-8") as handle:
            workflow = handle.read()
        for target in rv.KNOWN_TARGETS:
            self.assertIn(f"target: {target}", workflow,
                          f"{target} is not in the release matrix")


class RateLimit(unittest.TestCase):
    def test_a_403_tells_the_user_to_set_a_token(self):
        import urllib.error
        error = urllib.error.HTTPError(
            "https://api.github.com/x", 403, "rate limit exceeded", {}, None)

        def refuse(*_a, **_k):
            raise error

        original = rv.urllib.request.urlopen
        rv.urllib.request.urlopen = refuse
        try:
            with self.assertRaises(SystemExit) as caught:
                rv.api_json("/repos/x/y/releases?per_page=100")
        finally:
            rv.urllib.request.urlopen = original
        message = str(caught.exception)
        self.assertIn("GITHUB_TOKEN", message)
        self.assertIn("--release-dir", message)

    def test_a_404_says_it_may_be_a_private_repository(self):
        import urllib.error
        error = urllib.error.HTTPError(
            "https://api.github.com/x", 404, "Not Found", {}, None)

        def refuse(*_a, **_k):
            raise error

        original = rv.urllib.request.urlopen
        rv.urllib.request.urlopen = refuse
        try:
            with self.assertRaises(SystemExit) as caught:
                rv.api_json("/repos/x/y/releases/latest")
        finally:
            rv.urllib.request.urlopen = original
        self.assertIn("private", str(caught.exception))


class AbiProbe(unittest.TestCase):
    def setUp(self):
        self.work = tempfile.mkdtemp(prefix="rci-abi-test-")

    def tearDown(self):
        shutil.rmtree(self.work, ignore_errors=True)

    def test_tarball_and_zip_both_yield_the_abi(self):
        stage = os.path.join(self.work, "stage")
        os.makedirs(os.path.join(stage, "include"))
        with open(os.path.join(stage, HEADER), "w", encoding="utf-8") as handle:
            handle.write('/* @file rci.h -- ABI version 14, not 4 */\n')
        tarball = os.path.join(self.work, "a.tar.gz")
        with tarfile.open(tarball, "w:gz") as handle:
            handle.add(stage, arcname="rust-curl-impersonate-ffi-0.7.0-x86_64")
        zipped = os.path.join(self.work, "a.zip")
        with zipfile.ZipFile(zipped, "w") as handle:
            for directory, _, files in os.walk(stage):
                for name in files:
                    full = os.path.join(directory, name)
                    handle.write(full, os.path.join("root", os.path.relpath(full, stage)))
        self.assertEqual(rv.probe_abi(tarball, "a.tar.gz"), 14)
        self.assertEqual(rv.probe_abi(zipped, "a.zip"), 14)

    def test_an_archive_without_a_header_yields_none(self):
        empty = os.path.join(self.work, "empty.tar.gz")
        with tarfile.open(empty, "w:gz") as handle:
            handle.add(self.work, arcname="root")
        self.assertIsNone(rv.probe_abi(empty, "empty.tar.gz"))


if __name__ == "__main__":
    unittest.main()
