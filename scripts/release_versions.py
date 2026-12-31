#!/usr/bin/env python3
"""Query this project's GitHub Releases and fetch any of them.

Three primitives, and only three:

    list      every published release, newest first
    latest    the newest release and the assets it carries
    download  one archive of any release (or all of them), checksum first

Everything an updater needs is a combination of them. "Is there a newer
version than I run?" is `latest --json` against a known tag. "Upgrade" is
`download --version <newest>`. "Roll back" is `download --version <the tag
you ran before>` — the old archives stay on GitHub, so there is nothing for
us to store. The one requirement is that the machine doing this can reach
GitHub (`api.github.com` for JSON, `github.com` for the bytes).

    python3 -I scripts/release_versions.py list
    python3 -I scripts/release_versions.py latest --target x86_64-unknown-linux-gnu
    python3 -I scripts/release_versions.py latest --json
    python3 -I scripts/release_versions.py download --version 0.6.0 --dest /opt/rci-0.6.0 --unpack
    python3 -I scripts/release_versions.py download --version 0.7.1 --all --dest /srv/mirror

Where the JSON comes from, in order:

1. `--release-dir DIR`: local release objects, the shape `GET
   /repos/{owner}/{repo}/releases` returns (one file per release, or one
   file holding an array), and their archives as `DIR/<tag>/<asset>` (or
   `DIR/<asset>` when the directory holds a single release). This is how
   the offline test and an air-gapped mirror work; no network.
2. `GITHUB_API_URL` (default `https://api.github.com`) and
   `GITHUB_RELEASES_URL` (default `https://github.com/{owner}/{repo}/releases/download`),
   so a GitHub Enterprise host or an API proxy works.
3. Anonymous GitHub gives 60 API requests an hour per address, shared with
   everything else behind it, so a busy runner has none. `GITHUB_TOKEN`
   (or `GH_TOKEN`) raises that to 5000 and can see a private repository.
   A 403 says so instead of pretending the repository is empty.

A download never unpacks unless its SHA-256 matches `SHA256SUMS` of the
same release, so a truncated file cannot replace a working install. Every
download writes a `VERSION` file next to the archives; that is what an
updater compares with `latest --json`.

The ABI a release speaks is not in the release notes; it is in the
`include/rci.h` the archive carries. `latest --abi` and `download --abi`
read it from the archive itself (the download already has the file; `latest
--abi` fetches one archive once to read it).
"""

import argparse
import hashlib
import json
import os
import platform
import re
import shutil
import sys
import tarfile
import tempfile
import time
import urllib.error
import urllib.request
import zipfile

REPO = os.environ.get("RCI_REPO", "any-requests/any-requests-rust-curl-impersonate")
API = os.environ.get("GITHUB_API_URL", "https://api.github.com").rstrip("/")
RELEASES = os.environ.get(
    "GITHUB_RELEASES_URL", "https://github.com/" + REPO + "/releases/download"
).rstrip("/")
TIMEOUT = int(os.environ.get("RCI_TIMEOUT", "900"))
USER_AGENT = "rci-release-tool"
SUMS = "SHA256SUMS"
HEADER = "include/rci.h"

KNOWN_TARGETS = [
    "x86_64-unknown-linux-gnu",
    "aarch64-unknown-linux-gnu",
    "armv7-unknown-linux-gnueabihf",
    "i686-unknown-linux-gnu",
    "x86_64-unknown-linux-musl",
    "aarch64-unknown-linux-musl",
    "x86_64-apple-darwin",
    "aarch64-apple-darwin",
    "x86_64-pc-windows-msvc",
    "aarch64-pc-windows-msvc",
    "i686-pc-windows-msvc",
    "aarch64-linux-android",
    "armv7-linux-androideabi",
    "x86_64-linux-android",
    "i686-linux-android",
    "aarch64-apple-ios",
    "aarch64-apple-ios-sim",
    "x86_64-apple-ios",
]

ABI_MARK = b"ABI version "
README_VERSION = re.compile(
    r"^[ \t]*RCI_VERSION[ \t]+(\d+\.\d+\.\d+)[ \t]*$", re.MULTILINE
)


def token():
    for name in ("GITHUB_TOKEN", "GH_TOKEN"):
        value = os.environ.get(name)
        if value:
            return value
    return None


def api_json(path):
    url = API + path
    request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    if token():
        request.add_header("Authorization", "Bearer " + token())
    try:
        with urllib.request.urlopen(request, timeout=TIMEOUT) as response:
            return json.loads(response.read())
    except urllib.error.HTTPError as error:
        if error.code in (403, 429):
            raise SystemExit(
                f"{url}: HTTP {error.code}. GitHub's anonymous API allows 60 requests "
                "an hour, shared by the whole address; set GITHUB_TOKEN (5000/hour) or "
                "use --release-dir / GITHUB_API_URL=/some/mirror."
            )
        if error.code == 404:
            raise SystemExit(
                f"{url}: HTTP 404. No such release, or a private repository the token "
                "cannot see."
            )
        raise
    except Exception as error:  # noqa: BLE001 - transport
        raise SystemExit(f"{url}: {error}")


def host_target():
    """The target string this machine matches, so `download` needs no flag."""
    if os.environ.get("RCI_TARGET"):
        return os.environ["RCI_TARGET"]
    machine = platform.machine().lower()
    if os.environ.get("ANDROID_ROOT") or sys.platform == "android":
        return {
            "aarch64": "aarch64-linux-android",
            "arm64": "aarch64-linux-android",
            "armv7l": "armv7-linux-androideabi",
            "x86_64": "x86_64-linux-android",
            "i686": "i686-linux-android",
            "x86": "i686-linux-android",
        }.get(machine)
    if sys.platform.startswith("linux"):
        return {
            "x86_64": "x86_64-unknown-linux-gnu",
            "aarch64": "aarch64-unknown-linux-gnu",
            "arm64": "aarch64-unknown-linux-gnu",
            "armv7l": "armv7-unknown-linux-gnueabihf",
            "i686": "i686-unknown-linux-gnu",
            "i386": "i686-unknown-linux-gnu",
            "x86": "i686-unknown-linux-gnu",
        }.get(machine)
    if sys.platform == "darwin":
        return {
            "x86_64": "x86_64-apple-darwin",
            "arm64": "aarch64-apple-darwin",
        }.get(machine)
    if sys.platform == "win32":
        return {
            "x86_64": "x86_64-pc-windows-msvc",
            "arm64": "aarch64-pc-windows-msvc",
            "x86": "i686-pc-windows-msvc",
        }.get(machine)
    return None


def load_release_dir(directory):
    if not os.path.isdir(directory):
        raise SystemExit(f"{directory}: not a directory of release JSON")
    releases = []
    for name in sorted(os.listdir(directory)):
        if not name.endswith(".json"):
            continue
        with open(os.path.join(directory, name), encoding="utf-8") as handle:
            document = json.load(handle)
        if isinstance(document, list):
            releases.extend(document)
        else:
            releases.append(document)
    if not releases:
        raise SystemExit(f"{directory}: no release JSON files")
    return releases


def source_releases(release_dir):
    if release_dir:
        return load_release_dir(release_dir)
    return api_json(f"/repos/{REPO}/releases?per_page=100")


def newest_first(releases):
    return sorted(
        releases,
        key=lambda r: r.get("published_at") or r.get("created_at") or "",
        reverse=True,
    )


def version_of(release):
    return release.get("tag_name", "")


def published_of(release):
    return (release.get("published_at") or release.get("created_at") or "")[:10]


def assets_of(release):
    return release.get("assets") or []


def asset_of(release, name):
    for asset in assets_of(release):
        if asset.get("name") == name:
            return asset
    return None


def archives_of(release):
    return [
        a for a in assets_of(release)
        if a.get("name", "").endswith((".tar.gz", ".zip"))
    ]


def archive_name(version, target):
    bare = version.lstrip("v")
    suffix = ".zip" if "windows" in target else ".tar.gz"
    return f"rust-curl-impersonate-ffi-{bare}-{target}{suffix}"


def target_of(name):
    """`rust-curl-impersonate-ffi-0.7.1-x86_64-unknown-linux-gnu.tar.gz` -> target."""
    inside = name.split("-ffi-", 1)[-1]
    bare = inside.rsplit(".tar.gz", 1)[0].rsplit(".zip", 1)[0]
    parts = bare.split("-")
    return "-".join(parts[1:]) if len(parts) > 1 else bare


def readme_version(release):
    """`RCI_VERSION 0.7.1` as the release notes state it, or None."""
    found = README_VERSION.search(release.get("body") or "")
    return found.group(1) if found else None


def declared_version(release):
    """The bare version a consumer would compare: the notes' RCI_VERSION.

    The notes of an auto-generated release only carry the changelog link, so
    when they state no version the tag itself is the answer (this repository
    tags a release exactly with the version in the manifests).
    """
    stated = readme_version(release)
    if stated:
        return stated
    tag = version_of(release)
    bare = tag[1:] if tag.startswith("v") else tag
    return bare if re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", bare) else None


def asset_location(release, name, release_dir):
    """(url, local path) for one asset: a URL when there is one, else a file."""
    found = asset_of(release, name)
    if found and found.get("browser_download_url"):
        return found["browser_download_url"], None
    if release_dir:
        for candidate in (
            os.path.join(release_dir, version_of(release), name),
            os.path.join(release_dir, name),
        ):
            if os.path.exists(candidate):
                return None, candidate
    return None, None


def probe_abi(archive, summary):
    """The ABI `include/rci.h` inside `archive` declares, or None."""
    try:
        if archive.endswith(".zip"):
            with zipfile.ZipFile(archive) as handle:
                name = next(
                    (n for n in handle.namelist()
                     if n.endswith("/" + HEADER) or n == HEADER),
                    None,
                )
                if name is None:
                    print(f"  abi: {summary} has no {HEADER}", file=sys.stderr)
                    return None
                data = handle.read(name)
        else:
            with tarfile.open(archive, "r|gz") as handle:
                for member in handle:
                    if member.name.endswith("/" + HEADER) or member.name == HEADER:
                        data = handle.extractfile(member).read()
                        break
                else:
                    print(f"  abi: {summary} has no {HEADER}", file=sys.stderr)
                    return None
        index = data.find(ABI_MARK)
        if index < 0:
            return None
        digits, value = 0, 0
        for byte in data[index + len(ABI_MARK):]:
            if 48 <= byte <= 57:
                digits += 1
                value = value * 10 + byte - 48
            else:
                break
        return value if digits else None
    except (tarfile.TarError, zipfile.BadZipFile, OSError) as error:
        print(f"  abi: cannot read {summary} ({error})", file=sys.stderr)
        return None


def digest_of(path):
    value = hashlib.sha256()
    with open(path, "rb") as handle:
        for block in iter(lambda: handle.read(1 << 20), b""):
            value.update(block)
    return value.hexdigest()


def expected_sum(sums_path, name):
    with open(sums_path, encoding="utf-8") as handle:
        for line in handle:
            parts = line.split()
            if len(parts) >= 2 and parts[-1].lstrip("*") == name:
                return parts[0]
    return None


def download_file(url, path):
    """Fetch `url` into `path`, resuming a partial file; three tries."""
    for attempt in range(1, 4):
        existing = os.path.getsize(path) if os.path.exists(path) else 0
        request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
        if token() and "api.github.com" in url:
            request.add_header("Authorization", "Bearer " + token())
        if existing:
            request.add_header("Range", f"bytes={existing}-")
        try:
            with urllib.request.urlopen(request, timeout=TIMEOUT) as response:
                if existing and getattr(response, "status", 206) != 206:
                    existing = 0  # the server ignored Range: start over
                with open(path, "ab" if existing else "wb") as handle:
                    written = existing
                    while True:
                        chunk = response.read(1 << 16)
                        if not chunk:
                            break
                        handle.write(chunk)
                        written += len(chunk)
                        if sys.stderr.isatty():
                            print(f"\r  {written / 1048576:.1f} MB", end="",
                                  file=sys.stderr)
                if sys.stderr.isatty():
                    print(file=sys.stderr)
                return
        except urllib.error.HTTPError as error:
            if error.code == 416 and os.path.exists(path):
                return  # the file is already complete
            if error.code == 404:
                raise SystemExit(f"{url}: HTTP 404, asset missing from this release")
            if attempt == 3:
                raise SystemExit(f"{url}: HTTP {error.code}")
            time.sleep(5 * attempt)
        except Exception as error:  # noqa: BLE001 - transport flake
            if attempt == 3:
                raise SystemExit(f"{url}: {error} after 3 attempts; a retry resumes")
            time.sleep(5 * attempt)


def fetch_asset(release, name, release_dir, work):
    url, local = asset_location(release, name, release_dir)
    if local is not None:
        target = os.path.join(work, name)
        shutil.copy2(local, target)
        return target
    if url is None:
        raise SystemExit(f"{version_of(release)}: the release has no usable {name}")
    target = os.path.join(work, name)
    download_file(url, target)
    return target


def unpack_into(archive, dest):
    """Unpack the archive's one top-level directory over `dest`.

    Only the names the archive carries are replaced, so a destination that
    also holds an older release keeps everything the new one does not
    mention (a side-by-side upgrade), and an in-place upgrade of the same
    release replaces exactly its own files."""
    staging = tempfile.mkdtemp(prefix="rci-unpack-")
    try:
        if archive.endswith(".zip"):
            with zipfile.ZipFile(archive) as handle:
                handle.extractall(staging)
        else:
            with tarfile.open(archive) as handle:
                handle.extractall(staging)
        entries = os.listdir(staging)
        source = os.path.join(staging, entries[0]) if len(entries) == 1 else staging
        os.makedirs(dest, exist_ok=True)
        for entry in os.listdir(source):
            target = os.path.join(dest, entry)
            if os.path.isdir(target):
                shutil.rmtree(target)
            elif os.path.exists(target):
                os.remove(target)
            shutil.move(os.path.join(source, entry), target)
    finally:
        shutil.rmtree(staging, ignore_errors=True)


def cmd_list(args):
    rows = []
    releases = newest_first(source_releases(args.release_dir))
    if not releases:
        raise SystemExit("no releases")
    latest = version_of(releases[0])
    for release in releases:
        rows.append(
            {
                "tag": version_of(release),
                "version": declared_version(release),
                "published": published_of(release),
                "latest": version_of(release) == latest,
                "archives": len(archives_of(release)),
                "assets": len(assets_of(release)),
                "has_sums": asset_of(release, SUMS) is not None,
            }
        )
    if args.json:
        print(json.dumps(rows, indent=1))
        return
    print(f"{'tag':9} {'version':8} {'published':10} {'latest':6} "
          f"{'archives':8} {'files':5} sums")
    for row in rows:
        print(
            f"{row['tag']:9} {row['version'] or '-':8} {row['published']:10} "
            f"{'yes' if row['latest'] else '':6} {row['archives']:8} "
            f"{row['assets']:5} {'yes' if row['has_sums'] else 'NO'}"
        )
    print(f"\n{len(rows)} release(s), newest first; "
          "`download --version <tag>` takes any row.")


def cmd_latest(args):
    releases = (
        newest_first(load_release_dir(args.release_dir))
        if args.release_dir
        else [api_json(f"/repos/{REPO}/releases/latest")]
    )
    release = releases[0]
    version = version_of(release)
    target = args.target or host_target()
    present = {a.get("name"): a for a in archives_of(release)}
    abi = None
    if args.abi:
        name = archive_name(version, target)
        if name not in present:
            raise SystemExit(f"{version} has no {name} to read the ABI from")
        work = tempfile.mkdtemp(prefix="rci-abi-")
        try:
            abi = probe_abi(fetch_asset(release, name, args.release_dir, work), name)
        finally:
            shutil.rmtree(work, ignore_errors=True)
        if abi is None:
            raise SystemExit(f"{name}: no ABI version in {HEADER}")
    document = {
        "tag": version,
        "version": declared_version(release),
        "published": published_of(release),
        "page": release.get("html_url",
                            f"https://github.com/{REPO}/releases/tag/{version}"),
        "abi": abi,
        "target": target,
        "has_sums": asset_of(release, SUMS) is not None,
        "archives": [
            {"target": target_of(name), "name": name,
             "size": present[name].get("size") or 0}
            for name in present if name.endswith((".tar.gz", ".zip"))
        ],
    }
    if args.json:
        print(json.dumps(document, indent=1))
        return
    print(f"latest    {version}"
          + (f"  (RCI_VERSION {document['version']})" if document["version"] else ""))
    print(f"published {document['published']}")
    print(f"page      {document['page']}")
    print(f"ABI       {abi if abi is not None else 'unknown (pass --abi to read it)'}")
    print(f"sums      {'yes' if document['has_sums'] else 'MISSING'}")
    print(f"\n{'target':32} {'size':9} archive")
    for row in sorted(document["archives"], key=lambda r: r["target"]):
        print(f"{row['target']:32} {row['size'] / 1048576:6.1f} MB {row['name']}")


def cmd_download(args):
    version = args.version if args.version.startswith("v") else "v" + args.version
    releases = source_releases(args.release_dir)
    release = next((r for r in releases if version_of(r) == version), None)
    if release is None:
        known = ", ".join(version_of(r) for r in newest_first(releases))
        raise SystemExit(f"no release {version}; published: {known}")

    if args.all:
        names = [a["name"] for a in archives_of(release)]
        if not names:
            raise SystemExit(f"{version} publishes no archives")
    else:
        target = args.target or host_target()
        if target is None:
            raise SystemExit("cannot tell this machine's target; pass --target")
        if target not in KNOWN_TARGETS:
            raise SystemExit(f"{target}: not one of the {len(KNOWN_TARGETS)} targets")
        name = archive_name(version, target)
        if asset_of(release, name) is None:
            raise SystemExit(f"{version} has no {name}; `list` shows what it published")
        names = [name]

    dest = os.path.abspath(args.dest or f"rci-{version.lstrip('v')}")
    if (os.path.exists(dest) and not args.keep_old and os.listdir(dest)
            and not args.force):
        raise SystemExit(f"{dest} is not empty; pass --force to replace it, "
                         "or --keep-old to update it in place")

    work = tempfile.mkdtemp(prefix="rci-download-")
    try:
        sums = fetch_asset(release, SUMS, args.release_dir, work)
        checksums = {}
        for name in names:
            archive = fetch_asset(release, name, args.release_dir, work)
            wanted = expected_sum(sums, name)
            if wanted is None:
                raise SystemExit(
                    f"{name}: no entry in {SUMS}; refusing an unverified archive")
            actual = digest_of(archive)
            if wanted != actual:
                raise SystemExit(f"{name}: SHA-256 mismatch\n"
                                 f"  expected {wanted}\n  actual   {actual}")
            checksums[name] = actual
            if not args.json:
                print(f"  sha256 ok {actual}  {name}")

        abi = probe_abi(os.path.join(work, names[0]), names[0])

        if args.force and not args.keep_old and os.path.isdir(dest):
            shutil.rmtree(dest)
        os.makedirs(dest, exist_ok=True)
        for name in names:
            shutil.copy2(os.path.join(work, name), os.path.join(dest, name))
        if args.unpack:
            unpack_into(os.path.join(dest, names[0]), dest)
            print(f"  unpacked {version} into {dest}")
        # Last, so a half-written download never looks finished: an updater
        # reads this file to decide whether to do anything at all.
        with open(os.path.join(dest, "VERSION"), "w", encoding="utf-8") as handle:
            handle.write(version + "\n")
        document = {
            "tag": version,
            "abi": abi,
            "dest": dest,
            "unpacked": bool(args.unpack),
            "archives": [{"name": n, "sha256": checksums[n]} for n in names],
        }
        if args.json:
            print(json.dumps(document, indent=1))
        else:
            if abi is not None:
                print(f"  ABI {abi}", file=sys.stderr)
            print(f"{len(names)} archive(s) of {version} in {dest}")
    finally:
        if args.keep_working:
            print(f"  downloads kept in {work}", file=sys.stderr)
        else:
            shutil.rmtree(work, ignore_errors=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = parser.add_subparsers(dest="command", required=True)

    shared = argparse.ArgumentParser(add_help=False)
    shared.add_argument(
        "--release-dir",
        help="local release JSON, and archives under <dir>/<tag>/, instead of the API",
    )

    listing = sub.add_parser("list", parents=[shared],
                             help="every release, newest first")
    listing.add_argument("--json", action="store_true")
    listing.set_defaults(func=cmd_list)

    newest = sub.add_parser("latest", parents=[shared],
                            help="the newest release and its assets")
    newest.add_argument("--json", action="store_true")
    newest.add_argument("--abi", action="store_true",
                        help="read the ABI out of the host archive")
    newest.add_argument("--target", help="target to describe (default: host)")
    newest.set_defaults(func=cmd_latest)

    fetch = sub.add_parser("download", parents=[shared],
                           help="download any release, after checking SHA256SUMS")
    fetch.add_argument("--version", required=True, help="tag, e.g. 0.7.1 or v0.7.1")
    fetch.add_argument("--target", help="default: this machine's target")
    fetch.add_argument("--all", action="store_true", help="every archive of the release")
    fetch.add_argument("--dest", help="destination (default: rci-<version>)")
    fetch.add_argument("--unpack", action="store_true", help="unpack into --dest")
    fetch.add_argument("--force", action="store_true", help="replace a non-empty --dest")
    fetch.add_argument("--keep-old", action="store_true",
                       help="keep files an earlier unpack left in --dest")
    fetch.add_argument("--keep-working", action="store_true",
                       help="keep the temporary downloads")
    fetch.add_argument("--json", action="store_true")
    fetch.set_defaults(func=cmd_download)

    args = parser.parse_args()
    args.func(args)


if __name__ == "__main__":
    main()
