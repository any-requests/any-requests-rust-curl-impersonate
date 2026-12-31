"""Check the archives a release is about to publish, one by one.

Usage: python3 -I scripts/verify_release.py <dir-with-archives>

Every archive is unpacked into a temporary directory and asserted against the
same contract the sources declare: the header names ABI 14, the header's
prototype list equals abi-lock.json, the delivered shared library exports
exactly those 73 functions, the binary's architecture and platform match the
target it claims to be, musl archives depend on no glibc, glibc archives
depend on no musl, macOS/iOS and Windows builds carry their platform tags, the
ABI timeline is rendered from the same lock, and the Python binding shipped
inside agrees on the version.

Nothing here runs a request; that is `scripts/release_smoke.py`, which loads
a delivered library and talks to a local server. This script answers the
cheaper question the publish job must never get wrong: does the file match
its label?

The checks are read-only knowledge of file formats (ELF headers via
readelf, PE exports via peexports.py, Mach-O load commands and symbols via
machoexports.py), so the script runs on any Linux host without the cross
toolchains — GNU nm cannot read a dylib at all.
"""

import json
import os
import re
import shutil
import struct
import subprocess
import sys
import tarfile
import tempfile
import zipfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, "tools"))

import abi_contract  # noqa: E402

ARCHIVE_PREFIX = "rust-curl-impersonate-ffi-"

# Every target the release workflow builds, with the facts that make the
# archive that target's and not some other build's.
#   elf:    the expected `readelf -h` machine and class
#   kind:   "elf", "pe" or "macho"
#   libc:   "gnu" (glibc dynamic), "musl" (only libc.so) or "android"
#   platform: the Mach-O platform name, for Apple targets
#   bitness: 32 or 64, for PE
TARGETS = {
    "x86_64-unknown-linux-gnu": dict(kind="elf", machine="X86-64", bits=64, libc="gnu"),
    "x86_64-unknown-linux-musl": dict(kind="elf", machine="X86-64", bits=64, libc="musl"),
    "aarch64-unknown-linux-gnu": dict(kind="elf", machine="AArch64", bits=64, libc="gnu"),
    "aarch64-unknown-linux-musl": dict(kind="elf", machine="AArch64", bits=64, libc="musl"),
    "i686-unknown-linux-gnu": dict(kind="elf", machine="Intel 80386", bits=32, libc="gnu"),
    "armv7-unknown-linux-gnueabihf": dict(kind="elf", machine="ARM", bits=32, libc="gnu"),
    "x86_64-apple-darwin": dict(kind="macho", machine="x86_64", bits=64, platform="macos"),
    "aarch64-apple-darwin": dict(kind="macho", machine="arm64", bits=64, platform="macos"),
    "x86_64-apple-ios": dict(kind="macho", machine="x86_64", bits=64, platform="iossimulator"),
    "aarch64-apple-ios": dict(kind="macho", machine="arm64", bits=64, platform="ios"),
    "aarch64-apple-ios-sim": dict(kind="macho", machine="arm64", bits=64, platform="iossimulator"),
    "x86_64-linux-android": dict(kind="elf", machine="X86-64", bits=64, libc="android"),
    "i686-linux-android": dict(kind="elf", machine="Intel 80386", bits=32, libc="android"),
    "aarch64-linux-android": dict(kind="elf", machine="AArch64", bits=64, libc="android"),
    "armv7-linux-androideabi": dict(kind="elf", machine="ARM", bits=32, libc="android"),
    "x86_64-pc-windows-msvc": dict(kind="pe", machine="x86-64", bits=64),
    "i686-pc-windows-msvc": dict(kind="pe", machine="Intel 80386", bits=32),
    "aarch64-pc-windows-msvc": dict(kind="pe", machine="Aarch64", bits=64),
}


class Failure(Exception):
    pass


def read_lock():
    with open(os.path.join(ROOT, "bindings/ffi/abi-lock.json"), encoding="utf-8") as handle:
        return json.load(handle)


def prototypes(path):
    with open(path, encoding="utf-8") as handle:
        return abi_contract.parse_header(handle.read())


def run(*arguments):
    # readelf translates its field names and "NEEDED" line under a non-C locale
    # (it prints `共享库：[libc.so.6]` on a Chinese host), so pin the locale.
    environment = dict(os.environ, LC_ALL="C", LANG="C")
    result = subprocess.run(arguments, capture_output=True, text=True, env=environment)
    if result.returncode != 0:
        raise Failure(f"{' '.join(arguments)} failed: {result.stderr.strip() or result.stdout.strip()}")
    return result.stdout


def elf_facts(path):
    out = run("readelf", "-h", "-l", "-d", path)
    header = out.split("Program Headers")[0]
    machine = re.search(r"Machine:\s+([^\n]+)", header)
    if machine is None:
        raise Failure(f"{path}: readelf found no machine")
    bits = 64 if "ELF64" in header else 32
    needed = re.findall(r"\(NEEDED\)[^\[]*\[([^\]]+)\]", out)
    if not needed:
        needed = re.findall(r"\(NEEDED\)\s*共享库：\[([^\]]+)\]", out)
    interm = re.search(r"Requesting program interpreter:\s*([^\]]+)", out)
    spelling = machine.group(1).split(",")[0].strip()
    # readelf calls x86-64 "Advanced Micro Devices X86-64"; the target name and
    # `file` both say X86-64, so normalise the one spelling difference.
    spelling = {"Advanced Micro Devices X86-64": "X86-64"}.get(spelling, spelling)
    return dict(machine=spelling, bits=bits,
                needed=sorted(set(needed)), interpreter=interm.group(1).strip() if interm else "")


def pe_facts(path):
    magic = open(path, "rb").read(0x40)
    # DOS header e_lfanew at 0x3c, then the COFF machine word.
    offset = struct.unpack_from("<I", magic, 0x3c)[0]
    with open(path, "rb") as handle:
        data = handle.read()
    machine = {0x8664: "x86-64", 0x14c: "Intel 80386", 0xAA64: "Aarch64"}.get(
        struct.unpack_from("<H", data, offset + 4)[0], "?"
    )
    optional_magic = struct.unpack_from("<H", data, offset + 24)[0]
    bits = 64 if optional_magic == 0x20B else 32
    exports = run(sys.executable, "-I", os.path.join(HERE, "peexports.py"), path)
    names = sorted(set(filter(None, (line.strip() for line in exports.splitlines()))))
    return dict(machine=machine, bits=bits, exports=names)


def macho_facts(path):
    # Parse the 64-bit little-endian load commands directly, so the script
    # does not depend on llvm-objdump being installed.
    with open(path, "rb") as handle:
        data = handle.read()
    magic = struct.unpack_from("<I", data, 0)[0]
    if magic != 0xFEEDFACF:
        raise Failure(f"{path}: not a 64-bit Mach-O ({magic:#x})")
    cpu, _, _, commands, command_size, _, _ = struct.unpack_from("<IIIIIII", data, 4)
    architecture = {0x01000007: "x86_64", 0x0100000C: "arm64"}.get(cpu, f"cpu {cpu:#x}")
    platform = None
    offset = 32
    for _ in range(commands):
        command, size = struct.unpack_from("<II", data, offset)
        if command == 0x32:  # LC_BUILD_VERSION
            platform = {1: "macos", 2: "ios", 7: "iossimulator", 8: "tvos", 9: "watchos"}.get(
                struct.unpack_from("<I", data, offset + 8)[0], f"platform {command}"
            )
        elif command == 0x24:  # LC_VERSION_MIN_MACOSX
            platform = "macos"
        offset += size
    return dict(machine=architecture, bits=64, platform=platform)


def symbols_in(path, target):
    kind = TARGETS[target]["kind"]
    if kind == "pe":
        return pe_facts(path)["exports"]
    if kind == "macho":
        # The publish job runs on Ubuntu, where GNU nm answers "file format
        # not recognized" for a dylib and llvm-nm may not be installed, so the
        # symbol table is read directly, the same way PE exports are. Mach-O
        # prefixes every C name with "_", so that is dropped before comparing.
        exports = run(sys.executable, "-I", os.path.join(HERE, "machoexports.py"), path)
        return sorted(set(name[1:] for name in filter(None, (line.strip() for line in exports.splitlines()))))
    out = run("nm", "-D", "--defined-only", path)
    return sorted(set(re.findall(r"\brci_[a-zA-Z0-9_]+\b", out)))


def check_archive(archive, expected_abi, expected_functions, timeline_text):
    """Assert every fact about one archive. Returns a list of check lines."""
    checks = []
    base = os.path.basename(archive)
    match = re.search(r"-(\d+\.\d+\.\d+)-(.+)\.(tar\.gz|zip)$", base)
    if match is None:
        raise Failure(f"{base}: not a release archive")
    version, target, extension = match.groups()
    if target not in TARGETS:
        raise Failure(f"{base}: unknown target {target}")
    checks.append(f"version {version}")

    work = tempfile.mkdtemp(prefix="verify-")
    try:
        if extension == "tar.gz":
            with tarfile.open(archive) as handle:
                handle.extractall(work, filter="data")
        else:
            with zipfile.ZipFile(archive) as handle:
                handle.extractall(work)
        roots = [os.path.join(work, name) for name in os.listdir(work)]
        roots = [name for name in roots if os.path.isdir(name)]
        if len(roots) != 1:
            raise Failure(f"{base}: expected one directory, found {roots}")
        root = roots[0]
        if os.path.basename(root) != base[: -len("." + extension)]:
            raise Failure(f"{base}: inner directory is {os.path.basename(root)}")

        header = os.path.join(root, "include", "rci.h")
        if not os.path.isfile(header):
            raise Failure(f"{base}: no include/rci.h")
        declared = prototypes(header)
        with open(header, encoding="utf-8") as handle:
            text = handle.read()
        marker = re.search(r"ABI version (\d+)", text)
        if marker is None:
            raise Failure(f"{base}: rci.h carries no ABI version")
        if int(marker.group(1)) != expected_abi:
            raise Failure(f"{base}: rci.h declares ABI {marker.group(1)}, the lock says {expected_abi}")
        checks.append(f"rci.h declares ABI {expected_abi}")

        if {function.name: abi_contract.signature(function) for function in declared} != expected_functions:
            raise Failure(f"{base}: rci.h prototypes differ from abi-lock.json")
        checks.append(f"rci.h prototypes equal abi-lock.json ({len(declared)} functions)")

        timeline = os.path.join(root, "ABI_TIMELINE.md")
        if not os.path.isfile(timeline):
            raise Failure(f"{base}: no ABI_TIMELINE.md")
        with open(timeline, encoding="utf-8") as handle:
            archived_timeline = handle.read()
        if archived_timeline != timeline_text:
            raise Failure(f"{base}: ABI_TIMELINE.md is stale against the lock")
        checks.append("ABI_TIMELINE.md is the rendered lock")

        facts = TARGETS[target]
        library = (
            os.path.join(root, "lib", "rust_curl_impersonate_ffi.dll")
            if facts["kind"] == "pe"
            else os.path.join(
                root,
                "lib",
                "librust_curl_impersonate_ffi.dylib"
                if facts["kind"] == "macho"
                else "librust_curl_impersonate_ffi.so",
            )
        )
        if not os.path.isfile(library):
            raise Failure(f"{base}: no {os.path.basename(library)}")

        if facts["kind"] == "elf":
            elf = elf_facts(library)
            if elf["machine"] != facts["machine"] or elf["bits"] != facts["bits"]:
                raise Failure(
                    f"{base}: {elf['bits']}-bit {elf['machine']}, target is {facts['bits']}-bit {facts['machine']}"
                )
            checks.append(f"{elf['bits']}-bit {elf['machine']} as the target says")
            if facts["libc"] == "musl":
                if any(name.startswith(("libc.so.6", "libstdc++", "ld-linux", "libgcc_s")) for name in elf["needed"]):
                    raise Failure(f"{base}: a musl archive depends on {elf['needed']}")
                if "libc.so" not in elf["needed"]:
                    raise Failure(f"{base}: a musl archive does not depend on libc.so ({elf['needed']})")
                checks.append("musl linkage: only libc.so")
            elif facts["libc"] == "gnu":
                if "libc.so.6" not in elf["needed"]:
                    raise Failure(f"{base}: a glibc archive does not depend on libc.so.6 ({elf['needed']})")
                if "libc.so" in elf["needed"]:
                    raise Failure(f"{base}: a glibc archive depends on musl libc.so")
                checks.append("glibc linkage: libc.so.6, no musl libc")
            else:
                if not {"libc.so", "libdl.so"}.issubset(elf["needed"]):
                    raise Failure(f"{base}: an Android library needs libc.so and libdl.so ({elf['needed']})")
                checks.append("Android linkage: libc.so and libdl.so")
        elif facts["kind"] == "pe":
            pe = pe_facts(library)
            if pe["machine"] != facts["machine"] or pe["bits"] != facts["bits"]:
                raise Failure(
                    f"{base}: {pe['bits']}-bit {pe['machine']} PE, target is {facts['bits']}-bit {facts['machine']}"
                )
            checks.append(f"{pe['bits']}-bit {pe['machine']} PE as the target says")
            for extra in ("rust_curl_impersonate_ffi.lib", "rust_curl_impersonate_ffi.dll.lib"):
                if not os.path.isfile(os.path.join(root, "lib", extra)):
                    raise Failure(f"{base}: no {extra}; an MSVC consumer needs the import library")
            checks.append("the import library ships beside the DLL")
        else:
            macho = macho_facts(library)
            if macho["machine"] != facts["machine"]:
                raise Failure(f"{base}: Mach-O {macho['machine']}, target says {facts['machine']}")
            if macho["platform"] != facts["platform"]:
                raise Failure(f"{base}: Mach-O platform {macho['platform']}, target says {facts['platform']}")
            checks.append(f"Mach-O {macho['machine']} for {macho['platform']} as the target says")
            if not os.path.isfile(os.path.join(root, "lib", "librust_curl_impersonate_ffi.a")):
                raise Failure(f"{base}: no static archive; iOS embeds the static form")

        symbols = symbols_in(library, target)
        missing = sorted(set(expected_functions) - set(symbols))
        surplus = sorted(set(symbols) - set(expected_functions))
        if missing or surplus:
            raise Failure(f"{base}: exports differ from the lock; missing {missing[:5]} surplus {surplus[:5]}")
        checks.append(f"{len(symbols)} exported rci_ functions, exactly the lock")

        smoke = os.path.join(root, "python", "smoke.py")
        if not os.path.isfile(smoke):
            raise Failure(f"{base}: no python/smoke.py")
        expected_line = f"all C ABI v{expected_abi} checks passed"
        with open(smoke, encoding="utf-8") as handle:
            smoke_text = handle.read()
        if expected_line not in smoke_text:
            raise Failure(f"{base}: python/smoke.py does not assert ABI {expected_abi}")
        checks.append(f"python/smoke.py asserts ABI {expected_abi}")

        for document in ("README.md", "EMBEDDING.md", "LICENSE"):
            if not os.path.isfile(os.path.join(root, document)):
                raise Failure(f"{base}: no {document}")
        checks.append("README.md, EMBEDDING.md and LICENSE ship")
    finally:
        shutil.rmtree(work)
    return checks


def main():
    if len(sys.argv) != 2:
        sys.exit("usage: python3 -I scripts/verify_release.py <dir-with-archives>")
    directory = sys.argv[1]
    lock = read_lock()
    expected_abi = lock["abi"]
    expected_functions = {
        name: {"returns": shape["returns"], "params": shape["params"]} for name, shape in lock["functions"].items()
    }
    import check_abi

    timeline_text = check_abi.render_timeline_text(lock)
    if not timeline_text:
        sys.exit("could not render the ABI timeline from abi-lock.json")

    archives = sorted(
        os.path.join(directory, name)
        for name in os.listdir(directory)
        if name.endswith((".tar.gz", ".zip")) and name.startswith(ARCHIVE_PREFIX)
    )
    if not archives:
        sys.exit(f"no archives in {directory}")
    failures = []
    for archive in archives:
        base = os.path.basename(archive)
        try:
            checks = check_archive(archive, expected_abi, expected_functions, timeline_text)
            target = re.search(r"-\d+\.\d+\.\d+-(.+)\.(tar\.gz|zip)$", base).group(1)
            print(f"ok   {target}")
            for line in checks:
                print(f"       {line}")
        except Failure as error:
            failures.append(str(error))
            print(f"FAIL {base}: {error}")
    print(f"\n{len(archives)} archive(s) checked, {len(failures)} failure(s)")
    if failures:
        sys.exit(1)


if __name__ == "__main__":
    main()
