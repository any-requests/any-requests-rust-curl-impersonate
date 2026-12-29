"""Run an archive's C driver under valgrind: does the delivered library leak?

Usage: python3 -I scripts/leak_smoke.py <archive.tar.gz|zip> [target]
       python3 -I scripts/leak_smoke.py --self-test [workdir]

`release_smoke.py` proves the delivered library answers requests; a request
that answers can still leak the string it returned, and a Rust `Box::into_raw`
handed over the C ABI leaks silently with no crash and no failing test. This
script answers that: it unpacks the archive, builds the same C driver
`release_smoke.py` uses, and runs it under valgrind with

    --leak-check=full --errors-for-leak-kinds=definite --error-exitcode=7

so a `definitely lost` block fails the run. Values returned by the C ABI are
heap strings owned by the caller (`rci_string_free`), so a clean library
reports zero definite leaks and a library that forgets one (or loses the
allocation on an error path) reports it with the Rust frame that allocated it.

valgrind executes the program on the host CPU. For a target the host cannot
execute (cross-compiled, QEMU-only, Windows, Apple, Android) this is a skip,
not a pass -- `verify_release.py` covers those archives' files, and
`release_smoke.py` executes the QEMU-runnable ones. When valgrind itself is
missing the run is a skip too, for the same reason. The only target run here
is the host's own glibc target.

`--self-test` proves the gate is not vacuous on this machine: it builds two
programs against the library the repository just built (not an archive), one
that frees the value the ABI returns and one that leaks `rci_targets`, and
requires the first to pass and the second to fail with the definite-loss
report and exit 7. That is the check that catches a broken `--error-exitcode`
or a valgrind that stopped reporting `definitely lost`.

The static Rust archive carries BoringSSL, which is C++: the driver has to be
linked by a C++ driver, exactly as `release_smoke.py` does it, so both scripts
share `release_smoke.py`'s driver template, toolchain table and build
function rather than carrying a second copy of them.
"""

import importlib.util
import os
import platform
import re
import shutil
import subprocess
import sys
import tarfile
import zipfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)


def _load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


smoke = _load("release_smoke", os.path.join(HERE, "release_smoke.py"))

VALGRIND = ["valgrind", "--leak-check=full", "--errors-for-leak-kinds=definite"]
EXIT_ON_LEAK = 7
CLEAN_MARK = "all runtime checks passed"

# valgrind's own summary line; the byte count, not the mere presence of the
# words, is what separates a clean run (which still prints "definitely lost:
# 0 bytes in 0 blocks") from a leak.
LOST = re.compile(r"definitely lost: (\d+) bytes in (\d+) blocks")

# Host machine -> the target this machine executes natively. Only those
# targets are instrumented; everything else runs elsewhere and is covered by
# verify_release.py / release_smoke.py.
NATIVE = {
    "x86_64": "x86_64-unknown-linux-gnu",
    "amd64": "x86_64-unknown-linux-gnu",
    "aarch64": "aarch64-unknown-linux-gnu",
    "arm64": "aarch64-unknown-linux-gnu",
}

# The program that must fail: it asks the ABI for the target list and never
# hands the string back. This is the leak class the shared driver cannot
# catch by itself -- forgetting one of its own `rci_string_free` calls.
NOLEAK = r"""
#include <stdio.h>
#include "rci.h"

int main(void) {
    char *targets = rci_targets();
    printf("%s rci_targets answers before the leak\n", targets ? "ok  " : "FAIL");
    printf("%s\n", "leak driver done");
    return targets ? 0 : 1;
}
"""

# The program that must pass: the same call, returned.
CLEAN = r"""
#include <stdio.h>
#include <string.h>
#include "rci.h"

int main(void) {
    char *targets = rci_targets();
    int reached = targets && strstr(targets, "chrome");
    printf("%s rci_targets answers and is freed\n", reached ? "ok  " : "FAIL");
    if (targets) rci_string_free(targets);
    printf("%s\n", "clean driver done");
    return reached ? 0 : 1;
}
"""


def valgrind():
    """The valgrind prefix, or None when this host has no valgrind."""
    if shutil.which(VALGRIND[0]) is None:
        return None
    return VALGRIND


def run_valgrind(binary):
    """Run `binary` under valgrind; return (exit code, report text)."""
    result = subprocess.run(
        valgrind() + [f"--error-exitcode={EXIT_ON_LEAK}", binary],
        capture_output=True,
        text=True,
        env=dict(os.environ, LC_ALL="C"),
    )
    return result.returncode, result.stdout + result.stderr


def lost_bytes(report):
    """Bytes valgrind calls definitely lost, or 0 for a clean run."""
    return sum(int(match.group(1)) for match in LOST.finditer(report))


def loss_detail(report):
    lines = [line.strip() for line in report.splitlines() if LOST.search(line)]
    return "; ".join(lines[:2]) or "valgrind printed no definite-loss line"


def unpack(archive, work):
    if archive.endswith(".zip"):
        with zipfile.ZipFile(archive) as handle:
            handle.extractall(work)
    else:
        with tarfile.open(archive) as handle:
            handle.extractall(work, filter="data")
    roots = [entry for entry in os.listdir(work) if os.path.isdir(os.path.join(work, entry))]
    if len(roots) != 1:
        return None
    return os.path.join(work, roots[0])


def target_of(name):
    match = re.search(r"-(\d+\.\d+\.\d+)-(.+)\.(tar\.gz|zip)$", name)
    return None if match is None else match.group(2)


def main():
    if len(sys.argv) < 2:
        sys.exit("usage: python3 -I scripts/leak_smoke.py <archive.tar.gz|zip> [target] | --self-test [workdir]")
    if sys.argv[1] == "--self-test":
        return self_test(sys.argv[2] if len(sys.argv) > 2 else None)

    archive = os.path.abspath(sys.argv[1])
    name = os.path.basename(archive)
    target = sys.argv[2] if len(sys.argv) > 2 else target_of(name)
    if target is None:
        sys.exit(f"{name}: cannot read the target from the name")
    native = NATIVE.get(platform.machine())
    if target != native:
        print(f"skip {target}: this host runs only {native or 'no target'} under valgrind; verify_release.py covers its files")
        return 0
    if not smoke.available(target):
        print(f"skip {target}: {smoke.LINUX_TARGETS[target]['cc']} is not on this host")
        return 0
    if valgrind() is None:
        print("skip: valgrind is not installed on this host")
        return 0

    work = os.path.join(os.path.dirname(archive), "leak-" + target)
    shutil.rmtree(work, ignore_errors=True)
    os.makedirs(work)
    server = subprocess.Popen(
        [sys.executable, "-I", os.path.join(ROOT, "bindings/ffi/python/testserver.py"), "8765"],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    try:
        root = unpack(archive, work)
        if root is None:
            print(f"FAIL {target}: the archive does not unpack to one directory")
            return 1
        binary = smoke.build_driver(work, root, target)
        code, report = run_valgrind(binary)
        sys.stdout.write(report)
        if CLEAN_MARK not in report:
            print(f"FAIL {target}: the driver did not finish its runtime checks under valgrind")
            return 1
        lost = lost_bytes(report)
        if lost or code == EXIT_ON_LEAK:
            print(f"FAIL {target}: {loss_detail(report)} (exit {code})")
            return 1
        if code != 0:
            print(f"FAIL {target}: the driver exited {code} under valgrind")
            return 1
        print(f"ok   {target}: no definite leak under valgrind")
        return 0
    finally:
        server.terminate()
        server.wait()


def stage(root, work):
    """Give `work` the archive layout the driver build expects."""
    os.makedirs(os.path.join(work, "include"))
    os.makedirs(os.path.join(work, "lib"))
    for source, destination in (
        (os.path.join(ROOT, "bindings/ffi/rci.h"), os.path.join(work, "include", "rci.h")),
        (os.path.join(root, smoke.ARCHIVE_NAME), os.path.join(work, "lib", smoke.ARCHIVE_NAME)),
    ):
        if not os.path.exists(source):
            raise RuntimeError(f"{source} is missing; run `cargo build -p rust-curl-impersonate-ffi --release`")
        shutil.copy2(source, destination)


def self_test(workdir=None):
    """Prove the gate rejects a leak and accepts a clean run on this host."""
    work = workdir or os.path.join(ROOT, "target", "leak-self-test")
    shutil.rmtree(work, ignore_errors=True)
    os.makedirs(work)
    try:
        stage(os.path.join(ROOT, "target", "release"), work)
    except RuntimeError as error:
        print(f"FAIL: {error}")
        return 1
    if valgrind() is None:
        print("skip: valgrind is not installed on this host")
        return 0
    # Both drivers only call rci_targets, so no server is needed here.
    clean = write_driver(work, "clean", CLEAN)
    leaking = write_driver(work, "leak", NOLEAK)
    clean_code, clean_report = run_valgrind(clean)
    leak_code, leak_report = run_valgrind(leaking)
    print(f"clean driver: exit {clean_code}, {loss_detail(clean_report) if lost_bytes(clean_report) else 'no definite loss'}")
    print(f"leaking driver: exit {leak_code}, {loss_detail(leak_report)}")
    if clean_code != 0 or lost_bytes(clean_report):
        print(f"FAIL: the clean driver did not pass (exit {clean_code})")
        return 1
    if leak_code != EXIT_ON_LEAK or lost_bytes(leak_report) == 0:
        print(f"FAIL: the leaking driver did not fail with exit {EXIT_ON_LEAK} and a definite-loss report")
        return 1
    print("ok   the gate passes a clean run and fails a leak")
    return 0


def write_driver(work, name, template):
    source = os.path.join(work, f"{name}.c")
    with open(source, "w", encoding="utf-8") as handle:
        handle.write(template.replace("@BASE@", smoke.BASE))
    target = NATIVE.get(platform.machine())
    arguments = smoke.toolchain(target, "cxx")
    if arguments[0].endswith("g++"):
        arguments += ["-I", os.path.join(work, "include"), "-x", "c", source, "-x", "none"]
    else:
        arguments += ["-I", os.path.join(work, "include"), source]
    arguments += [
        "-L",
        os.path.join(work, "lib"),
        f"-l:{smoke.ARCHIVE_NAME}",
        *smoke.LINUX_TARGETS[target]["libs"],
        *smoke.LINK,
    ]
    binary = os.path.join(work, name)
    result = subprocess.run(
        arguments + ["-o", binary], capture_output=True, text=True, env=dict(os.environ, LC_ALL="C")
    )
    if result.returncode != 0:
        raise RuntimeError(f"{' '.join(arguments)} failed: {result.stderr.strip()}")
    return binary


if __name__ == "__main__":
    sys.exit(main())
