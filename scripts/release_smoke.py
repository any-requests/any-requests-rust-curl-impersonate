"""Run a delivered archive's library against a local server, for real.

Usage: python3 -I scripts/release_smoke.py <archive> [target]

`verify_release.py` proves the files match their labels without executing
anything. This script answers the next question: does the delivered library
actually work? It unpacks the archive, writes a small C driver against the
header inside it, links the delivered static archive, and runs it: the ABI
version, a profile lookup, a GET, a background job, cookies and an error
path. It then repeats a shorter program through `dlopen` of the delivered
shared library. `bindings/ffi/python/testserver.py` answers those requests,
so no network is needed.

Only the targets this host can execute are handled: the Linux builds (native
for the host triple, QEMU user-mode for the others) through the cross
compiler whose triple is in the target. Windows and Apple archives and the
Android libraries are reported as skipped here and covered by
`verify_release.py`, because executing them needs their own operating system.

The static Rust archive carries BoringSSL, which is C++: the C driver has to
be linked by a C++ driver. glibc targets use the host's gcc/g++ and an
explicit libstdc++ `so.6` where the multiarch package has no link name;
musl archives are C++-free in the shipped static library itself but the Rust
half still needs the unwind runtime, so they link through `zig cc` (the
release workflow builds them the same way).
"""

import os
import re
import shutil
import subprocess
import sys
import tarfile
import zipfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
BASE = "http://127.0.0.1:8765"

LINK = ["-lpthread", "-ldl", "-lm"]
ARCHIVE_NAME = "librust_curl_impersonate_ffi.a"
SHARED_NAME = "librust_curl_impersonate_ffi.so"

# target -> how this host builds, runs and links it
LINUX_TARGETS = {
    "x86_64-unknown-linux-gnu": dict(
        cc="x86_64-linux-gnu-gcc",
        cxx="x86_64-linux-gnu-g++",
        flags=[],
        libs=[],
    ),
    "i686-unknown-linux-gnu": dict(
        cc="gcc",
        cxx="gcc",
        # The multiarch package ships libstdc++.so.6 without a .so link name.
        flags=["-m32"],
        libs=["/usr/lib32/libstdc++.so.6"],
    ),
    "aarch64-unknown-linux-gnu": dict(
        cc="aarch64-linux-gnu-gcc",
        cxx="aarch64-linux-gnu-g++",
        flags=[],
        libs=[],
    ),
    "armv7-unknown-linux-gnueabihf": dict(
        cc="arm-linux-gnueabihf-gcc",
        cxx="arm-linux-gnueabihf-gcc",
        flags=[],
        # No g++ for this triple here, and libstdc++ has no link name.
        libs=["/usr/arm-linux-gnueabihf/lib/libstdc++.so.6"],
    ),
    "x86_64-unknown-linux-musl": dict(
        cc="musl-gcc",
        cxx="zig",
        zig=["cc", "-target", "x86_64-linux-musl"],
        # The release workflow links musl consumers statically.
        flags=["-static"],
        libs=["-lc++"],
    ),
    "aarch64-unknown-linux-musl": dict(
        cc="zig",
        zig=["cc", "-target", "aarch64-linux-musl"],
        cxx="zig",
        flags=["-static"],
        libs=["-lc++"],
        # Zig has no aarch64-musl libc with a dynamic loader here, so this one
        # only gets the static path; the .so is covered by verify_release.py.
        shared=False,
    ),
}

# target -> (qemu binary, sysroot) for a target the host does not run natively
QEMU = {
    "aarch64-unknown-linux-gnu": ("qemu-aarch64-static", "/usr/aarch64-linux-gnu"),
    "armv7-unknown-linux-gnueabihf": ("qemu-arm-static", "/usr/arm-linux-gnueabihf"),
    "i686-unknown-linux-gnu": ("qemu-i386-static", "/usr/i386-linux-gnu"),
    "aarch64-unknown-linux-musl": ("qemu-aarch64-static", "/usr/aarch64-linux-gnu"),
}

DRIVER = r"""
#include <stdio.h>
#include <string.h>
#include "rci.h"

static int failures;
static void check(const char *what, int ok) {
    printf("%s %s\n", ok ? "ok  " : "FAIL", what);
    if (!ok) failures++;
}
static int has(const char *hay, const char *needle) { return hay && strstr(hay, needle); }

int main(void) {
    check("rci_version is 14", rci_version() == 14);
    char *targets = rci_targets();
    check("rci_targets lists chrome profiles", has(targets, "chrome"));
    rci_string_free(targets);
    RciClient *client = rci_client_new("chrome150");
    check("a client builds", client != NULL);
    if (!client) return 1;
    char *profile = rci_client_profile(client);
    check("rci_client_profile answers", has(profile, "chrome"));
    rci_string_free(profile);
    char *reply = rci_request_with(client, "GET", "@BASE@/index.html", NULL, NULL);
    check("a GET reaches the local server", has(reply, "hello from rust-curl-impersonate"));
    rci_string_free(reply);
    char *tls = rci_tls_info(NULL);
    check("rci_tls_info rejects a null stream", has(tls, "error"));
    rci_string_free(tls);
    RciRequestJob *job = rci_request_start(client, "GET", "@BASE@/index.html", NULL);
    check("a job starts", job != NULL);
    char *done = job ? rci_request_wait(job, 30000) : NULL;
    check("the job finishes", has(done, "hello from rust-curl-impersonate"));
    if (done) rci_string_free(done);
    rci_request_job_free(job);
    char *cookie = rci_cookie_header(client, "https://example.com/", "{\"cookies\":\"session=1\"}");
    check("cookie_header answers", has(cookie, "session=1"));
    rci_string_free(cookie);
    char *missing = rci_profile_info("no-such-profile");
    check("an unknown profile reports an error", has(missing, "error"));
    rci_string_free(missing);
    rci_client_free(client);
    printf("%s\n", failures ? "runtime checks failed" : "all runtime checks passed");
    return failures ? 1 : 0;
}
"""

SHARED = r"""
#include <dlfcn.h>
#include <stdio.h>
#include <string.h>

typedef unsigned (*version_fn)(void);
typedef char *(*get_fn)(const char *, const char *);
typedef void *(*new_fn)(const char *);
typedef char *(*request_fn)(void *, const char *, const char *, const char *, const char *);
typedef void (*free_fn)(void *);

int main(int argc, char **argv) {
    if (argc < 2) { printf("usage: shared <lib.so>\n"); return 2; }
    void *lib = dlopen(argv[1], RTLD_NOW | RTLD_LOCAL);
    if (!lib) { printf("FAIL dlopen: %s\n", dlerror()); return 1; }
    version_fn version = (version_fn)dlsym(lib, "rci_version");
    get_fn get = (get_fn)dlsym(lib, "rci_get");
    new_fn make = (new_fn)dlsym(lib, "rci_client_new");
    request_fn request = (request_fn)dlsym(lib, "rci_request_with");
    free_fn free_str = (free_fn)dlsym(lib, "rci_string_free");
    free_fn free_client = (free_fn)dlsym(lib, "rci_client_free");
    if (!version || !get || !make || !request || !free_str || !free_client) {
        printf("FAIL a required rci_ symbol is missing\n");
        return 1;
    }
    int failures = 0;
    unsigned abi = version();
    printf("%s abi version %u through dlopen\n", abi == 14 ? "ok  " : "FAIL", abi);
    failures += abi != 14;
    char *reply = get("chrome150", "@BASE@/index.html");
    int reached = reply && strstr(reply, "hello from rust-curl-impersonate");
    printf("%s rci_get through dlopen\n", reached ? "ok  " : "FAIL");
    failures += !reached;
    if (reply) free_str(reply);
    void *client = make("chrome150");
    char *second = client ? request(client, "GET", "@BASE@/index.html", NULL, NULL) : NULL;
    int reached2 = second && strstr(second, "hello from rust-curl-impersonate");
    printf("%s rci_request_with through dlopen\n", reached2 ? "ok  " : "FAIL");
    failures += !reached2;
    if (second) free_str(second);
    if (client) free_client(client);
    printf("%s\n", failures ? "shared-library checks failed" : "all shared-library checks passed");
    dlclose(lib);
    return failures ? 1 : 0;
}
"""


def run(*arguments):
    result = subprocess.run(
        arguments, capture_output=True, text=True, env=dict(os.environ, LC_ALL="C")
    )
    if result.returncode != 0:
        detail = result.stderr.strip() or result.stdout.strip()
        raise RuntimeError(f"{' '.join(arguments)} failed ({result.returncode}): {detail}")
    return result.stdout


def available(target):
    spec = LINUX_TARGETS[target]
    for key in ("cc", "cxx"):
        compiler = spec[key]
        if shutil.which(compiler) is None:
            return False
    return True


def qemu_for(target):
    entry = QEMU.get(target)
    if entry is None:
        return None
    binary, sysroot = entry
    if shutil.which(binary) is None:
        return None
    return binary, sysroot


def write_c(work, name, template):
    path = os.path.join(work, f"{name}.c")
    with open(path, "w", encoding="utf-8") as handle:
        handle.write(template.replace("@BASE@", BASE))
    return path


def toolchain(target, which):
    """The command prefix for `which` ('cc' or 'cxx'); zig carries its target."""
    spec = LINUX_TARGETS[target]
    compiler = spec[which]
    arguments = [compiler]
    if compiler == "zig":
        arguments += spec["zig"]
    return arguments + spec["flags"]


def build_driver(work, root, target):
    source = write_c(work, "driver", DRIVER)
    arguments = toolchain(target, "cxx")
    if arguments[0].endswith("g++"):
        # A C++ driver links the C object; gcc for a triple with no g++ takes
        # the driver as C and only needs libstdc++ on the link line.
        arguments += ["-I", os.path.join(root, "include"), "-x", "c", source, "-x", "none"]
    else:
        arguments += ["-I", os.path.join(root, "include"), source]
    arguments += [
        "-L",
        os.path.join(root, "lib"),
        f"-l:{ARCHIVE_NAME}",
        *LINUX_TARGETS[target]["libs"],
        *LINK,
    ]
    binary = os.path.join(work, "driver")
    run(*arguments, "-o", binary)
    return binary


def build_runner(work, target):
    if LINUX_TARGETS[target].get("shared") is False:
        return None
    source = write_c(work, "shared", SHARED)
    binary = os.path.join(work, "shared")
    # The runner stays dynamically linked even for the static targets: a
    # static-pie binary has no dynamic loader and `dlopen` reports
    # "Dynamic loading not supported". The host has a musl loader.
    arguments = [flag for flag in toolchain(target, "cc") if flag != "-static"]
    run(*arguments, source, "-ldl", "-o", binary)
    return binary


def main():
    if len(sys.argv) < 2:
        sys.exit("usage: python3 -I scripts/release_smoke.py <archive.tar.gz|zip> [target]")
    archive = os.path.abspath(sys.argv[1])
    name = os.path.basename(archive)
    target = sys.argv[2] if len(sys.argv) > 2 else None
    if target is None:
        match = re.search(r"-(\d+\.\d+\.\d+)-(.+)\.(tar\.gz|zip)$", name)
        if match is None:
            sys.exit(f"{name}: cannot read the target from the name")
        target = match.group(2)
    if target not in LINUX_TARGETS:
        print(f"skip {target}: this host cannot execute it; verify_release.py covers its files")
        return 0
    # These targets build with cross compilers and zig; a toolchain this
    # machine lacks prints a skip, which is not a pass.
    if not available(target):
        print(f"skip {target}: {LINUX_TARGETS[target]['cc']} is not on this host")
        return 0

    work = os.path.join(os.path.dirname(archive), "run-" + target)
    shutil.rmtree(work, ignore_errors=True)
    os.makedirs(work)
    server = subprocess.Popen(
        [sys.executable, "-I", os.path.join(ROOT, "bindings/ffi/python/testserver.py"), "8765"],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    try:
        if archive.endswith(".zip"):
            with zipfile.ZipFile(archive) as handle:
                handle.extractall(work)
        else:
            with tarfile.open(archive) as handle:
                handle.extractall(work, filter="data")
        roots = [entry for entry in os.listdir(work) if os.path.isdir(os.path.join(work, entry))]
        if len(roots) != 1:
            print(f"FAIL {target}: the archive does not unpack to one directory ({roots})")
            return 1
        root = os.path.join(work, roots[0])

        qemu = qemu_for(target)
        if qemu:

            def execute(*arguments):
                return run(qemu[0], "-L", qemu[1], *arguments)

        else:
            execute = run

        output = execute(build_driver(work, root, target))
        sys.stdout.write(output)
        if "all runtime checks passed" not in output:
            print(f"FAIL {target}: the static library failed its runtime checks")
            return 1

        runner = build_runner(work, target)
        if runner is None:
            print(f"skip {target}: no shared library runner for this host")
        else:
            output = execute(runner, os.path.join(root, "lib", SHARED_NAME))
            sys.stdout.write(output)
            if "all shared-library checks passed" not in output:
                print(f"FAIL {target}: the shared library failed its runtime checks")
                return 1
        print(f"ok   {target}")
        return 0
    except RuntimeError as error:
        print(f"FAIL {target}: {error}")
        return 1
    finally:
        server.terminate()
        server.wait()
        shutil.rmtree(work, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
