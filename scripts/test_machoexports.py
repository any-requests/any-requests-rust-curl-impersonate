"""Tests for scripts/machoexports.py.

The release publish job reads the Apple archives' dylibs on an Ubuntu box,
where nm cannot parse Mach-O; a wrong offset here would report zero exports
and fail five archives, so the parser is tested against a hand-built
64-bit Mach-O whose symtab and string table are laid out like the real thing.

Run: python3 -I scripts/test_machoexports.py
"""

import importlib.util
import os
import struct
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


machoexports = load("machoexports", os.path.join(HERE, "machoexports.py"))

MAGIC_64 = 0xFEEDFACF
# n_type for an external symbol defined in a section (N_EXT | N_SECT).
EXT_SECT = 0x01 | 0x0E


def build_macho(entries, bits=64, stab=None):
    """Lay out a Mach-O with LC_SYMTAB (+ LC_DYSYMTAB when `stab` is given).

    `entries` is [(name, n_type)] in the order they go into the symtab; a
    name of None means an entry that points at offset 0 (no name). When
    `stab` is supplied, the defined-external run is narrowed to the entries
    whose index appears in `stab`, so the rest must be skipped.
    """
    # The real string table starts with a NUL, so index 0 means "no name".
    strings = [b"\x00"]
    nlists = []
    for name, ntype in entries:
        if name is None:
            strx = 0
        else:
            strx = sum(len(s) for s in strings)
            strings.append(name.encode("ascii") + b"\x00")
        # An import (N_UNDF) has nowhere in the image to point, so its value is 0.
        value = 0 if ntype & 0x0E == 0 else 0x1000
        if bits == 64:
            nlists.append(struct.pack("<IBBHQ", strx, ntype, 0, 0, value))
        else:
            nlists.append(struct.pack("<IBBH", strx, ntype, 0, 0) + struct.pack("<I", value))

    header_size = 32
    commands = []
    # LC_SYMTAB: symoff, nsyms, stroff, strsize are patched after layout.
    commands.append(("symtab", struct.pack("<IIII", 0, len(nlists), 0, 0)))
    if stab is not None:
        # Body: ilocalsym, nlocalsym, then the iextdefsym/nextdefsym run.
        commands.append(
            ("dysymtab", struct.pack("<IIIIIIIII", 0, 0, stab[0], stab[1], 0, 0, 0, 0, 0))
        )
    command_size = sum(8 + len(body) for _, body in commands)
    symoff = header_size + command_size
    strtab = b"".join(strings)
    stroff = symoff + sum(len(n) for n in nlists)
    strsize = len(strtab)

    raw_commands = b""
    for kind, body in commands:
        if kind == "symtab":
            code = 0x2
            body = struct.pack("<IIII", symoff, len(nlists), stroff, strsize)
        else:
            code = 0xB
        raw_commands += struct.pack("<II", code, 8 + len(body)) + body

    # mach_header_64: magic, cputype, cpusubtype, filetype, ncmds, sizeofcmds, flags, reserved.
    header = struct.pack(
        "<IIIIIIII",
        MAGIC_64 if bits == 64 else 0xFEEDFACE,
        0x01000007,
        0,
        0x6,  # MH_DYLIB
        len(commands),
        command_size,
        0,
        0,
    )
    return header + raw_commands + b"".join(nlists) + strtab


class MachoExportTests(unittest.TestCase):
    def _write(self, data):
        handle = tempfile.NamedTemporaryFile(suffix=".dylib", delete=False)
        self.addCleanup(os.remove, handle.name)
        with handle:
            handle.write(data)
        return handle.name

    def test_external_section_symbols_are_listed(self):
        path = self._write(build_macho([("_rci_version", EXT_SECT), ("_rci_get", EXT_SECT)]))
        self.assertEqual(machoexports.read_symbols(path), ["_rci_version", "_rci_get"])

    def test_debug_and_local_symbols_are_skipped(self):
        # 0xE0 is N_STAB (a debug entry); 0x0E alone is a local symbol.
        entries = [
            ("__debug_info", 0x24 | 0x01),  # stab bit set, must be ignored
            ("_local_only", 0x0E),          # no N_EXT, must be ignored
            ("_rci_exported", EXT_SECT),
        ]
        path = self._write(build_macho(entries))
        self.assertEqual(machoexports.read_symbols(path), ["_rci_exported"])

    def test_imports_are_not_definitions(self):
        # N_UNDF with value 0 is an import: the dylib receives it, not offers it.
        entries = [("_rci_import", 0x01), ("_rci_defined", EXT_SECT)]
        path = self._write(build_macho(entries))
        self.assertEqual(machoexports.read_symbols(path), ["_rci_defined"])

    def test_the_dysymtab_range_narrows_the_list(self):
        # Only index 1 is in the external-definition run; the others lie about
        # being N_EXT definitions, and a parser that trusted n_type alone would
        # report them.
        entries = [("_a", EXT_SECT), ("_b", EXT_SECT), ("_c", EXT_SECT)]
        path = self._write(build_macho(entries, stab=(1, 1)))
        self.assertEqual(machoexports.read_symbols(path), ["_b"])

    def test_entry_without_a_name_is_skipped(self):
        path = self._write(build_macho([(None, EXT_SECT), ("_rci_real", EXT_SECT)]))
        self.assertEqual(machoexports.read_symbols(path), ["_rci_real"])

    def test_a_32_bit_macho_is_rejected(self):
        path = self._write(build_macho([("_rci_version", 0x05)], bits=32))
        with self.assertRaises(ValueError):
            machoexports.read_symbols(path)

    def test_a_file_that_is_not_macho_is_rejected(self):
        path = self._write(b"not a Mach-O at all")
        with self.assertRaises(ValueError):
            machoexports.read_symbols(path)


if __name__ == "__main__":
    unittest.main()
