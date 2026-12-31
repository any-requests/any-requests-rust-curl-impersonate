"""List the defined external symbols in a Mach-O (macOS/iOS dylib) without nm.

Usage: python3 machoexports.py <path.dylib>

GNU nm cannot read Mach-O at all ("file format not recognized"), and the
release runner that publishes Apple archives is an Ubuntu box with no Apple
toolchain, so the symbol table is parsed here: load commands for the symtab
and dysymtab offsets, then nlist_64 entries for the external definitions.
Handles 64-bit little-endian Mach-O, which is what every Apple target builds.
"""

import struct

MACHO_MAGIC_64 = 0xFEEDFACF

LC_SYMTAB = 0x2
LC_DYSYMTAB = 0xB

# nlist_64: n_strx, n_type, n_sect, n_desc (16 bits), n_value (64 bits).
NLIST_64 = 16

# n_type flags: N_STAB bits mean a debugging entry, not a symbol to export;
# N_TYPE mask picks the symbol type; N_EXT marks an external (global) one.
N_STAB = 0xE0
N_TYPE = 0x0E
N_EXT = 0x01
N_SECT = 0x0E
N_UNDF = 0x00
N_ABS = 0x02


def read_symbols(path):
    """Return every defined external (non-debug) symbol name, as a list."""
    with open(path, "rb") as handle:
        data = handle.read()
    magic = struct.unpack_from("<I", data, 0)[0]
    if magic != MACHO_MAGIC_64:
        raise ValueError(f"{path} is not a 64-bit Mach-O ({magic:#x})")

    commands = struct.unpack_from("<I", data, 16)[0]
    symtab = None
    dysymtab = None
    offset = 32
    for _ in range(commands):
        command, size = struct.unpack_from("<II", data, offset)
        if command == LC_SYMTAB:
            # struct symtab_command: symoff, nsyms, stroff, strsize.
            symtab = struct.unpack_from("<IIII", data, offset + 8)
        elif command == LC_DYSYMTAB:
            # struct dysymtab_command: the external definitions are the
            # contiguous run [iextdefsym, iextdefsym + nextdefsym), the first
            # two fields after cmd/cmdsize/subtype.
            dysymtab = struct.unpack_from("<II", data, offset + 16)
        offset += size
    if symtab is None:
        raise ValueError(f"{path} has no LC_SYMTAB")

    symoff, nsyms, stroff, strsize = symtab
    strtable = data[stroff : stroff + strsize]
    if len(strtable) != strsize:
        raise ValueError(f"{path}: string table runs past the end of the file")
    first, count = dysymtab if dysymtab is not None else (0, nsyms)

    names = []
    for index in range(first, min(first + count, nsyms)):
        base = symoff + index * NLIST_64
        if base + NLIST_64 > len(data):
            raise ValueError(f"{path}: symbol {index} runs past the end of the file")
        strx, ntype = struct.unpack_from("<IB", data, base)
        if ntype & N_STAB:
            continue
        kind = ntype & N_TYPE
        if not ntype & N_EXT or kind not in (N_SECT, N_ABS, N_UNDF):
            continue
        if kind == N_UNDF and struct.unpack_from("<Q", data, base + 8)[0] == 0:
            # An undefined symbol with value 0 is an import, not a definition.
            continue
        if strx == 0 or strx >= len(strtable):
            continue
        end = strtable.find(b"\x00", strx)
        if end < 0:
            continue
        name = strtable[strx:end].decode("ascii", "replace")
        names.append(name)
    return names


def main():
    import sys

    if len(sys.argv) != 2:
        sys.exit("usage: machoexports.py <path.dylib>")
    for name in read_symbols(sys.argv[1]):
        print(name)


if __name__ == "__main__":
    main()
