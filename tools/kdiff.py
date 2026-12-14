#!/usr/bin/env python3
"""kdiff.py — symbol-level diff for two Apple kernelcaches.

No Xcode, no IDA, no jtool2. Parses the Mach-O symbol table directly, which
is enough to see what a point release changed: new symbols, removed symbols,
and every function whose address moved (a size change upstream of it shifts
everything after). The interesting rows are the ones that appear or move
between a vulnerable build and its fix.

usage:
    kdiff.py OLD.kcache NEW.kcache [--json out.json]

Exit code 1 when the files cannot be parsed, 0 otherwise.
"""
import json
import struct
import sys

MH_MAGIC_64 = 0xFEEDFACF
LC_SYMTAB = 0x2


class ParseError(Exception):
    pass


def read_symtab(path):
    with open(path, "rb") as f:
        data = f.read()
    if len(data) < 32:
        raise ParseError("too small to be a Mach-O")
    magic, _cpu, _sub, _ft, ncmds, _szcmd, _flags, _res = struct.unpack_from(
        "<IiiIIIII", data, 0)
    if magic != MH_MAGIC_64:
        raise ParseError(f"not a 64-bit Mach-O (magic {magic:#x})")

    off = 32
    symtab = None
    for _ in range(ncmds):
        cmd, cmdsize = struct.unpack_from("<II", data, off)
        if cmdsize < 8:
            raise ParseError("bad load command size")
        if cmd == LC_SYMTAB:
            symtab = struct.unpack_from("<IIII", data, off + 8)
        off += cmdsize

    if not symtab:
        raise ParseError("no LC_SYMTAB")
    symoff, nsyms, stroff, strsize = symtab
    if symoff + nsyms * 16 > len(data) or stroff + strsize > len(data):
        raise ParseError("symbol table out of bounds")

    strtab = data[stroff:stroff + strsize]
    out = {}
    for i in range(nsyms):
        n_strx, _type, _sect, _desc, value = struct.unpack_from(
            "<IBBhQ", data, symoff + i * 16)
        if n_strx == 0 or n_strx >= len(strtab):
            continue
        end = strtab.find(b"\0", n_strx)
        name = strtab[n_strx:end if end >= 0 else len(strtab)].decode(
            "utf-8", "replace")
        if name:
            out[name] = value
    return out


def diff(old, new):
    only_old = sorted(set(old) - set(new))
    only_new = sorted(set(new) - set(old))
    moved = sorted(n for n in set(old) & set(new) if old[n] != new[n])
    return {
        "counts": {"old": len(old), "new": len(new),
                   "right_only": len(only_new), "left_only": len(only_old),
                   "moved": len(moved)},
        "only_old": [{"name": n, "addr": hex(old[n])} for n in only_old][:500],
        "only_new": [{"name": n, "addr": hex(new[n])} for n in only_new][:500],
        "moved": [{"name": n, "old": hex(old[n]), "new": hex(new[n])}
                  for n in moved][:2000],
    }


def main(argv):
    args = [a for a in argv[1:] if not a.startswith("--")]
    if len(args) < 2:
        print(__doc__)
        return 2
    if "--json" in argv:
        out = argv[argv.index("--json") + 1]
    else:
        out = None

    try:
        old = read_symtab(args[0])
        new = read_symtab(args[1])
    except (OSError, ParseError) as e:
        print(f"kdiff: {e}", file=sys.stderr)
        return 1

    d = diff(old, new)
    print(f"old symbols: {d['counts']['old']}")
    print(f"new symbols: {d['counts']['new']}")
    print(f"right-only:  {d['counts']['right_only']}")
    print(f"left-only:   {d['counts']['left_only']}")
    print(f"moved:       {d['counts']['moved']}")

    if d["only_new"]:
        print("\n-- symbols that exist only in the fixed build --")
        for row in d["only_new"][:80]:
            print(f"  + {row['addr']:<18} {row['name']}")
    if d["only_old"]:
        print("\n-- symbols that exist only in the vulnerable build --")
        for row in d["only_old"][:80]:
            print(f"  - {row['addr']:<18} {row['name']}")
    if d["moved"]:
        print("\n-- first 40 moved symbols (size change upstream) --")
        for row in d["moved"][:40]:
            print(f"  ~ {row['old']:<18} -> {row['new']:<18} {row['name']}")

    if out:
        with open(out, "w") as f:
            json.dump(d, f, indent=2)
        print(f"\nwrote {out}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
