#!/usr/bin/env python3
"""Build two tiny synthetic kernelcaches so kdiff.py can be verified without
an IPSW. Not shipped in the app; used by CI to prove the parser works."""
import struct
import sys

MH = 0xFEEDFACF


def build(path, symbols):
    names = [b"", b"__mh_execute_header"] + [s.encode() for s, _ in symbols]
    strtab = b"".join(n + b"\0" for n in names)
    offsets, off = {}, 0
    for n in names:
        offsets[n] = off
        off += len(n) + 1

    nsyms = len(names) - 1  # skip the empty first entry
    symoff = 32 + 24
    nlist = b""
    for n in names[1:]:
        value = dict((s, a) for s, a in symbols).get(n.decode(), 0)
        nlist += struct.pack("<IBBhQ", offsets[n], 0x0F, 1, 0, value)

    header = struct.pack("<IiiIIIII", MH, 0x0100000C, 0, 2, 1, 24, 0, 0)
    symtab = struct.pack("<IIIIII", 0x2, 24, symoff, nsyms, symoff + len(nlist),
                         len(strtab))
    with open(path, "wb") as f:
        f.write(header + symtab + nlist + strtab)


def main():
    if len(sys.argv) != 3:
        print("usage: mkfake.py OLD NEW")
        return 2
    build(sys.argv[1], [
        ("_allproc", 0xfffffff007004000),
        ("_cs_enforcement_disable", 0xfffffff007005000),
        ("_vuln_only_symbol", 0xfffffff007006000),
        ("_moved_symbol", 0xfffffff007007000),
    ])
    build(sys.argv[2], [
        ("_allproc", 0xfffffff007004000),
        ("_cs_enforcement_disable", 0xfffffff007005000),
        ("_new_fix_symbol", 0xfffffff007006800),
        ("_moved_symbol", 0xfffffff007007400),
    ])
    return 0


if __name__ == "__main__":
    sys.exit(main())
