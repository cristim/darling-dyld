#!/usr/bin/env python3
"""Synthetic split dyld cache for tests/cache-closure-scan.rb. Synthetic data only, no Apple content.

Usage: python3 -I tests/gen-closure-scan-fixture.py OUTDIR [--hazard] [--data-const] [--break NAME]

Writes OUTDIR/dyld_shared_cache_arm64e (main) and OUTDIR/dyld_shared_cache_arm64e.01 (eight images, slide info v5).
Dependencies: A loads C and weakly loads E, E re-exports F, F upward-links G (so G and F are in A's closure only through
the weak, re-export and upward edges); B, C, D, G, H have none. Data pages (16 KiB), in cache order:
  A       slots: self, C (authenticated, in closure), B's TEXT with a high8 byte (benign), F and G (closure, transitive),
          H (a data page without a chain: benign), D (a page shared with C, which is in the closure: not a hazard), B's
          __OBJC_RO (a chain page, outside the closure, but a kind that is never rebased: benign), and
          either B's DATA (--hazard: a pointer into a chain page of an image outside A's closure) or A itself (the control)
  B       one self slot
  C + D   C's __DATA is the first 0x800 bytes of the page and D's the second 0x800: a page with two owners
  global  a page of no image: a slot into A's data and a slot into B's TEXT
  E, F    one self slot each
  G       one self slot; its page also holds a __OBJC_RO segment (an excluded kind)
  H       no slide chain
--data-const makes the data mapping a read-only DATA_CONST one (flags AUTH_DATA | CONST_DATA, initProt r--).
The legacy mapping tables (mappingOffset 0x228) are written too, so the main file passes mapSplitCachePrivate's cross-check.
--break NAME makes the cache malformed: cmdsize-wrap, short-seg-cmd, path-unterminated, bad-uuid, suffix-slash,
segment-overlap, dylib-name-unterminated, bad-magic, mapping-wrap, mapping-outside-file (exit status 2 expected),
chain-leaves-page or misaligned-chain (a chain error, exit status 1).
Offsets are written independently of dyld_cache_format.h so the header's static_asserts are checked against them.
"""
import argparse
import os
import struct

PAGE = 0x4000
BASE = 0x180000000
REGION_SIZE = 0x80000
TEXT_VM, TEXT_PAGES = 0x4000, 9
DATA_VM, DATA_PAGES = 0x28000, 8
LOAD, WEAK, REEXPORT, UPWARD = 0xC, 0x80000018, 0x8000001F, 0x80000023
NAMES = "ABCDEFGH"


def path(n):
    return "/usr/lib/lib%s.dylib" % n


# name -> (data vm, data size, extra segments [(name, vm, size)], deps [(cmd, name)])
IMAGES = {
    "A": (DATA_VM + 0 * PAGE, PAGE, [], [(LOAD, "C"), (WEAK, "E")]),
    "B": (DATA_VM + 1 * PAGE, 0x3800, [("__OBJC_RO", DATA_VM + 1 * PAGE + 0x3800, 0x800)], []),
    "C": (DATA_VM + 2 * PAGE, 0x800, [], []),
    "D": (DATA_VM + 2 * PAGE + 0x800, 0x800, [], []),
    "E": (DATA_VM + 4 * PAGE, PAGE, [("__LINKEDIT", DATA_VM + 4 * PAGE, PAGE)], [(REEXPORT, "F")]),
    "F": (DATA_VM + 5 * PAGE, PAGE, [], [(UPWARD, "G")]),
    "G": (DATA_VM + 6 * PAGE, 0x3800, [("__OBJC_RO", DATA_VM + 6 * PAGE + 0x3800, 0x800)], []),
    "H": (DATA_VM + 7 * PAGE, PAGE, [], []),
}
# sections of an image's __DATA segment: (name, offset from the segment start, size)
SECTS = {"A": [("__data", 0, 0x1000)], "B": [("__objc_const", 0, 0x1000)]}
HEADER_SIZE = 0x228


def text_vm(n):
    return 0x8000 + PAGE * NAMES.index(n)


def header(region_start, region_size, uuid):
    h = bytearray(HEADER_SIZE)
    h[0:15] = b"dyld_v1  arm64e"
    struct.pack_into("<I", h, 0xD8, 1)                      # platform
    struct.pack_into("<Q", h, 0xE0, region_start)
    struct.pack_into("<Q", h, 0xE8, region_size)
    h[0x58:0x68] = uuid
    struct.pack_into("<I", h, 0x10, HEADER_SIZE)            # mappingOffset: past the split fields, so the file counts as split
    return h


def plain(target, nxt, high8=0):
    return (target - BASE) | (high8 << 34) | (nxt << 52)


def auth(target, nxt, diversity=0x1234):
    return (target - BASE) | (diversity << 34) | (1 << 50) | (nxt << 52) | (1 << 63)


def segment(name, vmaddr, vmsize, nsects=None, cmdsize=None, sects=()):
    nsects = len(sects) if nsects is None else nsects
    cmdsize = 72 + 80 * len(sects) if cmdsize is None else cmdsize
    out = struct.pack("<II16sQQQQIIII", 0x19, cmdsize, name.encode(), BASE + vmaddr, vmsize, 0, vmsize, 3, 3, nsects, 0)
    for sname, off, size in sects:
        out += struct.pack("<16s16sQQ8I", sname.encode(), name.encode(), BASE + vmaddr + off, size, 0, 0, 0, 0, 0, 0, 0, 0)
    return out


def macho(n, brk):
    data_vm, data_size, extra, deps = IMAGES[n]
    first = segment("__TEXT", text_vm(n), PAGE, cmdsize=24 if (brk == "short-seg-cmd" and n == "A") else None)
    wrap = brk == "cmdsize-wrap" and n == "A"
    cmds = first + segment("__DATA", data_vm, data_size, nsects=0x1000000 if wrap else None, cmdsize=0xFFFFFFB8 if wrap else None,
                           sects=SECTS.get(n, ()) if not wrap else ())
    for name, vm, size in extra:
        cmds += segment(name, vm, size)
    for cmd, dep in deps:
        raw = path(dep).encode() + b"\0"
        size = (24 + len(raw) + 7) & ~7
        if brk == "dylib-name-unterminated" and n == "A" and dep == "C":
            raw, size = raw[:-1], 24 + len(raw) - 1      # the name runs to the end of its command
        cmds += struct.pack("<IIIIII", cmd, size, 24, 2, 0x10000, 0x10000) + raw.ljust(size - 24, b"\0")
    ncmds = 2 + len(extra) + len(deps)
    return struct.pack("<IIIIIIII", 0 if (brk == "bad-magic" and n == "A") else 0xFEEDFACF, 0x0100000C, 0x80000002, 6, ncmds, len(cmds), 0, 0) + cmds


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("outdir")
    ap.add_argument("--hazard", action="store_true")
    ap.add_argument("--data-const", action="store_true")
    ap.add_argument("--break", dest="brk", default="")
    args = ap.parse_args()
    brk = args.brk
    os.makedirs(args.outdir, exist_ok=True)
    if brk == "segment-overlap":
        IMAGES["B"] = (IMAGES["A"][0], PAGE, [], [])          # B's data segment lies on A's

    dv = {n: BASE + IMAGES[n][0] for n in NAMES}            # data addresses
    b_text = BASE + text_vm("B")
    cd = dv["C"]
    g_data = BASE + DATA_VM + 3 * PAGE                      # the global page

    a_slots = [
        (0x00, plain(dv["A"] + 0x40, 1)),
        (0x08, auth(cd + 0x10, 1)),
        (0x10, plain((dv["B"] + 0x10) if args.hazard else (dv["A"] + 0x80), 1)),
        (0x18, plain(b_text + 0x20, 1, high8=0x12)),
        (0x20, plain(dv["F"] + 0x10, 1)),
        (0x28, plain(dv["G"] + 0x10, 1)),
        (0x30, plain(dv["H"] + 0x10, 1)),
        (0x38, plain(dv["D"] + 0x40, 1 if not brk == "chain-leaves-page" else 2047)),
        (0x40, plain(dv["B"] + 0x3900, 0)),                 # B's __OBJC_RO, on a chain page, outside A's closure: benign
    ]
    pages = {
        0: a_slots,
        1: [(0x00, plain(dv["B"] + 0x40, 0))],
        2: [(0x00, plain(cd + 0x40, 1)), (0x08, plain(cd + 0x50, 255)), (0x800, plain(dv["D"] + 0x40, 0))],
        3: [(0x00, plain(dv["A"] + 0x20, 1)), (0x08, plain(b_text + 0x30, 0))],
        4: [(0x00, plain(dv["E"] + 0x40, 0))],
        5: [(0x00, plain(dv["F"] + 0x40, 0))],
        6: [(0x00, plain(dv["G"] + 0x40, 0))],
    }
    data = bytearray(DATA_PAGES * PAGE)
    for k in range(len(data) // 8):
        struct.pack_into("<Q", data, k * 8, 0x2222222200000000 + k)
    starts = []
    for page in range(DATA_PAGES):
        items = pages.get(page)
        if items is None:
            starts.append(0xFFFF)                           # DYLD_CACHE_SLIDE_V5_PAGE_ATTR_NO_REBASE
            continue
        for off, raw in items:
            struct.pack_into("<Q", data, page * PAGE + off, raw)
        starts.append(4 if (brk == "misaligned-chain" and page == 0) else items[0][0])
    slide = struct.pack("<IIIIQ", 5, PAGE, DATA_PAGES, 0, BASE) + struct.pack("<%dH" % DATA_PAGES, *starts)

    # sub-cache .01: header page, then one header page per image inside the text mapping | data mapping | slide info
    sub_uuid = bytes(range(16, 32))
    text = bytearray(TEXT_PAGES * PAGE)
    h = header(BASE + TEXT_VM, 0, sub_uuid)
    struct.pack_into("<II", h, 0x138, 0x280, 2)             # mappingWithSlide offset, count
    text[:HEADER_SIZE] = h
    for n in NAMES:
        blob = macho(n, brk)
        text[text_vm(n) - TEXT_VM:text_vm(n) - TEXT_VM + len(blob)] = blob
    slide_off = (TEXT_PAGES + DATA_PAGES) * PAGE
    sub = bytearray(slide_off) + slide
    sub[:TEXT_PAGES * PAGE] = text
    sub[TEXT_PAGES * PAGE:slide_off] = data
    data_address = 0xFFFFFFFFFFFE0000 if brk == "mapping-wrap" else BASE + DATA_VM
    data_file_offset = 0x100000000 if brk == "mapping-outside-file" else TEXT_PAGES * PAGE
    data_flags, data_init = (5, 1) if args.data_const else (1, 3)
    sub[0x280:0x280 + 112] = (
        struct.pack("<QQQQQQII", BASE + TEXT_VM, TEXT_PAGES * PAGE, 0, 0, 0, 0, 5, 5)
        + struct.pack("<QQQQQQII", data_address, DATA_PAGES * PAGE, data_file_offset, slide_off, len(slide), data_flags, 3, data_init))
    struct.pack_into("<I", sub, 0x14, 2)                    # mappingCount, and the legacy table (address, size, file offset, maxProt, initProt)
    sub[0x228:0x228 + 64] = (struct.pack("<QQQII", BASE + TEXT_VM, TEXT_PAGES * PAGE, 0, 5, 5)
                             + struct.pack("<QQQII", data_address, DATA_PAGES * PAGE, data_file_offset, 3, data_init))

    # main file: header | mapping | sub-cache entry | image table | paths, all in one page
    main_uuid = bytes(range(16))
    mh = header(BASE, REGION_SIZE, main_uuid)
    main = bytearray(PAGE)
    struct.pack_into("<II", mh, 0x138, 0x280, 1)
    struct.pack_into("<II", mh, 0x188, 0x300, 1)            # subCacheArrayOffset, count
    struct.pack_into("<II", mh, 0x1C0, 0x400, len(NAMES))   # imagesOffsetSplit, imagesCountSplit
    main[:HEADER_SIZE] = mh
    main[0x280:0x280 + 56] = struct.pack("<QQQQQQII", BASE, PAGE, 0, 0, 0, 0, 5, 5)
    struct.pack_into("<I", main, 0x14, 1)
    main[0x228:0x228 + 32] = struct.pack("<QQQII", BASE, PAGE, 0, 5, 5)
    entry_uuid = bytes(16) if brk == "bad-uuid" else sub_uuid
    suffix = b"/../x" if brk == "suffix-slash" else b".01"
    main[0x300:0x300 + 56] = struct.pack("<16sQ32s", entry_uuid, TEXT_VM, suffix)
    path_at = 0x600
    for i, n in enumerate(NAMES):
        at = path_at
        if brk == "path-unterminated" and i == 0:
            at = PAGE - 8
            main[at:PAGE] = b"A" * 8                        # runs to the end of the file with no terminator
        else:
            main[at:at + len(path(n)) + 1] = path(n).encode() + b"\0"
            path_at += len(path(n)) + 1
        main[0x400 + 32 * i:0x400 + 32 * i + 32] = struct.pack("<QQQII", BASE + text_vm(n), 0, 0, at, 0)

    with open(os.path.join(args.outdir, "dyld_shared_cache_arm64e"), "wb") as f:
        f.write(main)
    with open(os.path.join(args.outdir, "dyld_shared_cache_arm64e.01"), "wb") as f:
        f.write(sub)


main()
