#!/usr/bin/env python3
"""Write the seed corpus for tests/fuzz/nss-fuzz.c.

These are hand-designed cases rather than fuzzer output: each one is a shape
that matters and would take a random search a while to stumble on. Committing
them means a regression is caught in the first second of a run instead of
somewhere in the next ten million executions -- and that the interesting cases
survive as a description of what this target is actually for.

Input layout, matching LLVMFuzzerTestOneInput:

    byte 0   entry point selector      (% 7)
    byte 1   buffer size selector      (index into BUFSIZES)
    byte 2   transport status          (< 240 means OK)
    byte 3   aux: initgroups array size, start, and limit; bit 7 enables limit
    byte 4+  the synthetic agent reply

The wire format is little-endian; see tux_put_u32 in client/common/tux_proto.c.
"""

import os
import struct
import sys

OUT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "corpus")

# Mirrors BUFSIZES in nss-fuzz.c.
BUFSIZES = [1, 2, 3, 5, 7, 8, 9, 15, 16, 17, 23, 31, 32, 33, 47, 63, 64, 65,
            96, 127, 128, 200, 255, 256, 512, 1024, 4096]

OP_GETPWNAM, OP_GETPWUID, OP_GETGRNAM, OP_GETGRGID, OP_GETSPNAM, OP_INITGROUPS, OP_ENT = range(7)


def u32(v):
    return struct.pack("<I", v & 0xFFFFFFFF)


def s(text):
    return text.encode() + b"\0"


def size_index(n):
    """Index of the smallest listed buffer size >= n, or the largest."""
    for i, v in enumerate(BUFSIZES):
        if v >= n:
            return i
    return len(BUFSIZES) - 1


def passwd_reply(name="mary", pw="x", gecos="Mary Chen", home="/home/mary", shell="/bin/bash"):
    return u32(1879048193) + u32(1889048193) + s(name) + s(pw) + s(gecos) + s(home) + s(shell)


def group_reply(name="accounting", pw="x", members=()):
    body = u32(1889048195) + s(name) + s(pw) + u32(len(members))
    for m in members:
        body += s(m)
    return body


def write(fname, op, bufsel, reply, status=0, aux=0):
    with open(os.path.join(OUT, fname), "wb") as f:
        f.write(bytes([op, bufsel, status, aux]) + reply)


def main():
    os.makedirs(OUT, exist_ok=True)
    pw = passwd_reply()

    # --- the packer's boundaries -------------------------------------------
    # A buffer exactly big enough, one byte short, and far too small.  The
    # one-byte-short case is the one that corrupts a heap in a module that
    # gets this wrong; "far too small" makes every field fail rather than the
    # last one.
    need = len("mary") + len("x") + len("Mary Chen") + len("/home/mary") + len("/bin/bash") + 5
    write("passwd-exact-fit",   OP_GETPWNAM, size_index(need),     pw)
    write("passwd-one-short",   OP_GETPWNAM, size_index(need) - 1, pw)
    write("passwd-tiny-buffer", OP_GETPWNAM, 0,                    pw)
    write("passwd-by-uid",      OP_GETPWUID, size_index(need),     pw)

    # --- the pointer array --------------------------------------------------
    # gr_mem is pointer-aligned inside the caller's buffer, so the interesting
    # sizes are the ones that leave room for some pointers but not all, and the
    # ones that land mid-pointer.
    many = tuple("user%02d" % i for i in range(12))
    gr_many = group_reply(members=many)
    write("group-no-members",     OP_GETGRNAM, size_index(32), group_reply())
    write("group-many-members",   OP_GETGRNAM, len(BUFSIZES) - 1, gr_many)
    write("group-array-truncated", OP_GETGRNAM, size_index(64),  gr_many)
    write("group-mid-pointer",    OP_GETGRNAM, size_index(47),   gr_many)
    write("group-by-gid",         OP_GETGRGID, size_index(128),  gr_many)

    # A member count that disagrees with what follows, in both directions.
    write("group-count-too-high", OP_GETGRNAM, size_index(256),
          u32(1889048195) + s("accounting") + s("x") + u32(50) + s("only-one"))
    write("group-count-zero-with-data", OP_GETGRNAM, size_index(256),
          u32(1889048195) + s("accounting") + s("x") + u32(0) + s("orphan"))

    # --- malformed replies ---------------------------------------------------
    write("passwd-truncated",     OP_GETPWNAM, size_index(256), pw[:12])
    write("passwd-unterminated",  OP_GETPWNAM, size_index(256),
          u32(1) + u32(1) + s("mary") + s("x") + s("g") + s("/h") + b"/bin/bash")
    write("empty-reply",          OP_GETPWNAM, size_index(256), b"")
    write("one-byte-reply",       OP_GETPWNAM, size_index(256), b"\x01")
    write("shadow",               OP_GETSPNAM, size_index(64),  s("mary") + s("*"))
    write("shadow-tiny",          OP_GETSPNAM, 0,               s("mary") + s("*"))

    # --- initgroups ----------------------------------------------------------
    # The case that found the limit defect: an array with room to spare, a
    # caller that will take only a couple, and more groups than that on offer.
    # aux bit 7 turns the limit on; the low bits set array size and start.
    gids = u32(6) + b"".join(u32(100000 + i) for i in range(6))
    write("initgroups-limit-below-size", OP_INITGROUPS, 0, gids, aux=0x80 | 0x0F)
    write("initgroups-no-limit",         OP_INITGROUPS, 0, gids, aux=0x0F)
    write("initgroups-count-huge",       OP_INITGROUPS, 0, u32(4000000000), aux=0x80 | 0x03)
    write("initgroups-truncated",        OP_INITGROUPS, 0, u32(6) + u32(1), aux=0x0F)
    write("initgroups-all-same",         OP_INITGROUPS, 0,
          u32(5) + u32(1889048193) * 5, aux=0x80 | 0x07)

    # --- transport failures ---------------------------------------------------
    for name, st in (("status-notfound", 241), ("status-unavail", 247), ("status-error", 253)):
        write(name, OP_GETPWNAM, size_index(256), pw, status=st)

    # --- enumeration -----------------------------------------------------------
    write("enumerate", OP_ENT, size_index(256), pw)
    write("enumerate-tiny", OP_ENT, 0, pw)

    n = len(os.listdir(OUT))
    print("wrote %d corpus cases to %s" % (n, OUT))
    return 0


if __name__ == "__main__":
    sys.exit(main())
