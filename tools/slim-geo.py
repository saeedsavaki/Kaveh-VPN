#!/usr/bin/env python3
"""Slim the bundled FDeghy geo files to the categories Kaveh
actually routes on: geoip:ir, geoip:private, geosite:category-ir.

The full geoip.dat/geosite.dat are protobuf GeoIPList/GeoSiteList
messages: repeated field 1, each entry carrying its category code
in its own field 1. This script keeps the wanted entries' raw
bytes verbatim (no re-encoding of CIDRs/domains, so the data is
bit-identical to the upstream release) and drops every other
entry. That is the size trick Tunnelix (GPL-3.0) uses in the
extreme -- it ships no geo files at all; Kaveh keeps Iran-direct
routing, so it ships only the three categories it references.
GeoUpdater can still download the full upstream files in-app.

Usage:
    slim-geo.py <full-geoip.dat> <full-geosite.dat> <out-dir>
"""
import os
import sys

WANT = {
    "geoip.dat": {"IR", "PRIVATE"},
    "geosite.dat": {"CATEGORY-IR"},
}


def read_varint(buf, i):
    result = 0
    shift = 0
    while True:
        byte = buf[i]
        i += 1
        result |= (byte & 0x7F) << shift
        if not byte & 0x80:
            return result, i
        shift += 7


def entries(buf):
    """Yield (raw_entry_bytes, category_code) for a geo list."""
    i = 0
    while i < len(buf):
        start = i
        tag, i = read_varint(buf, i)
        if tag != 0x0A:  # field 1, length-delimited
            raise ValueError(f"unexpected top-level tag {tag:#x}")
        length, i = read_varint(buf, i)
        entry = buf[i:i + length]
        if len(entry) != length:
            raise ValueError("truncated entry")
        i += length
        # Category code is the entry's field 1 (string).
        etag, j = read_varint(entry, 0)
        if etag != 0x0A:
            raise ValueError(f"unexpected entry tag {etag:#x}")
        clen, j = read_varint(entry, j)
        code = entry[j:j + clen].decode("utf-8")
        yield buf[start:i], code


def slim(src_path, out_path, want):
    with open(src_path, "rb") as f:
        buf = f.read()
    kept = []
    found = set()
    for raw, code in entries(buf):
        if code.upper() in want:
            kept.append(raw)
            found.add(code.upper())
    missing = want - found
    if missing:
        raise SystemExit(f"{src_path}: categories not found: {missing}")
    out = b"".join(kept)
    # Re-parse the result: it must be a valid list holding
    # exactly the wanted categories, nothing else.
    codes = [code.upper() for _, code in entries(out)]
    if set(codes) != want or len(codes) != len(want):
        raise SystemExit(f"{out_path}: reparse mismatch {codes}")
    with open(out_path, "wb") as f:
        f.write(out)
    print(f"{os.path.basename(out_path)}: {len(buf)} -> {len(out)} "
          f"bytes, categories {sorted(codes)}")


def main(argv):
    if len(argv) != 4:
        raise SystemExit(__doc__)
    geoip_src, geosite_src, out_dir = argv[1:4]
    os.makedirs(out_dir, exist_ok=True)
    slim(geoip_src, os.path.join(out_dir, "geoip.dat"),
         WANT["geoip.dat"])
    slim(geosite_src, os.path.join(out_dir, "geosite.dat"),
         WANT["geosite.dat"])


if __name__ == "__main__":
    main(sys.argv)
