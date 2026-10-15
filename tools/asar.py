#!/usr/bin/env python3
"""List (and optionally extract) an Electron .asar archive.

asar layout: [u32=4][u32=payloadSize][u32=headerSize][u32=jsonSize][json header][files...]
The header is a nested tree of {files: {name: {size, offset} | {files: {...}}}}.

Pass the archive path as an argument — this script never reads anything relative to
its own directory, so it is safe to run against untrusted archives.
"""
import json
import struct
import sys


def read_header(path):
    with open(path, "rb") as f:
        head = f.read(16)
        if len(head) < 16:
            raise SystemExit("not an asar: file too short")
        size4, _, _, json_size = struct.unpack("<IIII", head)
        if size4 != 4:
            raise SystemExit(f"not an asar: first u32 is {size4}, expected 4")
        raw = f.read(json_size)
    return json.loads(raw.decode("utf-8"))


def walk(node, prefix=""):
    for name, meta in (node.get("files") or {}).items():
        path = f"{prefix}/{name}" if prefix else name
        if "files" in meta:
            yield from walk(meta, path)
        else:
            yield path, int(meta.get("size", 0)), meta.get("unpacked", False)


def read_member_bytes(path, member):
    """Return one member's raw bytes. Offsets in the header are relative to the end
    of the header (asar stores file data after the JSON header, 8-byte aligned)."""
    with open(path, "rb") as f:
        head = f.read(16)
        _, payload_size, _, json_size = struct.unpack("<IIII", head)
        header = json.loads(f.read(json_size).decode("utf-8"))
        base = 8 + payload_size
        if base % 8:
            base += 8 - (base % 8)

        node = header
        for part in member.split("/"):
            if not part:
                continue
            node = (node.get("files") or {}).get(part)
            if node is None:
                raise SystemExit(f"no such member: {member}")
        if "files" in node:
            raise SystemExit(f"{member} is a directory")
        if node.get("unpacked"):
            raise SystemExit(f"{member} is stored unpacked on disk, not in the archive")
        f.seek(base + int(node["offset"]))
        return f.read(int(node["size"]))


def read_member(path, member):
    return read_member_bytes(path, member).decode("utf-8", errors="replace")


def extract(path, prefix, dest):
    """Write members under `prefix` into dest, preserving relative paths."""
    import os

    written = 0
    for p, _size, unpacked in walk(read_header(path)):
        if prefix and not p.startswith(prefix):
            continue
        if unpacked:
            continue  # lives on disk beside the archive
        out = os.path.join(dest, p)
        os.makedirs(os.path.dirname(out), exist_ok=True)
        with open(out, "wb") as f:
            f.write(read_member_bytes(path, p))
        written += 1
    return written


def main():
    if len(sys.argv) < 2:
        raise SystemExit("usage: asar.py <archive> [--grep S] [--top] [--cat P] [--extract PREFIX DEST]")
    path = sys.argv[1]
    grep = None
    top = False
    cat = None
    if "--grep" in sys.argv:
        grep = sys.argv[sys.argv.index("--grep") + 1]
    if "--top" in sys.argv:
        top = True
    if "--cat" in sys.argv:
        cat = sys.argv[sys.argv.index("--cat") + 1]
    if "--extract" in sys.argv:
        i = sys.argv.index("--extract")
        n = extract(path, sys.argv[i + 1], sys.argv[i + 2])
        print(f"extracted {n} files")
        return

    if cat is not None:
        print(read_member(path, cat))
        return

    entries = list(walk(read_header(path)))
    if grep:
        entries = [e for e in entries if grep.lower() in e[0].lower()]

    if top:
        agg = {}
        for p, size, _ in entries:
            key = p.split("/")[0]
            agg[key] = agg.get(key, 0) + size
        for k, v in sorted(agg.items(), key=lambda kv: -kv[1]):
            print(f"{v / 1048576:10.2f} MB  {k}")
        return

    total = sum(s for _, s, _ in entries)
    print(f"# {len(entries)} files, {total / 1048576:.1f} MB unpacked-inline")
    for p, size, unpacked in sorted(entries):
        flag = " [unpacked]" if unpacked else ""
        print(f"{size:10d}  {p}{flag}")


if __name__ == "__main__":
    main()
