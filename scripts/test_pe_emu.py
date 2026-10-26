#!/usr/bin/env python3
"""Tests for scripts/pe_emu.py.

Fixtures are generated as minimal PE images so the test has no binary assets in
the repo. Run with `pip install unicorn pefile capstone` available.
"""

import json
import os
import struct
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
EMU = os.path.join(HERE, "pe_emu.py")
IMAGE_BASE = 0x140000000


def pe_header(section_count: int, size_of_image: int, entry: int = 0x1000,
              directories: dict | None = None) -> bytearray:
    out = bytearray(0x80)
    out[0:2] = b"MZ"
    struct.pack_into("<I", out, 0x3C, 0x80)
    out += b"PE\0\0" + struct.pack("<HHIIIHH", 0x8664, section_count, 0, 0, 0, 0xF0, 0x22)
    opt = bytearray(0xF0)
    struct.pack_into("<H", opt, 0, 0x20B)
    struct.pack_into("<B", opt, 2, 1)
    struct.pack_into("<I", opt, 4, 0x200)
    struct.pack_into("<I", opt, 16, entry)
    struct.pack_into("<I", opt, 20, 0x1000)
    struct.pack_into("<Q", opt, 24, IMAGE_BASE)
    struct.pack_into("<I", opt, 32, 0x1000)
    struct.pack_into("<I", opt, 36, 0x200)
    struct.pack_into("<H", opt, 40, 6)
    struct.pack_into("<H", opt, 48, 6)
    struct.pack_into("<I", opt, 56, size_of_image)
    struct.pack_into("<I", opt, 60, 0x200)
    struct.pack_into("<H", opt, 68, 3)
    struct.pack_into("<Q", opt, 72, 0x100000)
    struct.pack_into("<Q", opt, 80, 0x1000)
    struct.pack_into("<Q", opt, 88, 0x100000)
    struct.pack_into("<Q", opt, 96, 0x1000)
    struct.pack_into("<I", opt, 108, 16)
    for index, (rva, size) in (directories or {}).items():
        struct.pack_into("<II", opt, 112 + index * 8, rva, size)
    out += bytes(opt)
    return out


def section(name: bytes, rva: int, raw_ptr: int, data: bytes,
            characteristics: int, virtual_size: int = 0x200) -> bytes:
    return struct.pack("<8sIIIIIIHHI", name, virtual_size, rva, 0x200,
                       raw_ptr, 0, 0, 0, 0, characteristics)


def pad(data: bytes, size: int = 0x200) -> bytes:
    return data.ljust(size, b"\0")


def build_add(path: str) -> None:
    headers = pe_header(2, 0x3000, directories={})
    headers += section(b".text\0\0\0", 0x1000, 0x200, b"", 0x60000020)
    headers += section(b".idata\0\0", 0x2000, 0x400, b"", 0xC0000040)
    code = bytes.fromhex("89c801d0c3")  # mov eax,ecx; add eax,edx; ret
    with open(path, "wb") as fh:
        fh.write(pad(headers) + pad(code) + pad(b""))


def build_import(path: str) -> None:
    headers = pe_header(2, 0x3000, directories={1: (0x2000, 40)})
    headers += section(b".text\0\0\0", 0x1000, 0x200, b"", 0x60000020)
    headers += section(b".idata\0\0", 0x2000, 0x400, b"", 0xC0000040)
    idata = bytearray(0x200)
    struct.pack_into("<IIIII", idata, 0, 0x2040, 0, 0, 0x2080, 0x2060)
    struct.pack_into("<QQQ", idata, 0x40, 0x2090, 0x20A0, 0)   # INT
    struct.pack_into("<QQQ", idata, 0x60, 0x2090, 0x20A0, 0)   # IAT
    idata[0x80:0x8D] = b"kernel32.dll\0"
    struct.pack_into("<H", idata, 0x90, 0)
    idata[0x92:0x9F] = b"GetTickCount\0"
    struct.pack_into("<H", idata, 0xA0, 0)
    idata[0xA2:0xAE] = b"ExitProcess\0"
    # call [GetTickCount]; mov ecx,42; call [ExitProcess]; ret
    code = bytes.fromhex("ff155a100000b92a000000ff1557100000c3")
    with open(path, "wb") as fh:
        fh.write(pad(headers) + pad(code) + bytes(idata))


def build_reloc(path: str) -> None:
    headers = pe_header(3, 0x4000, directories={5: (0x3000, 12)})
    headers += section(b".text\0\0\0", 0x1000, 0x200, b"", 0x60000020)
    headers += section(b".data\0\0\0", 0x2800, 0x400, b"", 0xC0000040)
    headers += section(b".reloc\0\0", 0x3000, 0x600, b"", 0x42000040)
    code = bytes.fromhex("488b05f9170000c3")  # mov rax,[rip+0x17f9]; ret
    data = struct.pack("<Q", IMAGE_BASE)
    reloc = struct.pack("<IIHH", 0x2800, 12, 0xA000, 0)  # one DIR64 entry
    with open(path, "wb") as fh:
        fh.write(pad(headers) + pad(code) + pad(data) + pad(reloc))


def run(path: str, *extra: str, function: str = "entry") -> dict:
    proc = subprocess.run(
        [sys.executable, "-E", EMU, "--path", path, "--function", function, *extra],
        capture_output=True, text=True, timeout=60,
    )
    if not proc.stdout.strip():
        raise AssertionError(f"emulator produced no output: {proc.stderr[-500:]}")
    return json.loads(proc.stdout)


def main() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        add = os.path.join(tmp, "add64.exe")
        build_add(add)
        result = run(add, "--args", "[2,3]", function="0x140001000")
        assert result["status"] == "ok", result
        assert result["return_value"] == "0x5", result
        assert result["stop_reason"] == "returned", result

        importer = os.path.join(tmp, "importer.exe")
        build_import(importer)
        result = run(importer)
        assert result["status"] == "ok", result
        assert result["stop_reason"] == "exit_process", result
        assert result["exit_code"] == 42, result
        names = [call["name"] for call in result["import_calls"]]
        assert names == ["kernel32.dll!GetTickCount", "kernel32.dll!ExitProcess"], names
        assert result["import_calls"][0]["return_value"] == "0x0", result

        result = run(importer, "--stubs", '{"GetTickCount":"0x1234"}')
        assert result["import_calls"][0]["return_value"] == "0x1234", result

        reloc = os.path.join(tmp, "reloc64.exe")
        build_reloc(reloc)
        result = run(reloc)
        assert result["return_value"] == "0x140000000", result
        assert result["relocations_applied"] == 0, result
        result = run(reloc, "--base", "0x150000000")
        assert result["return_value"] == "0x150000000", result
        assert result["relocations_applied"] == 1, result

    print("pe emulator tests passed")


if __name__ == "__main__":
    main()