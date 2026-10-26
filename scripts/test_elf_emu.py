#!/usr/bin/env python3
"""Tests for scripts/elf_emu.py. Requires cc (for the fixture) and unicorn."""

import json
import os
import shutil
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
EMU = os.path.join(HERE, "elf_emu.py")
SOURCE = """
int add(int a,int b){return a+b;}
int twice(int a){return add(a,a);}
const char msg[]="hello";
extern unsigned long strlen(const char*);
int mylen(const char* s){return (int)strlen(s);}
int msg_len(void){return mylen(msg);}
"""


def run(path: str, function: str, args: str = "[]", *extra: str) -> dict:
    proc = subprocess.run(
        [sys.executable, "-E", EMU, "--path", path, "--function", function,
         "--args", args, *extra],
        capture_output=True, text=True, timeout=60,
    )
    if not proc.stdout.strip():
        raise AssertionError(f"emulator produced no output: {proc.stderr[-500:]}")
    return json.loads(proc.stdout)


def main() -> None:
    cc = shutil.which("cc") or shutil.which("gcc")
    if not cc:
        print("cc not available — skipping ELF emulator tests")
        return
    with tempfile.TemporaryDirectory() as tmp:
        src = os.path.join(tmp, "t.c")
        lib = os.path.join(tmp, "libt.so")
        with open(src, "w", encoding="utf-8") as fh:
            fh.write(SOURCE)
        subprocess.run([cc, "-shared", "-fPIC", "-O0", "-o", lib, src],
                       check=True, capture_output=True)
        with open(lib, "rb") as fh:
            if fh.read(4) != b"\x7fELF":
                print("cc does not produce ELF on this host — skipping ELF emulator tests")
                return

        result = run(lib, "add", "[2,3]")
        assert result["status"] == "ok" and result["return_value"] == "0x5", result
        assert result["stop_reason"] == "returned", result

        # An exported helper called through the PLT must resolve to the real
        # function, not the import trap.
        result = run(lib, "twice", "[4]")
        assert result["return_value"] == "0x8", result

        # External libc function: trapped, returns 0 by default...
        result = run(lib, "msg_len")
        assert result["status"] == "ok", result
        assert result["return_value"] == "0x0", result
        assert [call["name"] for call in result["import_calls"]] == ["strlen"], result
        # ...and can be overridden.
        result = run(lib, "msg_len", "[]", "--stubs", '{"strlen":"5"}')
        assert result["return_value"] == "0x5", result

    print("elf emulator tests passed")


if __name__ == "__main__":
    main()
