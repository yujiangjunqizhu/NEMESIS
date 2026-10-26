#!/usr/bin/env python3
"""Emulate one Linux ELF function (AArch64 / x86_64) without a device.

This is the mobile/native counterpart of scripts/pe_emu.py: Android ``.so`` files
are ELF shared objects, and a lot of the interesting logic (crypto, license
checks, parsing) lives in exported native functions. Running one function in
Unicorn gives a deterministic answer without a rooted device, Frida or a packer.

Scope:
  * ELF64 little-endian, AArch64 or x86_64;
  * only PT_LOAD segments are mapped, at their file virtual addresses;
  * ``.rela.plt`` entries are redirected to a trap page whose ``ret`` returns to
    the caller, so imported libc/JNI functions are recorded and return 0 (or a
    caller-supplied value);
  * no TLS, no constructors, no threads, no JNIEnv.

Output: one JSON object on stdout.
"""

from __future__ import annotations

import argparse
import json
import struct
import sys

try:
    from unicorn import Uc, UC_ARCH_ARM64, UC_ARCH_X86, UC_MODE_64, UC_MODE_ARM, UC_HOOK_CODE
    from unicorn.arm64_const import (
        UC_ARM64_REG_LR, UC_ARM64_REG_PC, UC_ARM64_REG_SP,
        UC_ARM64_REG_X0, UC_ARM64_REG_X1, UC_ARM64_REG_X2, UC_ARM64_REG_X3,
        UC_ARM64_REG_X4, UC_ARM64_REG_X5, UC_ARM64_REG_X6, UC_ARM64_REG_X7,
        UC_ARM64_REG_X8,
    )
    from unicorn.x86_const import (
        UC_X86_REG_RAX, UC_X86_REG_RDI, UC_X86_REG_RSI, UC_X86_REG_RDX,
        UC_X86_REG_RCX, UC_X86_REG_R8, UC_X86_REG_R9, UC_X86_REG_RIP,
        UC_X86_REG_RSP,
    )
    from unicorn.unicorn_const import (
        UC_ERR_FETCH_UNMAPPED, UC_ERR_INSN_INVALID, UC_ERR_READ_UNMAPPED,
        UC_ERR_WRITE_UNMAPPED, UC_HOOK_MEM_READ_UNMAPPED,
        UC_HOOK_MEM_WRITE_UNMAPPED,
    )
    from unicorn import UcError
except ImportError as exc:  # pragma: no cover
    print(json.dumps({
        "status": "unavailable",
        "code": "emulator_missing",
        "message": f"Python 模拟引擎不可用：{exc}",
        "remediation": "pip install --user unicorn",
    }, ensure_ascii=False))
    sys.exit(0)

PAGE = 0x1000
STACK_SIZE = 1 << 20
STACK_BASE = 0x700000000000
RETURN_SENTINEL = 0x0DEAD000
IMPORT_TRAP = 0x0BEEF0000
IMPORT_TRAP_SIZE = 1 << 20

EM_AARCH64 = 183
EM_X86_64 = 62
ET_EXEC = 2
ET_DYN = 3
PT_LOAD = 1
SHT_SYMTAB = 2
SHT_RELA = 4
SHT_DYNSYM = 11


def align_down(value: int) -> int:
    return value & ~(PAGE - 1)


def align_up(value: int) -> int:
    return (value + PAGE - 1) & ~(PAGE - 1)


class ELF:
    def __init__(self, path: str):
        with open(path, "rb") as fh:
            self.data = fh.read()
        if self.data[:4] != b"\x7fELF":
            raise ValueError("不是 ELF 文件")
        if self.data[4] != 2 or self.data[5] != 1:
            raise ValueError("只支持 ELF64 little-endian")
        (self.e_type, self.e_machine, _version, self.e_entry, self.e_phoff,
         self.e_shoff, _flags, _ehsize, self.e_phentsize, self.e_phnum,
         self.e_shentsize, self.e_shnum, self.e_shstrndx) = struct.unpack_from(
            "<HHIQQQIHHHHHH", self.data, 16)
        self.sections = []
        for i in range(self.e_shnum):
            off = self.e_shoff + i * self.e_shentsize
            if off + 64 > len(self.data):
                break
            name, typ, flags, addr, offset, size, link, info, align, entsize = struct.unpack_from(
                "<IIQQQQIIQQ", self.data, off)
            self.sections.append({
                "name_off": name, "type": typ, "flags": flags, "addr": addr,
                "offset": offset, "size": size, "link": link, "info": info,
                "entsize": entsize,
            })
        self.shstrtab = b""
        if self.e_shstrndx < len(self.sections):
            sh = self.sections[self.e_shstrndx]
            self.shstrtab = self.data[sh["offset"]:sh["offset"] + sh["size"]]
        for sh in self.sections:
            sh["name"] = self.string_at(self.shstrtab, sh["name_off"])

    def string_at(self, table: bytes, offset: int) -> str:
        if offset >= len(table):
            return ""
        end = table.find(b"\0", offset)
        return table[offset:end if end >= 0 else len(table)].decode("utf-8", "replace")

    def segments(self):
        out = []
        for i in range(self.e_phnum):
            off = self.e_phoff + i * self.e_phentsize
            if off + 56 > len(self.data):
                break
            typ, flags, offset, vaddr, _paddr, filesz, memsz, _align = struct.unpack_from(
                "<IIQQQQQQ", self.data, off)
            out.append({"type": typ, "flags": flags, "offset": offset, "vaddr": vaddr,
                        "filesz": filesz, "memsz": memsz})
        return out

    def symbols(self):
        """Yield (name, value, is_import) from .symtab then .dynsym."""
        for sh in self.sections:
            if sh["type"] not in (SHT_SYMTAB, SHT_DYNSYM):
                continue
            if sh["link"] >= len(self.sections):
                continue
            strtab = self.sections[sh["link"]]
            strings = self.data[strtab["offset"]:strtab["offset"] + strtab["size"]]
            entsize = sh["entsize"] or 24
            count = sh["size"] // entsize
            for i in range(count):
                off = sh["offset"] + i * entsize
                if off + 24 > len(self.data):
                    break
                name_off, info, _other, shndx, value, _size = struct.unpack_from(
                    "<IBBHQQ", self.data, off)
                name = self.string_at(strings, name_off)
                if name:
                    yield name, value, shndx == 0

    def rela_plt(self):
        """Yield (got_vaddr, symbol_name, value, defined) for the PLT table.

        A PLT entry can point at a symbol defined in the same object (an exported
        helper called through the PLT). Those must resolve to their real address;
        only genuinely undefined imports go to the trap page.
        """
        dyn = None
        for sh in self.sections:
            if sh["type"] == SHT_DYNSYM:
                dyn = sh
                break
        if dyn is None or dyn["link"] >= len(self.sections):
            return
        strtab = self.sections[dyn["link"]]
        strings = self.data[strtab["offset"]:strtab["offset"] + strtab["size"]]
        entsize = dyn["entsize"] or 24
        dynsyms = []
        for i in range(dyn["size"] // entsize):
            off = dyn["offset"] + i * entsize
            if off + 24 > len(self.data):
                break
            name_off, _info, _other, shndx, value, _size = struct.unpack_from(
                "<IBBHQQ", self.data, off)
            dynsyms.append((self.string_at(strings, name_off), value, shndx != 0))
        for sh in self.sections:
            if sh["type"] != SHT_RELA or not sh["name"].startswith(".rela.plt"):
                continue
            for i in range(sh["size"] // 24):
                off = sh["offset"] + i * 24
                if off + 24 > len(self.data):
                    break
                r_offset, r_info, _addend = struct.unpack_from("<QQq", self.data, off)
                sym = r_info >> 32
                if 0 < sym < len(dynsyms):
                    name, value, defined = dynsyms[sym]
                    yield r_offset, name, value, defined


def resolve_function(elf: ELF, name: str) -> tuple[int, str | None]:
    lowered = name.strip().lower()
    if lowered in ("entry", "@entry", "entrypoint"):
        return elf.e_entry, "entry"
    if lowered.startswith("0x"):
        return int(lowered, 16), None
    for symbol, value, is_import in elf.symbols():
        if symbol == name and not is_import:
            return value, name
    raise ValueError(
        f"找不到符号 {name!r}；请用 readelf/objdump 里的函数地址（例如 0x1234）或 entry 重试。"
    )


class Emulator:
    def __init__(self, uc: Uc, arch: str, stubs: dict[str, str]):
        self.uc = uc
        self.arch = arch
        self.stubs = {k.lower(): v for k, v in stubs.items()}
        self.trap_names: dict[int, str] = {}
        self.calls: list[dict] = []
        self.stop_reason: str | None = None

    def write_trap(self, address: int, name: str) -> None:
        self.trap_names[address] = name
        # A real `ret` returns to LR (AArch64) / the stacked return address (x86),
        # so no register surgery is needed after the hook.
        if self.arch == "aarch64":
            self.uc.mem_write(address, bytes.fromhex("c0035fd6"))
        else:
            self.uc.mem_write(address, b"\xc3")

    def install_imports(self, elf: ELF) -> None:
        index = 0
        for got, name, value, defined in elf.rela_plt():
            if not name:
                continue
            if defined and value:
                target = value
            else:
                target = IMPORT_TRAP + index * 16
                self.write_trap(target, name)
                index += 1
            try:
                self.uc.mem_write(got, target.to_bytes(8, "little"))
            except UcError:
                pass

    def stub_value(self, name: str) -> int:
        key = name.lower()
        if key in self.stubs:
            try:
                return int(str(self.stubs[key]), 0) & 0xFFFFFFFFFFFFFFFF
            except ValueError:
                return 0
        return 0

    def args(self) -> list[int]:
        if self.arch == "aarch64":
            return [self.uc.reg_read(reg) for reg in
                    (UC_ARM64_REG_X0, UC_ARM64_REG_X1, UC_ARM64_REG_X2, UC_ARM64_REG_X3,
                     UC_ARM64_REG_X4, UC_ARM64_REG_X5, UC_ARM64_REG_X6, UC_ARM64_REG_X7)]
        return [self.uc.reg_read(reg) for reg in
                (UC_X86_REG_RDI, UC_X86_REG_RSI, UC_X86_REG_RDX, UC_X86_REG_RCX,
                 UC_X86_REG_R8, UC_X86_REG_R9)]

    def set_return(self, value: int) -> None:
        if self.arch == "aarch64":
            self.uc.reg_write(UC_ARM64_REG_X0, value & 0xFFFFFFFFFFFFFFFF)
        else:
            self.uc.reg_write(UC_X86_REG_RAX, value & 0xFFFFFFFFFFFFFFFF)

    def get_return(self) -> int:
        return self.uc.reg_read(UC_ARM64_REG_X0 if self.arch == "aarch64" else UC_X86_REG_RAX)

    def at_trap(self, address: int) -> bool:
        if not (IMPORT_TRAP <= address < IMPORT_TRAP + IMPORT_TRAP_SIZE):
            return False
        name = self.trap_names.get(address, "unknown")
        regs = self.args()
        value = self.stub_value(name)
        self.set_return(value)
        self.calls.append({"name": name, "arguments": [hex(v) for v in regs],
                           "return_value": hex(value)})
        return True

    def registers(self) -> dict:
        if self.arch == "aarch64":
            out = {"x%d" % i: hex(self.uc.reg_read(reg)) for i, reg in enumerate(
                (UC_ARM64_REG_X0, UC_ARM64_REG_X1, UC_ARM64_REG_X2, UC_ARM64_REG_X3,
                 UC_ARM64_REG_X4, UC_ARM64_REG_X5, UC_ARM64_REG_X6, UC_ARM64_REG_X7))}
            out["x8"] = hex(self.uc.reg_read(UC_ARM64_REG_X8))
            out["sp"] = hex(self.uc.reg_read(UC_ARM64_REG_SP))
            out["pc"] = hex(self.uc.reg_read(UC_ARM64_REG_PC))
            out["lr"] = hex(self.uc.reg_read(UC_ARM64_REG_LR))
            return out
        return {
            "rax": hex(self.uc.reg_read(UC_X86_REG_RAX)),
            "rdi": hex(self.uc.reg_read(UC_X86_REG_RDI)),
            "rsi": hex(self.uc.reg_read(UC_X86_REG_RSI)),
            "rdx": hex(self.uc.reg_read(UC_X86_REG_RDX)),
            "rcx": hex(self.uc.reg_read(UC_X86_REG_RCX)),
            "r8": hex(self.uc.reg_read(UC_X86_REG_R8)),
            "r9": hex(self.uc.reg_read(UC_X86_REG_R9)),
            "rsp": hex(self.uc.reg_read(UC_X86_REG_RSP)),
            "rip": hex(self.uc.reg_read(UC_X86_REG_RIP)),
        }


def map_segments(uc: Uc, elf: ELF) -> None:
    mapped: list[tuple[int, int]] = []

    def is_mapped(start: int, end: int) -> bool:
        return any(a <= start and end <= b for a, b in mapped)

    for seg in elf.segments():
        if seg["type"] != PT_LOAD or seg["memsz"] == 0:
            continue
        start = align_down(seg["vaddr"])
        end = align_up(seg["vaddr"] + seg["memsz"])
        if not is_mapped(start, end):
            try:
                uc.mem_map(start, end - start)
                mapped.append((start, end))
            except UcError:
                continue
        payload = elf.data[seg["offset"]:seg["offset"] + seg["filesz"]]
        if payload:
            try:
                uc.mem_write(seg["vaddr"], payload)
            except UcError:
                pass


def emu(args: argparse.Namespace) -> dict:
    elf = ELF(args.path)
    if elf.e_machine == EM_AARCH64:
        arch, uc, mode = "aarch64", Uc(UC_ARCH_ARM64, UC_MODE_ARM), "arm64"
    elif elf.e_machine == EM_X86_64:
        arch, uc, mode = "x86_64", Uc(UC_ARCH_X86, UC_MODE_64), "x86_64"
    else:
        return {
            "status": "unavailable",
            "code": "unsupported_arch",
            "message": f"暂只模拟 AArch64 / x86_64 ELF，当前 Machine={elf.e_machine}",
        }

    entry, function_name = resolve_function(elf, args.function)
    map_segments(uc, elf)
    uc.mem_map(align_up(STACK_BASE), STACK_SIZE)
    uc.mem_map(RETURN_SENTINEL, PAGE)
    uc.mem_map(IMPORT_TRAP, IMPORT_TRAP_SIZE)

    stubs = {}
    if args.stubs:
        try:
            stubs = json.loads(args.stubs)
        except json.JSONDecodeError as exc:
            return {"status": "error", "code": "bad_stubs", "message": f"--stubs 不是合法 JSON：{exc}"}

    emulator = Emulator(uc, arch, stubs)
    emulator.install_imports(elf)

    values = []
    for value in args.args:
        text = str(value).strip()
        values.append(int(text, 16) if text.lower().startswith("0x") else int(text, 10))

    sp = STACK_BASE + STACK_SIZE - 0x100
    if arch == "aarch64":
        regs = [UC_ARM64_REG_X0, UC_ARM64_REG_X1, UC_ARM64_REG_X2, UC_ARM64_REG_X3,
                UC_ARM64_REG_X4, UC_ARM64_REG_X5, UC_ARM64_REG_X6, UC_ARM64_REG_X7]
        for i, value in enumerate(values[:8]):
            uc.reg_write(regs[i], value & 0xFFFFFFFFFFFFFFFF)
        uc.reg_write(UC_ARM64_REG_SP, sp & ~0xF)
        uc.reg_write(UC_ARM64_REG_LR, RETURN_SENTINEL)
    else:
        sp -= 8
        uc.mem_write(sp, RETURN_SENTINEL.to_bytes(8, "little"))
        regs = [UC_X86_REG_RDI, UC_X86_REG_RSI, UC_X86_REG_RDX, UC_X86_REG_RCX,
                UC_X86_REG_R8, UC_X86_REG_R9]
        for i, value in enumerate(values[:6]):
            uc.reg_write(regs[i], value & 0xFFFFFFFFFFFFFFFF)
        uc.reg_write(UC_X86_REG_RSP, sp)

    def on_code(uc_, address, size, _user):
        if address == RETURN_SENTINEL:
            emulator.stop_reason = emulator.stop_reason or "returned"
            uc_.emu_stop()
            return
        emulator.at_trap(address)

    uc.hook_add(UC_HOOK_CODE, on_code)

    fault = {"address": None}

    def on_unmapped(uc_, access, address, size, value, _user):
        emulator.stop_reason = emulator.stop_reason or (
            "unmapped_read" if access == UC_HOOK_MEM_READ_UNMAPPED else "unmapped_write")
        fault["address"] = address
        uc_.emu_stop()

    try:
        uc.hook_add(UC_HOOK_MEM_READ_UNMAPPED | UC_HOOK_MEM_WRITE_UNMAPPED, on_unmapped)
    except Exception:
        pass

    error = None
    try:
        uc.emu_start(entry, RETURN_SENTINEL, timeout=args.timeout_ms * 1000,
                     count=args.max_instructions)
    except UcError as exc:
        error = exc
        emulator.stop_reason = emulator.stop_reason or {
            UC_ERR_FETCH_UNMAPPED: "unmapped_fetch",
            UC_ERR_READ_UNMAPPED: "unmapped_read",
            UC_ERR_WRITE_UNMAPPED: "unmapped_write",
            UC_ERR_INSN_INVALID: "invalid_instruction",
        }.get(exc.errno, f"uc_error_{exc.errno}")
        if getattr(exc, "address", None) is not None:
            fault["address"] = exc.address

    if emulator.stop_reason is None:
        pc = uc.reg_read(UC_ARM64_REG_PC) if arch == "aarch64" else uc.reg_read(UC_X86_REG_RIP)
        if pc == RETURN_SENTINEL:
            emulator.stop_reason = "returned"

    reason = emulator.stop_reason or "unknown"
    result = {
        "status": "ok",
        "architecture": arch,
        "elf_type": "shared/DYN" if elf.e_type == ET_DYN else "exec",
        "function": function_name or args.function,
        "function_address": hex(entry),
        "arguments": [hex(v) for v in values],
        "return_value": hex(emulator.get_return()) if reason == "returned" else None,
        "stop_reason": reason,
        "import_calls": emulator.calls,
        "registers": emulator.registers(),
        "limitations": [
            "只映射 PT_LOAD；不执行构造器（init_array）、不建 TLS、不支持 JNIEnv。",
            "导入函数经 .rela.plt 重定向到陷阱页并返回 0，可用 --stubs 覆盖。",
            "地址使用文件 vaddr（readelf/objdump 的值），不做基址重定位。",
        ],
    }
    if fault["address"] is not None:
        result["fault_address"] = hex(fault["address"])
    if error is not None:
        result["error"] = str(error)
    return result


def main() -> None:
    parser = argparse.ArgumentParser(add_help=False)
    parser.add_argument("--path", required=True)
    parser.add_argument("--function", required=True)
    parser.add_argument("--args", default="[]")
    parser.add_argument("--max-instructions", type=int, default=1_000_000)
    parser.add_argument("--timeout-ms", type=int, default=5_000)
    parser.add_argument("--stubs", default="")
    args = parser.parse_args()
    try:
        args.args = json.loads(args.args)
    except json.JSONDecodeError as exc:
        print(json.dumps({"status": "error", "code": "bad_arguments",
                          "message": f"参数不是合法的 JSON 数组：{exc}"}, ensure_ascii=False))
        return
    try:
        result = emu(args)
    except ValueError as exc:
        print(json.dumps({"status": "error", "code": "function_not_found", "message": str(exc)},
                         ensure_ascii=False))
        return
    except Exception as exc:
        print(json.dumps({"status": "error", "code": "emulation_failed", "message": str(exc)},
                         ensure_ascii=False))
        return
    print(json.dumps(result, ensure_ascii=False))


if __name__ == "__main__":
    main()