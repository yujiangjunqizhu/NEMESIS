#!/usr/bin/env python3
"""Emulate one Windows PE function without running Windows.

The platform's only dynamic engine (LLDB) is macOS/Mach-O only, which leaves PE
samples without a dynamic answer. This is the emulated counterpart: load the image
and its sections into Unicorn, set up the Microsoft x64 / x86 calling convention,
and run a chosen exported function to its return.

Beyond returning 0 from every import, a small set of well-known CRT/Win32
functions is modelled (allocation, memory/string helpers, ExitProcess) so parsing
and validation routines get further before they hit an unsupported API. Unknown
imports still return 0, and callers can override any of them with --stubs.

Deliberately narrow:
  * only x86 and x86_64 PE images;
  * the image is mapped at its preferred base unless --base is given, in which
    case base relocations are applied;
  * no TLS callbacks, no SEH unwinding, no threads;
  * only the stubs listed in BUILTIN_STUBS have behaviour; everything else is 0.

Output: one JSON object on stdout, exit code 0 unless the input is unusable.
"""

from __future__ import annotations

import argparse
import json
import os
import sys

try:
    import pefile
    from unicorn import Uc, UC_ARCH_X86, UC_MODE_32, UC_MODE_64, UC_HOOK_CODE
    from unicorn.x86_const import (
        UC_X86_REG_EAX, UC_X86_REG_EBP, UC_X86_REG_EBX, UC_X86_REG_ECX,
        UC_X86_REG_EDI, UC_X86_REG_EDX, UC_X86_REG_EIP, UC_X86_REG_ESI,
        UC_X86_REG_ESP, UC_X86_REG_R8, UC_X86_REG_R9, UC_X86_REG_R10,
        UC_X86_REG_R11, UC_X86_REG_R12, UC_X86_REG_R13, UC_X86_REG_R14,
        UC_X86_REG_R15, UC_X86_REG_RAX, UC_X86_REG_RBP, UC_X86_REG_RBX,
        UC_X86_REG_RCX, UC_X86_REG_RDI, UC_X86_REG_RDX, UC_X86_REG_RIP,
        UC_X86_REG_RSI, UC_X86_REG_RSP,
    )
    from unicorn.unicorn_const import (
        UC_ERR_FETCH_UNMAPPED, UC_ERR_INSN_INVALID, UC_ERR_READ_UNMAPPED,
        UC_ERR_WRITE_UNMAPPED, UC_HOOK_MEM_READ_UNMAPPED,
        UC_HOOK_MEM_WRITE_UNMAPPED,
    )
    from unicorn import UcError
except ImportError as exc:  # pragma: no cover - dependency absence is a JSON answer
    print(json.dumps({
        "status": "unavailable",
        "code": "emulator_missing",
        "message": f"Python 模拟引擎不可用：{exc}",
        "remediation": "pip install --user unicorn pefile",
    }, ensure_ascii=False))
    sys.exit(0)

PAGE = 0x1000
STACK_SIZE = 1 << 20
STACK_BASE = 0x700000000000
RETURN_SENTINEL = 0x0DEAD000
IMPORT_TRAP = 0x0BEEF0000
IMPORT_TRAP_SIZE = 1 << 20
HEAP_BASE = 0x600000000000
HEAP_SIZE = 16 << 20
FAKE_HANDLE = 0x00007FFF00000000

REG64_NAMES = [
    ("rax", UC_X86_REG_RAX), ("rbx", UC_X86_REG_RBX), ("rcx", UC_X86_REG_RCX),
    ("rdx", UC_X86_REG_RDX), ("rsi", UC_X86_REG_RSI), ("rdi", UC_X86_REG_RDI),
    ("rbp", UC_X86_REG_RBP), ("rsp", UC_X86_REG_RSP), ("r8", UC_X86_REG_R8),
    ("r9", UC_X86_REG_R9), ("r10", UC_X86_REG_R10), ("r11", UC_X86_REG_R11),
    ("r12", UC_X86_REG_R12), ("r13", UC_X86_REG_R13), ("r14", UC_X86_REG_R14),
    ("r15", UC_X86_REG_R15),
]
REG32_NAMES = [
    ("eax", UC_X86_REG_EAX), ("ebx", UC_X86_REG_EBX), ("ecx", UC_X86_REG_ECX),
    ("edx", UC_X86_REG_EDX), ("esi", UC_X86_REG_ESI), ("edi", UC_X86_REG_EDI),
    ("ebp", UC_X86_REG_EBP), ("esp", UC_X86_REG_ESP),
]
ARG64 = [UC_X86_REG_RCX, UC_X86_REG_RDX, UC_X86_REG_R8, UC_X86_REG_R9]


def align_up(value: int, alignment: int = PAGE) -> int:
    return (value + alignment - 1) & ~(alignment - 1)


def parse_ints(values) -> list[int]:
    out = []
    for value in values:
        text = str(value).strip()
        out.append(int(text, 16) if text.lower().startswith("0x") else int(text, 10))
        out[-1] &= 0xFFFFFFFFFFFFFFFF
    return out


def resolve_function(pe, name: str, load_base: int, image_base: int) -> tuple[int, str | None]:
    lowered = name.strip().lower()
    if lowered in ("entry", "@entry", "entrypoint"):
        return load_base + pe.OPTIONAL_HEADER.AddressOfEntryPoint, "entry"
    if lowered.startswith("0x"):
        return int(lowered, 16), None
    exports = getattr(pe, "DIRECTORY_ENTRY_EXPORT", None)
    if exports is not None:
        for symbol in exports.symbols:
            if symbol.name and symbol.name.decode("utf-8", "replace") == name:
                return load_base + symbol.address, name
    for symbol in getattr(pe, "COFF_SYMBOLS", []) or []:
        if symbol.name.decode("utf-8", "replace") == name:
            return load_base + symbol.Value, name
    raise ValueError(
        f"找不到导出函数 {name!r}；请用反汇编里的 file address（例如 0x401000）或 entry 重试，"
        "或先确认该函数确实在导出表里。"
    )


class Emulator:
    def __init__(self, uc: Uc, bits: int, image_base: int, load_base: int,
                 stubs: dict[str, str]):
        self.uc = uc
        self.bits = bits
        self.image_base = image_base
        self.load_base = load_base
        self.stubs = {k.lower(): v for k, v in stubs.items()}
        self.ptr = 8 if bits == 64 else 4
        self.heap = HEAP_BASE
        self.heap_end = HEAP_BASE + HEAP_SIZE
        self.calls: list[dict] = []
        self.exit_code: int | None = None
        self.stop_reason: str | None = None
        self.trap_names: dict[int, str] = {}

    # ---- memory helpers ---------------------------------------------------
    def read_uint(self, address: int) -> int:
        try:
            return int.from_bytes(self.uc.mem_read(address, self.ptr), "little")
        except UcError:
            return 0

    def read_bytes(self, address: int, size: int) -> bytes:
        try:
            return bytes(self.uc.mem_read(address, max(0, min(size, 1 << 20))))
        except UcError:
            return b""

    def write_uint(self, address: int, value: int) -> bool:
        mask = (1 << (self.ptr * 8)) - 1
        try:
            self.uc.mem_write(address, (value & mask).to_bytes(self.ptr, "little"))
            return True
        except UcError:
            return False

    def read_cstring(self, address: int, limit: int = 1 << 20) -> bytes:
        out = bytearray()
        while len(out) < limit:
            chunk = self.read_bytes(address + len(out), 256)
            if not chunk:
                break
            i = chunk.find(b"\0")
            if i >= 0:
                out.extend(chunk[:i])
                return bytes(out)
            out.extend(chunk)
        return bytes(out)

    def alloc(self, size: int) -> int:
        size = align_up(max(1, min(size, 1 << 20)), 16)
        if self.heap + size > self.heap_end:
            return 0
        address = self.heap
        self.heap += size
        try:
            self.uc.mem_write(address, b"\0" * size)
        except UcError:
            return 0
        return address

    # ---- calling convention ----------------------------------------------
    def arg(self, index: int) -> int:
        if self.bits == 64:
            if index < 4:
                return self.uc.reg_read(ARG64[index])
            sp = self.uc.reg_read(UC_X86_REG_RSP)
            return self.read_uint(sp + 0x28 + (index - 4) * 8)
        sp = self.uc.reg_read(UC_X86_REG_ESP)
        return self.read_uint(sp + 4 + index * 4)

    def ret_value(self) -> int:
        reg = UC_X86_REG_RAX if self.bits == 64 else UC_X86_REG_EAX
        return self.uc.reg_read(reg)

    def set_ret(self, value: int) -> None:
        mask = (1 << (self.ptr * 8)) - 1
        reg = UC_X86_REG_RAX if self.bits == 64 else UC_X86_REG_EAX
        self.uc.reg_write(reg, value & mask)

    def arg_regs(self) -> dict:
        if self.bits == 64:
            return {name: hex(self.uc.reg_read(reg)) for name, reg in
                    (("rcx", UC_X86_REG_RCX), ("rdx", UC_X86_REG_RDX),
                     ("r8", UC_X86_REG_R8), ("r9", UC_X86_REG_R9))}
        return {"ecx": hex(self.uc.reg_read(UC_X86_REG_ECX)),
                "edx": hex(self.uc.reg_read(UC_X86_REG_EDX))}

    # ---- import handling --------------------------------------------------
    def install_imports(self, pe) -> None:
        try:
            pe.parse_data_directories(
                directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"]])
        except Exception:
            return
        index = 0
        for entry in getattr(pe, "DIRECTORY_ENTRY_IMPORT", []) or []:
            dll = entry.dll.decode("utf-8", "replace") if entry.dll else "?"
            for item in entry.imports:
                if item.address is None:
                    continue
                name = item.name.decode("utf-8", "replace") if item.name else "#%d" % item.ordinal
                trap = IMPORT_TRAP + index * 16
                self.trap_names[trap] = f"{dll}!{name}"
                # Each trap slot is a real `ret`: letting the CPU pop the return
                # address keeps Unicorn's RIP-relative addressing state coherent
                # (manually rewriting RIP inside a hook breaks the next call).
                self.uc.mem_write(trap, b"\xc3")
                rva = item.address - self.image_base if item.address >= self.image_base else item.address
                self.write_uint(self.load_base + rva, trap)
                if os.environ.get("NEMESIS_EMU_TRACE"):
                    print("iat", hex(self.load_base + rva), "->", hex(trap), file=sys.stderr)
                index += 1

    def stub_value(self, full_name: str) -> int | None:
        key = full_name.lower()
        symbol = key.rsplit("!", 1)[-1]
        for candidate in (key, symbol):
            if candidate in self.stubs:
                try:
                    return int(str(self.stubs[candidate]), 0) & 0xFFFFFFFFFFFFFFFF
                except ValueError:
                    return None
        return None

    def handle_import(self, full_name: str) -> None:
        symbol = full_name.rsplit("!", 1)[-1].lower()
        override = self.stub_value(full_name)
        value = 0

        if symbol in ("exitprocess", "terminateprocess"):
            self.exit_code = self.arg(0) & 0xFFFFFFFF
            self.stop_reason = "exit_process"
            self.uc.emu_stop()
        elif symbol in ("malloc", "localalloc", "heapalloc", "virtualalloc", "virtualallocex"):
            size_index = {"malloc": 0, "localalloc": 1, "heapalloc": 2,
                          "virtualalloc": 1, "virtualallocex": 2}[symbol]
            value = self.alloc(self.arg(size_index))
        elif symbol == "calloc":
            value = self.alloc(self.arg(0) * max(1, self.arg(1)))
        elif symbol in ("free", "heapfree", "localfree", "virtualfree"):
            value = 1
        elif symbol in ("memcpy", "memmove"):
            dst, src, size = self.arg(0), self.arg(1), self.arg(2)
            data = self.read_bytes(src, size)
            try:
                self.uc.mem_write(dst, data)
            except UcError:
                pass
            value = dst
        elif symbol == "memset":
            dst, byte, size = self.arg(0), self.arg(1) & 0xFF, self.arg(2)
            try:
                self.uc.mem_write(dst, bytes([byte]) * min(size, 1 << 20))
            except UcError:
                pass
            value = dst
        elif symbol == "memcmp":
            a = self.read_bytes(self.arg(0), self.arg(2))
            b = self.read_bytes(self.arg(1), self.arg(2))
            value = 0 if a == b else (-1 if a < b else 1)
        elif symbol in ("strlen", "strnlen", "lstrlena"):
            limit = self.arg(1) if symbol == "strnlen" else 1 << 20
            value = len(self.read_cstring(self.arg(0), max(1, limit)))
        elif symbol in ("strcmp", "lstrcmpa", "lstrcmpia"):
            a, b = self.read_cstring(self.arg(0)), self.read_cstring(self.arg(1))
            if symbol == "lstrcmpia":
                a, b = a.lower(), b.lower()
            value = 0 if a == b else (-1 if a < b else 1)
        elif symbol == "strncmp":
            a = self.read_cstring(self.arg(0), self.arg(2))
            b = self.read_cstring(self.arg(1), self.arg(2))
            a, b = a[:self.arg(2)], b[:self.arg(2)]
            value = 0 if a == b else (-1 if a < b else 1)
        elif symbol in ("strcpy", "strncpy", "strcat"):
            dst = self.arg(0)
            src = self.read_cstring(self.arg(1))
            if symbol == "strncpy":
                src = src[:self.arg(2)]
            if symbol == "strcat":
                dst = dst + len(self.read_cstring(dst))
            try:
                self.uc.mem_write(dst, src + b"\0")
            except UcError:
                pass
            value = self.arg(0)
        elif symbol in ("getmodulehandlea", "getmodulehandlew"):
            value = self.load_base
        elif symbol in ("getmodulehandleexa", "getmodulehandleexw"):
            self.write_uint(self.arg(2), self.load_base)
            value = 1
        elif symbol in ("loadlibrarya", "loadlibraryw"):
            value = FAKE_HANDLE
        elif symbol in ("freelibrary",):
            value = 1
        elif symbol in ("getprocaddress", "isdebuggerpresent", "gettickcount", "gettickcount64"):
            value = 0
        elif symbol in ("getcurrentprocess",):
            value = 0xFFFFFFFFFFFFFFFF
        elif symbol in ("getcurrentthreadid", "getcurrentprocessid"):
            value = 1
        elif symbol in ("getlasterror",):
            value = 0
        elif symbol in ("setlasterror", "sleep", "outputdebugstringa", "outputdebugstringw",
                       "__security_init_cookie", "__security_check_cookie",
                       "_initterm", "_initterm_e"):
            value = 0

        if override is not None:
            value = override
        if self.stop_reason is None:
            self.set_ret(value)
        self.calls.append({
            "name": full_name,
            "argument_registers": self.arg_regs(),
            "return_value": hex(value),
        })

    def at_import_trap(self, address: int) -> bool:
        if not (IMPORT_TRAP <= address < IMPORT_TRAP + IMPORT_TRAP_SIZE):
            return False
        name = self.trap_names.get(address, "unknown")
        self.handle_import(name)
        if self.stop_reason is not None:
            # Park the PC on the sentinel: emu_stop() takes effect after the hook
            # returns, and otherwise the zero-filled trap page would execute.
            self.uc.reg_write(UC_X86_REG_RIP if self.bits == 64 else UC_X86_REG_EIP,
                              RETURN_SENTINEL)
        # Normal imports fall through to the `ret` written at the trap address.
        return True


def apply_relocations(uc: Uc, pe, load_base: int, image_base: int) -> int:
    delta = load_base - image_base
    if delta == 0:
        return 0
    try:
        pe.parse_data_directories(
            directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_BASERELOC"]])
    except Exception:
        return 0
    count = 0
    for block in getattr(pe, "DIRECTORY_ENTRY_BASERELOC", []) or []:
        for entry in block.entries:
            address = load_base + entry.rva
            try:
                if entry.type == 10:  # IMAGE_REL_BASED_DIR64
                    old = int.from_bytes(uc.mem_read(address, 8), "little")
                    uc.mem_write(address, ((old + delta) & 0xFFFFFFFFFFFFFFFF).to_bytes(8, "little"))
                elif entry.type == 3:  # IMAGE_REL_BASED_HIGHLOW
                    old = int.from_bytes(uc.mem_read(address, 4), "little")
                    uc.mem_write(address, ((old + delta) & 0xFFFFFFFF).to_bytes(4, "little"))
                else:
                    continue
                count += 1
            except UcError:
                continue
    return count


def emu(args: argparse.Namespace) -> dict:
    pe = pefile.PE(args.path, fast_load=True)
    machine = pe.FILE_HEADER.Machine
    if machine == 0x8664:
        bits, mode = 64, UC_MODE_64
    elif machine == 0x14C:
        bits, mode = 32, UC_MODE_32
    else:
        return {
            "status": "unavailable",
            "code": "unsupported_arch",
            "message": f"暂只模拟 x86 / x86_64 PE，当前 Machine=0x{machine:x}",
            "architecture": hex(machine),
        }

    image_base = pe.OPTIONAL_HEADER.ImageBase
    load_base = (int(args.base, 0) if args.base else image_base) & ~0xFFF
    size_of_image = align_up(pe.OPTIONAL_HEADER.SizeOfImage)
    entry, function_name = resolve_function(pe, args.function, load_base, image_base)

    uc = Uc(UC_ARCH_X86, mode)
    uc.mem_map(align_up(load_base, PAGE), size_of_image)
    headers = pe.get_data(0, pe.OPTIONAL_HEADER.SizeOfHeaders)
    if headers:
        uc.mem_write(load_base, headers)
    for section in pe.sections:
        data = section.get_data()
        if data:
            uc.mem_write(load_base + section.VirtualAddress, data)

    relocated_count = apply_relocations(uc, pe, load_base, image_base)

    uc.mem_map(align_up(STACK_BASE, PAGE), STACK_SIZE)
    uc.mem_map(align_up(RETURN_SENTINEL, PAGE), PAGE)
    uc.mem_map(align_up(IMPORT_TRAP, PAGE), IMPORT_TRAP_SIZE)
    uc.mem_map(align_up(HEAP_BASE, PAGE), HEAP_SIZE)

    stubs = {}
    if args.stubs:
        try:
            stubs = json.loads(args.stubs)
        except json.JSONDecodeError as exc:
            return {"status": "error", "code": "bad_stubs", "message": f"--stubs 不是合法 JSON：{exc}"}

    emulator = Emulator(uc, bits, image_base, load_base, stubs)
    emulator.install_imports(pe)

    ptr = emulator.ptr
    sp = STACK_BASE + STACK_SIZE - 0x100
    values = parse_ints(args.args)

    if bits == 64:
        # Microsoft x64 layout at entry: [rsp]=return address, then 32 bytes of
        # shadow space, then the fifth and later arguments.
        sp -= 32
        sp -= ptr
        uc.mem_write(sp, RETURN_SENTINEL.to_bytes(ptr, "little"))
        for i, value in enumerate(values[:4]):
            uc.reg_write(ARG64[i], value)
        for i, value in enumerate(values[4:]):
            uc.mem_write(sp + 32 + ptr + i * 8, value.to_bytes(8, "little"))
        uc.reg_write(UC_X86_REG_RSP, sp)
    else:
        sp -= ptr
        uc.mem_write(sp, (RETURN_SENTINEL & 0xFFFFFFFF).to_bytes(ptr, "little"))
        for value in reversed(values):
            sp -= 4
            uc.mem_write(sp, (value & 0xFFFFFFFF).to_bytes(4, "little"))
        uc.reg_write(UC_X86_REG_ESP, sp)

    stop = {"fault_address": None}

    trace = bool(os.environ.get("NEMESIS_EMU_TRACE"))

    def on_code(uc_, address, size, _user):
        if trace:
            try:
                raw = bytes(uc_.mem_read(address, size)).hex()
            except UcError:
                raw = "??"
            print("trace", hex(address), raw, file=sys.stderr)
        if address == RETURN_SENTINEL:
            emulator.stop_reason = emulator.stop_reason or "returned"
            uc_.emu_stop()
            return
        emulator.at_import_trap(address)

    uc.hook_add(UC_HOOK_CODE, on_code)

    def on_unmapped(uc_, access, address, size, value, _user):
        if trace:
            print("fault", hex(address), "rip", hex(uc_.reg_read(UC_X86_REG_RIP)),
                  "rsp", hex(uc_.reg_read(UC_X86_REG_RSP)), file=sys.stderr)
        emulator.stop_reason = emulator.stop_reason or (
            "unmapped_read" if access == UC_HOOK_MEM_READ_UNMAPPED else "unmapped_write")
        stop["fault_address"] = address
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
        fault = getattr(exc, "address", None)
        if fault is not None:
            stop["fault_address"] = fault

    # emu_start(until=RETURN_SENTINEL) stops before the code hook at the sentinel,
    # so a normal return has to be recognised from the program counter.
    if emulator.stop_reason is None:
        pc_reg = UC_X86_REG_RIP if bits == 64 else UC_X86_REG_EIP
        if uc.reg_read(pc_reg) == RETURN_SENTINEL:
            emulator.stop_reason = "returned"

    registers = {}
    if bits == 64:
        for name, reg in REG64_NAMES:
            registers[name] = hex(uc.reg_read(reg))
    else:
        for name, reg in REG32_NAMES:
            registers[name] = hex(uc.reg_read(reg))

    reason = emulator.stop_reason or "unknown"
    if reason == "returned":
        return_value = emulator.ret_value()
    elif reason == "exit_process":
        return_value = emulator.exit_code
    else:
        return_value = None

    result = {
        "status": "ok",
        "architecture": "x86_64" if bits == 64 else "x86",
        "image_base": hex(load_base),
        "preferred_base": hex(image_base),
        "relocated": load_base != image_base,
        "relocations_applied": relocated_count,
        "function": function_name or args.function,
        "function_address": hex(entry),
        "arguments": [hex(v) for v in values],
        "return_value": hex(return_value) if return_value is not None else None,
        "exit_code": emulator.exit_code,
        "stop_reason": reason,
        "import_calls": emulator.calls,
        "registers": registers,
        "limitations": [
            "只建模了少量 CRT/Win32 API；未知导入返回 0，可用 --stubs 覆盖。",
            "未执行 TLS 回调，不支持 SEH 展开与多线程。",
            "默认按首选基址加载；指定 --base 时才应用 .reloc 重定位。",
        ],
    }
    if stop["fault_address"] is not None:
        result["fault_address"] = hex(stop["fault_address"])
    if error is not None:
        result["error"] = str(error)
    pe.close()
    return result


def main() -> None:
    parser = argparse.ArgumentParser(add_help=False)
    parser.add_argument("--path", required=True)
    parser.add_argument("--function", required=True)
    parser.add_argument("--args", default="[]")
    parser.add_argument("--max-instructions", type=int, default=1_000_000)
    parser.add_argument("--timeout-ms", type=int, default=5_000)
    parser.add_argument("--base", default="")
    parser.add_argument("--stubs", default="")
    args = parser.parse_args()
    try:
        args.args = parse_ints(json.loads(args.args))
    except (ValueError, json.JSONDecodeError) as exc:
        print(json.dumps({"status": "error", "code": "bad_arguments",
                          "message": f"参数不是合法的整数数组：{exc}"}, ensure_ascii=False))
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