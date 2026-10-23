#!/usr/bin/env python3
"""Emulate one Windows PE function without running Windows.

The platform's only dynamic engine (LLDB) is macOS/Mach-O only, which leaves PE
samples without a dynamic answer. This is the emulated counterpart: load the image
and its sections into Unicorn, set up the Microsoft x64 / x86 calling convention,
and run a chosen exported function to its return. Imported functions resolve to a
trap page and return 0, so the common "compute a value / parse a buffer" helpers
can be exercised without a Windows host or any network access.

Deliberately narrow:
  * only x86 and x86_64 PE images;
  * the image is mapped at its preferred base (no relocation rewriting);
  * no TLS callbacks, no SEH unwinding, no threads;
  * imports return 0 rather than emulating the real API.

Input (argv):  --path FILE --function NAME|0xADDR --args JSON [--max-instructions N]
               [--timeout-ms N]
Output:        one JSON object on stdout, exit code 0 unless the input is unusable.
"""

from __future__ import annotations

import argparse
import json
import sys

try:
    import pefile
    from unicorn import Uc, UC_ARCH_X86, UC_MODE_32, UC_MODE_64, UC_HOOK_CODE
    from unicorn.x86_const import (
        UC_X86_REG_EAX,
        UC_X86_REG_EBP,
        UC_X86_REG_EBX,
        UC_X86_REG_ECX,
        UC_X86_REG_EDI,
        UC_X86_REG_EDX,
        UC_X86_REG_ESI,
        UC_X86_REG_ESP,
        UC_X86_REG_R8,
        UC_X86_REG_R9,
        UC_X86_REG_R10,
        UC_X86_REG_R11,
        UC_X86_REG_R12,
        UC_X86_REG_R13,
        UC_X86_REG_R14,
        UC_X86_REG_R15,
        UC_X86_REG_RAX,
        UC_X86_REG_RBP,
        UC_X86_REG_RBX,
        UC_X86_REG_RCX,
        UC_X86_REG_RDI,
        UC_X86_REG_RDX,
        UC_X86_REG_RIP,
        UC_X86_REG_RSI,
        UC_X86_REG_RSP,
        UC_X86_REG_EIP,
    )
    from unicorn.unicorn_const import (
        UC_ERR_FETCH_UNMAPPED,
        UC_ERR_INSN_INVALID,
        UC_ERR_READ_UNMAPPED,
        UC_ERR_WRITE_UNMAPPED,
        UC_HOOK_MEM_READ_UNMAPPED,
        UC_HOOK_MEM_WRITE_UNMAPPED,
    )
    from unicorn import UcError
except ImportError as exc:  # pragma: no cover - dependency absence is reported as JSON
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


def align_down(value: int, alignment: int = PAGE) -> int:
    return value & ~(alignment - 1)


def align_up(value: int, alignment: int = PAGE) -> int:
    return (value + alignment - 1) & ~(alignment - 1)


def parse_args(values: list) -> list[int]:
    out = []
    for value in values:
        if isinstance(value, int):
            out.append(value & 0xFFFFFFFFFFFFFFFF)
            continue
        text = str(value).strip()
        if text.lower().startswith("0x"):
            out.append(int(text, 16) & 0xFFFFFFFFFFFFFFFF)
        else:
            out.append(int(text, 10) & 0xFFFFFFFFFFFFFFFF)
    return out


def resolve_function(pe, name: str) -> tuple[int, str | None]:
    if name.lower().startswith("0x"):
        return int(name, 16), None
    exports = getattr(pe, "DIRECTORY_ENTRY_EXPORT", None)
    if exports is not None:
        for symbol in exports.symbols:
            if symbol.name and symbol.name.decode("utf-8", "replace") == name:
                return pe.OPTIONAL_HEADER.ImageBase + symbol.address, name
    # A stripped PE may still carry the name in its debug/COFF symbol table; pefile
    # exposes it only when symbols were parsed, so this is a best-effort extra path.
    for symbol in getattr(pe, "COFF_SYMBOLS", []) or []:
        if symbol.name.decode("utf-8", "replace") == name:
            return pe.OPTIONAL_HEADER.ImageBase + symbol.Value, name
    raise ValueError(
        f"找不到导出函数 {name!r}；请用反汇编里的 file address（例如 0x401000）重试，"
        "或先确认该函数确实在导出表里。"
    )


def install_imports(uc, pe, bits: int) -> tuple[list[dict], dict[int, str]]:
    ptr = 8 if bits == 64 else 4
    trap_names: dict[int, str] = {}
    calls: list[dict] = []
    try:
        pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"]])
    except Exception:
        return calls, trap_names
    index = 0
    for entry in getattr(pe, "DIRECTORY_ENTRY_IMPORT", []) or []:
        dll = entry.dll.decode("utf-8", "replace") if entry.dll else "?"
        for item in entry.imports:
            if item.address is None:
                continue
            trap = IMPORT_TRAP + index * 16
            trap_names[trap] = f"{dll}!{item.name.decode('utf-8', 'replace') if item.name else item.ordinal}"
            uc.mem_write(item.address, trap.to_bytes(ptr, "little"))
            index += 1
    return calls, trap_names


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
    size_of_image = align_up(pe.OPTIONAL_HEADER.SizeOfImage)
    entry, function_name = resolve_function(pe, args.function)

    uc = Uc(UC_ARCH_X86, mode)
    uc.mem_map(align_down(image_base), size_of_image)
    headers = pe.get_data(0, pe.OPTIONAL_HEADER.SizeOfHeaders)
    if headers:
        uc.mem_write(image_base, headers)
    for section in pe.sections:
        data = section.get_data()
        if data:
            uc.mem_write(image_base + section.VirtualAddress, data)

    uc.mem_map(align_down(STACK_BASE), STACK_SIZE)
    uc.mem_map(RETURN_SENTINEL, PAGE)
    uc.mem_map(IMPORT_TRAP, IMPORT_TRAP_SIZE)
    calls, trap_names = install_imports(uc, pe, bits)

    ptr = 8 if bits == 64 else 4
    sp = STACK_BASE + STACK_SIZE - 0x100
    values = parse_args(args.args)

    if bits == 64:
        # Microsoft x64 layout at entry: [rsp]=return address, then 32 bytes of
        # shadow space, then the fifth and later arguments.
        sp -= 32
        sp -= ptr
        uc.mem_write(sp, RETURN_SENTINEL.to_bytes(ptr, "little"))
        regs = [UC_X86_REG_RCX, UC_X86_REG_RDX, UC_X86_REG_R8, UC_X86_REG_R9]
        for i, value in enumerate(values[:4]):
            uc.reg_write(regs[i], value)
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

    stop = {"reason": "returned", "import_call": None}

    def on_code(uc_, address, size, _user):
        if address == RETURN_SENTINEL:
            stop["reason"] = "returned"
            uc_.emu_stop()
            return
        if IMPORT_TRAP <= address < IMPORT_TRAP + IMPORT_TRAP_SIZE:
            name = trap_names.get(address, "unknown")
            calls.append({"name": name, "argument_registers": _arg_regs(uc_, bits)})
            # Imports return 0 and execution continues at the caller's return site.
            if bits == 64:
                uc_.reg_write(UC_X86_REG_RAX, 0)
                stack_pointer = uc_.reg_read(UC_X86_REG_RSP)
            else:
                uc_.reg_write(UC_X86_REG_EAX, 0)
                stack_pointer = uc_.reg_read(UC_X86_REG_ESP)
            return_address = int.from_bytes(uc_.mem_read(stack_pointer, ptr), "little")
            uc_.reg_write(UC_X86_REG_RSP if bits == 64 else UC_X86_REG_ESP, stack_pointer + ptr)
            uc_.reg_write(UC_X86_REG_RIP if bits == 64 else UC_X86_REG_EIP, return_address)

    uc.hook_add(UC_HOOK_CODE, on_code)

    def on_unmapped(uc_, access, address, size, value, _user):
        stop["reason"] = "unmapped_access"
        stop["fault_address"] = address
        stop["fault_kind"] = "read" if access == UC_HOOK_MEM_READ_UNMAPPED else "write"
        uc_.emu_stop()

    try:
        uc.hook_add(UC_HOOK_MEM_READ_UNMAPPED | UC_HOOK_MEM_WRITE_UNMAPPED, on_unmapped)
    except Exception:
        pass

    error = None
    try:
        uc.emu_start(entry, RETURN_SENTINEL, timeout=args.timeout_ms * 1000, count=args.max_instructions)
    except UcError as exc:
        error = exc
        stop["reason"] = {
            UC_ERR_FETCH_UNMAPPED: "unmapped_fetch",
            UC_ERR_READ_UNMAPPED: "unmapped_read",
            UC_ERR_WRITE_UNMAPPED: "unmapped_write",
            UC_ERR_INSN_INVALID: "invalid_instruction",
        }.get(exc.errno, f"uc_error_{exc.errno}")
        fault = getattr(exc, "address", None)
        if fault is not None:
            stop["fault_address"] = fault

    registers = {}
    if bits == 64:
        for name, reg in REG64_NAMES:
            registers[name] = hex(uc.reg_read(reg))
    else:
        for name, reg in REG32_NAMES:
            registers[name] = hex(uc.reg_read(reg))

    if stop["reason"] == "returned":
        return_value = uc.reg_read(UC_X86_REG_RAX if bits == 64 else UC_X86_REG_EAX)
    else:
        return_value = None

    result = {
        "status": "ok",
        "architecture": "x86_64" if bits == 64 else "x86",
        "image_base": hex(image_base),
        "function": function_name or args.function,
        "function_address": hex(entry),
        "arguments": [hex(v) for v in values],
        "return_value": hex(return_value) if return_value is not None else None,
        "stop_reason": stop["reason"],
        "import_calls": calls,
        "registers": registers,
        "limitations": [
            "镜像按首选基址加载，未重定位；绝对地址在非首选基址下会失效。",
            "导入函数一律返回 0，不模拟真实 API 行为。",
            "不执行 TLS 回调，不支持 SEH 展开与多线程。",
        ],
    }
    if "fault_address" in stop:
        result["fault_address"] = hex(stop["fault_address"])
    if error is not None:
        result["error"] = str(error)
    pe.close()
    return result


def _arg_regs(uc, bits: int) -> dict:
    if bits == 64:
        return {
            "rcx": hex(uc.reg_read(UC_X86_REG_RCX)),
            "rdx": hex(uc.reg_read(UC_X86_REG_RDX)),
            "r8": hex(uc.reg_read(UC_X86_REG_R8)),
            "r9": hex(uc.reg_read(UC_X86_REG_R9)),
        }
    return {
        "ecx": hex(uc.reg_read(UC_X86_REG_ECX)),
        "edx": hex(uc.reg_read(UC_X86_REG_EDX)),
    }


def main() -> None:
    parser = argparse.ArgumentParser(add_help=False)
    parser.add_argument("--path", required=True)
    parser.add_argument("--function", required=True)
    parser.add_argument("--args", default="[]")
    parser.add_argument("--max-instructions", type=int, default=1_000_000)
    parser.add_argument("--timeout-ms", type=int, default=5_000)
    args = parser.parse_args()
    try:
        args.args = parse_args(json.loads(args.args))
    except (ValueError, json.JSONDecodeError) as exc:
        print(json.dumps({"status": "error", "code": "bad_arguments", "message": f"参数不是合法的整数数组：{exc}"}, ensure_ascii=False))
        return
    try:
        result = emu(args)
    except ValueError as exc:
        print(json.dumps({"status": "error", "code": "function_not_found", "message": str(exc)}, ensure_ascii=False))
        return
    except Exception as exc:  # malformed PE, unicorn map failure, ...
        print(json.dumps({"status": "error", "code": "emulation_failed", "message": str(exc)}, ensure_ascii=False))
        return
    print(json.dumps(result, ensure_ascii=False))


if __name__ == "__main__":
    main()