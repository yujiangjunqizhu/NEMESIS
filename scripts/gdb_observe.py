#!/usr/bin/env python3
"""One bounded GDB observation of a Linux ELF, shaped like REA's payload.

The platform's persisted observation format (artifact_runtime_sessions /
artifact_observations) is fed by REA's LLDB provider on macOS. Linux has no
equivalent one-shot MCP tool, so this script runs GDB in batch mode and emits the
same JSON shape: target/process/breakpoints/events, each event carrying the static
file address and the runtime load address so the platform can compute the slide.

Invoked by the server, not by hand:

    gdb -q -nx --batch -x gdb_observe.py --args TARGET
        [-ex "set nemesis_..."]  # not used; configuration is environment/args

Configuration arrives as NEMESIS_GDB_* environment variables (GDB's `--args`
consumes everything after it, so script argv cannot carry it).

GDB's own chatter goes to stderr; the JSON is written to --out so it cannot be
corrupted by breakpoint banners or inferior output.
"""

import json
import os
import shlex
import signal
import struct
import sys
import threading
import time

import gdb

STATE = {
    "events": [],
    "started": time.monotonic(),
    "deadline": None,
    "max_events": 1000,
    "arg_regs": 4,
    "frames": 0,
    "stop_reason": None,
    "last_signal": None,
    "breakpoints": [],
    "target": "",
    "args": [],
    "env": {},
    "workdir": "",
    "out": "",
    "stdout_path": "",
    "stderr_path": "",
}


# GDB 在致命信号上会停下来而不是让进程退出；`run` 正常返回后 `$_exitsignal`
# 不一定已设置。记录最近一次信号事件，收口时才能把 SIGABRT/SIGSEGV 报成
# "signaled"，而不是含糊的 "stopped"。
_SIGNAL_NUMBERS = {
    "SIGABRT": 6, "SIGALRM": 14, "SIGBUS": 7, "SIGFPE": 8, "SIGHUP": 1,
    "SIGILL": 4, "SIGINT": 2, "SIGKILL": 9, "SIGPIPE": 13, "SIGQUIT": 3,
    "SIGSEGV": 11, "SIGSYS": 31, "SIGTERM": 15, "SIGTRAP": 5,
}


def _record_signal(event):
    if isinstance(event, gdb.SignalEvent):
        STATE["last_signal"] = event.stop_signal


try:
    gdb.events.stop.connect(_record_signal)
except (AttributeError, RuntimeError):
    pass


def parse_cli():
    """Configuration travels through the environment.

    Everything after GDB's `--args` belongs to the inferior, so script argv is not
    available; environment variables are inherited by both GDB and the target.
    """
    env = os.environ
    STATE["out"] = env.get("NEMESIS_GDB_OUT", "")
    STATE["target"] = env.get("NEMESIS_GDB_TARGET", "")
    STATE["args"] = json.loads(env.get("NEMESIS_GDB_ARGS", "[]")) or []
    STATE["env"] = json.loads(env.get("NEMESIS_GDB_ENV", "{}")) or {}
    STATE["workdir"] = env.get("NEMESIS_GDB_WORKDIR", "")
    STATE["max_events"] = int(env.get("NEMESIS_GDB_MAX_EVENTS", "1000"))
    STATE["arg_regs"] = int(env.get("NEMESIS_GDB_ARG_REGS", "4"))
    STATE["frames"] = int(env.get("NEMESIS_GDB_FRAMES", "0"))
    duration = int(env.get("NEMESIS_GDB_DURATION_MS", "10000"))
    STATE["deadline"] = time.monotonic() + max(duration, 100) / 1000.0
    STATE["breakpoints"] = json.loads(env.get("NEMESIS_GDB_BREAKPOINTS", "[]")) or []

    root = os.path.dirname(os.path.abspath(STATE["out"])) if STATE["out"] else "/tmp"
    STATE["stdout_path"] = os.path.join(root, "gdb-observe-stdout")
    STATE["stderr_path"] = os.path.join(root, "gdb-observe-stderr")


# ---- ELF / address helpers -------------------------------------------------

def elf_type(path):
    """Return e_type (2=exec, 3=PIE) from the ELF header, or None."""
    try:
        with open(path, "rb") as fh:
            ident = fh.read(20)
            if len(ident) < 20 or ident[:4] != b"\x7fELF":
                return None
            endian = "<" if ident[5] == 1 else ">"
            return struct.unpack(endian + "H", ident[16:18])[0]
    except OSError:
        return None


def module_base(pid, path):
    """Lowest (start - offset) among the process's mappings of `path`."""
    try:
        real = os.path.realpath(path)
        best = None
        with open("/proc/%d/maps" % pid, "r", encoding="utf-8", errors="replace") as fh:
            for line in fh:
                parts = line.split()
                if len(parts) < 6:
                    continue
                if os.path.realpath(parts[-1]) != real:
                    continue
                start = int(parts[0].split("-")[0], 16)
                offset = int(parts[2], 16)
                base = start - offset
                if best is None or base < best:
                    best = base
        return best or 0
    except (OSError, ValueError):
        return 0


def slide_for(pid, path):
    if elf_type(path) == 3:  # ET_DYN (PIE)
        return module_base(pid, path)
    return 0


def hexva(value):
    try:
        return "0x%x" % int(value)
    except (TypeError, ValueError):
        return "0x0"


def symbol_for(address):
    try:
        block = gdb.block_for_pc(int(address))
        while block is not None and block.function is None:
            block = block.superblock
        if block is not None and block.function is not None:
            return block.function.name
    except gdb.error:
        pass
    return None


def module_for(address):
    try:
        sal = gdb.find_pc_line(int(address))
        if sal.symtab is not None and sal.symtab.objfile is not None:
            return os.path.basename(sal.symtab.objfile.filename)
    except gdb.error:
        pass
    return None


# ---- breakpoint capture ----------------------------------------------------

def read_registers(arg_count):
    regs = []
    arch = gdb.selected_frame().architecture().name().lower()
    if "aarch64" in arch or "arm64" in arch:
        names = ["x%d" % i for i in range(0, 8)]
    else:
        names = ["rdi", "rsi", "rdx", "rcx", "r8", "r9"]
    for name in names[:max(arg_count, 0)]:
        try:
            regs.append({"name": name, "value": hexva(gdb.selected_frame().read_register(name))})
        except (gdb.error, ValueError):
            continue
    return regs


def read_backtrace(limit, slide):
    frames = []
    if limit <= 0:
        return frames
    try:
        frame = gdb.newest_frame()
    except gdb.error:
        return frames
    while frame is not None and len(frames) < limit:
        pc = 0
        try:
            pc = int(frame.pc())
        except (gdb.error, TypeError):
            pass
        try:
            name = frame.name()
        except gdb.error:
            name = None
        frames.append({
            "load_address": hexva(pc),
            "file_address": hexva(pc - slide) if pc else None,
            "module": module_for(pc),
            "symbol": name,
        })
        try:
            frame = frame.older()
        except gdb.error:
            break
    return frames


class ObserveBreakpoint(gdb.Breakpoint):
    def __init__(self, spec, index):
        super().__init__(spec, internal=True)
        self.index = index
        self.spots = []

    def stop(self):
        now = time.monotonic()
        if now >= STATE["deadline"]:
            STATE["stop_reason"] = "timeout"
            return True
        pid = gdb.selected_inferior().pid
        slide = slide_for(pid, STATE["target"])
        try:
            pc = int(gdb.parse_and_eval("$pc"))
        except (gdb.error, ValueError):
            pc = 0
        try:
            thread = gdb.selected_thread()
            thread_id = thread.ptid[1] if thread is not None else 0
        except (gdb.error, AttributeError):
            thread_id = 0
        STATE["events"].append({
            "sequence": len(STATE["events"]) + 1,
            "elapsed_ms": round((now - STATE["started"]) * 1000, 3),
            "thread_id": thread_id,
            "breakpoint_index": self.index,
            "load_address": hexva(pc),
            "file_address": hexva(pc - slide) if pc else None,
            "module": module_for(pc),
            "symbol": symbol_for(pc),
            "selector": None,
            "receiver_class": None,
            "registers": read_registers(STATE["arg_regs"]),
            "backtrace": read_backtrace(STATE["frames"], slide),
        })
        if len(STATE["events"]) >= STATE["max_events"]:
            STATE["stop_reason"] = "max_events"
            return True
        return False


# ---- run / result ----------------------------------------------------------

def install_breakpoints():
    installed = []
    for i, spec in enumerate(STATE["breakpoints"]):
        spec = str(spec).strip()
        if not spec:
            continue
        try:
            bp = ObserveBreakpoint(spec, i)
        except (gdb.error, RuntimeError):
            installed.append({"index": i, "spec": spec, "error": "breakpoint rejected"})
            continue
        installed.append({"index": i, "spec": spec, "bp": bp})
    return installed


def bp_payload(installed, slide):
    out = []
    for item in installed:
        if "error" in item:
            out.append({"locations": [], "error": item["error"]})
            continue
        locations = []
        for loc in item["bp"].locations:
            address = int(loc.address)
            locations.append({
                "load_address": hexva(address),
                "file_address": hexva(address - slide),
            })
        out.append({"locations": locations})
    return out


def deadline_watchdog():
    remaining = STATE["deadline"] - time.monotonic()
    if remaining > 0:
        time.sleep(remaining)
    if STATE["stop_reason"] is None:
        STATE["stop_reason"] = "timeout"
        try:
            os.kill(os.getpid(), signal.SIGINT)
        except OSError:
            pass


def run():
    parse_cli()
    # Keep GDB quiet: every command below captures its own output.
    for command in (
        "set pagination off",
        "set confirm off",
        "set startup-with-shell on",
        "set disable-randomization off",
        "set print thread-events off",
    ):
        gdb.execute(command, to_string=True)

    # Load the target explicitly instead of relying on `--args`: GDB applies
    # `--args` after `-x`, which would overwrite the `set args` below.
    gdb.execute("file %s" % shlex.quote(STATE["target"]), to_string=True)
    try:
        STATE["arch"] = gdb.selected_inferior().architecture().name()
    except gdb.error:
        STATE["arch"] = ""

    for key, value in STATE["env"].items():
        # GDB takes the rest of the line as the value; shell-style quoting would
        # become part of the environment value.
        gdb.execute("set environment %s %s" % (key, value), to_string=True)
    if STATE["workdir"]:
        gdb.execute("set cwd %s" % shlex.quote(STATE["workdir"]), to_string=True)
    if STATE["args"]:
        gdb.execute("set args %s" % " ".join(shlex.quote(str(a)) for a in STATE["args"]), to_string=True)
    else:
        gdb.execute("set args", to_string=True)

    installed = install_breakpoints()
    before_pid = gdb.selected_inferior().pid

    watcher = threading.Thread(target=deadline_watchdog, daemon=True)
    watcher.start()
    # `run` with redirection resets the argument list to the tokens after `run`,
    # so the args must be repeated here rather than relying on `set args`.
    run_args = " ".join(shlex.quote(str(a)) for a in STATE["args"])
    try:
        gdb.execute(
            "run %s< /dev/null > %s 2> %s"
            % (run_args + " " if run_args else "",
               shlex.quote(STATE["stdout_path"]), shlex.quote(STATE["stderr_path"])),
            to_string=True,
        )
    except (gdb.error, KeyboardInterrupt):
        if STATE["stop_reason"] is None:
            STATE["stop_reason"] = "timeout"

    pid = gdb.selected_inferior().pid
    slide = slide_for(pid, STATE["target"]) if pid else 0
    outcome = STATE["stop_reason"]
    exit_status = None
    if outcome is None:
        try:
            exit_status = int(gdb.parse_and_eval("$_exitcode"))
            outcome = "exited"
        except (gdb.error, ValueError):
            try:
                sig = int(gdb.parse_and_eval("$_exitsignal"))
                outcome = "signaled"
                exit_status = sig
            except (gdb.error, ValueError):
                sig_name = STATE.get("last_signal")
                if sig_name:
                    outcome = "signaled"
                    exit_status = _SIGNAL_NUMBERS.get(sig_name)
                else:
                    outcome = "stopped"

    if pid:
        try:
            gdb.execute("kill", to_string=True)
        except gdb.error:
            pass

    def read_text(path):
        try:
            with open(path, "r", encoding="utf-8", errors="replace") as fh:
                return fh.read()
        except OSError:
            return ""

    elapsed_ms = round((time.monotonic() - STATE["started"]) * 1000, 3)
    arch_name = STATE.get("arch", "")
    try:
        gdb_path = gdb.execute("show version", to_string=True).splitlines()[0]
    except gdb.error:
        gdb_path = "gdb"
    payload = {
        "target": {
            "architecture": arch_name,
            "arguments": STATE["args"],
            "environment": STATE["env"],
            "working_directory": STATE["workdir"] or None,
            "launch_identity": {"module_path": STATE["target"], "module_uuid": None},
        },
        "debugger": {"path": gdb_path, "version": gdb.VERSION},
        "process": {
            "pid": pid or before_pid or 0,
            "outcome": outcome or "unknown",
            "exit_status": exit_status,
            "elapsed_ms": elapsed_ms,
            "stdout": read_text(STATE["stdout_path"]),
            "stderr": read_text(STATE["stderr_path"]),
        },
        "breakpoints": bp_payload(installed, slide),
        "events": STATE["events"],
    }
    with open(STATE["out"], "w", encoding="utf-8") as fh:
        json.dump(payload, fh, ensure_ascii=False)


try:
    run()
except Exception as exc:  # never let a Python traceback replace the JSON
    try:
        with open(STATE.get("out") or "/tmp/gdb-observe.json", "w", encoding="utf-8") as fh:
            json.dump({
                "error": "gdb-script-failed",
                "message": str(exc),
                "process": {"pid": 0, "outcome": "error", "elapsed_ms": 0},
                "events": [],
                "breakpoints": [],
            }, fh, ensure_ascii=False)
    except OSError:
        pass
