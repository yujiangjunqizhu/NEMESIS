# Optional IDA / IDAPython workflows

IDA is an optional provider, not a bundled engine. Use this page when the operator
already has IDA and an IDA MCP endpoint; everything here is about getting value
from that setup without making the rest of the platform depend on it.

## Connect it

In **系统 → MCP → rea → 环境变量**:

```json
{ "REA_IDA_MCP_CONFIG": "/absolute/path/to/ida-mcp.json" }
```

`REA_IDA_MCP_CONFIG` points at the registration of an existing IDA MCP server.
The file must be absolute; relative paths are rejected. The next REA call picks
it up, no restart needed. Verify with the MCP page's **环境自检** (`rea doctor`):
it reports whether the provider is reachable, separately from Ghidra.

If you do not have IDA, do not install it just to satisfy a tool call. Ghidra
headless (`GHIDRA_INSTALL_DIR`) covers decompilation, xrefs and renaming; REA
tells you when a provider is unavailable instead of failing silently.

## What IDA is good at here

- **Hex-Rays output** on obfuscated or heavily optimized functions where the
  Ghidra listing is hard to read.
- **Existing IDBs**: a team may already have names, structs and comments in an
  `.i64`; reading those is cheaper than rebuilding them.
- **Appcall** for pure functions while a debuggee is live (see below).
- **IDALib / batch mode**: applying a script to many binaries without the GUI.

Keep the platform's evidence rules: a name or type is a *hypothesis* until it is
supported by xrefs, data flow or runtime values. Record the IDB path and the
build identity (hash/UUID) alongside the conclusion.

## Batch annotation pattern

When you have a repeatable rule (rename wrappers, tag crypto constants, mark
error paths), do it as a script with an explicit allowlist and a dry run:

1. Open a **copy** of the IDB, never the shared original.
2. Enumerate candidates and print `address, old_name, new_name, reason`.
3. Apply only after reviewing the dry-run output; keep a log of every rename.
4. Save a new IDB (or a diff/IDC) and attach the log to the finding.

The useful IDAPython surface is small: `idautils.Functions()`,
`idautils.XrefsTo()`, `idc.get_func_name()`, `ida_funcs.get_func()`,
`ida_bytes.get_bytes()`, `idc.get_qword()`, `idc.get_strlit_contents()`, and
`ida_hexrays.decompile()` when available. For byte patterns, walk
`idc.find_bytes()` until `BADADDR`; do not assume the first hit is the only one.

Address discipline: IDA's default display is usually the image-base-relative
address. Convert explicitly when comparing with a file offset or a runtime load
address — the same rule as [address-space.md](address-space.md).

## Appcall: only while the process is live

`ida_idd.Appcall` executes a function in the debuggee. That makes it a **dynamic**
action: it can change memory, files and network state. Use it only on an
authorized sample, with a debugger session you started, and prefer pure helpers
(parsers, decryptors, checksum functions) over anything with side effects.
Convert buffers with `Appcall.byref` / `Appcall.buffer`, keep sizes bounded, and
record the exact call and result as evidence. If the debuggee is not running,
Appcall is not available — fall back to the platform's Unicorn emulation for a
pure function or to static analysis.

## Headless / IDALib

For batch work, run IDALib against copies and write outputs to a temporary
directory. Do not point it at an IDB another analyst has open. Capture the tool
version and script hash in the report; a renamed function without the script
that produced it is not reproducible.

## Cross-checking

- Prefer REA's provider-neutral tools (`search_procedures`, `xrefs`,
  `read_bytes`, `procedure_pseudo_code`) when either engine can answer; the
  result stays comparable across installations.
- If IDA and Ghidra disagree on a function boundary or type, keep both readings
  and say which one the evidence supports.
- Never present Hex-Rays output as original source; it is a reconstruction.

## Source note

The IDAPython/IDALib patterns here are distilled from
[P4nda0s/reverse-skills](https://github.com/P4nda0s/reverse-skills) (MIT),
rewritten for this platform's optional-provider model. No scripts from that
repository are copied; IDA itself is a commercial dependency supplied by the
operator.