# Address spaces: file offset, RVA, VA, and runtime slide

Use this when two numbers disagree: the address a listing shows, the address a
decompiler shows, the address the memory panel reads, and the address a runtime
observation reports. Almost every "the address is wrong" result is one of the
four conversions below, not a broken tool.

## The four coordinate systems

| System | What it is | Where you see it |
|---|---|---|
| File offset | byte position in the file | objdump/readelf section tables, hex dumps |
| RVA | offset from the image base | PE `AddressOfEntryPoint`, data directories |
| Static VA | RVA + preferred image base | PE base `0x400000` / `0x140000000`; Mach-O `__TEXT` vmaddr; ELF `p_vaddr` |
| Runtime VA | static VA + load slide | live process, registers, call stacks, breakpoints |

For a given image:

```
runtime_va = static_va + slide
slide      = runtime_module_base - static_module_base
```

`slide` is per **module**, not per process. A stack frame can contain addresses
from three modules with three different slides; convert each one against its own
module, never against the main executable's slide.

## Per-format notes

**PE**
- `static_va = ImageBase + RVA`. The entry point in the optional header is an
  RVA, so `0x338f` with `ImageBase=0x400000` is `0x40338f`.
- A PE named `*-x64.exe` is not necessarily 64-bit: check `Machine` (0x14c = i386,
  0x8664 = x86-64) or the objdump `file format`. Installers routinely ship a
  32-bit bootstrap stub with a 64-bit payload appended beyond the last section.
- If the file is much larger than the last section's end, the excess is appended
  data (installer/self-extractor payload), not part of the mapped image.

**Mach-O**
- Sections carry both `vmaddr` (static VA) and file offset; they are not the same.
- REA's observation result gives both coordinates for the same point:
  `file_address` (static VA) and `load_address` (runtime VA). The platform stores
  both in `artifact_observations.static_va` / `runtime_va` and the difference as
  `artifact_runtime_sessions.slide`.
- Under LLDB the slide is frequently `0` because ASLR is disabled for the
  launched process. A zero slide does **not** mean the binary is non-PIE; it
  means this run did not slide it.

**ELF**
- `p_vaddr` and `p_offset` differ by the segment alignment, not by a fixed
  constant. Use `readelf -l` and compute per segment.
- PIE load base comes from `/proc/<pid>/maps` (first mapping of the file);
  `slide = mapping_start - p_vaddr` of the lowest PT_LOAD.

**Firmware / bootloader**
- Linked address (where the linker expected the image) and load address (where
  the loader actually places it) can differ by a fixed offset. Record both and
  convert once; do not apply the offset twice when following a pointer chain.

## Working rules

1. **Name the coordinate before comparing.** "0x100000460" is meaningless until
   you say whether it is a file offset, static VA, or runtime VA.
2. **Convert through the module, not through a number you remember.** If an
   observation gives `file_address`, use it; do not reconstruct it from a slide
   you computed for another function.
3. **Verify with one known landmark.** Pick a symbol the listing and the runtime
   both know (e.g. `main`). Three numbers — listing VA, observed `file_address`,
   observed `load_address` — must satisfy `load - file = slide`.
4. **Keep 64-bit values as strings or big integers in scripts.** JavaScript
   numbers lose precision above 2^53; an address like `0x7ff8...` will silently
   round if multiplied as a float.
5. **Do not guess when a module is missing.** An address outside every observed
   module is either JIT/allocated memory or a wrong slide; say which one is
   unresolved instead of forcing a conversion.

## What to record as evidence

- The module identity (path, UUID/build-id, architecture).
- Static VA, runtime VA, and slide for the specific hit.
- The input that produced the run (argv, environment, working directory).
- Whether ASLR was disabled by the tracer, so a later run with a different slide
  is not mistaken for a different binary.
