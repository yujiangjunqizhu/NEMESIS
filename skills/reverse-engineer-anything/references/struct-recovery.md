# Recovering data structures from code

Struct recovery turns repeated memory accesses in decompiled functions into a
named C layout. The rule that keeps it honest: **every field must be supported by
an observed access or call**, and every gap must be marked unknown rather than
filled with a plausible type.

## When to use it

- A function takes a pointer and reads several fixed offsets from it.
- Several functions touch the same object; you want one layout instead of N
  per-function guesses.
- Call sites pass a buffer to an SDK-like API and you need its shape.

Skip it when the object is opaque, has only one observed access, or is a plain
array/string already evidenced by the code.

## Procedure

1. **Pick the anchor.** Choose one function where the object is clearly the
   first parameter (`rdi`/`x0`), or the return of an allocator. Note whether the
   pointer is the struct base or an interior pointer (common with embedded
   structs); an interior pointer shifts every offset.
2. **Collect accesses across call sites.** For each use, record:
   `function`, `offset`, `width`, `operation` (read/write), and the instruction
   that proves it. Include the indirect calls whose argument is this pointer.
3. **Normalize offsets.** Deduplicate `[reg+0x8]` and `[reg+0x8]` reached via
   different local aliases. Watch for scaled indexing: `[reg + idx*8 + 0x10]`
   means an array at `0x10`, element width 8, not a field at `0x10`.
4. **Infer width from the operation.** A 1-byte load feeding a boolean branch is
   a flag, not an `int`. A 8-byte value passed to a free-like function is a
   pointer. A value compared against 0 and then dereferenced is a pointer that
   may be null.
5. **Infer role, not just type.** If the field is passed to `strlen`, it is a
   `char*`; if it is called through (`call [rax+0x18]`), the struct starts with a
   vtable and `0x18` is a method slot; if it is incremented/decremented around
   copies, it is a refcount.
6. **Cross-check with other evidence.** Imports used at the call sites, string
   references near the field, and runtime observations (a register pointing at
   the object plus a memory dump) are stronger than a single access pattern.
7. **Write the layout with evidence columns.** Emit the struct plus a table
   `offset | width | inferred type | evidence (function:instruction)`. Unknown
   gaps stay `uint8_t pad_N[K]; /* unknown */` — do not invent semantics.

## Common shapes

| Signal | Likely meaning |
|---|---|
| pointer at offset 0, called through | C++ object with vtable |
| small integer at +8, incremented on copy / decremented on release | refcount |
| two pointers adjacent, one passed to `free` | owning pointers / buffer+capacity |
| length followed by pointer | `{size, data}` (or the reverse — check the access order) |
| array with constant stride | fixed array; stride = element size |
| same offset read as 1 byte then as 8 bytes | union or overlapping view; flag it |

## Pitfalls

- **Packing/alignment.** A field at `0x5` means a packed struct (`#pragma pack`)
  or a hand-built buffer. Do not "fix" it to `0x8`.
- **Inheritance.** A derived object's base is the parent layout; offsets past the
  parent's size are the derived fields. Find the constructor that initializes
  both to see the boundary.
- **Bitfields.** A mask and shift on one 4-byte word is several bitfields, not
  one integer.
- **Wrong base.** If the first "field" is at a non-zero offset and nothing writes
  before it, the pointer is probably interior or the struct has a header you have
  not modeled.
- **Call-site-only evidence.** One call site that passes a different type is
  either a union, an error path, or a mis-identified function — resolve it before
  publishing the layout.

## Output

A compact layout plus the evidence table. When reporting, distinguish
`observed` (access shown in the listing or runtime dump) from `inferred`
(role guessed from a call). A structure description without per-field evidence
is a hypothesis, not a finding.
