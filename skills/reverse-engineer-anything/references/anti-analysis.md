# Recognising anti-analysis (and what to do about it)

Only for samples you own or are explicitly authorised to analyse. The goal here
is to **recognise** the protection, keep the analysis honest, and choose a path
that still produces evidence — not to produce a ready-made bypass for third-party
software.

## Why this matters for the platform

The dynamic side runs the sample under LLDB (`observe_native_calls`). Samples
that detect debuggers may exit early, abort, or take a different branch, and the
observation then records **no events**. That is a result, not a tool failure.
Record it, then decide whether to keep the sample static or switch engine.

A run that silently produced no hits is ambiguous. Before concluding "the
function was never called", check:

- Did the process exit before the breakpoint's code path?
- Was the breakpoint resolved (`location_count > 0`)?
- Did the sample detect the tracer and exit?

## Signals worth looking for statically

These names/strings in imports, strings, or decompiled code suggest the sample
checks its environment:

| Family | Typical markers |
|---|---|
| Debugger presence | `ptrace`, `P_TRACED`, `sysctl` with `KERN_PROC`, `task_info`, `getppid`, `/proc/self/status` (`TracerPid`) |
| Timing | `rdtsc`, `clock_gettime`, `mach_absolute_time`, `QueryPerformanceCounter` read twice and compared |
| Signal games | installing handlers for `SIGTRAP`/`SIGSEGV`, raising and catching exceptions |
| Direct syscalls | `syscall`/`int 0x80` instead of libc wrappers |
| Exception ports | Mach `task_set_exception_ports` replacing the debugger's port |
| Instrumentation | scanning for Frida's default port `27042`, `/frida` maps, or injected libraries |
| VM / sandbox | MAC address, CPUID hypervisor bit, device names, uptime checks |

A single string is not proof. An import that is never called, or a check whose
result is discarded, is noise. Tie the marker to a branch that changes behaviour.

## What a detector changes about your evidence

When the sample takes the anti-analysis branch:

- The runtime observation reflects **that branch**, not the normal execution.
  Say so in the finding.
- Strings, imports, and code paths that only appear on the hidden branch may be
  missing from the observed run.
- Coverage claims ("this function never executes") become invalid.

## Choosing a path

1. **Confirm the detection.** Run once and record stdout/stderr, exit status, and
   whether any breakpoint resolved. A clean `hello` output with zero events is
   different from an abort with no output.
2. **Prefer static + emulation.** If the sample refuses to run under a tracer,
   the static analysis remains valid. Emulating a single function (Unicorn-like)
   or reading the relevant branch statically often answers the question without
   fighting the protection.
3. **Change the observation setup, not the sample.** A different launch path
   (arguments, working directory, environment) is legitimate. Modifying the
   sample is a last resort and must be recorded as a modification: keep a copy of
   the original digest, describe the patch, and never present patched behaviour
   as the shipped behaviour.
4. **Stop and report.** For third-party software outside your authorisation,
   "protected against analysis" plus the observed detection mechanism is a
   complete finding. Do not publish a bypass procedure as part of it.

## Recording the result

Keep these together as evidence:

- original digest and the fact that a modified copy was used (if any);
- the exact launch parameters;
- the observed outcome (`outcome`, exit status, whether the process terminated);
- which breakpoints resolved and which did not;
- the detector's code location and the branch it controls.

This lets the next analyst reproduce the run and understand why coverage is
limited, instead of re-discovering the same dead end.