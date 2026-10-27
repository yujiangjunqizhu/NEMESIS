# Mobile artifacts: Android surface and native `.so`

This page covers Android packages and the ELF libraries they ship. The platform
does **not** attach to a device or run the app: everything here is static
inspection plus optional offline emulation of one native function. Use it for
authorized assessment of samples you are allowed to analyse; it is not a
device-unlocking or anti-detection playbook.

## 1. Start from the package, not the library

Run `inspect_android_package` on the APK first: package identity, manifest
declarations, coverage and inline Evidence. The attack surface is usually
decided in the manifest before any code is read.

Look for, in this order:

- **Exported components** (`android:exported="true"`): activities, services,
  receivers, providers. For providers, check `grantUriPermissions`,
  `android:authorities` and file-path configuration — path traversal and
  world-readable files are common.
- **Intent filters and deep links**: who can reach the component, and whether
  extras/URIs are trusted.
- **WebView usage**: `addJavascriptInterface`, `setAllowFileAccess`,
  `setAllowUniversalAccessFromFileURLs`, custom `WebViewClient` that ignores
  SSL errors. Search classes first, then decompile the one that matters with
  `inspect_android_method`.
- **Network security config / cleartext**: what is exempt from TLS, and which
  domains are pinned.
- **Secrets in resources**: API keys, signing material, endpoints. Static
  strings are evidence, not proof of exploitability.

`search_android_classes` → `inspect_android_class` → `inspect_android_method`
→ `trace_android_references` is the intended narrowing order. Pick an
`overload_index` from the class inventory instead of guessing.

## 2. Reach the native layer deliberately

Native code only matters if something reachable calls it. Establish the path
first:

1. Find `System.loadLibrary` / `loadLibrary` and the packaged `lib/<abi>/*.so`.
2. List JNI entry points (`Java_<class>_<method>` or `RegisterNatives`) and map
   them back to the Java/Kotlin call site.
3. Treat strings, exported symbols and `JNI_OnLoad` as navigation, not
   conclusions.

Once a library is extracted from the APK, register it as an artifact and use
the ordinary native workflow: `inspect_artifact`, `inspect-with-objdump`
(sections/symbols/disassembly), and Ghidra when available. Keep the artifact
digest in the finding — "which bytes" is part of the evidence.

## 3. Native audit: triage before depth

For each reachable native function, ask:

- **Where does input enter?** JNI arguments, `Java_...` parameters, buffers
  copied from Java, file/network data.
- **What dangerous sink does it reach?** Unbounded `strcpy`/`strcat`/`sprintf`,
  length arithmetic, `memcpy` with attacker-controlled size, allocation
  followed by missing bounds checks, `free` on aliased pointers.
- **Is there a length/type check that can be bypassed?** Integer truncation,
  signed/unsigned confusion, off-by-one at the terminator.

Record reachability and the sink together. A crash in an unreachable function
is not a finding. When the function is small and self-contained, offline
emulation answers the "what does it return for this input" question quickly;
when it needs the JNI environment or many framework calls, prefer static
decompilation and say which parts remain unknown.

### Function naming without symbols

Stripped libraries still leak structure:

- **Imports and string cross-references** narrow the purpose first.
- **Magic constants** (crypto S-boxes, hash IVs, protocol markers) identify
  algorithms; verify against a known implementation rather than naming by
  appearance.
- **Paired calls** (`malloc`/`free`, `lock`/`unlock`, `open`/`close`) reveal
  resource-owning functions.
- **Argument and return patterns** across call sites: the same two arguments in
  the same order usually mean the same semantic role.
- Rename only after the evidence supports it; keep the original address in the
  report so a reviewer can follow the chain.

## 4. Offline emulation of one function

The reverse workbench exposes `POST /api/reverse/artifacts/{id}/emulate` for
ELF artifacts (AArch64 and x86_64). It maps `PT_LOAD` segments at their file
virtual addresses and runs one exported function or address with the platform
calling convention:

- AArch64: arguments in `x0`–`x7`, return in `x0`.
- x86_64: `rdi, rsi, rdx, rcx, r8, r9`, return in `rax`.

Imports reached through `.rela.plt` are redirected to a trap page and return 0;
override specific ones with the `stubs` map (for example
`{"strlen":"5"}`). The result includes the return value, registers, every
import call with its arguments, and the stop reason.

Good uses: a pure parser/validator/decryptor, a checksum, a key-derivation
helper, or "does this branch return true for this input". Bad uses: anything
that needs a real `JNIEnv`, TLS, constructors, threads, `dlopen`, or a syscall
whose result matters. The emulator reports those as unmapped access or an
instruction limit instead of pretending to succeed.

Limitations to state in the report:

- constructors (`init_array`) are not executed;
- TLS and `JNIEnv` are not set up;
- imports return 0 unless stubbed;
- addresses are file virtual addresses, with no base relocation.

## 5. Packing and anti-analysis: what can be concluded statically

Without running the app, you can still record indicators:

- unusual section names, high entropy, a tiny DEX with a large native loader;
- encrypted/compressed assets and a `JNI_OnLoad` that decrypts in memory;
- strings or imports associated with `ptrace`, `/proc/self/status`, Frida,
  Xposed, emulator checks, signature verification;
- integrity checks that compare the APK digest or class-loader state.

These are **claims about the bytes**, not proof of runtime behaviour. Say
"contains ptrace-based anti-debug strings and a native loader" rather than
"bypasses Frida". If the task requires actual unpacking or runtime hooking,
move to the device path below — but only with an authorized device and a
sample you are allowed to run.

## 6. Optional: device runtime with ADB + Frida

REA exposes a separate Android runtime family (`list_frida_devices`,
`list_frida_processes`, `start_frida_session`, `load_frida_script`,
`resume_frida_session`, `frida_session_status`, `close_frida_session`, plus the
ADB helpers). It is usable only when the host has `adb`, an authorized
device/emulator, and a matching `frida-server` on the device. The workbench's
capability card reports this as **Android 真机/模拟器（ADB + Frida）**; when it
is unavailable, do not pretend a static conclusion is runtime-verified.

On macOS arm64 without a physical device, `scripts/setup_android_emulator.sh`
installs the SDK pieces, creates an AVD, boots it headless, and pushes the
matching `frida-server`. Run it from a terminal that stays open; the emulator is
a long-lived process.

Operating rules:

- Confirm the device first: `adb devices -l` must show `device`, not
  `unauthorized`. Record the serial and the `frida-server` version.
- Match versions. `frida` on the host and `frida-server` on the device must be
  the same major/minor; a mismatch fails at session start, not at script load.
- Stay inside the authorized app. Prefer `spawn` + a script that logs one
  function's arguments over broad `Interceptor.attach` sweeps; attach to system
  processes only when the engagement explicitly covers them.
- Treat hook output as evidence, not as proof of exploitability. Record the
  script text/hash, the device build fingerprint, and the exact call sequence.
- Clean up: `close_frida_session`, then remove pushed scripts. Do not leave a
  `frida-server` running on a shared device.
- If the device path is unavailable, fall back to the static sections above and
  label the runtime questions as "unknown without a device".

## 7. Evidence and reporting

- Bind each finding to the artifact and, when applicable, the APK component or
  native function address.
- Quote the exact command/tool output and the file offset or virtual address.
- Separate "observed statically" from "confirmed by emulation" and from
  "unknown without a device".
- After a rebuild, re-register the artifact and re-run the probes; stale
  offsets are worse than no offsets.

## Source note

The Android/native triage structure and the function-naming heuristics here are
distilled from [MobileRE-Skill](https://github.com/index-login/MobileRE-Skill)
(MIT). No scripts from that project are copied or executed; the offline
emulation design is reimplemented in this repository's `scripts/elf_emu.py`.