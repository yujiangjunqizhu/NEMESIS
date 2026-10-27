# Known-CVE benchmark set

This directory evaluates the platform on **real binaries built from the upstream
release that carried a known CVE**. It is a capability benchmark, not an exploit
kit and not a claim that every CVE is reproducible by fuzzing.

Binaries are never committed. The manifest records the upstream source URL, the
build recipe, the symbols the vulnerable code lives in, and — where the platform
can reach it without a custom harness — a dynamic check.

## What is measured

| Layer | Question | How |
| --- | --- | --- |
| Build | Can the operator reproduce a vulnerable binary? | recipe in the Linux executor |
| Static | Does the platform recover the functions the CVE lives in? | `inspect-with-objdump symbols` probe |
| Dynamic | Does the platform actually run it and reach the code? | GDB observation (executor-routed on macOS) |

The dynamic column checks what the platform can reach. Most cases stop at
*reachability*: hitting `parse_and_execute` with a crafted environment variable
proves the analysis path works end to end. Cases marked **crash** go further —
they assert the observed process ends with a signal (for example sudo 1.9.5p1
aborts with `SIGABRT` on the sudoedit overflow). It is still not an exploit:
the platform records the crash and its evidence, not code execution.

## Usage

```bash
# token: the platform's JWT (the same one the web UI uses)
export NEMESIS_TOKEN="..."
# build missing cases from upstream sources inside the executor, then run
python3 -I benchmarks/run.py --build

# run one case without building
python3 -I benchmarks/run.py --case bash-4.3-shellshock

# machine-readable
python3 -I benchmarks/run.py --json
```

`--root` defaults to `~/Downloads`, which is the dev server's
`reverse.root_dir`. If the platform uses a different analysis root, pass it:

```bash
python3 -I benchmarks/run.py --root /path/to/samples --build
```

Requirements:

- backend reachable at `http://127.0.0.1:8787` (`--api`)
- `docker` on `PATH` and the `nemesis-executor` container running (for `--build`)
- network access from the executor to the upstream release hosts

Built artifacts land in `<root>/nemesis-bench/` and are registered by SHA-256.
Re-running is idempotent: the same bytes upsert the same artifact row.

## Current status

Run on 2026-10-26 with the recipes in `manifest.json`:

| case | build | static | dynamic |
| --- | --- | --- | --- |
| bash-4.3-shellshock | verified | pass | pass (`parse_and_execute`, Shellshock env) |
| sudo-1.9.5p1-baron-samedit | verified | pass | **crash**：`SIGABRT` (exit 6), `malloc(): corrupted top size` |
| sudo-1.8.30-pwfeedback | verified | pass | skip (needs interactive tty) |
| polkit-0.105-pwnkit | verified | pass | skip (needs in-tree libpolkit + `argc=0`) |
| libwebp-1.3.1-cve-2023-4863 | verified | pass | pass (`main`, usage output) |
| openssl-1.0.1f-heartbleed | verified | pass | pass (`main`, version on stdout) |
| openssl-1.1.1k-sm2 | verified | pass | skip (needs SM2 key + crafted ciphertext) |
| openssl-1.1.1m-bn-mod-sqrt | verified | pass | skip (needs malformed certificate) |
| nginx-1.20.0-cve-2021-23017 | verified | pass | pass (`main`, `nginx -v` on stderr) |
| openssh-7.7p1-user-enum | verified | pass | pass (`main`, sshd -V) |
| openssh-7.1p2-roaming | verified | pass | pass (`main`, ssh -V) |
| openssh-9.7p1-regresshion | verified | pass | pass (`main`, sshd -V) |
| glibc-2.17-ghost | recipe | — | — |
| glibc-2.26-realpath | recipe | — | — |

`verified` means the recipe was actually built on this host. `recipe` entries
are kept for reproducibility but may need an older toolchain (the executor is
OpenSSL 3 / aarch64); the build column will report `build-failed` with the tail
of the compiler output instead of pretending the case ran.

Latest local result: **12/14 built, 12/12 static, 8 dynamic** — bash (Shellshock
stdout + breakpoint), sudo 1.9.5p1 (SIGABRT crash), dwebp (startup + `main`),
nginx (version on stderr + `main`), openssl 1.0.1f (version + `main`), and the
three OpenSSH cases (`sshd -V` / `ssh -V`). Only the two glibc recipes remain
unbuilt because glibc 2.17/2.26 do not build with the executor's current
aarch64 toolchain.

## Adding a case

Add one object to `manifest.json`:

```json
{
  "id": "product-version-cve",
  "cve": "CVE-YYYY-NNNN",
  "title": "...",
  "product": "...",
  "version": "...",
  "class": "...",
  "source": "https://...",
  "license": "...",
  "artifact": "file-name-on-host",
  "build": {
    "verified": false,
    "apt": ["build-dependency"],
    "steps": ["cd /tmp && ... && make -j4"],
    "artifact_container": "/tmp/.../binary"
  },
  "static_symbols": ["function_containing_the_bug"],
  "observe": {
    "breakpoints": [{"kind": "function", "name": "function_containing_the_bug"}],
    "arguments": [],
    "environment": {},
    "expect_stdout_contains": [],
    "expect_symbol": "function_containing_the_bug"
  }
}
```

Rules:

- Build from the upstream release, not from a blog's prebuilt binary. The point
  is that the operator can reproduce it.
- `static_symbols` should name the function(s) the advisory points at; if the
  release is stripped, say so in `note` rather than lowering the bar to a
  string that also appears in every binary.
- Only add `observe` when the binary can be started in the executor without a
  custom launcher. For cases that need one, leave it out and explain the
  trigger in `note`.
- Do not add exploit payloads. The benchmark checks reachability; weaponised
  input belongs in an authorized engagement, not in a repository fixture.

## Licensing

Each case links to the upstream source and records its license. Binaries built
from those sources remain under the upstream license and are not distributed by
this repository. `benchmarks/bin/` is ignored by git.