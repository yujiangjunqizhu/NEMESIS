#!/usr/bin/env python3
"""Run the known-CVE benchmark set against a running NEMESIS backend.

The benchmark does not ship binaries: it builds each case from the upstream
release inside the Linux executor, registers the resulting ELF as an artifact,
then checks two platform capabilities:

  static  — the symbol table recovered by the artifact probes contains the
            functions the CVE lives in;
  dynamic — a GDB observation (routed through the executor on macOS) reaches
            the expected function or prints the expected marker.

Usage:
    NEMESIS_TOKEN=... python3 -I benchmarks/run.py --build
    python3 -I benchmarks/run.py --token ... --case bash-4.3-shellshock

--root must be the platform's reverse.root_dir (the directory artifacts may be
read from). The default is ~/Downloads, which is the dev default.
"""

import argparse
import json
import os
import re
import shlex
import subprocess
import sys
import urllib.error
import urllib.request
from pathlib import Path

EXECUTOR = "nemesis-executor"


def http_json(url, token, body=None, timeout=300):
    data = None if body is None else json.dumps(body).encode()
    req = urllib.request.Request(
        url,
        data=data,
        headers={"Authorization": "Bearer " + token, "Content-Type": "application/json"},
        method="POST" if body is not None else "GET",
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode())


def tail(text, lines=8, limit=1200):
    text = (text or "").strip().splitlines()
    return "\n".join(text[-lines:])[:limit]


def build_case(case, host_path, build_timeout):
    """Build one case in the executor and copy the artifact to host_path."""
    build = case.get("build") or {}
    steps = build.get("steps") or []
    if not steps or not build.get("artifact_container"):
        return False, "manifest 没有可执行的 build 步骤"

    script = "set -e; "
    apt = build.get("apt") or []
    if apt:
        script += (
            "apt-get update -qq && DEBIAN_FRONTEND=noninteractive "
            "apt-get install -y -qq --no-install-recommends "
            + " ".join(shlex.quote(p) for p in apt)
            + "; "
        )
    script += "; ".join("( " + step + " )" for step in steps)
    script += "; test -f " + shlex.quote(build["artifact_container"])

    try:
        proc = subprocess.run(
            ["docker", "exec", EXECUTOR, "sh", "-c", script],
            capture_output=True,
            text=True,
            timeout=build_timeout,
        )
    except subprocess.TimeoutExpired:
        return False, f"构建超时（>{build_timeout}s）"
    if proc.returncode != 0:
        return False, tail(proc.stdout + "\n" + proc.stderr)

    host_path.parent.mkdir(parents=True, exist_ok=True)
    tmp = host_path.with_suffix(host_path.suffix + ".tmp")
    try:
        cp = subprocess.run(
            ["docker", "cp", f"{EXECUTOR}:{build['artifact_container']}", str(tmp)],
            capture_output=True,
            text=True,
            timeout=120,
        )
    except subprocess.TimeoutExpired:
        return False, "docker cp 超时"
    if cp.returncode != 0:
        return False, "docker cp 失败：" + tail(cp.stderr)
    os.chmod(tmp, 0o755)
    os.replace(tmp, host_path)
    return True, ""


def symbol_probe_stdout(detail):
    for probe in detail.get("probes") or []:
        if probe.get("operation") == "inspect-with-objdump symbols" and probe.get("status") == "ok":
            return ((probe.get("payload") or {}).get("stdout") or "")
    return None


def check_static(detail, symbols):
    stdout = symbol_probe_stdout(detail)
    if stdout is None:
        return False, "符号探测不可用", []
    missing = [s for s in symbols if not re.search(r"(?<![A-Za-z0-9_])" + re.escape(s) + r"(?![A-Za-z0-9_])", stdout)]
    return not missing, ("缺少符号：" + ", ".join(missing)) if missing else "", missing


def check_dynamic(api, token, artifact_id, spec, timeout):
    body = {
        "breakpoints": spec.get("breakpoints") or [],
        "arguments": spec.get("arguments") or [],
        "environment": spec.get("environment") or {},
        "duration_ms": spec.get("duration_ms", 5000),
        "max_events": spec.get("max_events", 20),
        "argument_registers": 2,
        "backtrace_frames": 2,
    }
    try:
        reply = http_json(
            f"{api}/api/reverse/artifacts/{artifact_id}/observe",
            token,
            body,
            timeout=timeout,
        )
    except (urllib.error.URLError, TimeoutError) as exc:
        return False, f"观察请求失败：{exc}"
    if reply.get("status") != "ok":
        return False, "观察未成功：" + str(reply.get("code") or reply.get("message") or reply.get("status"))

    payload = reply.get("payload") or {}
    process = payload.get("process") or {}
    stdout = process.get("stdout") or ""
    stderr = process.get("stderr") or ""
    events = payload.get("events") or []
    symbols = [e.get("symbol") for e in events if e.get("symbol")]

    missing = [m for m in spec.get("expect_stdout_contains") or [] if m not in stdout]
    if missing:
        return False, "stdout 缺少标记：" + ", ".join(missing) + "（实际：" + repr(stdout[:200]) + "）"
    missing_err = [m for m in spec.get("expect_stderr_contains") or [] if m not in stderr]
    if missing_err:
        return False, "stderr 缺少标记：" + ", ".join(missing_err) + "（实际：" + repr(stderr[:200]) + "）"
    want_symbol = spec.get("expect_symbol")
    if want_symbol and want_symbol not in symbols:
        return False, f"没有命中 {want_symbol}（命中：{symbols[:8]}）"
    want_outcome = spec.get("expect_outcome")
    if want_outcome and process.get("outcome") != want_outcome:
        return False, f"进程结果应为 {want_outcome}，实际 {process.get('outcome')}（exit={process.get('exit_status')}）"
    if spec.get("expect_exit_status_nonzero") and not (process.get("exit_status") or 0):
        return False, f"进程应异常退出，实际 exit={process.get('exit_status')}"
    return True, f"进程 {process.get('outcome', '?')} exit={process.get('exit_status')}，命中 {symbols[:5]}"


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--api", default=os.environ.get("NEMESIS_API", "http://127.0.0.1:8787"))
    parser.add_argument("--token", default=os.environ.get("NEMESIS_TOKEN", ""))
    parser.add_argument("--root", default=os.environ.get("NEMESIS_BENCH_ROOT", "~/Downloads"))
    parser.add_argument("--manifest", default=str(Path(__file__).with_name("manifest.json")))
    parser.add_argument("--case", action="append", default=[], help="只跑指定 case id（可重复）")
    parser.add_argument("--build", action="store_true", help="缺失的产物先在执行器里从源码构建")
    parser.add_argument("--json", action="store_true", help="输出 JSON 汇总")
    parser.add_argument("--timeout", type=int, default=300, help="单个 HTTP 请求超时（秒）")
    parser.add_argument("--build-timeout", type=int, default=900, help="单个构建超时（秒）")
    args = parser.parse_args()

    if not args.token:
        parser.error("缺少 --token 或 NEMESIS_TOKEN（需要平台 JWT）")

    manifest = json.loads(Path(args.manifest).read_text(encoding="utf-8"))
    cases = manifest.get("cases") or []
    if args.case:
        wanted = set(args.case)
        cases = [c for c in cases if c.get("id") in wanted]
        found = {c.get("id") for c in cases}
        missing = wanted - found
        if missing:
            parser.error("manifest 里没有这些 case：" + ", ".join(sorted(missing)))

    root = Path(args.root).expanduser().resolve()
    bench_dir = root / "nemesis-bench"
    rows = []

    for case in cases:
        cid = case.get("id") or "?"
        artifact_name = case.get("artifact") or cid
        host_path = (bench_dir / artifact_name).resolve()
        if not host_path.is_relative_to(root):
            rows.append({"id": cid, "build": "error", "static": "skip", "dynamic": "skip", "detail": "产物路径逃出 root"})
            continue

        build_state = "ok"
        build_detail = ""
        if not host_path.exists():
            if args.build:
                ok, build_detail = build_case(case, host_path, args.build_timeout)
                build_state = "built" if ok else "build-failed"
            else:
                build_state = "missing"
        if build_state in ("missing", "build-failed"):
            rows.append({"id": cid, "build": build_state, "static": "skip", "dynamic": "skip", "detail": build_detail})
            continue

        try:
            detail = http_json(
                f"{args.api}/api/reverse/artifacts",
                args.token,
                {
                    "path": str(host_path),
                    "name": "bench-" + cid,
                    "note": f"{case.get('cve')} benchmark（{case.get('product')} {case.get('version')}）",
                },
                timeout=args.timeout,
            )
        except (urllib.error.URLError, TimeoutError) as exc:
            rows.append({"id": cid, "build": build_state, "static": "error", "dynamic": "skip", "detail": f"登记失败：{exc}"})
            continue
        if detail.get("error"):
            rows.append({"id": cid, "build": build_state, "static": "error", "dynamic": "skip", "detail": detail["error"]})
            continue

        artifact_id = detail.get("id")
        static_ok, static_detail, _ = check_static(detail, case.get("static_symbols") or [])
        static_state = "pass" if static_ok else "fail"

        if case.get("observe"):
            dynamic_ok, dynamic_detail = check_dynamic(args.api, args.token, artifact_id, case["observe"], args.timeout)
            dynamic_state = "pass" if dynamic_ok else "fail"
        else:
            dynamic_state = "skip"
            dynamic_detail = case.get("note") or "无动态用例"

        rows.append(
            {
                "id": cid,
                "cve": case.get("cve"),
                "artifact_id": artifact_id,
                "build": build_state,
                "static": static_state,
                "static_detail": static_detail,
                "dynamic": dynamic_state,
                "dynamic_detail": dynamic_detail,
            }
        )

    if args.json:
        print(json.dumps({"cases": rows}, ensure_ascii=False, indent=2))
    else:
        print(f"{'case':34} {'build':12} {'static':7} {'dynamic':7}")
        for row in rows:
            print(f"{row['id'][:34]:34} {row['build']:12} {row['static']:7} {row['dynamic']:7}")
            for key, prefix in (("detail", "  ! "), ("static_detail", "  static: "), ("dynamic_detail", "  dynamic: ")):
                value = row.get(key) or ""
                if value and not (key == "static_detail" and row.get("static") == "pass"):
                    print(prefix + value.replace("\n", " ")[:400])

    built = [r for r in rows if r["build"] in ("ok", "built")]
    failed = [r for r in built if r["static"] == "fail" or r["dynamic"] == "fail" or "error" in (r["static"], r["dynamic"])]
    skipped = [r for r in rows if r["build"] in ("missing", "build-failed")]
    if not args.json:
        print(
            f"\n汇总：{len(built)}/{len(rows)} 个已构建；"
            f"静态通过 {sum(1 for r in built if r['static'] == 'pass')}；"
            f"动态通过 {sum(1 for r in built if r['dynamic'] == 'pass')}；"
            f"未构建 {len(skipped)}；失败 {len(failed)}。"
        )
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())