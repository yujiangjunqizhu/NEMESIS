package server

import (
	"strings"
	"testing"
)

func TestBuildBinaryFuzzCommandDefaultsToFileInput(t *testing.T) {
	d := defaultFuzzDirs()
	cmd, errMsg := buildBinaryFuzzCommand("/tmp/nemesis-fuzzbin/target", &fuzzRequest{}, 30, d, "", fuzzToolchain{AFLPath: "afl-fuzz"})
	if errMsg != "" {
		t.Fatalf("unexpected error: %s", errMsg)
	}
	for _, want := range []string{
		"'afl-fuzz' -n",
		"-i '/tmp/nemesis-fuzzbin/in'",
		"-o '/tmp/nemesis-fuzzbin/out'",
		"-m none -t 1000 -V 30",
		"-- '/tmp/nemesis-fuzzbin/target' '@@'",
		"AFL_I_DONT_CARE_ABOUT_MISSING_CRASHES=1",
	} {
		if !strings.Contains(cmd, want) {
			t.Errorf("command missing %q:\n%s", want, cmd)
		}
	}
}

func TestBuildBinaryFuzzCommandQEMU(t *testing.T) {
	tc := fuzzToolchain{AFLPath: "/opt/afl-qemu/afl-fuzz", AFLDir: "/opt/afl-qemu", QEMU: true}
	cmd, errMsg := buildBinaryFuzzCommand("/tmp/nemesis-fuzzbin/target", &fuzzRequest{}, 30, defaultFuzzDirs(), "", tc)
	if errMsg != "" {
		t.Fatalf("unexpected error: %s", errMsg)
	}
	for _, want := range []string{
		"AFL_PATH='/opt/afl-qemu' timeout 60 '/opt/afl-qemu/afl-fuzz' -Q",
		"-- '/tmp/nemesis-fuzzbin/target' '@@'",
	} {
		if !strings.Contains(cmd, want) {
			t.Errorf("command missing %q:\n%s", want, cmd)
		}
	}
	if strings.Contains(cmd, " -n ") {
		t.Errorf("QEMU command should not use -n: %s", cmd)
	}
	if strings.Index(cmd, "AFL_PATH=") > strings.Index(cmd, "timeout ") {
		t.Errorf("AFL_PATH must precede timeout: %s", cmd)
	}
}

func TestBuildBinaryFuzzCommandRejectsMissingPlaceholder(t *testing.T) {
	req := &fuzzRequest{Args: []string{"--parse"}}
	if _, errMsg := buildBinaryFuzzCommand("/bin/target", req, 10, defaultFuzzDirs(), "", fuzzToolchain{AFLPath: "afl-fuzz"}); errMsg == "" {
		t.Fatal("expected an error when argv has no @@")
	}
}

func TestBuildBinaryFuzzCommandStdinRules(t *testing.T) {
	req := &fuzzRequest{Stdin: true}
	cmd, errMsg := buildBinaryFuzzCommand("/bin/target", req, 10, defaultFuzzDirs(), "", fuzzToolchain{AFLPath: "afl-fuzz"})
	if errMsg != "" {
		t.Fatalf("stdin mode should not need @@: %s", errMsg)
	}
	if strings.Contains(cmd, "'@@'") {
		t.Errorf("stdin mode should not pass @@: %s", cmd)
	}
	req.Args = []string{"--file", "@@"}
	if _, errMsg := buildBinaryFuzzCommand("/bin/target", req, 10, defaultFuzzDirs(), "", fuzzToolchain{AFLPath: "afl-fuzz"}); errMsg == "" {
		t.Fatal("stdin mode with @@ should be rejected")
	}
}

func TestBuildBinaryFuzzCommandClampsTimeout(t *testing.T) {
	cmd, errMsg := buildBinaryFuzzCommand("/bin/target", &fuzzRequest{TimeoutMS: 900000}, 10, defaultFuzzDirs(), "/tmp/dict", fuzzToolchain{AFLPath: "afl-fuzz"})
	if errMsg != "" {
		t.Fatalf("unexpected error: %s", errMsg)
	}
	if !strings.Contains(cmd, "-t 30000") {
		t.Errorf("timeout should clamp to 30s: %s", cmd)
	}
	if !strings.Contains(cmd, "-x '/tmp/dict'") {
		t.Errorf("dictionary should be passed: %s", cmd)
	}
}

func TestBuildBinaryFuzzCommandRejectsBadEnv(t *testing.T) {
	for _, env := range []map[string]string{
		{"BAD-NAME": "1"},
		{"OK": "line\nbreak"},
		{"": "x"},
	} {
		if _, errMsg := buildBinaryFuzzCommand("/bin/target", &fuzzRequest{Env: env}, 10, defaultFuzzDirs(), "", fuzzToolchain{AFLPath: "afl-fuzz"}); errMsg == "" {
			t.Errorf("env %v should be rejected", env)
		}
	}
	cmd, errMsg := buildBinaryFuzzCommand("/bin/target", &fuzzRequest{Env: map[string]string{"ASAN_OPTIONS": "abort_on_error=1"}}, 10, defaultFuzzDirs(), "", fuzzToolchain{AFLPath: "afl-fuzz"})
	if errMsg != "" {
		t.Fatalf("valid env rejected: %s", errMsg)
	}
	if !strings.Contains(cmd, "ASAN_OPTIONS='abort_on_error=1'") {
		t.Errorf("env not quoted into command: %s", cmd)
	}
}

func TestSubstituteInput(t *testing.T) {
	got := substituteInput([]string{"--file", "@@", "log-@@"}, "/tmp/crash 1")
	want := []string{"--file", "/tmp/crash 1", "log-/tmp/crash 1"}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("arg %d = %q, want %q", i, got[i], want[i])
		}
	}
}

func TestFuzzTargetIsContainerPath(t *testing.T) {
	if !fuzzTargetIsContainerPath("/samples/a") || !fuzzTargetIsContainerPath("/samples") {
		t.Fatal("sample mount paths should be recognized")
	}
	if fuzzTargetIsContainerPath("/tmp/a") || fuzzTargetIsContainerPath("/samplesx/a") {
		t.Fatal("non-mount paths should not be recognized")
	}
}

func TestNormalizeDictLine(t *testing.T) {
	cases := map[string]string{
		`"GET "`:              `"GET "`,
		"GET ":                `"GET "`,
		`name="value"`:        `name="value"`,
		"../":                 `"../"`,
		`a"b`:                 `a"b`,
		`C:\windows\system32`: `"C:\\windows\\system32"`,
	}
	for in, want := range cases {
		if got := normalizeDictLine(in); got != want {
			t.Errorf("normalizeDictLine(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestParseAFLStats(t *testing.T) {
	raw := "start_time        : 1750000000\n" +
		"execs_done        : 1234\n" +
		"execs_per_sec     : 98.76\n" +
		"saved_crashes     : 7\n" +
		"malformed line\n"
	stats := parseAFLStats(raw)
	if stats["execs_done"] != "1234" || stats["saved_crashes"] != "7" {
		t.Fatalf("stats not parsed: %v", stats)
	}
	if atoiOr(stats["execs_per_sec"], 0) != 98 {
		t.Errorf("float counter should truncate, got %d", atoiOr(stats["execs_per_sec"], 0))
	}
	if atoiOr("", 5) != 5 {
		t.Error("missing counter should use the default")
	}
	formatted := formatAFLStats(stats)
	if !strings.Contains(formatted, "execs_done=1234") || !strings.Contains(formatted, "saved_crashes=7") {
		t.Errorf("unexpected formatted stats: %s", formatted)
	}
}

func TestCrashSummaryPrefersSanitizer(t *testing.T) {
	body := "==1==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x1\n" +
		"Segmentation fault\n"
	if got := crashSummary(body, "139"); !strings.Contains(got, "AddressSanitizer") {
		t.Errorf("sanitizer line should win, got %q", got)
	}
	if got := crashSummary("plain run\n", "139"); got != "SIGSEGV (exit 139)" {
		t.Errorf("exit code fallback = %q", got)
	}
	if got := crashSummary("plain run\n", "0"); got != "" {
		t.Errorf("clean exit should have no summary, got %q", got)
	}
}

func TestCrashFrameIgnoresAddresses(t *testing.T) {
	bt := "#0  0x00007f00 in parse_header (buf=0x1) at p.c:12\n" +
		"#1  0x00005500 in main () at m.c:3\n" +
		"#2  0x00000000 in ?? ()\n"
	sig := crashFrame(bt)
	if strings.Contains(sig, "0x") {
		t.Errorf("signature should drop addresses: %q", sig)
	}
	if sig != "parse_header" {
		t.Errorf("signature should be the top frame, got %q", sig)
	}
	// 栈被踩坏时没有函数名，用模块区分"崩在样本里"和"崩进 libc"。
	if got := crashFrame("#0  0x1 in ?? ()\n"); got != "??@target" {
		t.Errorf("corrupt top frame = %q", got)
	}
	if got := crashFrame("#0  0x1 in ?? () from /lib/libc.so.6\n"); got != "??@libc.so.6" {
		t.Errorf("libc top frame = %q", got)
	}
}

func TestFilterBacktraceKeepsOnlyFrames(t *testing.T) {
	raw := "warning: something\n" +
		"Program received signal SIGSEGV, Segmentation fault.\n" +
		"#0  0x1 in crash ()\n" +
		"#1  0x2 in main ()\n" +
		"[Inferior 1 (process 1) exited with code 01]\n"
	got := filterBacktrace(raw)
	if !strings.Contains(got, "Program received signal") || !strings.Contains(got, "#0") {
		t.Errorf("backtrace filter lost signal/frames: %q", got)
	}
	if strings.Contains(got, "Inferior") || strings.Contains(got, "warning") {
		t.Errorf("backtrace filter kept noise: %q", got)
	}
}
