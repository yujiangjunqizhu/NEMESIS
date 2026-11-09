package server

import (
	"context"
	"encoding/json"
	"os"
	"testing"

	"github.com/yujiangjunqizhu/nemesis/db"
)

// TestWindowsObserveLive exercises runWindowsObservation against a real Windows
// host through the operator's external wrapper. It is opt-in: set
// NEMESIS_WIN_OBSERVE_CMD to the wrapper and NEMESIS_WIN_LIVE_PE to a PE file
// on this machine, then:
//
//	NEMESIS_WIN_OBSERVE_CMD=$PWD/scripts/windows/remote_observe.sh \
//	NEMESIS_WIN_HOST=user@windows-host \
//	NEMESIS_WIN_LIVE_PE=/path/to/notepad.exe \
//	go test ./server -run TestWindowsObserveLive -v -count=1
func TestWindowsObserveLive(t *testing.T) {
	wrapper := os.Getenv(winObserveEnv)
	target := os.Getenv("NEMESIS_WIN_LIVE_PE")
	if wrapper == "" || target == "" {
		t.Skip("需要 NEMESIS_WIN_OBSERVE_CMD 与 NEMESIS_WIN_LIVE_PE")
	}
	if st, err := os.Stat(target); err != nil || st.IsDir() {
		t.Fatalf("NEMESIS_WIN_LIVE_PE 不可用：%v", err)
	}
	if item := windowsObserveCapability(); !item.Available {
		t.Fatalf("能力卡应显示 Windows 可用：%+v", item)
	}

	probe := (&Server{}).runWindowsObservation(context.Background(),
		&db.Artifact{ID: 1, Path: target, Format: "pe"},
		&observeRequest{DurationMS: intp(20000), MaxEvents: intp(5)},
		[]observeBreakpoint{{Kind: "function", Name: "ntdll!RtlUserThreadStart"}})
	if probe.Status != "ok" {
		t.Fatalf("观察失败：%+v", probe)
	}

	var payload struct {
		Process struct {
			Outcome string `json:"outcome"`
		} `json:"process"`
		Events []struct {
			Symbol      string `json:"symbol"`
			LoadAddress string `json:"load_address"`
			Registers   []any  `json:"registers"`
		} `json:"events"`
	}
	if err := json.Unmarshal(probe.Payload, &payload); err != nil {
		t.Fatalf("payload 无法解析：%v", err)
	}
	if len(payload.Events) == 0 {
		t.Fatalf("没有断点事件：%s", probe.Payload)
	}
	if len(payload.Events[0].Registers) == 0 {
		t.Fatalf("事件没有寄存器：%s", probe.Payload)
	}
	t.Logf("outcome=%s symbol=%s address=%s registers=%d",
		payload.Process.Outcome, payload.Events[0].Symbol,
		payload.Events[0].LoadAddress, len(payload.Events[0].Registers))
}
