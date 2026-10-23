package server

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"log"
	"net/http"
	"strconv"
	"strings"

	"github.com/yujiangjunqizhu/nemesis/db"
)

// =====================================================================
// 运行观察的结构化落库
// =====================================================================
//
// REA 的 observe_native_calls 结果里，事件同时带 file_address（静态地址）和
// load_address（运行时地址）。之前平台只把它当一段会话文本回显，于是：
//   - 刷新后观察结果不可查询；
//   - 静态函数和运行时命中之间没有可编程的连接；
//   - 每个调用方都要自己解 PIE slide（实测智能体会在这上面反复试错）。
//
// 这里把结果拆成「会话 + 命中」两行存下来，slide 由平台算好。
// 解析用独立的窄结构体：REA 的 schema 增加字段时，未建模的部分直接忽略，不炸面板。

type reaObservePayload struct {
	Target struct {
		Architecture string            `json:"architecture"`
		Arguments    []string          `json:"arguments"`
		Environment  map[string]string `json:"environment"`
		WorkingDir   *string           `json:"working_directory"`
		LaunchID     struct {
			ModulePath string `json:"module_path"`
			ModuleUUID string `json:"module_uuid"`
		} `json:"launch_identity"`
	} `json:"target"`
	Debugger struct {
		Path    string  `json:"path"`
		Version *string `json:"version"`
	} `json:"debugger"`
	Process struct {
		PID        int     `json:"pid"`
		Outcome    string  `json:"outcome"`
		ExitStatus *int    `json:"exit_status"`
		ElapsedMS  float64 `json:"elapsed_ms"`
	} `json:"process"`
	Breakpoints []struct {
		Locations []struct {
			LoadAddress string  `json:"load_address"`
			FileAddress *string `json:"file_address"`
		} `json:"locations"`
	} `json:"breakpoints"`
	Events []struct {
		Sequence        int     `json:"sequence"`
		ElapsedMS       float64 `json:"elapsed_ms"`
		ThreadID        int     `json:"thread_id"`
		BreakpointIndex int     `json:"breakpoint_index"`
		LoadAddress     string  `json:"load_address"`
		FileAddress     *string `json:"file_address"`
		Module          *string `json:"module"`
		Symbol          *string `json:"symbol"`
		Selector        *string `json:"selector"`
		ReceiverClass   *string `json:"receiver_class"`
		Registers       []struct {
			Name  string `json:"name"`
			Value string `json:"value"`
		} `json:"registers"`
		Backtrace []struct {
			LoadAddress string  `json:"load_address"`
			FileAddress *string `json:"file_address"`
			Module      *string `json:"module"`
			Symbol      *string `json:"symbol"`
		} `json:"backtrace"`
	} `json:"events"`
}

// parseHexVA accepts the "0x..." form REA emits. Anything else is "unknown".
func parseHexVA(s string) (int64, bool) {
	s = strings.TrimSpace(s)
	if s == "" {
		return 0, false
	}
	if strings.HasPrefix(s, "0x") || strings.HasPrefix(s, "0X") {
		s = s[2:]
	}
	v, err := strconv.ParseUint(s, 16, 64)
	if err != nil {
		return 0, false
	}
	return int64(v), true
}

func deref(p *string) string {
	if p == nil {
		return ""
	}
	return *p
}

// persistObservePayload stores one observation run and its hits. Idempotent:
// the session is keyed by the payload digest, hits by (session, sequence) — the
// conversation panel re-parses the same payload on every poll.
func (s *Server) persistObservePayload(artifactID int64, payload json.RawMessage, evidenceID string) {
	if artifactID <= 0 || len(payload) == 0 || s.m == nil || s.m.pg == nil {
		return
	}
	var p reaObservePayload
	if err := json.Unmarshal(payload, &p); err != nil {
		return
	}
	sum := sha256.Sum256(payload)
	digest := hex.EncodeToString(sum[:])

	// slide = load - file。任意一个既有静态地址又能解析的断点位置都行；LLDB 默认
	// 关 ASLR，多数情况下是 0，但不要假设。
	var slide int64
	for _, bp := range p.Breakpoints {
		for _, loc := range bp.Locations {
			load, okL := parseHexVA(loc.LoadAddress)
			file, okF := parseHexVA(deref(loc.FileAddress))
			if okL && okF {
				slide = load - file
				break
			}
		}
		if slide != 0 {
			break
		}
	}

	var wd string
	if p.Target.WorkingDir != nil {
		wd = *p.Target.WorkingDir
	}
	var pid *int
	if p.Process.PID > 0 {
		v := p.Process.PID
		pid = &v
	}
	dbg := p.Debugger.Path
	if p.Debugger.Version != nil && *p.Debugger.Version != "" {
		dbg = *p.Debugger.Version
	}
	sess := &db.RuntimeSession{
		ArtifactID:    artifactID,
		EvidenceID:    evidenceID,
		PayloadDigest: digest,
		PID:           pid,
		Architecture:  p.Target.Architecture,
		ModulePath:    p.Target.LaunchID.ModulePath,
		ModuleUUID:    p.Target.LaunchID.ModuleUUID,
		Slide:         slide,
		Arguments:     p.Target.Arguments,
		Environment:   p.Target.Environment,
		WorkingDir:    wd,
		Debugger:      dbg,
		Outcome:       p.Process.Outcome,
		ExitStatus:    p.Process.ExitStatus,
		ElapsedMS:     int64(p.Process.ElapsedMS),
	}
	sid, err := s.m.pg.SaveRuntimeSession(sess)
	if err != nil {
		log.Printf("[reverse] 保存运行会话失败 artifact=%d: %v", artifactID, err)
		return
	}

	for _, e := range p.Events {
		o := &db.Observation{
			SessionID:       sid,
			ArtifactID:      artifactID,
			Sequence:        e.Sequence,
			BreakpointIndex: e.BreakpointIndex,
			TargetName:      firstNonEmpty(deref(e.Symbol), deref(e.Selector), ""),
			Module:          deref(e.Module),
			ElapsedMS:       int64(e.ElapsedMS),
			ReceiverClass:   deref(e.ReceiverClass),
		}
		if v, ok := parseHexVA(deref(e.FileAddress)); ok {
			o.StaticVA = &v
		}
		if v, ok := parseHexVA(e.LoadAddress); ok {
			o.RuntimeVA = &v
		}
		if e.ThreadID > 0 {
			tid := e.ThreadID
			o.ThreadID = &tid
		}
		if len(e.Registers) > 0 {
			if b, mErr := json.Marshal(e.Registers); mErr == nil {
				o.Registers = b
			}
		}
		if len(e.Backtrace) > 0 {
			if b, mErr := json.Marshal(e.Backtrace); mErr == nil {
				o.Backtrace = b
			}
		}
		if err := s.m.pg.AddObservation(o); err != nil {
			log.Printf("[reverse] 保存观察命中失败 artifact=%d seq=%d: %v", artifactID, e.Sequence, err)
		}
	}
}

// reverseRuntimeArtifact returns the persisted runs for an artifact plus the
// per-symbol hit counts the structure view badges with.
//
// ?static_va=&size= narrows the observation list to one function's address range
// (the bridge from "this function" to "what did it do at runtime").
func (s *Server) reverseRuntimeArtifact(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, _ := pathInt(r, "id")
	staticVA, _ := strconv.ParseInt(r.URL.Query().Get("static_va"), 0, 64)
	size, _ := strconv.ParseInt(r.URL.Query().Get("size"), 0, 64)

	sessions, err := pg.ListRuntimeSessions(id, 20)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	obs, err := pg.ListObservations(id, 300, staticVA, size)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	hits := map[string]int{}
	for _, o := range obs {
		if o.TargetName != "" {
			hits[o.TargetName]++
		}
	}
	// nil 切片会序列化成 null，前端按数组用会直接炸；空状态也给空数组。
	if sessions == nil {
		sessions = []*db.RuntimeSession{}
	}
	if obs == nil {
		obs = []*db.Observation{}
	}
	writeJSON(w, 200, map[string]any{
		"sessions":     sessions,
		"observations": obs,
		"hits":         hits,
	})
}