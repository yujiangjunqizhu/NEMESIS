package server

import (
	"encoding/json"
	"net/http"
)

// =====================================================================
// 自我进化 API
// =====================================================================
//
// 自动模式（默认）：任务后提炼经验 → 生成提案 → 安全闸门通过即应用为
// prompt overlay。这里暴露查看、手动生成、回滚和开关；应用/回滚都不改
// 代码或 skills 文件，只改运行时提示覆盖。

func (s *Server) evolutionStatus(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	status, err := pg.EvolutionStatus()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	proposals, err := pg.ListEvolutionProposals(100)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	overlays, _ := pg.ActivePromptOverlays("all", 20)
	writeJSON(w, 200, map[string]any{
		"status":    status,
		"proposals": proposals,
		"overlays":  overlays,
	})
}

func (s *Server) evolutionGenerate(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	created, err := pg.GenerateEvolutionProposals(20)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	applied, err := pg.AutoPromoteDraftProposals()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"status": "ok", "created": created, "applied": applied})
}

func (s *Server) evolutionApply(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, _ := pathInt(r, "id")
	ok, err := pg.ApplyEvolutionProposal(id, false)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if !ok {
		writeErr(w, 409, "提案已应用或当前状态不可应用")
		return
	}
	writeJSON(w, 200, map[string]any{"status": "ok", "applied": true})
}

func (s *Server) evolutionRollback(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, _ := pathInt(r, "id")
	var req struct {
		Reason string `json:"reason"`
	}
	_ = json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<16)).Decode(&req)
	if req.Reason == "" {
		req.Reason = "人工回滚"
	}
	ok, err := pg.RollbackEvolutionProposal(id, req.Reason)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if !ok {
		writeErr(w, 409, "提案未应用或已回滚")
		return
	}
	writeJSON(w, 200, map[string]any{"status": "ok", "rolled_back": true})
}

func (s *Server) evolutionSetAuto(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	var req struct {
		Enabled bool `json:"enabled"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<16)).Decode(&req); err != nil {
		writeErr(w, 400, "无效的请求体")
		return
	}
	value := "1"
	if !req.Enabled {
		value = "0"
	}
	if err := pg.SetSetting("evolution_auto", value); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	status, _ := pg.EvolutionStatus()
	writeJSON(w, 200, map[string]any{"status": status})
}
