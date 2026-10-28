package server

import (
	"encoding/json"
	"net/http"
	"strconv"
	"strings"

	"github.com/yujiangjunqizhu/nemesis/db"
)

// =====================================================================
// 经验库 API
// =====================================================================
//
// 任务进入终态时 Manager 会异步提炼一次；这里的接口用于人工查看、检索、
// 强制重跑和反馈（确认/误报/使用）。经验只作为规划假设注入，不直接改
// finding 或 prompt。

func (s *Server) listLearnings(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	q := strings.TrimSpace(r.URL.Query().Get("q"))
	format := strings.TrimSpace(r.URL.Query().Get("format"))
	vuln := strings.TrimSpace(r.URL.Query().Get("vuln_class"))
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	if limit <= 0 {
		limit = 50
	}
	if limit > 200 {
		limit = 200
	}
	var taskID int64
	if t := strings.TrimSpace(r.URL.Query().Get("task_id")); t != "" {
		taskID, _ = strconv.ParseInt(t, 10, 64)
	}
	if q != "" || format != "" || vuln != "" || taskID > 0 {
		items, err := pg.SearchLearnings(db.LearningQuery{TaskID: taskID, Text: q, Format: format, VulnClass: vuln, Limit: limit})
		if err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		writeJSON(w, 200, map[string]any{"learnings": items, "count": len(items)})
		return
	}
	items, err := pg.ListLearnings(limit)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"learnings": items, "count": len(items)})
}

func (s *Server) getLearning(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, _ := pathInt(r, "id")
	l, err := pg.GetLearning(id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if l == nil {
		writeErr(w, 404, "经验不存在")
		return
	}
	writeJSON(w, 200, l)
}

func (s *Server) feedbackLearning(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, _ := pathInt(r, "id")
	var req struct {
		Signal string `json:"signal"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<16)).Decode(&req); err != nil {
		writeErr(w, 400, "无效的请求体")
		return
	}
	l, err := pg.FeedbackLearning(id, req.Signal)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if l == nil {
		writeErr(w, 404, "经验不存在")
		return
	}
	writeJSON(w, 200, l)
}

func (s *Server) distillTaskLearnings(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, _ := pathInt(r, "id")
	if id <= 0 {
		writeErr(w, 400, "无效的任务 id")
		return
	}
	created, reinforced, err := pg.DistillTaskLearnings(id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"status": "ok", "created": created, "reinforced": reinforced})
}
