package server

import "testing"

// 工具 schema 的代码定义会继续加参数，而 SeedTool 只插不改。这个合并必须只补缺失
// 属性、保留用户改过的说明与默认值，否则升级后模型看不到新参数（report/artifact_ids
// 就这样在旧库里消失过）。
func TestMergeMissingProperties(t *testing.T) {
	dst := map[string]any{
		"type": "object",
		"properties": map[string]any{
			"summary": map[string]any{"type": "string", "description": "用户改过的说明"},
		},
	}
	src := map[string]any{
		"type": "object",
		"properties": map[string]any{
			"summary":      map[string]any{"type": "string", "description": "代码默认"},
			"report":       map[string]any{"type": "string"},
			"artifact_ids": map[string]any{"type": "array"},
		},
	}
	if !mergeMissingProperties(dst, src) {
		t.Fatal("应报告变更")
	}
	props := objectProperty(dst, "properties")
	if _, ok := props["report"]; !ok {
		t.Fatal("report 应被补上")
	}
	if _, ok := props["artifact_ids"]; !ok {
		t.Fatal("artifact_ids 应被补上")
	}
	if got := props["summary"].(map[string]any)["description"]; got != "用户改过的说明" {
		t.Fatalf("已有属性不该被覆盖，实际 %v", got)
	}
	if mergeMissingProperties(dst, src) {
		t.Fatal("第二次合并应无变更（幂等）")
	}
}
