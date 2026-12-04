package server

import (
	"encoding/json"
	"testing"
)

// REA 7 reports the per-item checks under `checks`; releases before 7 used
// `scope_checks`. Both must yield the same relevant set, or the workbench's
// environment panel renders empty and a missing engine goes unnoticed.
func TestREADoctorReportReadsChecksFromEitherField(t *testing.T) {
	const common = `[
	  {"name":"node","ok":true,"classification":"healthy","detail":"24.22.3"},
	  {"name":"ghidra","ok":false,"classification":"missing_analysis_engine","detail":"GHIDRA_INSTALL_DIR is not set"},
	  {"name":"registration:codex","ok":false,"classification":"config_drift","detail":"~/.codex/config.toml"},
	  {"name":"skill:identity","ok":false,"classification":"config_drift","detail":"missing"}
	]`
	for name, body := range map[string]string{
		"rea7": `{"healthy":false,"environment_healthy":false,"checks":` + common + `}`,
		"pre7": `{"healthy":false,"environment_healthy":false,"scope_checks":` + common + `}`,
	} {
		var rep reaDoctorReport
		if err := json.Unmarshal([]byte(body), &rep); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		var got []string
		for _, c := range rep.scopeChecks() {
			if reaDoctorCheckRelevant(c.Name) {
				got = append(got, c.Name)
			}
		}
		if len(got) != 2 || got[0] != "node" || got[1] != "ghidra" {
			t.Fatalf("%s: relevant checks = %v, want [node ghidra]", name, got)
		}
		if ghidra := rep.scopeChecks()[1]; ghidra.OK || ghidra.Classification != "missing_analysis_engine" {
			t.Fatalf("%s: ghidra check = %+v", name, ghidra)
		}
	}
}
