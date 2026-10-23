package db

import (
	"crypto/sha256"
	"encoding/hex"
	"testing"
)

// 观察结果会被两条路径重复解析（手动接口与会话面板轮询）。同一份载荷必须落到
// 同一行会话、同一批命中，否则刷新一次就多一份"新观察"。
func TestRuntimeSessionAndObservationAreIdempotent(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer d.Close()

	sum := sha256.Sum256([]byte("runtime-test"))
	sha := hex.EncodeToString(sum[:])
	var aid int64
	if err := d.QueryRow(
		`INSERT INTO artifacts(name,path,sha256) VALUES('t-runtime','/tmp/t-runtime',$1)
		 ON CONFLICT (sha256) DO UPDATE SET name=EXCLUDED.name RETURNING id`, sha).Scan(&aid); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.Exec(`DELETE FROM artifacts WHERE id=$1`, aid) })

	sess := &RuntimeSession{
		ArtifactID: aid, PayloadDigest: "digest-1", Slide: 0x1000,
		Arguments: []string{"AAAA"}, Outcome: "exited",
	}
	id1, err := d.SaveRuntimeSession(sess)
	if err != nil {
		t.Fatal(err)
	}
	id2, err := d.SaveRuntimeSession(sess)
	if err != nil {
		t.Fatal(err)
	}
	if id1 != id2 {
		t.Fatalf("同一载荷摘要应复用会话：%d != %d", id1, id2)
	}

	o := &Observation{SessionID: id1, ArtifactID: aid, Sequence: 0, TargetName: "main"}
	if err := d.AddObservation(o); err != nil {
		t.Fatal(err)
	}
	if err := d.AddObservation(o); err != nil {
		t.Fatal(err)
	}

	sessions, err := d.ListRuntimeSessions(aid, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(sessions) != 1 || sessions[0].ObservationCount != 1 {
		t.Fatalf("应只有 1 个会话、1 条命中，实际 %+v", sessions)
	}
	obs, err := d.ListObservations(aid, 10, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(obs) != 1 || obs[0].TargetName != "main" {
		t.Fatalf("命中记录不符合预期：%+v", obs)
	}
}