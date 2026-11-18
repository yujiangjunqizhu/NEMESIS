package db

import (
	"errors"
	"testing"
)

func TestFindingCVSSRoundTrip(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer d.Close()

	task, err := d.CreateTask("cvss-test", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)

	id, err := d.AddFinding(task.ID, 0, "cvss-class", "cvss finding", "high", "summary", "evidence", "", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Exec(`DELETE FROM findings WHERE id=$1`, id)

	cv, err := d.GetFindingCVSS(id)
	if err != nil {
		t.Fatal(err)
	}
	if cv != nil {
		t.Fatalf("fresh finding already has CVSS: %+v", cv)
	}

	const vector = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
	if err := d.SetFindingCVSS(id, 9.8, vector); err != nil {
		t.Fatal(err)
	}
	cv, err = d.GetFindingCVSS(id)
	if err != nil || cv == nil {
		t.Fatalf("read back: %v %+v", err, cv)
	}
	if cv.Score != 9.8 || cv.Vector != vector {
		t.Fatalf("got %+v", cv)
	}

	// Upsert replaces both fields.
	if err := d.SetFindingCVSS(id, 5.0, ""); err != nil {
		t.Fatal(err)
	}
	cv, _ = d.GetFindingCVSS(id)
	if cv.Score != 5.0 || cv.Vector != "" {
		t.Fatalf("after update: %+v", cv)
	}

	// Deleting the finding cascades the CVSS row.
	if _, err := d.Exec(`DELETE FROM findings WHERE id=$1`, id); err != nil {
		t.Fatal(err)
	}
	if cv, _ := d.GetFindingCVSS(id); cv != nil {
		t.Fatalf("CVSS row survived finding deletion: %+v", cv)
	}
}

func TestFindingCVSSUnknownFinding(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer d.Close()
	if err := d.SetFindingCVSS(999999999, 5, ""); !errors.Is(err, ErrFindingCVSSNotFound) {
		t.Fatalf("err=%v, want ErrFindingCVSSNotFound", err)
	}
}
