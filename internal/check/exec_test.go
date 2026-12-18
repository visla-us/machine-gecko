package check

import (
	"errors"
	"strings"
	"testing"
	"time"

	"gecko/internal/execx"
)

func TestTimeoutNoteReportsKilledCommands(t *testing.T) {
	configureExec(30*time.Second, nil)
	mark := len(policy.timedOut)
	policy.timedOut = append(policy.timedOut, "lsof", "lsof", "dpkg")

	note := timeoutNote(mark)
	if !strings.Contains(note, "3 条命令超时") {
		t.Fatalf("note = %q, want a count of timed-out commands", note)
	}
	if !strings.Contains(note, "30s") {
		t.Fatalf("note = %q, want the configured timeout", note)
	}
	if !strings.Contains(note, "lsof, dpkg") {
		t.Fatalf("note = %q, want deduplicated command names", note)
	}
	if got := timeoutNote(len(policy.timedOut)); got != "" {
		t.Fatalf("no new timeouts produced note %q", got)
	}

	configureExec(0, nil)
	if got := timeoutNote(0); got != "" {
		t.Fatalf("unbounded policy produced note %q", got)
	}
}

func TestCmdFailureKeepsCausesApart(t *testing.T) {
	configureExec(30*time.Second, nil)
	defer configureExec(0, nil)

	if got := cmdFailure(nil, ""); got != "" {
		t.Fatalf("no error produced %q", got)
	}
	if got := cmdFailure(execx.ErrTimeout, ""); !strings.Contains(got, "超时") {
		t.Fatalf("timeout classified as %q", got)
	}
	if got := cmdFailure(errors.New("exit status 1"), "Permission denied"); !strings.Contains(got, "权限不足") {
		t.Fatalf("permission failure classified as %q", got)
	}
	if got := cmdFailure(errors.New("exit status 1"), "boom"); !strings.Contains(got, "执行失败") {
		t.Fatalf("plain failure classified as %q", got)
	}
}

func TestStatsDeltaAndScannedFor(t *testing.T) {
	before := map[string]int{"processes": 10, "x": 1}
	after := map[string]int{"processes": 10, "x": 2, "y": 3}
	d := statsDelta(before, after)
	if len(d) != 2 || d["x"] != 2 || d["y"] != 3 {
		t.Fatalf("statsDelta = %v, want only changed counters", d)
	}
	if statsDelta(after, after) != nil {
		t.Fatal("unchanged stats must produce no delta")
	}

	r := &runner{stats: after, procs: make([]Proc, 7)}
	s := scannedFor("processes", before, r)
	if s["processes"] != 7 {
		t.Fatalf("processes counter = %d, want 7", s["processes"])
	}
	if s["x"] != 2 || s["y"] != 3 {
		t.Fatalf("scannedFor lost the check's own counters: %v", s)
	}
}
