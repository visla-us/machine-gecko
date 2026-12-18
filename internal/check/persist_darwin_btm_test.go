//go:build darwin

package check

import (
	"strings"
	"testing"

	"gecko/internal/execx"
	"gecko/internal/model"
)

// BTM can raise a system authorization dialog for a normal user, so a default
// run must not execute it: it is reported as a coverage gap instead.
func TestRunBTMSkippedWithoutRoot(t *testing.T) {
	if !execx.Available("sfltool") {
		t.Skip("sfltool not available")
	}
	r := &runner{home: t.TempDir(), stats: map[string]int{}}
	res := checkRun{findings: []model.Finding{}}
	runBTM(r, &res)

	if len(res.findings) != 0 {
		t.Fatalf("BTM produced findings without root: %+v", res.findings)
	}
	if !strings.Contains(res.note, "需要 root 权限") {
		t.Fatalf("note = %q, want a root-required coverage gap", res.note)
	}
	if _, ok := r.stats["btm_items"]; ok {
		t.Fatal("btm_items recorded even though BTM was not read")
	}
}
