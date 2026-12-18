//go:build darwin

package check

import "testing"

func TestParseTCC(t *testing.T) {
	out := "kTCCServiceAccessibility|com.example.editor|2\n" +
		"kTCCServiceAccessibility|com.apple.Terminal|2\n" +
		"kTCCServiceScreenCapture|com.example.recorder|2\n" +
		"malformed line\n"
	grants := parseTCC(out)
	if len(grants["kTCCServiceAccessibility"]) != 2 {
		t.Fatalf("accessibility grants = %v", grants["kTCCServiceAccessibility"])
	}
	if len(grants["kTCCServiceScreenCapture"]) != 1 {
		t.Fatalf("screen capture grants = %v", grants["kTCCServiceScreenCapture"])
	}
	if len(grants) != 2 {
		t.Fatalf("unexpected services: %v", grants)
	}
}
