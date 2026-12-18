//go:build linux

package check

import "testing"

func TestParseSSListeners(t *testing.T) {
	out := "LISTEN 0 4096 127.0.0.1:3000 0.0.0.0:* users:((\"node\",pid=123,fd=20))\n" +
		"LISTEN 0 128 0.0.0.0:22 0.0.0.0:* users:((\"sshd\",pid=456,fd=3))\n" +
		"LISTEN 0 128 [::]:22 [::]:*\n"
	lis := parseSSListeners(out)
	if len(lis) != 3 {
		t.Fatalf("got %d listeners, want 3: %+v", len(lis), lis)
	}
	if lis[0].Host != "127.0.0.1" || lis[0].Port != 3000 || lis[0].PID != 123 || lis[0].Command != "node" {
		t.Errorf("unexpected first listener: %+v", lis[0])
	}
	if lis[1].Host != "0.0.0.0" || lis[1].Port != 22 || lis[1].PID != 456 || lis[1].Command != "sshd" {
		t.Errorf("unexpected second listener: %+v", lis[1])
	}
	if lis[2].Host != "::" || lis[2].Port != 22 || lis[2].PID != 0 {
		t.Errorf("unexpected third listener: %+v", lis[2])
	}
}
