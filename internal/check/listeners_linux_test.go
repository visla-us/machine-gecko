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

func TestParseSSOutbound(t *testing.T) {
	out := "LISTEN 0 128 0.0.0.0:22 0.0.0.0:* users:((\"sshd\",pid=1,fd=3))\n" +
		"ESTAB 0 0 192.0.2.10:51234 93.184.216.34:443 users:((\"curl\",pid=456,fd=5))\n" +
		"ESTAB 0 0 [::1]:50000 [::1]:8080 users:((\"node\",pid=789,fd=9))\n"
	conns := parseSSOutbound(out)
	if len(conns) != 2 {
		t.Fatalf("got %d conns, want 2: %+v", len(conns), conns)
	}
	if conns[0].PID != 456 || conns[0].Command != "curl" || conns[0].RemoteHost != "93.184.216.34" {
		t.Fatalf("conn[0] = %+v", conns[0])
	}
	if conns[1].PID != 789 || conns[1].RemoteHost != "::1" {
		t.Fatalf("conn[1] = %+v", conns[1])
	}
}
