//go:build darwin

package check

import "testing"

func TestParseMacRemoteLoginDisabled(t *testing.T) {
	cases := []struct {
		name        string
		out         string
		wantEnabled bool
		wantKnown   bool
	}{
		{"override enables sshd", `"com.openssh.sshd" => false`, true, true},
		{"override disables sshd", `"com.openssh.sshd" => true`, false, true},
		{"literal enabled", `"com.openssh.sshd" => enabled`, true, true},
		{"literal disabled", `"com.openssh.sshd" => disabled`, false, true},
		{"no override uses disabled default", `"com.apple.example" => false`, false, true},
		{"malformed override is unknown", `"com.openssh.sshd" => unexpected`, false, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			enabled, known := parseMacRemoteLoginDisabled(tc.out)
			if enabled != tc.wantEnabled || known != tc.wantKnown {
				t.Fatalf("got enabled=%v known=%v, want %v/%v", enabled, known, tc.wantEnabled, tc.wantKnown)
			}
		})
	}
}
