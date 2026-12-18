package redact

import (
	"strings"
	"testing"
	"unicode/utf8"
)

func TestStringRedactsSecrets(t *testing.T) {
	cases := []struct {
		name string
		in   string
		leak string
	}{
		{"bearer", "curl -H 'Authorization: Bearer abcdef1234567890xyz' https://x", "abcdef1234567890xyz"},
		{"env api key", "OPENAI_API_KEY=sk-abcdefghijklmnopqrstuvwxyz123456 node app.js", "sk-abcdefghijklmnopqrstuvwxyz123456"},
		{"github token", "token ghp_abcdefghijklmnopqrstuvwxyz0123456789", "ghp_abcdefghijklmnopqrstuvwxyz0123456789"},
		{"aws key", "AKIAABCDEFGHIJKLMNOP", "AKIAABCDEFGHIJKLMNOP"},
		{"jwt", "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U", "eyJhbGciOiJIUzI1NiJ9"},
		{"url creds", "postgres://user:supersecret@db.internal:5432/app", "supersecret"},
		{"flag value", "mytool --token s3cr3tvalue --port 8080", "s3cr3tvalue"},
		{"query token", "https://api.example.com/v1?access_token=abc123def&x=1", "abc123def"},
		{"private key", "-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEA\n-----END RSA PRIVATE KEY-----", "MIIEpAIBAAKCAQEA"},
		{"password env", "db_password=hunter2hidden", "hunter2hidden"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := String(tc.in)
			if strings.Contains(got, tc.leak) {
				t.Fatalf("secret leaked: %q -> %q", tc.in, got)
			}
		})
	}
}

func TestStringKeepsOrdinaryText(t *testing.T) {
	in := "/opt/homebrew/bin/node /Users/alice/app/server.js --port 3000"
	if got := String(in); got != in {
		t.Fatalf("ordinary text changed: %q -> %q", in, got)
	}
}

func TestCleanTruncatesByRunes(t *testing.T) {
	long := strings.Repeat("中", MaxRunes+50)
	got := Clean(long)
	if utf8.RuneCountInString(got) != MaxRunes+1 { // + "…"
		t.Fatalf("rune count = %d, want %d", utf8.RuneCountInString(got), MaxRunes+1)
	}
	if !strings.HasSuffix(got, "…") {
		t.Fatalf("missing ellipsis: %q", got)
	}
}

func TestEvidenceCleansNestedValues(t *testing.T) {
	ev := Evidence(map[string]any{
		"cmdline": "app --password=topsecret1",
		"clients": []string{"com.ok.app", "com.x?token=tok123"},
		"pid":     42,
		"ok":      true,
	})
	if strings.Contains(ev["cmdline"].(string), "topsecret1") {
		t.Fatalf("cmdline leaked: %v", ev["cmdline"])
	}
	clients := ev["clients"].([]string)
	if strings.Contains(clients[1], "tok123") {
		t.Fatalf("client leaked: %v", clients[1])
	}
	if ev["pid"].(int) != 42 || !ev["ok"].(bool) {
		t.Fatalf("scalar values changed: %v", ev)
	}
}
