package main

import (
	"bytes"
	"strings"
	"testing"

	"gecko/internal/model"
)

func TestRunVersion(t *testing.T) {
	var out, errb bytes.Buffer
	if code := run([]string{"--version"}, &out, &errb); code != 0 {
		t.Fatalf("exit = %d, want 0", code)
	}
	if got := strings.TrimSpace(out.String()); got != "gecko "+version {
		t.Fatalf("version output = %q", got)
	}
}

func TestRunRejectsUnknownCheck(t *testing.T) {
	var out, errb bytes.Buffer
	if code := run([]string{"check", "--only", "bogus"}, &out, &errb); code != 2 {
		t.Fatalf("exit = %d, want 2", code)
	}
	if !strings.Contains(errb.String(), "unknown check") {
		t.Fatalf("stderr = %q", errb.String())
	}
}

func TestRunRejectsUnknownCommand(t *testing.T) {
	var out, errb bytes.Buffer
	if code := run([]string{"nope"}, &out, &errb); code != 2 {
		t.Fatalf("exit = %d, want 2", code)
	}
}

func TestRunNoArgsPrintsUsage(t *testing.T) {
	var out, errb bytes.Buffer
	if code := run(nil, &out, &errb); code != 2 {
		t.Fatalf("exit = %d, want 2", code)
	}
	if !strings.Contains(errb.String(), "用法:") {
		t.Fatalf("usage missing: %q", errb.String())
	}
}

func TestMasking(t *testing.T) {
	if got := maskName("alice"); got != "al**" {
		t.Errorf("maskName(alice) = %q", got)
	}
	if got := maskName("root"); got != "root" {
		t.Errorf("maskName(root) = %q", got)
	}
	if got := maskName("_mbsetupuser"); got != "_mb**" {
		t.Errorf("maskName(_mbsetupuser) = %q", got)
	}
	if got := maskUserUID("alice(501)"); got != "al**(501)" {
		t.Errorf("maskUserUID = %q", got)
	}
	if got := maskHost("Example-Mac"); got != "Ex***" {
		t.Errorf("maskHost = %q", got)
	}
	if got := maskIP("192.0.2.56"); got != "192.0.**.**" {
		t.Errorf("maskIP = %q", got)
	}
	if got := maskAddr("192.0.2.56:18080"); got != "192.0.**.**:18080" {
		t.Errorf("maskAddr = %q", got)
	}
	if got := maskAddr("*:8899"); got != "*:8899" {
		t.Errorf("maskAddr wildcard = %q", got)
	}
	if got := maskAddr("[::]:22"); got != "[::]:22" {
		t.Errorf("maskAddr v6 wildcard = %q", got)
	}
}

func TestCheckResultText(t *testing.T) {
	if got := checkResultText(model.Check{Status: "skipped"}, model.Report{}); got != "skipped" {
		t.Errorf("skipped result = %q", got)
	}
	if got := checkResultText(model.Check{Status: "ok", High: 2, Info: 1}, model.Report{}); got != "high 2 info 1" {
		t.Errorf("counts result = %q", got)
	}
	if got := checkResultText(model.Check{Status: "ok"}, model.Report{}); got != "ok (0)" {
		t.Errorf("ok result = %q", got)
	}
	rep := model.Report{Posture: []model.PostureItem{{Name: "firewall", Status: "disabled"}, {Name: "sip", Status: "ok"}}}
	if got := checkResultText(model.Check{ID: "posture", Status: "ok"}, rep); got != "1 disabled" {
		t.Errorf("posture result = %q", got)
	}
}
