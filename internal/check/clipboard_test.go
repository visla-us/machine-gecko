package check

import (
	"os"
	"path/filepath"
	"testing"

	"gecko/internal/model"
)

func TestClassifyClipboardTool(t *testing.T) {
	cases := []struct {
		name    string
		wantLbl string
		wantCat string
	}{
		{"Maccy.app", "Maccy", "manager"},
		{"Maccy", "Maccy", "manager"},
		{"Paste.app", "Paste", "manager"},
		{"Paste Helper", "Paste", "manager"},
		{"PastePal.app", "PastePal", "manager"},
		{"CopyClip 2.app", "CopyClip", "manager"},
		{"copyq", "CopyQ", "manager"},
		{"gpaste-daemon", "GPaste", "manager"},
		{"xfce4-clipman", "Clipman", "manager"},
		{"Raycast.app", "Raycast", "launcher"},
		{"Alfred 5.app", "Alfred", "launcher"},
		{"BetterTouchTool", "BetterTouchTool", "launcher"},
		// Negative cases — must NOT false-match "paste" or similar substrings.
		{"pbpaste", "", ""},
		{"wl-paste", "", ""},
		{"paste-script", "", ""},
		{"xclip", "", ""},
		{"Finder.app", "", ""},
	}
	for _, tc := range cases {
		lbl, cat := classifyClipboardTool(tc.name)
		if lbl != tc.wantLbl || cat != tc.wantCat {
			t.Errorf("classifyClipboardTool(%q) = (%q, %q), want (%q, %q)", tc.name, lbl, cat, tc.wantLbl, tc.wantCat)
		}
	}
}

func TestClipboardWatcherReason(t *testing.T) {
	cases := []struct {
		exe      string
		cmd      string
		elapsed  int64
		wantHit  bool
		wantHigh bool
	}{
		{"/usr/bin/wl-paste", "wl-paste --watch cliphist store", 120, true, false},
		{"/usr/bin/pbpaste", "pbpaste", 1, false, false},
		{"/usr/bin/pbpaste", "pbpaste", 30, true, false},
		{"/usr/bin/xclip", "xclip -selection clipboard -o", 15, true, false},
		{"/usr/bin/xclip", "xclip -selection clipboard -i", 15, false, false},
		{"/bin/sh", "sh -c 'while true; do pbpaste; sleep 1; done'", 2, true, true},
		{"/usr/bin/python3", "python3 -c 'import pyperclip, time\nwhile True:\n  pyperclip.paste()\n  time.sleep(2)'", 1, true, true},
		{"/usr/bin/osascript", "osascript -e 'the clipboard'", 10, true, false},
		{"/usr/bin/grep", "grep -rn pbpaste .", 30, false, false},
		{"/bin/zsh", "zsh -c 'echo hello'", 30, false, false},
	}
	for _, tc := range cases {
		reason, high := clipboardWatcherReason(tc.exe, tc.cmd, tc.elapsed)
		if (reason != "") != tc.wantHit || high != tc.wantHigh {
			t.Errorf("clipboardWatcherReason(%q, %q, %d) = (%q, %v), want hit=%v high=%v",
				tc.exe, tc.cmd, tc.elapsed, reason, high, tc.wantHit, tc.wantHigh)
		}
	}
}

func TestCollectClipboardHistoryMetadataOnlyAndPermissions(t *testing.T) {
	dir := t.TempDir()
	strictFile := filepath.Join(dir, "Storage.sqlite")
	looseFile := filepath.Join(dir, "copyq_tab_01.dat")
	subDir := filepath.Join(dir, "ignored_dir")

	if err := os.WriteFile(strictFile, []byte("secret-clipboard-entry"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(looseFile, []byte("loose-entry"), 0o644); err != nil {
		t.Fatal(err)
	}
	// Explicitly enforce modes in case umask modified them.
	if err := os.Chmod(strictFile, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(looseFile, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(subDir, 0o700); err != nil {
		t.Fatal(err)
	}

	got := collectClipboardHistory([]clipboardHistorySpec{
		{Tool: "Maccy", Pattern: strictFile},
		{Tool: "CopyQ", Pattern: filepath.Join(dir, "copyq_tab_*.dat"), IsGlob: true},
		{Tool: "Ignored", Pattern: subDir},
		{Tool: "Missing", Pattern: filepath.Join(dir, "missing.db")},
	})
	if len(got) != 2 {
		t.Fatalf("expected 2 history files, got %d: %+v", len(got), got)
	}
	// Sorted by Tool: CopyQ then Maccy.
	if got[0].Tool != "CopyQ" || !got[0].LoosePerm || got[0].Mode != "0644" || got[0].SizeBytes != int64(len("loose-entry")) {
		t.Errorf("unexpected CopyQ entry: %+v", got[0])
	}
	if got[1].Tool != "Maccy" || got[1].LoosePerm || got[1].Mode != "0600" || got[1].SizeBytes != int64(len("secret-clipboard-entry")) {
		t.Errorf("unexpected Maccy entry: %+v", got[1])
	}
}

func TestRunClipboardEmitsInventoryAndFindings(t *testing.T) {
	home := t.TempDir()
	r := &runner{
		home: home,
		procs: []Proc{
			{PID: 100, PPID: 1, Exe: "/Applications/Maccy.app/Contents/MacOS/Maccy", Args: "/Applications/Maccy.app/Contents/MacOS/Maccy", ElapsedSec: 3600},
			{PID: 101, PPID: 1, Exe: "/Applications/Raycast.app/Contents/MacOS/Raycast", Args: "/Applications/Raycast.app/Contents/MacOS/Raycast", ElapsedSec: 7200},
			{PID: 200, PPID: 100, Exe: "/bin/sh", Args: "sh -c 'while true; do pbpaste; sleep 1; done'", ElapsedSec: 12},
		},
		procByPID: map[int]Proc{
			100: {PID: 100, PPID: 1, Exe: "/Applications/Maccy.app/Contents/MacOS/Maccy"},
		},
		stats: map[string]int{},
	}

	res := runClipboard(r)
	if len(r.core.Clipboard.Running) != 2 {
		t.Fatalf("expected 2 running clipboard tools, got %+v", r.core.Clipboard.Running)
	}
	// Managers are ordered before launchers.
	if r.core.Clipboard.Running[0].Name != "Maccy" || r.core.Clipboard.Running[0].Category != "manager" {
		t.Errorf("expected Maccy manager first, got %+v", r.core.Clipboard.Running[0])
	}
	if r.core.Clipboard.Running[1].Name != "Raycast" || r.core.Clipboard.Running[1].Category != "launcher" {
		t.Errorf("expected Raycast launcher second, got %+v", r.core.Clipboard.Running[1])
	}
	if len(r.core.Clipboard.Watchers) != 1 || r.core.Clipboard.Watchers[0].PID != 200 {
		t.Fatalf("expected 1 watcher (pid 200), got %+v", r.core.Clipboard.Watchers)
	}

	var hasManagerInfo, hasWatcherHigh bool
	for _, f := range res.findings {
		if f.Kind == "clipboard.manager_running" && f.Severity == model.SeverityInfo {
			hasManagerInfo = true
		}
		if f.Kind == "clipboard.watcher_process" && f.Severity == model.SeverityHigh {
			hasWatcherHigh = true
		}
	}
	if !hasManagerInfo {
		t.Errorf("expected clipboard.manager_running info finding, got %+v", res.findings)
	}
	if !hasWatcherHigh {
		t.Errorf("expected clipboard.watcher_process high finding, got %+v", res.findings)
	}
	if r.stats["clipboard_running"] != 2 || r.stats["clipboard_watchers"] != 1 {
		t.Errorf("unexpected stats: %+v", r.stats)
	}
}
