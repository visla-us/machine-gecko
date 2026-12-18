//go:build darwin

package check

import "testing"

func TestParseEtime(t *testing.T) {
	cases := map[string]int64{
		"05":          5,
		"13:22":       13*60 + 22,
		"02:11:33":    2*3600 + 11*60 + 33,
		"30-19:10:10": 30*86400 + 19*3600 + 10*60 + 10,
	}
	for in, want := range cases {
		if got := parseEtime(in); got != want {
			t.Errorf("parseEtime(%q) = %d, want %d", in, got, want)
		}
	}
}

func TestParsePS(t *testing.T) {
	out := "    1     0     0 30-19:10:10 /sbin/launchd\n" +
		"   90     1     0 02:11:33 /usr/libexec/logd\n" +
		"  162     1   501    13:22 /Applications/My App.app/Contents/MacOS/My App\n"
	procs := parsePS(out)
	if len(procs) != 3 {
		t.Fatalf("got %d procs, want 3", len(procs))
	}
	if procs[0].PID != 1 || procs[0].PPID != 0 || procs[0].UID != 0 || procs[0].Exe != "/sbin/launchd" || procs[0].ElapsedSec != 30*86400+19*3600+610 {
		t.Errorf("unexpected first proc: %+v", procs[0])
	}
	if procs[1].Exe != "/usr/libexec/logd" || procs[1].ElapsedSec != 2*3600+11*60+33 {
		t.Errorf("unexpected second proc: %+v", procs[1])
	}
	if procs[2].Exe != "/Applications/My App.app/Contents/MacOS/My App" || procs[2].ElapsedSec != 13*60+22 {
		t.Errorf("unexpected third proc: %+v", procs[2])
	}

	full := "    1     0     0 52-14:54:20   0.1 442:52.71  15040 /sbin/launchd\n" +
		"  200     1   501    01:10:00  12.5  10:05.10 102400 /Applications/My App.app/Contents/MacOS/My App\n"
	fp := parsePS(full)
	if len(fp) != 2 {
		t.Fatalf("full ps got %d procs, want 2", len(fp))
	}
	if fp[0].CPUTimeSec != 442*60+52 || fp[0].RSSKB != 15040 || fp[0].CPUPct != 0.1 {
		t.Errorf("unexpected full[0]: %+v", fp[0])
	}
	if fp[1].Exe != "/Applications/My App.app/Contents/MacOS/My App" || fp[1].CPUTimeSec != 10*60+5 || fp[1].RSSKB != 102400 {
		t.Errorf("unexpected full[1]: %+v", fp[1])
	}
}
