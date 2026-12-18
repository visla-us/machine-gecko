package execx

import (
	"errors"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestRunWithoutTimeout(t *testing.T) {
	out, _, err := RunOpts(Options{}, "sh", "-c", "printf hello")
	if err != nil {
		t.Fatalf("err = %v", err)
	}
	if out != "hello" {
		t.Fatalf("out = %q, want hello", out)
	}
}

func TestRunTimeoutReturnsErrTimeoutAndPartialOutput(t *testing.T) {
	out, _, err := RunOpts(Options{Timeout: 150 * time.Millisecond}, "sh", "-c", "printf partial; sleep 5")
	if !errors.Is(err, ErrTimeout) {
		t.Fatalf("err = %v, want ErrTimeout", err)
	}
	if !strings.Contains(out, "partial") {
		t.Fatalf("output captured before the kill was lost: %q", out)
	}
}

func TestRunOptsReportsSlowCommands(t *testing.T) {
	var calls int32
	_, _, err := RunOpts(Options{
		OnSlow:       func(string, time.Duration) { atomic.AddInt32(&calls, 1) },
		SlowAfter:    50 * time.Millisecond,
		SlowInterval: 50 * time.Millisecond,
	}, "sh", "-c", "sleep 0.3")
	if err != nil {
		t.Fatalf("err = %v", err)
	}
	if atomic.LoadInt32(&calls) == 0 {
		t.Fatal("OnSlow was never called for a slow command")
	}
}

func TestRunOptsSlowReportDoesNotInterrupt(t *testing.T) {
	start := time.Now()
	out, _, err := RunOpts(Options{
		OnSlow:       func(string, time.Duration) {},
		SlowAfter:    20 * time.Millisecond,
		SlowInterval: 20 * time.Millisecond,
	}, "sh", "-c", "sleep 0.2; printf done")
	if err != nil || out != "done" {
		t.Fatalf("out = %q, err = %v", out, err)
	}
	if time.Since(start) < 150*time.Millisecond {
		t.Fatal("command was cut short by the slow reporter")
	}
}

func TestAvailable(t *testing.T) {
	if !Available("sh") {
		t.Fatal("sh should be on PATH")
	}
	if Available("gecko-definitely-not-a-command") {
		t.Fatal("unknown command reported as available")
	}
}
