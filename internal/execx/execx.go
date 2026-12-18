// Package execx runs the fixed read-only system commands gecko depends on,
// with a deterministic C locale.
//
// Commands are NOT bounded by default. A command that hangs stays visible in
// the caller's progress output instead of being killed and silently reducing
// coverage. Callers that want a hard bound pass Options.Timeout; a killed
// command returns ErrTimeout together with whatever output it produced, so the
// caller can report a timeout instead of pretending the command was missing.
package execx

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"time"
)

// ErrTimeout reports that a command was killed because it exceeded Options.Timeout.
var ErrTimeout = errors.New("command timed out")

// Cadence for slow-command reporting when Options does not override it.
const (
	DefaultSlowAfter    = 10 * time.Second
	DefaultSlowInterval = 10 * time.Second
)

// Options controls one command execution.
type Options struct {
	// Timeout bounds the wall-clock runtime. Zero or negative means no bound.
	Timeout time.Duration
	// OnSlow, when set, is called while the command is still running. It never
	// interrupts the command; it exists so a long-running command is visible
	// instead of looking like a hang.
	OnSlow func(name string, elapsed time.Duration)
	// SlowAfter and SlowInterval override the OnSlow cadence.
	SlowAfter    time.Duration
	SlowInterval time.Duration
}

// RunOpts executes name with args. Stdout and stderr are returned separately;
// err is non-nil when the command fails or exceeds Options.Timeout. Output
// captured before a timeout is returned as-is.
func RunOpts(o Options, name string, args ...string) (string, string, error) {
	ctx := context.Background()
	var cancel context.CancelFunc
	if o.Timeout > 0 {
		ctx, cancel = context.WithTimeout(ctx, o.Timeout)
		defer cancel()
	}

	cmd := exec.CommandContext(ctx, name, args...)
	var out, errb bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &errb
	cmd.Env = append(os.Environ(), "LC_ALL=C", "LANG=C")
	if o.Timeout > 0 {
		// A killed parent can leave a grandchild holding the output pipes;
		// bound the wait so an expired timeout always returns promptly.
		cmd.WaitDelay = 2 * time.Second
	}

	done := make(chan struct{})
	if o.OnSlow != nil {
		after := o.SlowAfter
		if after <= 0 {
			after = DefaultSlowAfter
		}
		interval := o.SlowInterval
		if interval <= 0 {
			interval = DefaultSlowInterval
		}
		start := time.Now()
		go func() {
			timer := time.NewTimer(after)
			defer timer.Stop()
			for {
				select {
				case <-done:
					return
				case <-timer.C:
					o.OnSlow(name, time.Since(start))
					timer.Reset(interval)
				}
			}
		}()
	}

	err := cmd.Run()
	close(done)
	if err != nil && o.Timeout > 0 && ctx.Err() != nil {
		return out.String(), errb.String(), fmt.Errorf("%w after %s: %s", ErrTimeout, o.Timeout, name)
	}
	return out.String(), errb.String(), err
}

// Available reports whether name is found on PATH.
func Available(name string) bool {
	_, err := exec.LookPath(name)
	return err == nil
}
