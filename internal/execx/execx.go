// Package execx runs the fixed read-only system commands gecko depends on,
// with timeouts and a deterministic C locale.
package execx

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"time"
)

// Run executes name with args, bounded by timeout. Stdout and stderr are
// returned separately; err is non-nil when the command fails or times out.
func Run(timeout time.Duration, name string, args ...string) (string, string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	cmd := exec.CommandContext(ctx, name, args...)
	var out, errb bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &errb
	cmd.Env = append(os.Environ(), "LC_ALL=C", "LANG=C")

	err := cmd.Run()
	return out.String(), errb.String(), err
}

// Available reports whether name is found on PATH.
func Available(name string) bool {
	_, err := exec.LookPath(name)
	return err == nil
}
