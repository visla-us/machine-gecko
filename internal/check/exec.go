package check

import (
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"gecko/internal/execx"
)

// execPolicy is the command policy for the current run.
//
// gecko does not bound commands by default: a command that hangs stays visible
// in the progress output instead of being killed and silently reducing
// coverage. A hard bound is opt-in (--timeout); a killed command is reported as
// a timeout, never as "unavailable", and the output captured before the kill is
// still returned to the caller.
type execPolicy struct {
	mu       sync.Mutex
	timeout  time.Duration
	onSlow   func(name string, elapsed time.Duration)
	timedOut []string
}

var policy execPolicy

// configureExec installs the command policy for the current run.
func configureExec(timeout time.Duration, onSlow func(string, time.Duration)) {
	policy.mu.Lock()
	defer policy.mu.Unlock()
	policy.timeout = timeout
	policy.onSlow = onSlow
	policy.timedOut = nil
}

// runCmd runs a read-only command under the current policy.
func runCmd(name string, args ...string) (string, string, error) {
	policy.mu.Lock()
	timeout := policy.timeout
	onSlow := policy.onSlow
	policy.mu.Unlock()

	out, errOut, err := execx.RunOpts(execx.Options{
		Timeout: timeout,
		OnSlow:  onSlow,
	}, name, args...)
	if errors.Is(err, execx.ErrTimeout) {
		policy.mu.Lock()
		policy.timedOut = append(policy.timedOut, name)
		policy.mu.Unlock()
	}
	return out, errOut, err
}

// timedOutMark returns the current number of timed-out commands.
func timedOutMark() int {
	policy.mu.Lock()
	defer policy.mu.Unlock()
	return len(policy.timedOut)
}

// cmdText runs a command and returns trimmed stdout (falling back to stderr)
// and whether it succeeded.
func cmdText(name string, args ...string) (string, bool) {
	out, errOut, err := runCmd(name, args...)
	t := strings.TrimSpace(out)
	if t == "" {
		t = strings.TrimSpace(errOut)
	}
	if err != nil {
		return t, false
	}
	return t, true
}

// timedOutSince returns the commands killed by --timeout after mark.
func timedOutSince(mark int) []string {
	policy.mu.Lock()
	defer policy.mu.Unlock()
	if mark < 0 || mark > len(policy.timedOut) {
		return nil
	}
	return append([]string(nil), policy.timedOut[mark:]...)
}

// timeoutNote renders a coverage note for commands killed by --timeout.
func timeoutNote(mark int) string {
	names := timedOutSince(mark)
	if len(names) == 0 {
		return ""
	}
	seen := map[string]bool{}
	var list []string
	for _, n := range names {
		if !seen[n] {
			seen[n] = true
			list = append(list, n)
		}
	}
	return fmt.Sprintf("%d 条命令超时（--timeout %s），结果可能不完整: %s",
		len(names), policy.timeout, strings.Join(list, ", "))
}

// isTimeout reports whether err is a --timeout kill.
func isTimeout(err error) bool { return errors.Is(err, execx.ErrTimeout) }

// cmdFailure classifies a failed command for a coverage note. A timeout, a
// permission failure and a plain failure must never collapse into one message.
func cmdFailure(err error, errOut string) string {
	if err == nil {
		return ""
	}
	if isTimeout(err) {
		return fmt.Sprintf("命令超时（--timeout %s）", policy.timeout)
	}
	msg := firstLine(errOut)
	if msg == "" {
		msg = firstLine(err.Error())
	}
	lower := strings.ToLower(msg)
	switch {
	case strings.Contains(lower, "permission"),
		strings.Contains(lower, "denied"),
		strings.Contains(lower, "not authorized"),
		strings.Contains(lower, "operation not permitted"):
		return "权限不足: " + msg
	}
	if msg == "" {
		return "执行失败"
	}
	return "执行失败: " + msg
}
