package check

import (
	"strings"
	"time"

	"gecko/internal/execx"
	"gecko/internal/model"
)

// cmdText runs a command and returns trimmed stdout (falling back to stderr)
// and whether it succeeded.
func cmdText(timeout time.Duration, name string, args ...string) (string, bool) {
	out, errOut, err := execx.Run(timeout, name, args...)
	t := strings.TrimSpace(out)
	if t == "" {
		t = strings.TrimSpace(errOut)
	}
	if err != nil {
		return t, false
	}
	return t, true
}

func firstNonEmpty(a, b string) string {
	if strings.TrimSpace(a) != "" {
		return firstLine(a)
	}
	return b
}

// addPosture records a posture/hardening item. Posture is reported in the
// separate posture[] array, not as a security finding.
func (res *checkRun) addPosture(name, status, detail string) {
	res.posture = append(res.posture, model.PostureItem{Name: name, Status: status, Detail: detail})
}
