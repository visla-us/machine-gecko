package check

import (
	"strings"

	"gecko/internal/model"
)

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
