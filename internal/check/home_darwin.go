//go:build darwin

package check

import (
	"strings"
	"time"

	"gecko/internal/execx"
)

// homeOfUser resolves the home directory of user via dscl.
func homeOfUser(user string) string {
	out, _, err := execx.Run(3*time.Second, "dscl", ".", "-read", "/Users/"+user, "NFSHomeDirectory")
	if err != nil {
		return ""
	}
	line := strings.TrimSpace(out)
	if strings.HasPrefix(line, "NFSHomeDirectory:") {
		return strings.TrimSpace(strings.TrimPrefix(line, "NFSHomeDirectory:"))
	}
	return ""
}
