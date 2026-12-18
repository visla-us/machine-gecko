//go:build darwin

package check

import (
	"strings"
)

// homeOfUser resolves the home directory of user via dscl.
func homeOfUser(user string) string {
	out, _, err := runCmd("dscl", ".", "-read", "/Users/"+user, "NFSHomeDirectory")
	if err != nil {
		return ""
	}
	line := strings.TrimSpace(out)
	if strings.HasPrefix(line, "NFSHomeDirectory:") {
		return strings.TrimSpace(strings.TrimPrefix(line, "NFSHomeDirectory:"))
	}
	return ""
}
