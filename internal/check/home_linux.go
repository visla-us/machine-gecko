//go:build linux

package check

import (
	"os"
	"strings"
)

// homeOfUser resolves the home directory of user from /etc/passwd.
func homeOfUser(user string) string {
	data, err := os.ReadFile("/etc/passwd")
	if err != nil {
		return ""
	}
	for _, line := range strings.Split(string(data), "\n") {
		fields := strings.Split(line, ":")
		if len(fields) >= 6 && fields[0] == user {
			return fields[5]
		}
	}
	return ""
}
