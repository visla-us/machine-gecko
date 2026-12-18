//go:build darwin

package check

import (
	"os"
	"path/filepath"
	"strings"
	"time"

	"gecko/internal/execx"
)

var remoteDesktopAppKeywords = []string{
	"teamviewer", "anydesk", "rustdesk", "vnc", "remote desktop",
	"chrome remote desktop", "jump desktop", "nomachine", "splashtop",
	"parsec", "screenconnect", "logmein",
}

// macRemoteLoginEnabled reports whether Remote Login (sshd) is enabled. On
// macOS 13+ launchd socket-activates sshd, so the process may not be running
// when no session is active; the launchd disabled-overrides list records the
// user's choice. known=false means the state could not be determined.
func macRemoteLoginEnabled() (enabled bool, known bool) {
	out, _, err := execx.Run(3*time.Second, "launchctl", "print-disabled", "system")
	if err != nil {
		return false, false
	}
	return parseMacRemoteLoginDisabled(out)
}

// parseMacRemoteLoginDisabled interprets launchctl's disabled override. A
// false value means sshd is not disabled (Remote Login is enabled); true means
// it is disabled. Do not infer the state from words elsewhere in the line.
func parseMacRemoteLoginDisabled(out string) (enabled bool, known bool) {
	for _, line := range strings.Split(out, "\n") {
		if !strings.Contains(line, `"com.openssh.sshd"`) {
			continue
		}
		parts := strings.SplitN(line, "=>", 2)
		if len(parts) != 2 {
			return false, false
		}
		value := strings.ToLower(strings.Trim(strings.TrimSpace(parts[1]), `"',;`))
		switch value {
		case "false", "0", "no", "enabled":
			return true, true
		case "true", "1", "yes", "disabled":
			return false, true
		default:
			return false, false
		}
	}
	// No override entry: sshd keeps its default (disabled) state.
	return false, true
}

// installedRemoteDesktopApps lists .app bundles in /Applications and
// ~/Applications whose names match known remote-desktop products.
func installedRemoteDesktopApps(home string) []string {
	var out []string
	for _, dir := range []string{"/Applications", filepath.Join(home, "Applications")} {
		entries, err := os.ReadDir(dir)
		if err != nil {
			continue
		}
		for _, e := range entries {
			lower := strings.ToLower(e.Name())
			if !strings.HasSuffix(lower, ".app") {
				continue
			}
			for _, kw := range remoteDesktopAppKeywords {
				if strings.Contains(lower, kw) {
					out = append(out, filepath.Join(dir, e.Name()))
					break
				}
			}
		}
	}
	return out
}
