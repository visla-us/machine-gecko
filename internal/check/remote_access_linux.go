//go:build linux

package check

// installedRemoteDesktopApps is macOS-only; Linux remote tools are detected
// through running processes and listeners instead.
func installedRemoteDesktopApps(home string) []string { return nil }

// macRemoteLoginEnabled is macOS-only.
func macRemoteLoginEnabled() (enabled bool, known bool) { return false, false }
