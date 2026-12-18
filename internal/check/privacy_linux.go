//go:build linux

package check

func runPrivacy(r *runner) checkRun {
	return skipped("Linux 不使用 macOS TCC 权限库，本项不适用")
}
