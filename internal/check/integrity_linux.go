//go:build linux

package check

import (
	"os"
	"strings"
	"time"

	"gecko/internal/execx"
	"gecko/internal/model"
)

func integrityPlatformFindings(r *runner, res *checkRun) []model.Finding {
	var out []model.Finding

	if data, err := os.ReadFile("/etc/ld.so.preload"); err == nil {
		var entries []string
		for _, line := range strings.Split(string(data), "\n") {
			s := strings.TrimSpace(line)
			if s == "" || strings.HasPrefix(s, "#") {
				continue
			}
			entries = append(entries, s)
		}
		if len(entries) > 0 {
			out = append(out, finding(
				"system_integrity", "system_integrity.ld_preload", model.SeverityHigh,
				"/etc/ld.so.preload 非空",
				"该文件会让所有动态链接程序预加载指定库，常被 rootkit 用于劫持系统调用；确认这些库都是你安装的。",
				map[string]any{"entries": entries},
			))
		}
	}

	out = append(out, packageVerifyFindings(r, res)...)
	return out
}

// packageVerifyFindings verifies installed package files against the package
// manager's records (dpkg -V or rpm -Va). Modified conffiles are expected and
// only counted; modified non-conffile files are reported.
func packageVerifyFindings(r *runner, res *checkRun) []model.Finding {
	if execx.Available("dpkg") {
		if _, err := os.Stat("/var/lib/dpkg/status"); err == nil {
			stdout, stderr, err := execx.Run(20*time.Second, "dpkg", "-V")
			if err != nil && strings.TrimSpace(stdout) == "" {
				msg := firstLine(stderr)
				if msg == "" {
					msg = firstLine(err.Error())
				}
				appendNote(&res.note, "dpkg -V 未完成: "+msg)
				return nil
			}
			return parseDpkgVerify(stdout, r.stats)
		}
	}
	if execx.Available("rpm") {
		hasDB := false
		for _, dir := range []string{"/var/lib/rpm", "/usr/lib/sysimage/rpm"} {
			if _, err := os.Stat(dir); err == nil {
				hasDB = true
				break
			}
		}
		if hasDB {
			// --nofiles would disable verification of every package-file
			// attribute. --noscripts avoids running package verify scripts.
			stdout, stderr, err := execx.Run(20*time.Second, "rpm", "-Va", "--nodigest", "--noscripts")
			if err != nil && strings.TrimSpace(stdout) == "" {
				msg := firstLine(stderr)
				if msg == "" {
					msg = firstLine(err.Error())
				}
				appendNote(&res.note, "rpm -Va 未完成: "+msg)
				return nil
			}
			return parseRpmVerify(stdout, r.stats)
		}
	}
	return nil
}
