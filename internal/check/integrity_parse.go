package check

import (
	"strings"

	"gecko/internal/model"
)

var criticalPackageBins = map[string]bool{
	"/usr/bin/sudo":            true,
	"/usr/sbin/sshd":           true,
	"/usr/bin/ssh":             true,
	"/usr/bin/passwd":          true,
	"/usr/bin/su":              true,
	"/usr/sbin/useradd":        true,
	"/usr/sbin/usermod":        true,
	"/usr/bin/login":           true,
	"/usr/lib/systemd/systemd": true,
	"/lib/systemd/systemd":     true,
	"/sbin/init":               true,
	"/usr/bin/sshd":            true,
}

func parseDpkgVerify(out string, stats map[string]int) []model.Finding {
	var outFindings []model.Finding
	conffiles, modified := 0, 0
	for _, line := range strings.Split(out, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		isConf := false
		path := fields[1]
		if len(fields) >= 3 {
			if fields[1] == "c" {
				isConf = true
			}
			path = fields[len(fields)-1]
		}
		if isConf {
			conffiles++
			continue
		}
		// "?????????" means dpkg could not verify the file (no md5 record,
		// e.g. generated files under /boot); it is not evidence of tampering.
		if strings.Trim(fields[0], "?") == "" {
			if stats != nil {
				stats["dpkg_unverifiable"]++
			}
			continue
		}
		modified++
		if len(outFindings) >= 20 {
			continue
		}
		sev := model.SeverityReview
		if criticalPackageBins[path] {
			sev = model.SeverityHigh
		}
		outFindings = append(outFindings, finding(
			"system_integrity", "system_integrity.package_modified", sev,
			"系统包文件与安装记录不一致："+path,
			"dpkg -V 发现该已安装文件的内容/权限与包记录不符。确认是否由你手动替换或构建安装；若不是，请重新安装对应软件包或排查是否被篡改。",
			map[string]any{"path": path, "flags": fields[0], "tool": "dpkg"},
		))
	}
	if stats != nil {
		stats["dpkg_modified_files"] = modified
		stats["dpkg_conffile_modified"] = conffiles
	}
	return outFindings
}

func parseRpmVerify(out string, stats map[string]int) []model.Finding {
	var outFindings []model.Finding
	conffiles, modified := 0, 0
	for _, line := range strings.Split(out, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		path := fields[len(fields)-1]
		isConf := len(fields) >= 3 && fields[1] == "c"
		if isConf {
			conffiles++
			continue
		}
		modified++
		if len(outFindings) >= 20 {
			continue
		}
		sev := model.SeverityReview
		if criticalPackageBins[path] {
			sev = model.SeverityHigh
		}
		outFindings = append(outFindings, finding(
			"system_integrity", "system_integrity.package_modified", sev,
			"系统包文件与安装记录不一致："+path,
			"rpm -Va 发现该已安装文件的内容/权限与包记录不符。确认是否由你手动替换或构建安装；若不是，请重新安装对应软件包或排查是否被篡改。",
			map[string]any{"path": path, "flags": fields[0], "tool": "rpm"},
		))
	}
	if stats != nil {
		stats["rpm_modified_files"] = modified
		stats["rpm_conffile_modified"] = conffiles
	}
	return outFindings
}
