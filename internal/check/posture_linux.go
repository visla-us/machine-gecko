//go:build linux

package check

import (
	"errors"
	"os"
	"strings"
	"time"

	"gecko/internal/execx"
	"gecko/internal/model"
)

func runPosture(r *runner) checkRun {
	res := checkRun{findings: []model.Finding{}}

	// SELinux
	if execx.Available("getenforce") {
		out, ok := cmdText(3*time.Second, "getenforce")
		switch {
		case !ok:
			res.addPosture("selinux", "unknown", firstNonEmpty(out, "getenforce 执行失败"))
		case strings.EqualFold(strings.TrimSpace(out), "Enforcing"):
			res.addPosture("selinux", "ok", "enforcing")
		case strings.EqualFold(strings.TrimSpace(out), "Permissive"),
			strings.EqualFold(strings.TrimSpace(out), "Disabled"):
			res.addPosture("selinux", "disabled", strings.ToLower(strings.TrimSpace(out)))
		default:
			res.addPosture("selinux", "unknown", firstLine(out))
		}
	} else if _, err := os.Stat("/sys/fs/selinux"); err == nil {
		res.addPosture("selinux", "unknown", "检测到 /sys/fs/selinux，但 getenforce 不可用")
	} else {
		res.addPosture("selinux", "unknown", "未检测到 SELinux")
	}

	// AppArmor
	if data, err := os.ReadFile("/sys/module/apparmor/parameters/enabled"); err == nil {
		if strings.TrimSpace(string(data)) == "Y" {
			res.addPosture("apparmor", "ok", "enabled")
		} else {
			res.addPosture("apparmor", "disabled", "disabled")
		}
	} else {
		res.addPosture("apparmor", "unknown", "未检测到 AppArmor")
	}

	// Firewall (ufw when present). `ufw status` needs root.
	if execx.Available("ufw") {
		out, errOut, err := r.runPriv(5*time.Second, "ufw", "status")
		switch {
		case errors.Is(err, errNoPriv):
			res.addPosture("firewall", "unknown", "查看 ufw 状态需要 root 权限（请在终端运行 sudo \"$(command -v gecko)\" check --json）")
		case err != nil:
			msg := firstLine(errOut)
			if msg == "" {
				msg = firstLine(err.Error())
			}
			res.addPosture("firewall", "unknown", firstNonEmpty(msg, "ufw status 执行失败"))
		case strings.Contains(strings.ToLower(out), "status: active"):
			res.addPosture("firewall", "ok", "active")
		case strings.Contains(strings.ToLower(out), "status: inactive"):
			res.addPosture("firewall", "disabled", "inactive")
		default:
			res.addPosture("firewall", "unknown", firstLine(out))
		}
	} else {
		res.addPosture("firewall", "unknown", "未检测到 ufw")
	}

	r.stats["posture_items"] = len(res.posture)
	return res
}
