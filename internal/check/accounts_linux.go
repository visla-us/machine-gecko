//go:build linux

package check

import (
	"errors"
	"fmt"
	"os"
	"sort"
	"strings"

	"gecko/internal/execx"
	"gecko/internal/model"
)

func runAccounts(r *runner) checkRun {
	res := checkRun{findings: []model.Finding{}}

	if data, err := os.ReadFile("/etc/passwd"); err == nil {
		entries, emptyPwd := parsePasswd(string(data))
		var users []string
		for _, e := range entries {
			if e.UID == 0 && e.Name != "root" {
				res.findings = append(res.findings, finding(
					"accounts_login", "accounts_login.uid_zero", model.SeverityHigh,
					"存在非 root 的 UID 0 账号："+e.Name,
					"UID 0 等同于 root 权限；除 root 外的 UID 0 账号通常是后门或严重配置错误，请立即核查。",
					map[string]any{"user": e.Name, "uid": e.UID},
				))
			}
			if e.UID >= 1000 && interactiveShell(e.Shell) {
				users = append(users, fmt.Sprintf("%s(%d)", e.Name, e.UID))
			}
		}
		for _, name := range emptyPwd {
			res.findings = append(res.findings, finding(
				"accounts_login", "accounts_login.empty_password", model.SeverityHigh,
				"/etc/passwd 中账号密码字段为空："+name,
				"/etc/passwd 的密码字段为空表示该账号可能无需密码即可登录；请立即核查。",
				map[string]any{"user": name},
			))
		}
		if len(users) > 0 {
			sort.Strings(users)
			r.core.Accounts.LocalUsers = users
			res.findings = append(res.findings, finding(
				"accounts_login", "accounts_login.local_users", model.SeverityInfo,
				fmt.Sprintf("本地登录用户：%d 个", len(users)),
				"确认这些用户都是你有意创建的；不认识的非系统账号需要重点核查。",
				map[string]any{"users": users},
			))
		}
	} else {
		appendNote(&res.note, "无法读取 /etc/passwd")
	}

	if data, ok, note := r.readFilePriv("/etc/shadow", 512*1024); ok {
		for _, name := range parseShadowEmpty(string(data)) {
			res.findings = append(res.findings, finding(
				"accounts_login", "accounts_login.empty_password", model.SeverityHigh,
				"/etc/shadow 中账号密码为空："+name,
				"/etc/shadow 的密码字段为空表示该账号可以无密码登录；请立即设置密码或锁定账号。",
				map[string]any{"user": name},
			))
		}
	} else {
		appendNote(&res.note, note)
	}

	if data, err := os.ReadFile("/etc/group"); err == nil {
		groups := parseGroupMembers(string(data), map[string]bool{
			"sudo": true, "wheel": true, "admin": true, "root": true,
		})
		if len(groups) > 0 {
			sort.Strings(groups)
			r.core.Accounts.AdminMembers = groups
			res.findings = append(res.findings, finding(
				"accounts_login", "accounts_login.admin_members", model.SeverityInfo,
				fmt.Sprintf("特权组成员：%d 个", len(groups)),
				"这些账号属于 sudo/wheel/admin 组；确认没有多余或陌生的成员。",
				map[string]any{"members": groups},
			))
		}
	}

	fs, note, readAny, nopasswd := sudoersFindings(r)
	res.findings = append(res.findings, fs...)
	appendNote(&res.note, note)
	r.core.Accounts.SudoersChecked = readAny
	r.core.Accounts.SudoersNopasswd = nopasswd
	res.findings = append(res.findings, loginHistoryFindings(r)...)
	failed, failedNote := failedLoginFindings(r)
	res.findings = append(res.findings, failed...)
	appendNote(&res.note, failedNote)
	r.stats["accounts_checked"] = 1
	return res
}

// failedLoginFindings reports failed login attempts from /var/log/btmp via
// lastb. Reading btmp normally requires root; without privilege a note is
// returned instead of pretending there were none.
func failedLoginFindings(r *runner) ([]model.Finding, string) {
	if _, err := os.Stat("/var/log/btmp"); err != nil {
		return nil, ""
	}
	if !execx.Available("lastb") {
		return nil, ""
	}
	out, errOut, err := r.runPriv("lastb", "-n", "50")
	if errors.Is(err, errNoPriv) {
		out, errOut, err = runCmd("lastb", "-n", "50")
	}
	if err != nil {
		lowerErr := strings.ToLower(errOut)
		if strings.Contains(lowerErr, "permission") || strings.Contains(lowerErr, "denied") || strings.Contains(lowerErr, "root") {
			return nil, "失败登录记录 (/var/log/btmp) 需要 sudo 读取（lastb；请在终端运行 sudo \"$(command -v gecko)\" check --json）"
		}
		return nil, ""
	}
	var entries []string
	for _, line := range strings.Split(out, "\n") {
		s := strings.TrimSpace(line)
		if s == "" || strings.HasPrefix(s, "btmp") || strings.HasPrefix(s, "wtmp") {
			continue
		}
		entries = append(entries, s)
	}
	r.core.Accounts.FailedLoginsRead = true
	r.core.Accounts.FailedLogins = len(entries)
	if len(entries) == 0 {
		return nil, ""
	}
	total := len(entries)
	if len(entries) > 10 {
		entries = entries[:10]
	}
	r.core.Accounts.FailedLoginSamples = append([]string(nil), entries...)
	return []model.Finding{finding(
		"accounts_login", "accounts_login.failed_login_history", model.SeverityReview,
		fmt.Sprintf("失败登录记录：%d 条", total),
		"lastb 记录了失败的登录尝试（/var/log/btmp）。少量可能是正常输错密码；大量来自陌生 IP 则可能是暴力破解，建议检查 SSH 暴露与密码强度。",
		map[string]any{"count": total, "entries": entries},
	)}, ""
}
