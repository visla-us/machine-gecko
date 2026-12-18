//go:build darwin

package check

import (
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	"gecko/internal/execx"
	"gecko/internal/model"
)

func runAccounts(r *runner) checkRun {
	res := checkRun{findings: []model.Finding{}}

	// Local users via dscl.
	out, _, err := execx.Run(4*time.Second, "dscl", ".", "-list", "/Users", "UniqueID")
	if err != nil {
		appendNote(&res.note, "dscl 不可用，无法枚举本地用户")
	} else {
		var localUsers []string
		for _, line := range strings.Split(out, "\n") {
			fields := strings.Fields(line)
			if len(fields) != 2 {
				continue
			}
			name := fields[0]
			uid, convErr := strconv.Atoi(fields[1])
			if convErr != nil {
				continue
			}
			if uid == 0 && name != "root" {
				res.findings = append(res.findings, finding(
					"accounts_login", "accounts_login.uid_zero", model.SeverityHigh,
					"存在非 root 的 UID 0 账号："+name,
					"UID 0 等同于 root 权限；除 root 外的 UID 0 账号通常是后门或严重配置错误，请立即核查。",
					map[string]any{"user": name, "uid": uid},
				))
			}
			if uid >= 500 && !strings.HasPrefix(name, "_") {
				localUsers = append(localUsers, fmt.Sprintf("%s(%d)", name, uid))
			}
		}
		if len(localUsers) > 0 {
			sort.Strings(localUsers)
			r.core.Accounts.LocalUsers = localUsers
			res.findings = append(res.findings, finding(
				"accounts_login", "accounts_login.local_users", model.SeverityInfo,
				fmt.Sprintf("本地登录用户：%d 个", len(localUsers)),
				"确认这些用户都是你有意创建的；不认识的非系统账号需要重点核查。",
				map[string]any{"users": localUsers},
			))
		}
	}

	// Admin group membership.
	if out, _, err := execx.Run(3*time.Second, "dscl", ".", "-read", "/Groups/admin", "GroupMembership"); err == nil {
		line := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(out), "GroupMembership:"))
		if members := strings.Fields(line); len(members) > 0 {
			sort.Strings(members)
			r.core.Accounts.AdminMembers = members
			res.findings = append(res.findings, finding(
				"accounts_login", "accounts_login.admin_members", model.SeverityInfo,
				fmt.Sprintf("管理员组成员：%d 个", len(members)),
				"这些账号拥有管理员权限；确认没有多余或陌生的成员。",
				map[string]any{"members": members},
			))
		}
	}

	// Guest account and automatic login.
	if out, _, err := execx.Run(3*time.Second, "defaults", "read", "/Library/Preferences/com.apple.loginwindow", "GuestEnabled"); err == nil {
		enabled := strings.TrimSpace(out) == "1"
		r.core.Accounts.GuestEnabled = &enabled
		if enabled {
			res.findings = append(res.findings, finding(
				"accounts_login", "accounts_login.guest_enabled", model.SeverityReview,
				"来宾账户已开启",
				"来宾账号允许任何人无需密码登录本机；个人开发机建议关闭。",
				map[string]any{"guest_enabled": true},
			))
		}
	}
	if out, _, err := execx.Run(3*time.Second, "defaults", "read", "/Library/Preferences/com.apple.loginwindow", "autoLoginUser"); err == nil {
		if user := strings.TrimSpace(out); user != "" {
			r.core.Accounts.AutoLoginUser = user
			res.findings = append(res.findings, finding(
				"accounts_login", "accounts_login.auto_login", model.SeverityReview,
				"已配置自动登录："+user,
				"自动登录会绕过登录密码，丢失或被盗的机器可以直接进入系统；建议关闭。",
				map[string]any{"user": user},
			))
		}
	}

	fs, note, readAny, nopasswd := sudoersFindings(r)
	res.findings = append(res.findings, fs...)
	appendNote(&res.note, note)
	r.core.Accounts.SudoersChecked = readAny
	r.core.Accounts.SudoersNopasswd = nopasswd
	res.findings = append(res.findings, loginHistoryFindings(r)...)
	r.stats["accounts_checked"] = 1
	return res
}
