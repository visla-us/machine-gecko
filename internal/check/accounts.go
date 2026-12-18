package check

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"gecko/internal/model"
)

var lastWeekday = regexp.MustCompile(`^(Mon|Tue|Wed|Thu|Fri|Sat|Sun)$`)

// parseLastLogins returns remote login entries from `last` output; local
// console/tty sessions are skipped. On macOS local ttys have no host field
// (the date follows the tty), while remote logins carry a host before the date.
func parseLastLogins(out string) []string {
	var remote []string
	for _, line := range strings.Split(out, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 3 {
			continue
		}
		if fields[0] == "reboot" || fields[0] == "shutdown" ||
			strings.HasPrefix(line, "wtmp") || strings.HasPrefix(line, "btmp") {
			continue
		}
		if lastWeekday.MatchString(fields[2]) {
			continue
		}
		host := fields[2]
		if host == "console" || host == "tty" || strings.HasPrefix(host, ":") || strings.HasPrefix(host, "tty") {
			continue
		}
		remote = append(remote, strings.Join(fields[:3], " ")+" "+strings.Join(fields[3:], " "))
	}
	return remote
}

func loginHistoryFindings(r *runner) []model.Finding {
	out, _, err := runCmd("last", "-n", "50")
	if err != nil || strings.TrimSpace(out) == "" {
		return nil
	}
	remote := parseLastLogins(out)
	total := len(remote)
	r.core.Accounts.RemoteLogins = total
	if total == 0 {
		return nil
	}
	if len(remote) > 10 {
		remote = remote[:10]
	}
	r.core.Accounts.RemoteLoginSamples = append([]string(nil), remote...)
	return []model.Finding{finding(
		"accounts_login", "accounts_login.remote_login_history", model.SeverityReview,
		fmt.Sprintf("登录历史中有 %d 条远程登录记录", total),
		"这些记录的来源主机不是本机终端。确认这些远程登录都是你本人或预期来源；若看到陌生 IP 或陌生用户名请立即排查。",
		map[string]any{"entries": remote},
	)}
}

// sudoersFindings scans /etc/sudoers and /etc/sudoers.d/* for NOPASSWD rules.
// Reads via sudo when --sudo is available; otherwise surfaces a note.
func sudoersFindings(r *runner) ([]model.Finding, string, bool, int) {
	var files []string
	if _, err := os.Stat("/etc/sudoers"); err == nil {
		files = append(files, "/etc/sudoers")
	}
	if entries, err := os.ReadDir("/etc/sudoers.d"); err == nil {
		for _, e := range entries {
			if !e.IsDir() {
				files = append(files, filepath.Join("/etc/sudoers.d", e.Name()))
			}
		}
	}

	var out []model.Finding
	readAny := false
	lastNote := ""
	for _, path := range files {
		if len(out) >= 10 {
			break
		}
		data, ok, note := r.readFilePriv(path, 256*1024)
		if !ok {
			if note != "" {
				lastNote = note
			}
			continue
		}
		readAny = true
		for i, line := range strings.Split(string(data), "\n") {
			s := strings.TrimSpace(line)
			if s == "" || strings.HasPrefix(s, "#") {
				continue
			}
			if strings.Contains(strings.ToUpper(s), "NOPASSWD") {
				r.core.Accounts.SudoersRules = append(r.core.Accounts.SudoersRules, filepath.Base(path)+":"+s)
				out = append(out, finding(
					"accounts_login", "accounts_login.sudo_nopasswd", model.SeverityReview,
					"sudoers 存在 NOPASSWD 规则："+filepath.Base(path),
					"该规则允许指定用户或组无需密码执行 sudo 命令，会放大账号被盗后的影响；确认这是有意配置。",
					map[string]any{"file": path, "line": i + 1, "rule": s},
				))
			}
		}
	}

	note := ""
	if !readAny && lastNote != "" {
		note = lastNote
	}
	return out, note, readAny, len(out)
}

type passwdEntry struct {
	Name  string
	UID   int
	Shell string
}

// parsePasswd parses /etc/passwd into entries and reports accounts with an
// empty password field.
func parsePasswd(data string) (entries []passwdEntry, emptyPassword []string) {
	for _, line := range strings.Split(data, "\n") {
		fields := strings.Split(line, ":")
		if len(fields) < 7 {
			continue
		}
		uid, err := strconv.Atoi(fields[2])
		if err != nil {
			continue
		}
		entries = append(entries, passwdEntry{Name: fields[0], UID: uid, Shell: fields[6]})
		if fields[1] == "" {
			emptyPassword = append(emptyPassword, fields[0])
		}
	}
	return entries, emptyPassword
}

// parseShadowEmpty reports accounts in /etc/shadow whose password hash is
// empty (not locked with ! or *).
func parseShadowEmpty(data string) []string {
	var out []string
	for _, line := range strings.Split(data, "\n") {
		fields := strings.Split(line, ":")
		if len(fields) < 2 || fields[0] == "" {
			continue
		}
		if fields[1] == "" {
			out = append(out, fields[0])
		}
	}
	return out
}

// parseGroupMembers returns "group:member" entries for the named groups.
func parseGroupMembers(data string, groups map[string]bool) []string {
	var out []string
	for _, line := range strings.Split(data, "\n") {
		fields := strings.Split(line, ":")
		if len(fields) < 4 || !groups[fields[0]] {
			continue
		}
		for _, m := range strings.Split(fields[3], ",") {
			m = strings.TrimSpace(m)
			if m != "" {
				out = append(out, fields[0]+":"+m)
			}
		}
	}
	return out
}

func interactiveShell(shell string) bool {
	switch filepath.Base(shell) {
	case "nologin", "false", "true", "sync", "shutdown", "halt":
		return false
	}
	return strings.HasPrefix(shell, "/")
}
