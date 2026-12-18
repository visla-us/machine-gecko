//go:build darwin

package check

import (
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"gecko/internal/execx"
	"gecko/internal/model"
)

// runPeriodic scans /etc/periodic/{daily,weekly,monthly} scripts for
// non-root ownership, loose permissions and suspicious content.
func runPeriodic(r *runner, res *checkRun) {
	scanned := 0
	for _, sub := range []string{"daily", "weekly", "monthly"} {
		dir := filepath.Join("/etc/periodic", sub)
		entries, err := os.ReadDir(dir)
		if err != nil {
			continue
		}
		for _, e := range entries {
			if e.IsDir() || scanned >= 200 {
				continue
			}
			path := filepath.Join(dir, e.Name())
			info, err := os.Stat(path)
			if err != nil || info.IsDir() {
				continue
			}
			scanned++
			flagged := false
			data, readErr := os.ReadFile(path)
			if readErr == nil && len(data) <= 256*1024 {
				for i, line := range strings.Split(string(data), "\n") {
					sev, reason := shellRCLineRisk(line)
					if sev == "" {
						continue
					}
					r.addPersistenceItem(model.PersistenceItem{
						Kind:       "periodic",
						Name:       e.Name(),
						Scope:      "system",
						Path:       path,
						Schedule:   sub,
						Flagged:    true,
						FlagReason: reason,
					})
					res.findings = append(res.findings, finding(
						"persistence", "persistence.suspicious_periodic_script", sev,
						fmt.Sprintf("可疑的 periodic 脚本：%s 第 %d 行", path, i+1),
						"该行被判定为「"+reason+"」，会在 "+sub+" 周期任务中执行。",
						map[string]any{"file": path, "line": i + 1, "line_text": line, "reason": reason},
					))
					flagged = true
					break
				}
			}
			if flagged {
				continue
			}
			reason := ""
			if st, ok := info.Sys().(*syscall.Stat_t); ok && st.Uid != 0 {
				reason = fmt.Sprintf("文件所有者不是 root (uid %d)", st.Uid)
			}
			if mode := info.Mode().Perm(); mode&0o022 != 0 && reason == "" {
				reason = fmt.Sprintf("文件权限 %04o 可被非 root 用户写入", mode)
			}
			if reason != "" {
				r.addPersistenceItem(model.PersistenceItem{
					Kind:       "periodic",
					Name:       e.Name(),
					Scope:      "system",
					Path:       path,
					Schedule:   sub,
					Flagged:    true,
					FlagReason: reason,
				})
				res.findings = append(res.findings, finding(
					"persistence", "persistence.suspicious_periodic_script", model.SeverityReview,
					"可疑的 periodic 脚本："+path,
					"该脚本位于 /etc/periodic/"+sub+"，但"+reason+"，可能被非 root 用户植入或篡改。",
					map[string]any{"file": path, "reason": reason},
				))
			}
		}
	}
	r.stats["periodic_scanned"] = scanned
}

// loginwindowDomain is the system-wide preference domain for LoginHook and
// LogoutHook. The absolute path keeps the result independent of who runs
// gecko: `defaults read com.apple.loginwindow` without a path reads the
// current user's domain, which under sudo is root's.
const loginwindowDomain = "/Library/Preferences/com.apple.loginwindow"

// runLoginHooks reports legacy LoginHook / LogoutHook settings.
func runLoginHooks(r *runner, res *checkRun) {
	for _, key := range []string{"LoginHook", "LogoutHook"} {
		out, _, err := runCmd("defaults", "read", loginwindowDomain, key)
		if err != nil {
			// Fall back to the bare domain for setups that keep the key in a
			// per-user domain.
			out, _, err = runCmd("defaults", "read", "com.apple.loginwindow", key)
			if err != nil {
				continue
			}
		}
		hook := strings.TrimSpace(out)
		if hook == "" {
			continue
		}
		sev, reason := evaluateCommand(hook, r.home)
		if sev == "" {
			sev = model.SeverityReview
			if sus, why := suspiciousPath(hook, r.home); sus {
				reason = why
			} else {
				reason = "登录钩子脚本"
			}
		}
		r.addPersistenceItem(model.PersistenceItem{
			Kind:       "login_hook",
			Name:       key,
			Scope:      "system",
			Program:    hook,
			Flagged:    true,
			FlagReason: reason,
		})
		res.findings = append(res.findings, finding(
			"persistence", "persistence.suspicious_login_hook", sev,
			"已配置 "+key+"："+hook,
			key+" 会在每次登录/注销时执行；确认这是你或公司 IT 有意配置的脚本。",
			map[string]any{"key": key, "hook": hook, "reason": reason},
		))
	}
}

type btmItem struct {
	name        string
	typ         string
	disposition string
	url         string
	exe         string
}

// parseBTM parses `sfltool dumpbtm` output into background-task items.
func parseBTM(out string) []btmItem {
	var items []btmItem
	var cur *btmItem
	flush := func() {
		if cur != nil {
			items = append(items, *cur)
			cur = nil
		}
	}
	for _, line := range strings.Split(out, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "#") && strings.HasSuffix(trimmed, ":") {
			flush()
			cur = &btmItem{}
			continue
		}
		if cur == nil {
			continue
		}
		idx := strings.Index(trimmed, ":")
		if idx < 0 {
			continue
		}
		key := strings.TrimSpace(trimmed[:idx])
		val := strings.TrimSpace(trimmed[idx+1:])
		if val == "(null)" {
			val = ""
		}
		switch key {
		case "Name":
			cur.name = val
		case "Type":
			cur.typ = val
		case "Disposition":
			cur.disposition = val
		case "URL":
			cur.url = val
		case "Executable Path":
			cur.exe = val
		}
	}
	flush()
	return items
}

func btmURLPath(u string) string {
	if strings.HasPrefix(u, "file://") {
		if parsed, err := url.Parse(u); err == nil {
			return parsed.Path
		}
		return strings.TrimPrefix(u, "file://")
	}
	return u
}

// runBTM inspects macOS Background Task Management items whose type is a
// login/background agent and whose URL or executable points to a suspicious
// location. The full BTM list also includes apps and quicklook plugins, which
// are ignored here.
//
// BTM is a root-tier check. As a normal user `sfltool dumpbtm` can raise a
// system authorization dialog, and a default run must never interrupt the user
// or wait for an answer it cannot receive. It therefore runs only when gecko is
// already root, or through `sudo -n` when --sudo is available; otherwise it is
// reported as a coverage gap.
func runBTM(r *runner, res *checkRun) {
	if !execx.Available("sfltool") {
		appendNote(&res.note, "sfltool 不可用，未检查后台任务 (BTM)")
		return
	}
	if !r.isRoot && !r.priv {
		appendNote(&res.note, "后台任务 (BTM) 需要 root 权限，未检查")
		return
	}
	out, errOut, err := r.runPriv("sfltool", "dumpbtm")
	if err != nil && strings.TrimSpace(out) == "" {
		appendNote(&res.note, "后台任务 (BTM) 未检查: "+cmdFailure(err, errOut))
		return
	}
	if err != nil {
		// Keep what was captured before the failure: a partial list is still
		// evidence, and the gap is reported instead of hidden.
		appendNote(&res.note, "后台任务 (BTM) 结果可能不完整: "+cmdFailure(err, errOut))
	}
	items := parseBTM(out)
	r.stats["btm_items"] = len(items)
	seen := map[string]bool{}
	for _, it := range items {
		typLower := strings.ToLower(it.typ)
		isAgent := strings.Contains(typLower, "agent") ||
			strings.Contains(typLower, "daemon") ||
			strings.Contains(typLower, "login item")
		if !isAgent {
			continue
		}
		dispLower := strings.ToLower(it.disposition)
		if strings.Contains(dispLower, "disabled") || !strings.Contains(dispLower, "enabled") {
			continue
		}
		path := btmURLPath(it.url)
		if path == "" {
			path = it.exe
		}
		if path == "" || !strings.HasPrefix(path, "/") {
			continue
		}
		sus, reason := suspiciousPath(path, r.home)
		if !sus && it.exe != "" {
			if s2, r2 := suspiciousPath(it.exe, r.home); s2 {
				sus, reason, path = true, r2, it.exe
			}
		}
		key := path + "|" + it.name
		if seen[key] {
			continue
		}
		seen[key] = true
		name := it.name
		if name == "" {
			name = filepath.Base(path)
		}
		// Record non-OS enabled background items in the inventory so humans and
		// LLMs can inspect all third-party BTM entries, not only rule hits.
		if sus || !strings.HasPrefix(path, "/System/") {
			prog := it.exe
			if prog == "" {
				prog = path
			}
			r.addPersistenceItem(model.PersistenceItem{
				Kind:       "btm",
				Name:       name,
				Path:       path,
				Program:    prog,
				Flagged:    sus,
				FlagReason: reason,
			})
		}
		if !sus {
			continue
		}
		res.findings = append(res.findings, finding(
			"persistence", "persistence.suspicious_btm_item", model.SeverityHigh,
			"可疑的后台登录项："+name,
			"macOS 后台任务 (BTM) 中已启用的登录项/后台代理指向可疑位置（"+reason+"）。确认这是你或已知工具注册的。",
			map[string]any{
				"name":        name,
				"type":        it.typ,
				"disposition": it.disposition,
				"url":         it.url,
				"path":        path,
				"exe":         it.exe,
				"reason":      reason,
			},
		))
	}
}
