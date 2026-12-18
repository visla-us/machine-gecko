package check

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"gecko/internal/model"
)

// interpKind returns the interpreter kind for path, or "" when path is not a
// known interpreter.
func interpKind(path string) string {
	base := strings.ToLower(filepath.Base(path))
	switch base {
	case "sh", "bash", "zsh", "dash", "ksh", "fish":
		return base
	case "python", "python3", "perl", "ruby", "node", "deno", "bun", "pwsh", "osascript":
		return base
	}
	if strings.HasPrefix(base, "python3.") {
		return "python3"
	}
	return ""
}

// inlineCode reports whether args ask the interpreter to run inline code.
func inlineCode(kind string, args []string) bool {
	for _, a := range args {
		switch kind {
		case "sh", "bash", "zsh", "dash", "ksh":
			if a == "-c" || (strings.HasPrefix(a, "-") && !strings.HasPrefix(a, "--") && strings.Contains(a[1:], "c")) {
				return true
			}
		case "osascript":
			if a == "-e" {
				return true
			}
		case "python", "python3", "perl", "ruby", "node", "deno", "bun", "pwsh":
			if a == "-c" || a == "-e" || a == "--eval" || a == "-p" {
				return true
			}
		}
	}
	return false
}

// expandHome expands a leading ~/ against home.
func expandHome(p, home string) string {
	if home == "" {
		return p
	}
	if p == "~" {
		return home
	}
	if strings.HasPrefix(p, "~/") {
		return filepath.Join(home, p[2:])
	}
	return p
}

// scriptArg returns the script path an interpreter was asked to run, or ""
// for inline code, module mode (-m) or when no script argument is present.
// argv[0] is the interpreter itself.
func scriptArg(kind string, argv []string) string {
	if len(argv) < 2 {
		return ""
	}
	rest := argv[1:]
	switch kind {
	case "python", "python3":
		for i := 0; i < len(rest); i++ {
			a := rest[i]
			switch {
			case a == "-m" || a == "-c":
				return ""
			case a == "-W" || a == "-X":
				i++
			case strings.HasPrefix(a, "-"):
				continue
			default:
				return a
			}
		}
	case "sh", "bash", "zsh", "dash", "ksh", "fish":
		for _, a := range rest {
			if a == "-c" || (strings.HasPrefix(a, "-") && !strings.HasPrefix(a, "--") && strings.Contains(a[1:], "c")) {
				return ""
			}
			if strings.HasPrefix(a, "-") {
				continue
			}
			return a
		}
	case "perl", "ruby":
		for _, a := range rest {
			if a == "-e" || a == "-E" {
				return ""
			}
			if strings.HasPrefix(a, "-") {
				continue
			}
			return a
		}
	case "node", "deno", "bun":
		for i := 0; i < len(rest); i++ {
			a := rest[i]
			switch {
			case a == "-e" || a == "--eval" || a == "-p" || a == "--print":
				return ""
			case a == "-r" || a == "--require" || a == "--import":
				i++
			case strings.HasPrefix(a, "-"):
				continue
			default:
				return a
			}
		}
	case "osascript":
		for _, a := range rest {
			if a == "-e" {
				return ""
			}
			if strings.HasPrefix(a, "-") {
				continue
			}
			return a
		}
	}
	return ""
}

// evaluateLaunch decides whether a startup entry deserves a finding. It
// returns ("", "") for entries that look ordinary.
func evaluateLaunch(program string, args []string, home string) (severity, reason string) {
	if program == "" {
		return "", ""
	}
	if strings.ToLower(filepath.Base(program)) == "env" {
		i := 0
		for i < len(args) && (strings.HasPrefix(args[i], "-") || strings.Contains(args[i], "=")) {
			i++
		}
		if i >= len(args) {
			return "", ""
		}
		program = args[i]
		args = args[i+1:]
	}
	if sus, why := suspiciousPath(program, home); sus {
		return model.SeverityHigh, why
	}
	kind := interpKind(program)
	if kind == "" {
		return "", ""
	}
	if inlineCode(kind, args) {
		return model.SeverityHigh, "解释器执行内联代码"
	}
	for _, a := range args {
		if a == "" || strings.HasPrefix(a, "-") {
			continue
		}
		if sus, why := suspiciousPath(a, home); sus {
			return model.SeverityHigh, why
		}
		break
	}
	return model.SeverityReview, "解释器执行脚本"
}

// parseCronLine splits a user crontab line into its schedule and command.
func parseCronLine(line string) (schedule, cmd string) {
	return parseCronLineMode(line, false)
}

// parseSystemCronLine parses /etc/crontab and /etc/cron.d entries, which add
// a user field between the schedule and the command.
func parseSystemCronLine(line string) (schedule, cmd string) {
	return parseCronLineMode(line, true)
}

// parseCronLineMode returns empty strings for comments, blank lines,
// environment assignments and malformed entries.
func parseCronLineMode(line string, system bool) (schedule, cmd string) {
	s := strings.TrimSpace(line)
	if s == "" || strings.HasPrefix(s, "#") {
		return "", ""
	}
	fields := strings.Fields(s)
	if len(fields) == 0 {
		return "", ""
	}
	if strings.HasPrefix(fields[0], "@") {
		start := 1
		if system {
			start = 2
		}
		if len(fields) <= start {
			return "", ""
		}
		return fields[0], strings.Join(fields[start:], " ")
	}
	if strings.Contains(fields[0], "=") {
		return "", "" // environment assignment
	}
	start := 5
	if system {
		start = 6
	}
	if len(fields) <= start {
		return "", ""
	}
	return strings.Join(fields[:5], " "), strings.Join(fields[start:], " ")
}

var (
	pipeToShell   = regexp.MustCompile(`(?i)\b(?:curl|wget)\b[^|;&\n]*\|\s*(?:sudo\s+)?(?:\S*/)?(?:ba|z|da|k)?sh\b`)
	base64Decode  = regexp.MustCompile(`(?i)\bbase64\s+(?:-d|-D|--decode)\b`)
	reverseShell  = regexp.MustCompile(`(?i)(?:/dev/(?:tcp|udp)/|\b(?:nc|ncat|netcat)\b[^;\n]*(?:\s-e\s|\s-c\s)|\bmkfifo\b[^;\n]*\b(?:nc|ncat|bash|sh)\b)`)
	scriptNotable = regexp.MustCompile(`(?i)(?:https?://\S+|\b(?:curl|wget|osascript|ssh|scp|nc|ncat|python3?)\b)`)
)

// resolveTargetScript finds the local script file executed by a launch entry or
// command (either directly as program or as the script argument to an interpreter).
func resolveTargetScript(program string, args []string, home string) string {
	program = expandHome(strings.Trim(program, `"'`), home)
	if program == "" {
		return ""
	}
	if strings.ToLower(filepath.Base(program)) == "env" {
		i := 0
		for i < len(args) && (strings.HasPrefix(args[i], "-") || strings.Contains(args[i], "=")) {
			i++
		}
		if i < len(args) {
			program = expandHome(strings.Trim(args[i], `"'`), home)
			args = args[i+1:]
		}
	}
	if kind := interpKind(program); kind != "" {
		argv := append([]string{program}, args...)
		if s := scriptArg(kind, argv); s != "" {
			s = expandHome(strings.Trim(s, `"'`), home)
			if filepath.IsAbs(s) {
				return s
			}
		}
		return ""
	}
	if filepath.IsAbs(program) {
		return program
	}
	return ""
}

// resolveCommandScript extracts a local script path from a shell command string
// (such as a cron or systemd ExecStart line).
func resolveCommandScript(cmd, home string) string {
	fields := strings.Fields(cmd)
	var clean []string
	for _, f := range fields {
		f = strings.TrimLeft(f, "-@+!:")
		if f == "" {
			continue
		}
		if len(clean) == 0 && strings.Contains(f, "=") && !strings.HasPrefix(f, "/") {
			continue
		}
		clean = append(clean, f)
	}
	if len(clean) == 0 {
		return ""
	}
	return resolveTargetScript(clean[0], clean[1:], home)
}

// inspectScriptFile reads a small text script (<= 128KB, non-binary) and
// extracts notable lines (URLs, download/remote commands, env injection,
// reverse shells) for LLM inspection and high-confidence rule signals.
func inspectScriptFile(path string) (hits []string, highReason string) {
	if path == "" || !filepath.IsAbs(path) {
		return nil, ""
	}
	info, err := os.Stat(path)
	if err != nil || info.IsDir() || info.Size() == 0 || info.Size() > 128*1024 {
		return nil, ""
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, ""
	}
	// Skip binary executables (Mach-O, ELF, etc.): check first 512 bytes for NUL.
	probe := data
	if len(probe) > 512 {
		probe = probe[:512]
	}
	for _, b := range probe {
		if b == 0 {
			return nil, ""
		}
	}
	const maxHits = 5
	for i, raw := range strings.Split(string(data), "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		matched := false
		if pipeToShell.MatchString(line) {
			if highReason == "" {
				highReason = "脚本内包含下载后管道执行 (curl/wget | sh)"
			}
			matched = true
		} else if shellEnvInject.MatchString(line) {
			if highReason == "" {
				highReason = "脚本内注入动态库环境变量 (DYLD/LD_PRELOAD)"
			}
			matched = true
		} else if reverseShell.MatchString(line) {
			if highReason == "" {
				highReason = "脚本内包含反弹 shell 特征"
			}
			matched = true
		} else if base64Decode.MatchString(line) || scriptNotable.MatchString(line) {
			matched = true
		}
		if matched && len(hits) < maxHits {
			hits = append(hits, fmt.Sprintf("L%d: %s", i+1, line))
		}
	}
	return hits, highReason
}

// globFiles returns the regular files matching pattern, sorted.
func globFiles(pattern string) []string {
	matches, err := filepath.Glob(pattern)
	if err != nil {
		return nil
	}
	var out []string
	for _, m := range matches {
		if info, err := os.Stat(m); err == nil && !info.IsDir() {
			out = append(out, m)
		}
	}
	sort.Strings(out)
	return out
}

const (
	maxPersistenceItems = 200
	maxAuthorizedKeys   = 100
)

// addPersistenceItem records a startup or scheduled-task entry in the factual
// inventory, capping the list so output stays bounded.
func (r *runner) addPersistenceItem(it model.PersistenceItem) {
	if len(r.core.Persistence.Items) >= maxPersistenceItems {
		r.core.Persistence.ItemsTruncated = true
		return
	}
	r.core.Persistence.Items = append(r.core.Persistence.Items, it)
}

// runCron scans the user crontab, /etc/crontab and /etc/cron.d for scheduled
// commands. Every entry is recorded in the inventory; suspicious ones also
// emit an offline rule finding.
//
// As root it reads every user's crontab file instead of `crontab -l`, which
// would only ever show root's own crontab.
func runCron(r *runner, res *checkRun) {
	type source struct {
		name    string
		content string
		system  bool
	}
	var sources []source
	failed := 0
	var userCrontabs []string
	if r.isRoot {
		userCrontabs = userCrontabFiles()
	}
	if len(userCrontabs) > 0 {
		for _, path := range userCrontabs {
			data, err := os.ReadFile(path)
			if err != nil {
				if !os.IsNotExist(err) {
					failed++
				}
				continue
			}
			sources = append(sources, source{
				name:    "crontab(" + filepath.Base(path) + ")",
				content: string(data),
			})
		}
	} else if out, errOut, err := runCmd("crontab", "-l"); err == nil {
		sources = append(sources, source{name: "user crontab", content: out})
	} else if !strings.Contains(strings.ToLower(errOut), "no crontab") {
		failed++
	}
	if data, err := os.ReadFile("/etc/crontab"); err == nil {
		sources = append(sources, source{name: "/etc/crontab", content: string(data), system: true})
	} else if !os.IsNotExist(err) {
		failed++
	}
	if entries, err := os.ReadDir("/etc/cron.d"); err == nil {
		for _, e := range entries {
			if e.IsDir() {
				continue
			}
			path := filepath.Join("/etc/cron.d", e.Name())
			if data, err := os.ReadFile(path); err == nil {
				sources = append(sources, source{name: path, content: string(data), system: true})
			} else if !os.IsNotExist(err) {
				failed++
			}
		}
	} else if !os.IsNotExist(err) {
		failed++
	}

	scanned := 0
	for _, src := range sources {
		scope := "user"
		if src.system {
			scope = "system"
		}
		for _, line := range strings.Split(src.content, "\n") {
			schedule, cmd := parseCronLine(line)
			if src.system {
				schedule, cmd = parseSystemCronLine(line)
			}
			if cmd == "" {
				continue
			}
			scanned++
			sev, reason := evaluateCommand(cmd, r.home)
			scriptPath := resolveCommandScript(cmd, r.home)
			scriptHits, scriptHigh := inspectScriptFile(scriptPath)
			if scriptHigh != "" && sev != model.SeverityHigh {
				sev = model.SeverityHigh
				reason = scriptHigh
			}
			r.addPersistenceItem(model.PersistenceItem{
				Kind:       "cron",
				Name:       src.name,
				Scope:      scope,
				Path:       src.name,
				Program:    cmd,
				Schedule:   schedule,
				ScriptHits: scriptHits,
				Flagged:    sev != "",
				FlagReason: reason,
			})
			if sev == "" {
				continue
			}
			ev := map[string]any{
				"source":   src.name,
				"schedule": schedule,
				"command":  cmd,
				"reason":   reason,
			}
			if len(scriptHits) > 0 {
				ev["script"] = scriptPath
				ev["script_hits"] = scriptHits
			}
			res.findings = append(res.findings, finding(
				"persistence", "persistence.suspicious_cron", sev,
				"可疑的定时任务（"+src.name+"）",
				"定时任务执行 "+cmd+"；判定原因："+reason+"。",
				ev,
			))
		}
	}
	r.stats["cron_entries_scanned"] = scanned
	r.stats["cron_sources_scanned"] = len(sources)
	r.stats["cron_sources_failed"] = failed
	if failed > 0 {
		appendNote(&res.note, fmt.Sprintf("%d 个 cron 来源无法读取，定时任务检查不完整", failed))
	}
}

func isSSHKeyType(f string) bool {
	return f == "ssh-rsa" || f == "ssh-ed25519" || f == "ssh-dss" ||
		strings.HasPrefix(f, "ecdsa-sha2-") || strings.HasPrefix(f, "sk-ssh-") || strings.HasPrefix(f, "sk-ecdsa-")
}

// parseAuthorizedKeyLine extracts key type, trailing comment and risky options
// from one authorized_keys line while never capturing the base64 key material.
func parseAuthorizedKeyLine(line string) (keyType, comment string, options []string) {
	fields := strings.Fields(line)
	keyType = "unknown"
	typeIdx := -1
	for i, f := range fields {
		if isSSHKeyType(f) {
			keyType = f
			typeIdx = i
			break
		}
	}
	// Fields after "<keyType> <base64-key>" are the optional comment. Only
	// extract it when a known key type and key body were actually located, so
	// malformed lines never leak key material into comment.
	if typeIdx >= 0 && typeIdx+2 < len(fields) {
		comment = strings.Join(fields[typeIdx+2:], " ")
	}
	prefix := line
	if typeIdx > 0 {
		prefix = strings.Join(fields[:typeIdx], " ")
	} else if typeIdx == 0 {
		prefix = ""
	}
	lower := strings.ToLower(prefix)
	for _, opt := range []string{"command=", "from=", "permitopen=", "tunnel="} {
		if strings.Contains(lower, opt) {
			options = append(options, strings.TrimSuffix(opt, "="))
		}
	}
	return keyType, comment, options
}

// runAuthorizedKeys inspects ~/.ssh/authorized_keys and authorized_keys2 for
// public keys and risky key options. Only metadata is reported, not key material.
func runAuthorizedKeys(r *runner, res *checkRun) {
	total := 0
	failed := 0
	for _, name := range []string{"authorized_keys", "authorized_keys2"} {
		path := filepath.Join(r.home, ".ssh", name)
		data, err := os.ReadFile(path)
		if err != nil {
			if !os.IsNotExist(err) {
				failed++
			}
			continue
		}
		if len(data) > 512*1024 {
			data = data[:512*1024]
		}
		count := 0
		types := map[string]int{}
		var options []string
		for _, line := range strings.Split(string(data), "\n") {
			s := strings.TrimSpace(line)
			if s == "" || strings.HasPrefix(s, "#") {
				continue
			}
			count++
			keyType, comment, keyOpts := parseAuthorizedKeyLine(s)
			types[keyType]++
			options = append(options, keyOpts...)
			if len(r.core.Persistence.AuthorizedKeys) < maxAuthorizedKeys {
				r.core.Persistence.AuthorizedKeys = append(r.core.Persistence.AuthorizedKeys, model.AuthorizedKeyItem{
					File:    path,
					KeyType: keyType,
					Comment: comment,
					Options: keyOpts,
				})
			}
		}
		if count == 0 {
			continue
		}
		total += count
		sev := model.SeverityInfo
		kind := "persistence.authorized_keys"
		if len(options) > 0 {
			sev = model.SeverityReview
			kind = "persistence.authorized_keys_options"
		}
		res.findings = append(res.findings, finding(
			"persistence", kind, sev,
			fmt.Sprintf("%s 有 %d 个 SSH 公钥", path, count),
			"authorized_keys 里的公钥可以免密 SSH 登录本机（需要 sshd 在运行）。确认这些公钥都是你自己的；带 command=/from= 等选项的公钥会限制或固定执行命令，也常被后门利用。",
			map[string]any{
				"file":      path,
				"count":     count,
				"key_types": types,
				"options":   options,
			},
		))
	}
	r.stats["ssh_authorized_keys"] = total
	r.core.Remote.AuthorizedKeys = total
	if failed > 0 {
		appendNote(&res.note, fmt.Sprintf("%d 个 authorized_keys 文件无法读取", failed))
	}
}

// evaluateCommand inspects a shell command used by cron or systemd.
func evaluateCommand(cmd, home string) (severity, reason string) {
	if strings.TrimSpace(cmd) == "" {
		return "", ""
	}
	if pipeToShell.MatchString(cmd) {
		return model.SeverityHigh, "下载后通过管道交给 shell 执行"
	}
	if base64Decode.MatchString(cmd) {
		return model.SeverityReview, "使用 base64 解码"
	}
	for _, f := range strings.Fields(cmd) {
		f = strings.TrimLeft(f, "-@+!:")
		f = strings.Trim(f, "\"'")
		if f == "" {
			continue
		}
		if strings.Contains(f, "=") && !strings.HasPrefix(f, "/") {
			continue
		}
		// Bare command names are resolved via PATH; only an explicit path
		// can prove the command lives somewhere suspicious.
		if strings.Contains(f, "/") {
			if sus, why := suspiciousPath(f, home); sus {
				return model.SeverityHigh, why
			}
		}
		break
	}
	return "", ""
}

// parseDesktopEntry parses Exec/Hidden from an XDG .desktop file.
func parseDesktopEntry(data string) (exec string, hidden bool) {
	for _, line := range strings.Split(data, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if strings.HasPrefix(line, "Exec=") {
			exec = strings.TrimSpace(strings.TrimPrefix(line, "Exec="))
		}
		if strings.HasPrefix(line, "Hidden=") {
			v := strings.ToLower(strings.TrimSpace(strings.TrimPrefix(line, "Hidden=")))
			hidden = v == "true" || v == "1"
		}
	}
	return exec, hidden
}
