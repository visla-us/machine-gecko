package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"gecko/internal/check"
	"gecko/internal/model"
)

var version = "0.1.1"

const usageText = `gecko — 本机安全异常只读检查（macOS / Linux）

用法:
  gecko check [--json] [--only <checks>] [--sudo] [--baseline <path>] [--no-baseline]
  gecko baseline save [--baseline <path>] [--sudo]
  gecko --version
  gecko --help

选项:
  --json           输出 JSON（给 agent 或脚本读取）
  --only <list>    只运行指定检查项，逗号分隔。可选: persistence,processes,listeners,privacy_grants,remote_access,accounts_login,system_integrity,posture
  --sudo           同一终端已 sudo -v 缓存凭据时，用 sudo -n 执行需要权限的只读检查（一般建议在终端运行 sudo "$(command -v gecko)" check --json）
  --baseline PATH  指定基线文件（默认 ~/.local/state/gecko/baseline.json，存在则自动对比）
  --no-baseline    本次不做基线对比

说明:
  只读、不联网；默认不调用 sudo，缺权限时在 checks[].note 说明。
  唯一会写文件的操作是 gecko baseline save（权限 0600）。
  密钥类字符串在输出前已脱敏。
  退出码 0 表示检查完成（无论是否有发现），2 表示参数或执行错误。
`

func main() { os.Exit(run(os.Args[1:], os.Stdout, os.Stderr)) }

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) > 0 {
		switch args[0] {
		case "--version", "-version", "version":
			fmt.Fprintf(stdout, "gecko %s\n", version)
			return 0
		case "--help", "-h", "help":
			fmt.Fprint(stdout, usageText)
			return 0
		case "check":
			args = args[1:]
		case "baseline":
			return runBaseline(args[1:], stdout, stderr)
		default:
			if !strings.HasPrefix(args[0], "-") {
				fmt.Fprintf(stderr, "gecko: unknown command %q\n\n%s", args[0], usageText)
				return 2
			}
			// allow shorthand `gecko --json`
		}
	} else {
		fmt.Fprint(stderr, usageText)
		return 2
	}

	fs := flag.NewFlagSet("gecko check", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() { fmt.Fprint(stderr, usageText) }
	jsonOut := fs.Bool("json", false, "输出 JSON")
	onlyFlag := fs.String("only", "", "只运行指定检查项，逗号分隔")
	useSudo := fs.Bool("sudo", false, "需要权限的只读检查改用 sudo -n")
	baselinePath := fs.String("baseline", "", "基线文件路径")
	noBaseline := fs.Bool("no-baseline", false, "本次不做基线对比")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(stderr, "gecko: unexpected argument %q\n", fs.Arg(0))
		return 2
	}

	var only []string
	if *onlyFlag != "" {
		for _, part := range strings.Split(*onlyFlag, ",") {
			part = strings.TrimSpace(part)
			if part == "" {
				continue
			}
			if !check.ValidID(part) {
				fmt.Fprintf(stderr, "gecko: unknown check %q (可选: %s)\n", part, strings.Join(check.IDs(), ", "))
				return 2
			}
			only = append(only, part)
		}
	}

	rep := check.Run(check.Options{
		Version:      version,
		Only:         only,
		UseSudo:      *useSudo,
		BaselinePath: *baselinePath,
		NoBaseline:   *noBaseline,
	})
	if *jsonOut {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		enc.SetEscapeHTML(false)
		if err := enc.Encode(rep); err != nil {
			fmt.Fprintf(stderr, "gecko: %v\n", err)
			return 2
		}
		return 0
	}
	renderText(stdout, rep)
	return 0
}

func runBaseline(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 || args[0] != "save" {
		fmt.Fprintln(stderr, "usage: gecko baseline save [--baseline <path>] [--sudo]")
		return 2
	}
	fs := flag.NewFlagSet("gecko baseline save", flag.ContinueOnError)
	fs.SetOutput(stderr)
	pathFlag := fs.String("baseline", "", "基线文件路径")
	useSudo := fs.Bool("sudo", false, "读取需要权限的文件时使用 sudo -n")
	if err := fs.Parse(args[1:]); err != nil {
		return 2
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(stderr, "gecko baseline: unexpected argument %q\n", fs.Arg(0))
		return 2
	}
	saved, unreadable, outPath, _, err := check.SaveBaselineFile(version, *useSudo, *pathFlag)
	if err != nil {
		fmt.Fprintf(stderr, "gecko baseline: %v\n", err)
		return 2
	}
	fmt.Fprintf(stdout, "baseline saved: %s (%d files", outPath, saved)
	if unreadable > 0 {
		fmt.Fprintf(stdout, ", %d unreadable", unreadable)
	}
	fmt.Fprintln(stdout, ")")
	if unreadable > 0 {
		fmt.Fprintln(stderr, "note: 部分文件因权限未纳入基线；请在终端运行 sudo \"$(command -v gecko)\" baseline save 重新保存")
	}
	return 0
}

var postureLabels = map[string]string{
	"sip":        "SIP",
	"filevault":  "FileVault",
	"gatekeeper": "Gatekeeper",
	"firewall":   "防火墙",
	"xprotect":   "XProtect",
	"selinux":    "SELinux",
	"apparmor":   "AppArmor",
}

func postureShort(p model.PostureItem) string {
	label := postureLabels[p.Name]
	if label == "" {
		label = p.Name
	}
	switch p.Status {
	case "ok":
		if p.Name == "xprotect" && p.Detail != "" {
			return label + " " + p.Detail
		}
		return label + " 开"
	case "disabled":
		return label + " 关(!)"
	default:
		return label + " ?"
	}
}

func osLabel(osName string) string {
	switch osName {
	case "macos":
		return "macOS"
	case "linux":
		return "Linux"
	default:
		return osName
	}
}

func checkResultText(c model.Check, rep model.Report) string {
	if c.Status == "skipped" {
		return "skipped"
	}
	if c.ID == "posture" {
		disabled, unknown := 0, 0
		for _, p := range rep.Posture {
			switch p.Status {
			case "disabled":
				disabled++
			case "unknown":
				unknown++
			}
		}
		if disabled == 0 && unknown == 0 {
			return "ok"
		}
		parts := []string{}
		if disabled > 0 {
			parts = append(parts, fmt.Sprintf("%d disabled", disabled))
		}
		if unknown > 0 {
			parts = append(parts, fmt.Sprintf("%d unknown", unknown))
		}
		return strings.Join(parts, " ")
	}
	parts := []string{}
	if c.High > 0 {
		parts = append(parts, fmt.Sprintf("high %d", c.High))
	}
	if c.Review > 0 {
		parts = append(parts, fmt.Sprintf("review %d", c.Review))
	}
	if c.Info > 0 {
		parts = append(parts, fmt.Sprintf("info %d", c.Info))
	}
	if len(parts) == 0 {
		return "ok (0)"
	}
	return strings.Join(parts, " ")
}

func maskName(s string) string {
	if s == "" || s == "root" {
		return s
	}
	r := []rune(s)
	keep := 2
	if strings.HasPrefix(s, "_") {
		keep = 3
	}
	if len(r) <= keep {
		return s + "**"
	}
	return string(r[:keep]) + "**"
}

func maskUserUID(s string) string {
	if i := strings.Index(s, "("); i >= 0 {
		return maskName(s[:i]) + s[i:]
	}
	return maskName(s)
}

func maskHost(h string) string {
	r := []rune(h)
	if len(r) <= 2 {
		return h + "***"
	}
	return string(r[:2]) + "***"
}

func maskIP(ip string) string {
	if ip == "" || ip == "*" || ip == "0.0.0.0" || ip == "::" || ip == "::1" {
		return ip
	}
	if strings.Contains(ip, ":") {
		var parts []string
		for _, p := range strings.Split(ip, ":") {
			if p != "" {
				parts = append(parts, p)
			}
		}
		if len(parts) >= 2 {
			return parts[0] + ":" + parts[1] + ":**"
		}
		return "**"
	}
	parts := strings.Split(ip, ".")
	if len(parts) == 4 {
		return parts[0] + "." + parts[1] + ".**.**"
	}
	return ip
}

func maskAddr(addr string) string {
	idx := strings.LastIndex(addr, ":")
	if idx < 0 {
		return addr
	}
	host := strings.Trim(addr[:idx], "[]")
	if host == "" || host == "*" {
		return addr
	}
	port := addr[idx+1:]
	masked := maskIP(host)
	if strings.HasPrefix(addr, "[") {
		return "[" + masked + "]:" + port
	}
	return masked + ":" + port
}

func maskList(items []string, fn func(string) string) string {
	if len(items) == 0 {
		return "无"
	}
	out := make([]string, 0, len(items))
	for _, s := range items {
		out = append(out, fn(s))
	}
	return strings.Join(out, "、")
}

func renderCore(w io.Writer, rep model.Report) {
	fmt.Fprintf(w, "\n系统核心说明:\n")

	a := rep.Core.Accounts
	fmt.Fprintf(w, "\n[账号与权限]\n")
	fmt.Fprintf(w, "  本地用户: %s\n", maskList(a.LocalUsers, maskUserUID))
	fmt.Fprintf(w, "  管理员组: %s\n", maskList(a.AdminMembers, maskName))
	guest := "未知"
	if a.GuestEnabled != nil {
		if *a.GuestEnabled {
			guest = "开启"
		} else {
			guest = "关闭"
		}
	}
	auto := "未配置"
	if a.AutoLoginUser != "" {
		auto = maskName(a.AutoLoginUser)
	}
	fmt.Fprintf(w, "  来宾账户: %s · 自动登录: %s\n", guest, auto)
	sudoers := "已读取"
	nopasswd := fmt.Sprintf("%d 个", a.SudoersNopasswd)
	if !a.SudoersChecked {
		sudoers = "未读取（需 sudo）"
		nopasswd = "未知"
	}
	fmt.Fprintf(w, "  sudoers: %s · NOPASSWD 规则: %s\n", sudoers, nopasswd)
	login := fmt.Sprintf("%d 条", a.RemoteLogins)
	if a.FailedLoginsRead {
		login += fmt.Sprintf(" · 失败登录 %d 条", a.FailedLogins)
	}
	fmt.Fprintf(w, "  登录历史中的远程登录: %s\n", login)

	rem := rep.Core.Remote
	fmt.Fprintf(w, "\n[远程访问]\n")
	ssh := "未知"
	if rem.RemoteLoginEnabled != nil {
		if *rem.RemoteLoginEnabled {
			ssh = "已启用"
		} else {
			ssh = "未启用"
		}
	}
	listening := maskList(rem.SSHDListening, maskAddr)
	perm := "未知"
	if rem.SSHPermissionsOK != nil {
		if *rem.SSHPermissionsOK {
			perm = "正常"
		} else {
			perm = "过宽"
		}
	}
	fmt.Fprintf(w, "  SSH / Remote Login: %s · 监听: %s · authorized_keys: %d 个 · ~/.ssh 权限: %s\n",
		ssh, listening, rem.AuthorizedKeys, perm)
	rdRun := maskList(rem.RemoteDesktopRunning, func(s string) string { return s })
	fmt.Fprintf(w, "  远程桌面程序: %s；已安装远程桌面类应用 %d 个\n", rdRun, len(rem.RemoteDesktopInstalled))

	fmt.Fprintf(w, "\n[监听端口] 对外 %d 个，回环 %d 个（仅计数）\n",
		rep.Core.Listeners.NonLoopback, rep.Core.Listeners.Loopback)
	if len(rep.Core.Listeners.Items) > 0 {
		fmt.Fprintf(w, "  %-7s %-20s %-22s %-34s %-8s %s\n", "端口", "进程", "地址", "服务目录/用途", "运行时长", "判定")
		for _, it := range rep.Core.Listeners.Items {
			name := it.Process
			if name == "" && it.Exe != "" {
				name = filepath.Base(it.Exe)
			}
			dir := it.ServedDir
			if dir == "" {
				dir = it.Cwd
			}
			if dir == "" {
				dir = "-"
			}
			uptime := it.Uptime
			if uptime == "" {
				uptime = "-"
			}
			fmt.Fprintf(w, "  %-7d %-20s %-22s %-34s %-8s %s\n",
				it.Port, fmt.Sprintf("%s(%d)", name, it.PID), maskAddr(it.Addr), dir, uptime, it.Severity)
		}
	}

	fmt.Fprintf(w, "\n[其他概况]\n")
	p := rep.Core.Persistence
	var parts []string
	if p.LaunchItems > 0 {
		parts = append(parts, fmt.Sprintf("启动项 %d", p.LaunchItems))
	}
	if p.BTMItems > 0 {
		parts = append(parts, fmt.Sprintf("BTM %d", p.BTMItems))
	}
	parts = append(parts, fmt.Sprintf("cron %d", p.CronEntries))
	if p.PeriodicScripts > 0 {
		parts = append(parts, fmt.Sprintf("periodic %d", p.PeriodicScripts))
	}
	if p.SystemdUnits > 0 {
		parts = append(parts, fmt.Sprintf("systemd 单元 %d", p.SystemdUnits))
	}
	if p.SystemdTimers > 0 {
		parts = append(parts, fmt.Sprintf("systemd timers %d", p.SystemdTimers))
	}
	if p.XDGAutostart > 0 {
		parts = append(parts, fmt.Sprintf("XDG autostart %d", p.XDGAutostart))
	}
	procCount := 0
	if rep.Stats != nil {
		procCount = rep.Stats["processes"]
	}
	fmt.Fprintf(w, "  进程 %d 个 · %s\n", procCount, strings.Join(parts, " · "))
	base := "未保存"
	if rep.Core.Integrity.BaselineLoaded {
		base = fmt.Sprintf("已加载（%d 个文件）", rep.Core.Integrity.BaselineFiles)
	}
	fmt.Fprintf(w, "  完整性: hosts 自定义解析 %d / 劫持 %d · shell rc 命中 %d · 基线: %s\n",
		rep.Core.Integrity.HostsEntries, rep.Core.Integrity.HostsHijacks,
		rep.Core.Integrity.ShellRCFlagged, base)
}

func renderText(w io.Writer, rep model.Report) {
	fmt.Fprintf(w, "gecko %s · %s %s (%s) · %s@%s\n",
		rep.Version, osLabel(rep.Host.OS), rep.Host.Version, rep.Host.Arch,
		maskName(rep.Host.User), maskHost(rep.Host.Hostname))

	// 1. Check overview table.
	fmt.Fprintf(w, "\n检查项:\n")
	fmt.Fprintf(w, "  %-18s %-18s %s\n", "ID", "结果", "说明")
	for _, c := range rep.Checks {
		fmt.Fprintf(w, "  %-18s %-18s %s\n", c.ID, checkResultText(c, rep), c.Description)
	}

	// 2. Coverage gaps right below the table so they are visible up front.
	var skipped, noted []model.Check
	for _, c := range rep.Checks {
		if c.Status == "skipped" {
			skipped = append(skipped, c)
		}
		if c.Note != "" {
			noted = append(noted, c)
		}
	}
	if len(skipped) > 0 {
		fmt.Fprintf(w, "\n未检查:\n")
		for _, c := range skipped {
			fmt.Fprintf(w, "  - %s: %s\n", c.ID, c.Reason)
		}
	}
	if len(noted) > 0 {
		fmt.Fprintf(w, "\n部分未检查:\n")
		for _, c := range noted {
			fmt.Fprintf(w, "  - %s: %s\n", c.ID, c.Note)
		}
	}

	// 2. System core overview (accounts, remote access, listening ports, inventory).
	renderCore(w, rep)

	if len(rep.Posture) > 0 {
		parts := make([]string, 0, len(rep.Posture))
		for _, p := range rep.Posture {
			parts = append(parts, postureShort(p))
		}
		fmt.Fprintf(w, "\n防护状态: %s\n", strings.Join(parts, " · "))
	}

	// 3. Findings.
	labels := map[string]string{
		model.SeverityHigh:   "需立即关注",
		model.SeverityReview: "需要确认",
	}
	infoCount := 0
	for _, sev := range []string{model.SeverityHigh, model.SeverityReview} {
		var group []model.Finding
		for _, f := range rep.Findings {
			if f.Severity == sev {
				group = append(group, f)
			}
		}
		if len(group) == 0 {
			continue
		}
		fmt.Fprintf(w, "\n[%s] %s (%d)\n", sev, labels[sev], len(group))
		for _, f := range group {
			fmt.Fprintf(w, "  - %s\n", f.Title)
			if f.Detail != "" {
				fmt.Fprintf(w, "    %s\n", f.Detail)
			}
		}
	}
	for _, f := range rep.Findings {
		if f.Severity == model.SeverityInfo {
			infoCount++
		}
	}
	if infoCount > 0 {
		fmt.Fprintf(w, "\n[info] 清点信息 %d 条（用 --json 查看）\n", infoCount)
	}
	if len(rep.Findings) == 0 && len(skipped) == 0 && len(noted) == 0 {
		fmt.Fprintln(w, "\n未发现异常。")
	}
}
