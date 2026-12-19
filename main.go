package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"gecko/internal/check"
	"gecko/internal/model"
)

var version = "0.2.1"

const usageText = `gecko — 本机安全事实只读采集工具（macOS / Linux）

用法:
  gecko check [--format text|json|jsonl] [--only <checks>] [--sudo] [--baseline <path>] [--no-baseline] [--timeout <dur>] [--exit-zero] [--quiet]
  gecko baseline save [--baseline <path>] [--sudo] [--timeout <dur>]
  gecko --version
  gecko --help

选项:
  --format <fmt>    输出格式（默认 text）
                      text   按板块展示采集事实与客观特征标记，不做安全定性
                      json   整份结构化事实 JSON（schema 2），供 Agent / LLM 深入分析
                      jsonl  每完成一项输出一行 JSON，最后一行是汇总
  --json            --format json 的别名
  --only <list>     只运行指定采集项，逗号分隔。可选: persistence,processes,listeners,privacy_grants,clipboard,remote_access,accounts_login,system_integrity,resources,posture
  --sudo            同一终端已 sudo -v 缓存凭据时，用 sudo -n 执行需要权限的只读采集
  --baseline PATH   指定基线文件（默认 ~/.local/state/gecko/baseline.json，存在则自动对比）
  --no-baseline     本次不做基线对比
  --timeout <dur>   给每条外部命令设上限（如 30s、2m）；默认不限时，卡住的命令会一直可见
  --exit-zero       兼容参数：采集完成默认即返回 0；加上此项在全部未完成时也返回 0
  --quiet           不在 stderr 输出进度与慢命令提示

说明:
  只读、不联网、不做最终安全定性；深入分析请用 --json 交给 Agent / LLM。
  默认不调用 sudo，缺权限的项安静跳过，原因写在 checks[].note / reason。
  需要 root 的项（sudoers、/etc/shadow、sshd -T、lastb、ufw、macOS 后台任务 BTM）
  可在终端运行 sudo "$(command -v gecko)" check --json 补全。
  唯一会写文件的操作是 gecko baseline save（权限 0600）。
  密钥类字符串在输出前已脱敏。
  退出码: 0 采集完成；2 参数错误或所有采集项均未能完成。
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
	format := fs.String("format", "text", "输出格式: text|json|jsonl")
	jsonAlias := fs.Bool("json", false, "--format json 的别名")
	onlyFlag := fs.String("only", "", "只运行指定检查项，逗号分隔")
	useSudo := fs.Bool("sudo", false, "需要权限的只读检查改用 sudo -n")
	baselinePath := fs.String("baseline", "", "基线文件路径")
	noBaseline := fs.Bool("no-baseline", false, "本次不做基线对比")
	timeoutFlag := fs.String("timeout", "", "给每条外部命令设上限（如 30s、2m）；默认不限时")
	exitZero := fs.Bool("exit-zero", false, "检查完成时始终返回 0")
	quiet := fs.Bool("quiet", false, "不在 stderr 输出进度与慢命令提示")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(stderr, "gecko: unexpected argument %q\n", fs.Arg(0))
		return 2
	}
	if *jsonAlias {
		*format = "json"
	}
	switch *format {
	case "text", "json", "jsonl":
	default:
		fmt.Fprintf(stderr, "gecko: unknown format %q (可选: text, json, jsonl)\n", *format)
		return 2
	}
	timeout, err := parseTimeout(*timeoutFlag)
	if err != nil {
		fmt.Fprintf(stderr, "gecko: %v\n", err)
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

	opts := check.Options{
		Version:      version,
		Only:         only,
		UseSudo:      *useSudo,
		BaselinePath: *baselinePath,
		NoBaseline:   *noBaseline,
		Timeout:      timeout,
		OnSlow:       slowReporter(stderr, *quiet),
	}

	// Machine-readable formats keep stdout clean; progress goes to stderr so a
	// person watching still sees the run advance.
	progress := func(ev model.CheckEvent) {
		if *quiet {
			return
		}
		fmt.Fprintf(stderr, "[%d/%d] %s %s %s\n", ev.Index, ev.Total, ev.ID, ev.Status, fmtDuration(ev.DurationMS))
	}

	switch *format {
	case "text":
		st := detectStyle(stdout)
		printHeader(stdout, st)
		sp := newCheckSpinner(stdout, st, isTerminal(stdout) && !*quiet)
		defer sp.Stop()
		if sp.enabled {
			opts.OnSlow = func(name string, _ time.Duration) { sp.SetDetail(name) }
		}
		opts.OnStart = func(index, total int, id, _ string) {
			name := checkNames[id]
			if name == "" {
				name = id
			}
			sp.Start(index, total, name)
		}
		opts.Emit = func(ev model.CheckEvent) {
			sp.Stop()
			renderCheck(stdout, st, ev)
		}
	case "json":
		opts.Emit = progress
	case "jsonl":
		enc := json.NewEncoder(stdout)
		enc.SetEscapeHTML(false)
		opts.Emit = func(ev model.CheckEvent) {
			progress(ev)
			if err := enc.Encode(ev); err != nil {
				fmt.Fprintf(stderr, "gecko: %v\n", err)
			}
		}
	}

	start := time.Now()
	rep := check.Run(opts)
	elapsed := time.Since(start)
	code := exitCode(rep, *exitZero)
	if code == 2 && !*quiet {
		fmt.Fprintln(stderr, "gecko: 所有检查项都未能完成，无法得出结论（原因见 checks[].reason / note）")
	}

	switch *format {
	case "text":
		st := detectStyle(stdout)
		renderCore(stdout, st, rep)
		renderSummary(stdout, st, rep, elapsed)
	case "json":
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		enc.SetEscapeHTML(false)
		if err := enc.Encode(rep); err != nil {
			fmt.Fprintf(stderr, "gecko: %v\n", err)
			return 2
		}
	case "jsonl":
		enc := json.NewEncoder(stdout)
		enc.SetEscapeHTML(false)
		if err := enc.Encode(summaryOf(rep, elapsed, code)); err != nil {
			fmt.Fprintf(stderr, "gecko: %v\n", err)
			return 2
		}
	}
	return code
}

func runBaseline(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 || args[0] != "save" {
		fmt.Fprintln(stderr, "usage: gecko baseline save [--baseline <path>] [--sudo] [--timeout <dur>]")
		return 2
	}
	fs := flag.NewFlagSet("gecko baseline save", flag.ContinueOnError)
	fs.SetOutput(stderr)
	pathFlag := fs.String("baseline", "", "基线文件路径")
	useSudo := fs.Bool("sudo", false, "读取需要权限的文件时使用 sudo -n")
	timeoutFlag := fs.String("timeout", "", "给每条外部命令设上限（如 30s、2m）；默认不限时")
	quiet := fs.Bool("quiet", false, "不在 stderr 输出慢命令提示")
	if err := fs.Parse(args[1:]); err != nil {
		return 2
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(stderr, "gecko baseline: unexpected argument %q\n", fs.Arg(0))
		return 2
	}
	timeout, err := parseTimeout(*timeoutFlag)
	if err != nil {
		fmt.Fprintf(stderr, "gecko baseline: %v\n", err)
		return 2
	}
	saved, unreadable, outPath, err := check.SaveBaselineFile(check.BaselineOptions{
		Version: version,
		UseSudo: *useSudo,
		Path:    *pathFlag,
		Timeout: timeout,
		OnSlow:  slowReporter(stderr, *quiet),
	})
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
		fmt.Fprintln(stderr, "note: 部分文件因权限未纳入基线；以 root 运行可包含全部文件")
	}
	return 0
}

// parseTimeout accepts an empty value (no bound) or a positive Go duration.
func parseTimeout(s string) (time.Duration, error) {
	if strings.TrimSpace(s) == "" {
		return 0, nil
	}
	d, err := time.ParseDuration(strings.TrimSpace(s))
	if err != nil {
		return 0, fmt.Errorf("--timeout %q 无法解析（示例: 30s、2m）", s)
	}
	if d <= 0 {
		return 0, fmt.Errorf("--timeout 必须为正数（示例: 30s、2m）")
	}
	return d, nil
}

// slowReporter reports commands that keep running. It never interrupts them:
// a long-running command stays visible instead of being killed into a silent
// coverage gap.
func slowReporter(stderr io.Writer, quiet bool) func(string, time.Duration) {
	if quiet {
		return nil
	}
	return func(name string, elapsed time.Duration) {
		fmt.Fprintf(stderr, "  … %s 仍在运行（%s）\n", name, elapsed.Round(time.Second))
	}
}

// exitCode reflects collection completion rather than a security verdict:
// gecko collects facts and leaves judgment to the user or an Agent. It returns
// 0 when at least one check ran, and 2 when every check was skipped (or on CLI
// usage errors). --exit-zero forces 0 even when all checks were skipped.
func exitCode(rep model.Report, exitZero bool) int {
	if exitZero {
		return 0
	}
	if len(rep.Checks) > 0 {
		for _, c := range rep.Checks {
			if c.Status != "skipped" {
				return 0
			}
		}
		return 2
	}
	return 0
}

func summaryOf(rep model.Report, elapsed time.Duration, code int) model.Summary {
	s := model.Summary{
		Type:       "summary",
		Checks:     len(rep.Checks),
		DurationMS: elapsed.Milliseconds(),
		ExitCode:   code,
	}
	for _, c := range rep.Checks {
		s.High += c.High
		s.Review += c.Review
		s.Info += c.Info
		if c.Status == "skipped" {
			s.Skipped++
		}
		if c.Note != "" {
			s.Noted++
		}
	}
	return s
}

var checkNames = map[string]string{
	"persistence":      "开机启动项与定时任务",
	"processes":        "进程与脚本",
	"listeners":        "网络监听与外连",
	"privacy_grants":   "隐私授权",
	"clipboard":        "剪贴板与历史存储",
	"remote_access":    "远程访问",
	"accounts_login":   "账号与登录历史",
	"system_integrity": "系统完整性与信任配置",
	"resources":        "资源与流量",
	"posture":          "系统防护",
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

// termStyle handles optional ANSI coloring for terminal text output. Color is
// enabled only when writing to a real TTY (or when FORCE_COLOR/CLICOLOR_FORCE
// is set) and disabled whenever NO_COLOR is present or TERM=dumb, so pipes,
// files and tests always receive clean plain text.
type termStyle struct {
	color bool
	width int
}

func (s termStyle) rule(ch string) string {
	w := s.width
	if w <= 0 {
		w = defaultRuleWidth
	}
	return strings.Repeat(ch, w)
}

func (s termStyle) heavyRule() string { return s.dim(s.rule("━")) }
func (s termStyle) lightRule() string { return s.dim(s.rule("─")) }

func isTerminal(w io.Writer) bool {
	if os.Getenv("TERM") == "dumb" {
		return false
	}
	f, ok := w.(*os.File)
	if !ok {
		return false
	}
	info, err := f.Stat()
	if err != nil {
		return false
	}
	return info.Mode()&os.ModeCharDevice != 0
}

func detectStyle(w io.Writer) termStyle {
	width := ruleWidth(w)
	if os.Getenv("NO_COLOR") != "" || os.Getenv("TERM") == "dumb" {
		return termStyle{color: false, width: width}
	}
	if v := os.Getenv("FORCE_COLOR"); v != "" && v != "0" {
		return termStyle{color: true, width: width}
	}
	if v := os.Getenv("CLICOLOR_FORCE"); v != "" && v != "0" {
		return termStyle{color: true, width: width}
	}
	return termStyle{color: isTerminal(w), width: width}
}

var spinnerFrames = []string{"⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"}

// checkSpinner displays an in-place loading line for the currently executing
// check on interactive terminals and clears it right before the final result
// line is printed. On non-TTY writers it is a no-op so piped/captured output
// never contains carriage returns or ANSI escape codes.
type checkSpinner struct {
	w       io.Writer
	st      termStyle
	enabled bool

	mu     sync.Mutex
	active bool
	stopCh chan struct{}
	wg     sync.WaitGroup
	detail string
}

func newCheckSpinner(w io.Writer, st termStyle, enabled bool) *checkSpinner {
	return &checkSpinner{w: w, st: st, enabled: enabled}
}

func (s *checkSpinner) Start(index, total int, name string) {
	if !s.enabled {
		return
	}
	s.Stop()
	s.mu.Lock()
	stopCh := make(chan struct{})
	s.stopCh = stopCh
	s.active = true
	s.detail = ""
	s.mu.Unlock()

	start := time.Now()
	s.renderFrame(0, index, total, name, 0, "")
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		ticker := time.NewTicker(100 * time.Millisecond)
		defer ticker.Stop()
		frame := 1
		for {
			select {
			case <-stopCh:
				return
			case <-ticker.C:
				s.mu.Lock()
				detail := s.detail
				s.mu.Unlock()
				s.renderFrame(frame, index, total, name, time.Since(start), detail)
				frame++
			}
		}
	}()
}

func (s *checkSpinner) SetDetail(cmd string) {
	if !s.enabled {
		return
	}
	s.mu.Lock()
	s.detail = cmd
	s.mu.Unlock()
}

func (s *checkSpinner) renderFrame(frame, index, total int, name string, elapsed time.Duration, detail string) {
	icon := s.st.cyan(spinnerFrames[frame%len(spinnerFrames)])
	elapsedStr := fmt.Sprintf("%.1fs", elapsed.Seconds())
	extra := ""
	if detail != "" {
		extra = " " + s.st.dim("("+detail+" 运行中)")
	}
	line := fmt.Sprintf("\r\x1b[2K  %s %s %s %s%s %s %s",
		icon,
		s.st.bold(name),
		s.st.dim("·"),
		s.st.cyan(fmt.Sprintf("采集中 [%d/%d]…", index, total)),
		extra,
		s.st.dim("·"),
		s.st.dim(elapsedStr),
	)
	s.mu.Lock()
	if s.active {
		fmt.Fprint(s.w, line)
	}
	s.mu.Unlock()
}

func (s *checkSpinner) Stop() {
	if !s.enabled {
		return
	}
	s.mu.Lock()
	if !s.active {
		s.mu.Unlock()
		return
	}
	s.active = false
	close(s.stopCh)
	s.mu.Unlock()

	s.wg.Wait()
	fmt.Fprint(s.w, "\r\x1b[2K")
}

func (s termStyle) wrap(code, text string) string {
	if !s.color || text == "" {
		return text
	}
	return "\x1b[" + code + "m" + text + "\x1b[0m"
}

func (s termStyle) bold(t string) string    { return s.wrap("1", t) }
func (s termStyle) dim(t string) string     { return s.wrap("2", t) }
func (s termStyle) red(t string) string     { return s.wrap("31", t) }
func (s termStyle) green(t string) string   { return s.wrap("32", t) }
func (s termStyle) yellow(t string) string  { return s.wrap("33", t) }
func (s termStyle) cyan(t string) string    { return s.wrap("36", t) }
func (s termStyle) boldCyn(t string) string { return s.wrap("1;36", t) }
func (s termStyle) boldYel(t string) string { return s.wrap("1;33", t) }

func postureShort(st termStyle, p model.PostureItem) string {
	label := postureLabels[p.Name]
	if label == "" {
		label = p.Name
	}
	switch p.Status {
	case "ok":
		if p.Name == "xprotect" && p.Detail != "" {
			return label + " " + st.green(p.Detail)
		}
		return label + " " + st.green("开")
	case "disabled":
		return label + " " + st.yellow("关")
	default:
		return label + " " + st.dim("未知")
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

func fmtDuration(ms int64) string {
	if ms < 1000 {
		return fmt.Sprintf("%dms", ms)
	}
	return fmt.Sprintf("%.1fs", float64(ms)/1000)
}

func printHeader(w io.Writer, st termStyle) {
	h := check.HostInfo()
	fmt.Fprintf(w, "🦎 %s %s %s %s %s\n",
		st.bold("gecko "+version),
		st.dim("·"),
		fmt.Sprintf("%s %s (%s)", osLabel(h.OS), h.Version, h.Arch),
		st.dim("·"),
		st.cyan(h.User+"@"+h.Hostname),
	)
	fmt.Fprintln(w, st.heavyRule())
	fmt.Fprintf(w, "📡 %s\n", st.bold("一、采集进度"))
}

// skippedHint explains a skipped check without naming implementation details,
// and never claims a cause it cannot tell: a timeout must not read as a
// permission problem.
func skippedHint(ev model.CheckEvent) string {
	reason := ev.Reason + " " + ev.Note
	if strings.Contains(reason, "超时") {
		return "命令超时"
	}
	if ev.ID == "privacy_grants" {
		return "需要系统授权"
	}
	if strings.Contains(reason, "权限") || strings.Contains(reason, "root") || strings.Contains(reason, "sudo") {
		return "需要更高权限"
	}
	return "未能检查"
}

// statusText describes collection status objectively without issuing a
// security verdict ("clean" / "needs attention") or mixing findings into the
// progress section.
func statusText(ev model.CheckEvent) string {
	if ev.Status == "skipped" {
		return "未采集（" + skippedHint(ev) + "）"
	}
	if ev.Note != "" {
		return "已采集（部分未覆盖）"
	}
	return "已采集"
}

// scannedText shows what a check actually looked at: evidence of work is more
// convincing than elapsed time.
func scannedText(id string, s map[string]int) string {
	switch id {
	case "processes":
		if n, ok := s["processes"]; ok {
			if tp := s["processes_third_party"]; tp > 0 {
				return fmt.Sprintf("共 %d 个进程（非系统去重 %d）", n, tp)
			}
			return fmt.Sprintf("共 %d 个进程", n)
		}
	case "listeners":
		if n, ok := s["listeners_total"]; ok {
			base := fmt.Sprintf("%d 个监听端口（%d 回环 / %d 对外）",
				n, s["listeners_loopback"], s["listeners_non_loopback"])
			if ob := s["outbound_non_loopback"]; ob > 0 {
				return base + fmt.Sprintf(" · %d 条外连", ob)
			}
			return base
		}
	case "persistence":
		var parts []string
		for _, item := range []struct {
			key   string
			label string
		}{
			{"launch_items_scanned", "个启动项"},
			{"btm_items", "个后台任务"},
			{"systemd_units_scanned", "个服务单元"},
			{"systemd_timers_scanned", "个定时器"},
			{"xdg_autostart_scanned", "个自启动项"},
			{"cron_entries_scanned", "条定时任务"},
			{"ssh_authorized_keys", "个 SSH 公钥"},
		} {
			if n := s[item.key]; n > 0 {
				parts = append(parts, fmt.Sprintf("%d %s", n, item.label))
			}
		}
		return strings.Join(parts, " · ")
	case "clipboard":
		var parts []string
		if n := s["clipboard_running"]; n > 0 {
			parts = append(parts, fmt.Sprintf("运行中 %d", n))
		}
		if n := s["clipboard_installed"]; n > 0 {
			parts = append(parts, fmt.Sprintf("已安装 %d", n))
		}
		if n := s["clipboard_history_files"]; n > 0 {
			parts = append(parts, fmt.Sprintf("历史文件 %d", n))
		}
		if n := s["clipboard_watchers"]; n > 0 {
			parts = append(parts, fmt.Sprintf("监听进程 %d", n))
		}
		return strings.Join(parts, " · ")
	case "system_integrity":
		var parts []string
		if n := s["apps_scanned"]; n > 0 {
			parts = append(parts, fmt.Sprintf("验签 %d 个应用", n))
		}
		if n := s["system_extensions"]; n > 0 {
			parts = append(parts, fmt.Sprintf("%d 个系统扩展", n))
		}
		if n := s["baseline_files"]; n > 0 {
			parts = append(parts, fmt.Sprintf("基线 %d 个文件", n))
		}
		if n := s["shell_rc_flagged"]; n > 0 {
			parts = append(parts, fmt.Sprintf("启动文件命中 %d 处", n))
		}
		return strings.Join(parts, " · ")
	case "resources":
		var parts []string
		if n := s["resources_top_cpu"]; n > 0 {
			parts = append(parts, fmt.Sprintf("CPU Top %d", n))
		}
		if n := s["resources_top_memory"]; n > 0 {
			parts = append(parts, fmt.Sprintf("内存 Top %d", n))
		}
		if n := s["resources_top_network"]; n > 0 {
			parts = append(parts, fmt.Sprintf("流量 Top %d", n))
		}
		if n := s["resources_top_disk_io"]; n > 0 {
			parts = append(parts, fmt.Sprintf("磁盘 I/O Top %d", n))
		}
		return strings.Join(parts, " · ")
	case "posture":
		if n, ok := s["posture_items"]; ok {
			return fmt.Sprintf("%d 项防护配置", n)
		}
	}
	return ""
}

// renderCheck prints a clean single-line progress record when a check finishes.
// Detailed signals, posture items and coverage gaps are consolidated in the
// final summary chapter so the user does not have to scroll back to the top.
func renderCheck(w io.Writer, st termStyle, ev model.CheckEvent) {
	name := checkNames[ev.ID]
	if name == "" {
		name = ev.ID
	}
	var icon, status string
	switch {
	case ev.Status == "skipped":
		icon = st.dim("○")
		status = st.dim(statusText(ev))
	case ev.Note != "":
		icon = st.yellow("◐")
		status = st.yellow(statusText(ev))
	default:
		icon = st.green("✓")
		status = st.green(statusText(ev))
	}

	idx := ""
	if ev.Total > 0 {
		idx = st.dim(fmt.Sprintf("[%d/%d] ", ev.Index, ev.Total))
	}
	parts := []string{"  " + icon + " " + idx + st.bold(name), status}
	if ev.Status != "skipped" {
		if s := scannedText(ev.ID, ev.Scanned); s != "" {
			parts = append(parts, s)
		}
	}
	parts = append(parts, st.dim(fmtDuration(ev.DurationMS)))
	fmt.Fprintln(w, strings.Join(parts, st.dim(" · ")))
}

// firstTextLine returns the first non-empty line for display.
func firstTextLine(s string) string {
	for _, line := range strings.Split(s, "\n") {
		if t := strings.TrimSpace(line); t != "" {
			return t
		}
	}
	return ""
}

func renderSummary(w io.Writer, st termStyle, rep model.Report, elapsed time.Duration) {
	signals, gaps, ran := 0, 0, 0
	for _, c := range rep.Checks {
		signals += c.High + c.Review
		if c.Status == "skipped" || c.Note != "" {
			gaps++
		}
		if c.Status != "skipped" {
			ran++
		}
	}

	fmt.Fprintln(w)
	fmt.Fprintln(w, st.heavyRule())
	fmt.Fprintf(w, "📌 %s\n", st.bold("三、特征标记与采集汇总"))

	subIdx := 0
	nextSub := func(icon, title, subtitle string) {
		subIdx++
		renderSection(w, st, icon, fmt.Sprintf("3.%d %s", subIdx, title), subtitle)
	}

	// 3.1 Objective rule signals (high / review).
	var notable []model.Finding
	for _, f := range rep.Findings {
		if f.Severity == model.SeverityHigh || f.Severity == model.SeverityReview {
			notable = append(notable, f)
		}
	}
	nextSub("⚑", "客观特征标记", fmt.Sprintf("共 %d 条（仅作线索参考，非最终定性）", len(notable)))
	if len(notable) == 0 {
		fmt.Fprintf(w, "  %s\n", st.dim("（未触发本地离线规则特征）"))
	} else {
		for _, f := range notable {
			mod := checkNames[f.Check]
			if mod == "" {
				mod = f.Check
			}
			badge := st.boldYel("[特征]")
			if f.Severity == model.SeverityHigh {
				badge = st.red("[高关注特征]")
			}
			fmt.Fprintf(w, "  • %s %s %s\n", badge, st.dim("["+mod+"]"), f.Title)
		}
	}

	// 3.2 System posture (when collected).
	if len(rep.Posture) > 0 {
		nextSub("🔰", "系统防护配置", "防护状态参考，非入侵证据")
		labels := make([]string, 0, len(rep.Posture))
		for _, p := range rep.Posture {
			labels = append(labels, postureShort(st, p))
		}
		fmt.Fprintf(w, "  %s\n", strings.Join(labels, st.dim(" · ")))
	}

	// 3.3 Coverage gaps (skipped checks and partial notes).
	if gaps > 0 {
		nextSub("◐", "未覆盖项说明", fmt.Sprintf("共 %d 项未采集或部分未覆盖", gaps))
		for _, c := range rep.Checks {
			mod := checkNames[c.ID]
			if mod == "" {
				mod = c.ID
			}
			if c.Status == "skipped" {
				reason := firstTextLine(c.Reason)
				if reason == "" {
					reason = "未采集"
				}
				fmt.Fprintf(w, "  • %s  %s\n", st.bold(mod), st.dim(reason))
			}
			if c.Note != "" {
				for _, clause := range strings.Split(c.Note, "; ") {
					if t := strings.TrimSpace(clause); t != "" {
						fmt.Fprintf(w, "  • %s  %s%s\n", st.bold(mod), st.yellow("部分未覆盖："), st.dim(t))
					}
				}
			}
		}
	}

	fmt.Fprintln(w)
	fmt.Fprintln(w, st.lightRule())
	if len(rep.Checks) > 0 && ran == 0 {
		fmt.Fprintf(w, "📌 %s\n", st.red("采集未完成：所有采集项均未能执行，无有效数据。"))
	} else {
		sigText := fmt.Sprintf("客观特征标记 %d 条", signals)
		if signals > 0 {
			sigText = st.boldYel(sigText)
		}
		gapText := fmt.Sprintf("未覆盖项 %d", gaps)
		if gaps > 0 {
			gapText = st.yellow(gapText)
		}
		fmt.Fprintf(w, "📌 %s完成 %d/%d 项 %s %s %s %s %s %s\n",
			st.bold("采集汇总："),
			ran, len(rep.Checks),
			st.dim("·"), sigText,
			st.dim("·"), gapText,
			st.dim("·"), st.dim("用时 "+fmtDuration(elapsed.Milliseconds())),
		)
		fmt.Fprintf(w, "💡 %s\n", st.dim("说明：终端模式仅展示采集事实与基础特征标记，不做安全定性；深入分析请使用 gecko check --json 交给 Agent。"))
	}
}

func renderSection(w io.Writer, st termStyle, icon, title, subtitle string) {
	fmt.Fprintln(w)
	if subtitle != "" {
		fmt.Fprintf(w, "%s %s  %s\n", icon, st.boldCyn(title), st.dim(subtitle))
	} else {
		fmt.Fprintf(w, "%s %s\n", icon, st.boldCyn(title))
	}
	fmt.Fprintln(w, st.lightRule())
}

// renderCore prints the factual inventory collected across all modules so a
// person running gecko in a terminal sees actual startup entries, processes,
// listeners, grants and configs rather than bare counts.
func renderCore(w io.Writer, st termStyle, rep model.Report) {
	ran := map[string]bool{}
	for _, c := range rep.Checks {
		ran[c.ID] = true
	}
	showSection := func(id string) bool {
		return len(ran) == 0 || ran[id]
	}

	fmt.Fprintln(w)
	fmt.Fprintln(w, st.heavyRule())
	fmt.Fprintf(w, "📋 %s\n", st.bold("二、采集事实清单"))

	secNum := 0
	numberedSection := func(icon, title, subtitle string) {
		secNum++
		renderSection(w, st, icon, fmt.Sprintf("2.%d %s", secNum, title), subtitle)
	}

	// 1. Persistence & scheduled tasks.
	if showSection("persistence") {
		p := rep.Core.Persistence
		var pCounts []string
		if p.LaunchItems > 0 {
			pCounts = append(pCounts, fmt.Sprintf("launchd %d", p.LaunchItems))
		}
		if p.BTMItems > 0 {
			pCounts = append(pCounts, fmt.Sprintf("BTM %d", p.BTMItems))
		}
		if p.CronEntries > 0 {
			pCounts = append(pCounts, fmt.Sprintf("cron %d", p.CronEntries))
		}
		if p.PeriodicScripts > 0 {
			pCounts = append(pCounts, fmt.Sprintf("periodic %d", p.PeriodicScripts))
		}
		if p.SystemdUnits > 0 {
			pCounts = append(pCounts, fmt.Sprintf("systemd 单元 %d", p.SystemdUnits))
		}
		if p.SystemdTimers > 0 {
			pCounts = append(pCounts, fmt.Sprintf("systemd 定时器 %d", p.SystemdTimers))
		}
		if p.XDGAutostart > 0 {
			pCounts = append(pCounts, fmt.Sprintf("XDG %d", p.XDGAutostart))
		}
		pHeader := "无"
		if len(pCounts) > 0 {
			pHeader = strings.Join(pCounts, " · ")
		}
		numberedSection("🚀", "启动项与定时任务", pHeader)
		if len(p.Items) == 0 {
			fmt.Fprintf(w, "  %s\n", st.dim("（未采集到启动项或定时任务）"))
		}
		const maxTextPersist = 40
		for i, it := range p.Items {
			if i >= maxTextPersist {
				fmt.Fprintf(w, "  %s\n", st.dim(fmt.Sprintf("… 另有 %d 项未展开，完整清单见 gecko check --json", len(p.Items)-maxTextPersist)))
				break
			}
			tag := it.Kind
			if it.Scope != "" {
				tag += "/" + it.Scope
			}
			cmd := it.Program
			if it.Args != "" {
				cmd = strings.TrimSpace(cmd + " " + it.Args)
			}
			if cmd == "" {
				cmd = it.Path
			}
			var meta []string
			if it.Schedule != "" {
				meta = append(meta, it.Schedule)
			}
			if it.RunAtLoad {
				meta = append(meta, "RunAtLoad")
			}
			if it.Disabled {
				meta = append(meta, "已禁用")
			}
			metaStr := ""
			if len(meta) > 0 {
				metaStr = " " + st.dim("["+strings.Join(meta, " | ")+"]")
			}
			flagStr := ""
			if it.Flagged {
				reason := it.FlagReason
				if reason == "" {
					reason = "特征标记"
				}
				flagStr = " " + st.boldYel("[⚑ "+reason+"]")
			}
			fmt.Fprintf(w, "  • %s %s%s%s\n", st.cyan("["+tag+"]"), st.bold(it.Name), metaStr, flagStr)
			fmt.Fprintf(w, "      %s %s\n", st.dim("↳"), trimDisplay(cmd, 110))
			if it.Signature == "invalid" {
				reason := "invalid（签名校验失败）"
				if it.VerifyError != "" {
					reason = "invalid: " + trimDisplay(it.VerifyError, 90)
				}
				fmt.Fprintf(w, "      %s %s\n", st.dim("🔐"), st.red(reason))
			} else if it.Signer != "" {
				fmt.Fprintf(w, "      %s %s\n", st.dim("🔐"), st.dim(it.Signer))
			} else if it.Signature != "" && it.Signature != "unknown" {
				sigText := it.Signature
				if sigText == "unsigned" {
					sigText = st.yellow(sigText)
				} else {
					sigText = st.dim(sigText)
				}
				fmt.Fprintf(w, "      %s %s\n", st.dim("🔐"), sigText)
			}
			for _, hit := range it.ScriptHits {
				fmt.Fprintf(w, "      %s %s\n", st.dim("📄"), st.yellow(trimDisplay(hit, 100)))
			}
		}
		if p.ItemsTruncated {
			fmt.Fprintf(w, "  %s\n", st.dim("（清单已达采集上限，部分条目已截断）"))
		}
		if len(p.AuthorizedKeys) > 0 {
			fmt.Fprintf(w, "  🔑 %s\n", st.bold(fmt.Sprintf("SSH 公钥 (%d):", len(p.AuthorizedKeys))))
			for _, k := range p.AuthorizedKeys {
				var parts []string
				parts = append(parts, k.KeyType)
				if k.Comment != "" {
					parts = append(parts, k.Comment)
				}
				if len(k.Options) > 0 {
					parts = append(parts, st.yellow("选项:"+strings.Join(k.Options, ",")))
				}
				fmt.Fprintf(w, "      • %s %s\n", strings.Join(parts, " · "), st.dim("("+k.File+")"))
			}
		}
	}

	// 2. Non-loopback listeners.
	if showSection("listeners") {
		numberedSection("🌐", "对外监听端口",
			fmt.Sprintf("对外 %d 个，回环 %d 个（仅计数）", rep.Core.Listeners.NonLoopback, rep.Core.Listeners.Loopback))
		if len(rep.Core.Listeners.Items) == 0 {
			fmt.Fprintf(w, "  %s\n", st.dim("（无对外监听端口）"))
		} else {
			fmt.Fprintf(w, "  %s %s %s %s %s %s\n",
				st.dim(padDisplay("端口", 7)),
				st.dim(padDisplay("进程", 26)),
				st.dim(padDisplay("地址", 22)),
				st.dim(padDisplay("服务目录/用途", 30)),
				st.dim(padDisplay("运行时长", 9)),
				st.dim("特征"),
			)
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
				tag := st.dim("-")
				if it.Tag != "" {
					if it.Severity == model.SeverityHigh {
						tag = st.red(it.Tag)
					} else {
						tag = st.yellow(it.Tag)
					}
				}
				fmt.Fprintf(w, "  %s %s %s %s %s %s\n",
					st.cyan(padDisplay(fmt.Sprintf("%d", it.Port), 7)),
					padDisplay(trimDisplay(fmt.Sprintf("%s(%d)", name, it.PID), 25), 26),
					padDisplay(it.Addr, 22),
					padDisplay(trimDisplay(dir, 29), 30),
					st.dim(padDisplay(uptime, 9)),
					tag,
				)
			}
		}
		// 2b. Active non-loopback established outbound connections.
		ob := rep.Core.Outbound
		numberedSection("🔀", "对外已建立连接",
			fmt.Sprintf("非回环 %d 条（%d 个进程），回环 %d 条（仅计数）", ob.Total, len(ob.Items), ob.Loopback))
		if len(ob.Items) == 0 {
			fmt.Fprintf(w, "  %s\n", st.dim("（无非回环已建立 TCP 连接）"))
		} else {
			const maxTextOutbound = 25
			for i, g := range ob.Items {
				if i >= maxTextOutbound {
					fmt.Fprintf(w, "  %s\n", st.dim(fmt.Sprintf("… 另有 %d 个进程未展开，完整清单见 gecko check --json", len(ob.Items)-maxTextOutbound)))
					break
				}
				procLabel := fmt.Sprintf("%s(%d)", g.Process, g.PID)
				flag := ""
				if g.Flagged {
					flag = "  " + st.red("[⚑ "+g.FlagReason+"]")
				}
				remotes := g.Remotes
				extra := ""
				if len(remotes) > 4 {
					extra = fmt.Sprintf(" …共 %d 条", g.Count)
					remotes = remotes[:4]
				}
				parent := ""
				if g.Parent != "" {
					parent = " " + st.dim("← "+shortParent(g.Parent))
				}
				fmt.Fprintf(w, "  • %s %s %s%s%s%s\n",
					st.bold(padDisplay(trimDisplay(procLabel, 28), 28)),
					st.cyan(padDisplay(fmt.Sprintf("x%d", g.Count), 4)),
					strings.Join(remotes, ", "),
					st.dim(extra),
					parent,
					flag,
				)
			}
			if ob.Truncated {
				fmt.Fprintf(w, "  %s\n", st.dim("（外连清单已达采集上限，部分进程已截断）"))
			}
		}
	}

	// 3. Non-system / third-party processes.
	proc := rep.Core.Processes
	if showSection("processes") && (proc.Total > 0 || len(proc.Items) > 0) {
		numberedSection("📦", "第三方/用户态进程",
			fmt.Sprintf("共 %d 个进程（折叠系统路径 %d 个，非系统去重 %d 个）", proc.Total, proc.SystemSkipped, len(proc.Items)))
		const maxTextProcs = 30
		for i, it := range proc.Items {
			if i >= maxTextProcs {
				fmt.Fprintf(w, "  %s\n", st.dim(fmt.Sprintf("… 另有 %d 个程序未展开，完整清单见 gecko check --json", len(proc.Items)-maxTextProcs)))
				break
			}
			uptime := it.Uptime
			if uptime == "" {
				uptime = "-"
			}
			sig := ""
			if it.Signature == "invalid" {
				sig = "  " + st.red("🔐 invalid")
			} else if it.Signer != "" {
				sig = "  " + st.dim("🔐 "+trimDisplay(it.Signer, 38))
			} else if it.Signature == "unsigned" {
				sig = "  " + st.yellow("🔐 unsigned")
			} else if it.Signature == "adhoc" {
				sig = "  " + st.dim("🔐 adhoc")
			}
			parent := ""
			if it.Parent != "" {
				parent = "  " + st.dim("← "+shortParent(it.Parent))
			}
			flag := ""
			if it.Flagged {
				flag = "  " + st.boldYel("[⚑ "+it.FlagReason+"]")
			}
			fmt.Fprintf(w, "  • %s %s %s %s%s%s%s\n",
				st.bold(padDisplay(trimDisplay(it.Name, 24), 24)),
				st.cyan(padDisplay(fmt.Sprintf("x%d", it.Count), 4)),
				st.dim(padDisplay(uptime, 8)),
				trimDisplay(it.Exe, 62),
				parent,
				sig,
				flag,
			)
		}
		if proc.Truncated {
			fmt.Fprintf(w, "  %s\n", st.dim("（进程清单已达采集上限，部分程序已截断）"))
		}
	}

	// 4. Remote access.
	if showSection("remote_access") {
		rem := rep.Core.Remote
		numberedSection("🔌", "远程访问", "")
		ssh := st.dim("未知")
		if rem.RemoteLoginEnabled != nil {
			if *rem.RemoteLoginEnabled {
				ssh = st.yellow("已启用")
			} else {
				ssh = st.green("未启用")
			}
		}
		perm := st.dim("未知")
		if rem.SSHPermissionsOK != nil {
			if *rem.SSHPermissionsOK {
				perm = st.green("仅本人可读写")
			} else {
				perm = st.yellow("权限过宽")
			}
		}
		fmt.Fprintf(w, "  SSH / Remote Login: %s · 监听: %s · authorized_keys: %d 个 · ~/.ssh 权限: %s\n",
			ssh, joinList(rem.SSHDListening), rem.AuthorizedKeys, perm)
		if len(rem.SSHDConfig) > 0 {
			fmt.Fprintf(w, "  sshd 生效配置: PermitRootLogin=%s · PasswordAuthentication=%s · PermitEmptyPasswords=%s\n",
				rem.SSHDConfig["permitrootlogin"], rem.SSHDConfig["passwordauthentication"], rem.SSHDConfig["permitemptypasswords"])
		}
		rdRun := joinList(rem.RemoteDesktopRunning)
		if len(rem.RemoteDesktopRunning) > 0 {
			rdRun = st.yellow(rdRun)
		}
		fmt.Fprintf(w, "  远程桌面程序: %s；已安装远程桌面类应用 %d 个\n", rdRun, len(rem.RemoteDesktopInstalled))
		for _, app := range rem.RemoteDesktopInstalled {
			fmt.Fprintf(w, "    • %s\n", app)
		}
		if len(rem.SSHProxyCommands) > 0 {
			fmt.Fprintf(w, "  ~/.ssh/config 命令指令 (%d):\n", len(rem.SSHProxyCommands))
			for _, cmd := range rem.SSHProxyCommands {
				fmt.Fprintf(w, "    • %s\n", st.yellow(trimDisplay(cmd, 110)))
			}
		}
	}

	// 5. Accounts & logins.
	if showSection("accounts_login") {
		a := rep.Core.Accounts
		numberedSection("👤", "账号与登录", "")
		fmt.Fprintf(w, "  本地用户: %s\n", joinList(a.LocalUsers))
		fmt.Fprintf(w, "  管理员组: %s\n", joinList(a.AdminMembers))
		guest := st.dim("未知")
		if a.GuestEnabled != nil {
			if *a.GuestEnabled {
				guest = st.yellow("开启")
			} else {
				guest = st.green("关闭")
			}
		}
		auto := st.green("未配置")
		if a.AutoLoginUser != "" {
			auto = st.yellow(a.AutoLoginUser)
		}
		fmt.Fprintf(w, "  来宾账户: %s · 自动登录: %s\n", guest, auto)
		sudoers := st.green("已读取")
		nopasswd := fmt.Sprintf("%d 条", a.SudoersNopasswd)
		if !a.SudoersChecked {
			sudoers = st.dim("未读取（需 root）")
			nopasswd = st.dim("未知")
		} else if a.SudoersNopasswd > 0 {
			nopasswd = st.yellow(nopasswd)
		}
		fmt.Fprintf(w, "  sudoers: %s · NOPASSWD 规则: %s\n", sudoers, nopasswd)
		for _, rule := range a.SudoersRules {
			fmt.Fprintf(w, "    • %s\n", trimDisplay(rule, 120))
		}
		login := fmt.Sprintf("%d 条", a.RemoteLogins)
		if a.FailedLoginsRead {
			login += fmt.Sprintf(" · 失败登录 %d 条", a.FailedLogins)
		}
		fmt.Fprintf(w, "  登录历史中的远程登录: %s\n", login)
	}

	// 6. Privacy grants (TCC).
	if showSection("privacy_grants") {
		numberedSection("🔒", "隐私授权 (TCC)", "")
		if !rep.Core.Privacy.Checked {
			fmt.Fprintf(w, "  %s\n", st.dim("未采集（需完全磁盘访问权限，Linux 不适用）"))
		} else if len(rep.Core.Privacy.Grants) == 0 {
			fmt.Fprintf(w, "  %s\n", st.dim("已采集，敏感权限授权数为 0"))
		} else {
			for _, g := range rep.Core.Privacy.Grants {
				clients := g.Clients
				suffix := ""
				if len(clients) > 8 {
					suffix = st.dim(fmt.Sprintf(" …共 %d 个", g.Count))
					clients = clients[:8]
				}
				fmt.Fprintf(w, "  • %s (%d): %s%s\n", st.bold(g.Label), g.Count, strings.Join(clients, ", "), suffix)
			}
		}
	}

	// 6b. Clipboard managers, history metadata & background watchers.
	if showSection("clipboard") {
		cb := rep.Core.Clipboard
		cbSub := fmt.Sprintf("运行中 %d · 已安装 %d · 历史文件 %d · 监听进程 %d（仅元信息，不读取内容）",
			len(cb.Running), len(cb.Installed), len(cb.HistoryFiles), len(cb.Watchers))
		numberedSection("📎", "剪贴板与历史存储", cbSub)
		if len(cb.Running) == 0 && len(cb.Installed) == 0 && len(cb.HistoryFiles) == 0 && len(cb.Watchers) == 0 {
			fmt.Fprintf(w, "  %s\n", st.dim("（未发现已知剪贴板管理工具、本地历史文件或后台监听进程）"))
		}
		if len(cb.Running) > 0 {
			fmt.Fprintf(w, "  运行中工具 (%d):\n", len(cb.Running))
			for _, t := range cb.Running {
				cat := st.cyan("[专用管理器]")
				if t.Category == "launcher" {
					cat = st.dim("[效率启动器]")
				}
				uptime := ""
				if t.Uptime != "" {
					uptime = "  " + st.dim(t.Uptime)
				}
				parent := ""
				if t.Parent != "" {
					parent = "  " + st.dim("← "+shortParent(t.Parent))
				}
				fmt.Fprintf(w, "    • %s %s %s%s%s\n",
					cat, st.bold(t.Name), st.dim(fmt.Sprintf("(pid %d)", t.PID)), uptime, parent)
				if t.Exe != "" {
					fmt.Fprintf(w, "        %s %s\n", st.dim("↳"), trimDisplay(t.Exe, 110))
				}
			}
		}
		if len(cb.Installed) > 0 {
			fmt.Fprintf(w, "  已安装应用 (%d):\n", len(cb.Installed))
			for _, app := range cb.Installed {
				fmt.Fprintf(w, "    • %s\n", app)
			}
		}
		if len(cb.HistoryFiles) > 0 {
			fmt.Fprintf(w, "  本地历史存储文件 (%d):\n", len(cb.HistoryFiles))
			for _, h := range cb.HistoryFiles {
				size := fmtBytes(uint64(max(0, h.SizeBytes)))
				mod := h.ModTime
				if len(mod) >= 16 {
					mod = strings.Replace(mod[:16], "T", " ", 1)
				}
				permStr := h.Mode
				flag := ""
				if h.LoosePerm {
					permStr = st.yellow(h.Mode)
					flag = "  " + st.boldYel("[⚑ 权限过宽]")
				}
				fmt.Fprintf(w, "    • %s %s  %s  %s  %s%s\n",
					st.bold(padDisplay(h.Tool, 12)),
					st.cyan(padDisplay(size, 9)),
					permStr,
					st.dim(mod),
					trimDisplay(h.Path, 76),
					flag,
				)
			}
		}
		if len(cb.Watchers) > 0 {
			fmt.Fprintf(w, "  后台剪贴板监听进程 (%d):\n", len(cb.Watchers))
			for _, cw := range cb.Watchers {
				uptime := ""
				if cw.Uptime != "" {
					uptime = "  " + st.dim(cw.Uptime)
				}
				parent := ""
				if cw.Parent != "" {
					parent = "  " + st.dim("← "+shortParent(cw.Parent))
				}
				fmt.Fprintf(w, "    • %s %s%s%s  %s\n",
					st.bold(cw.Process),
					st.dim(fmt.Sprintf("(pid %d)", cw.PID)),
					uptime,
					parent,
					st.red("[⚑ "+cw.Reason+"]"),
				)
				if cw.CMDLine != "" {
					fmt.Fprintf(w, "        %s %s\n", st.dim("↳"), trimDisplay(cw.CMDLine, 110))
				}
			}
		}
	}

	// 7. System integrity & baseline.
	if showSection("system_integrity") {
		ig := rep.Core.Integrity
		numberedSection("🧩", "系统完整性与信任配置", "")
		base := st.dim("未保存")
		if ig.BaselineLoaded {
			baseText := fmt.Sprintf("已加载（%d 个文件，变化 %d 处）", ig.BaselineFiles, ig.BaselineChanges)
			if ig.BaselineChanges > 0 {
				base = st.yellow(baseText)
			} else {
				base = st.green(baseText)
			}
		}
		fmt.Fprintf(w, "  hosts 自定义解析: %d（敏感域名 %d） · shell rc 命中: %d · 基线: %s\n",
			ig.HostsEntries, ig.HostsHijacks, ig.ShellRCFlagged, base)
		for i, entry := range ig.HostsCustom {
			if i >= 15 {
				fmt.Fprintf(w, "    %s\n", st.dim(fmt.Sprintf("… 另有 %d 条，见 gecko check --json", len(ig.HostsCustom)-15)))
				break
			}
			fmt.Fprintf(w, "    • hosts: %s\n", entry)
		}
		for _, hit := range ig.ShellRCHits {
			fmt.Fprintf(w, "    • shell rc: %s\n", st.yellow(trimDisplay(hit, 120)))
		}
		proxyText := st.green("未配置")
		if len(ig.Proxies) > 0 {
			proxyText = st.yellow(strings.Join(ig.Proxies, ", "))
		}
		caText := st.green("无")
		if len(ig.CustomRootCAs) > 0 {
			caText = st.yellow(fmt.Sprintf("%d 个", len(ig.CustomRootCAs)))
		}
		fmt.Fprintf(w, "  系统网络代理: %s · 自定义受信任根证书: %s\n", proxyText, caText)
		for _, ca := range ig.CustomRootCAs {
			fmt.Fprintf(w, "    • CA: %s\n", st.yellow(trimDisplay(ca, 110)))
		}
		if len(ig.SystemExtensions) > 0 {
			fmt.Fprintf(w, "  系统扩展 (%d):\n", len(ig.SystemExtensions))
			for _, se := range ig.SystemExtensions {
				state := st.dim("未启用")
				if se.Enabled {
					state = st.cyan("已启用")
				}
				name := se.Name
				if name == "" {
					name = se.BundleID
				}
				fmt.Fprintf(w, "    • [%s] %s  %s\n", state, st.bold(name), st.dim(se.BundleID+" · Team:"+se.TeamID+" · "+se.State))
			}
		}
		if len(ig.Profiles) > 0 {
			fmt.Fprintf(w, "  配置描述文件 (%d):\n", len(ig.Profiles))
			for _, pf := range ig.Profiles {
				fmt.Fprintf(w, "    • %s\n", st.yellow(trimDisplay(pf, 110)))
			}
		}

		if rep.Core.Apps.Total > 0 {
			apps := rep.Core.Apps
			sub := fmt.Sprintf("共 %d 个应用（签名无效或无签名 %d 个）", apps.Total, apps.UnsignedOrInvalid)
			numberedSection("📱", "已安装应用签名清点", sub)
			const maxTextApps = 30
			for i, app := range apps.Items {
				if i >= maxTextApps {
					fmt.Fprintf(w, "  %s\n", st.dim(fmt.Sprintf("… 另有 %d 个应用未展开，完整清单见 gecko check --json", len(apps.Items)-maxTextApps)))
					break
				}
				var sigLabel string
				switch app.Signature {
				case "invalid":
					if app.VerifyError != "" {
						sigLabel = st.red("invalid") + " " + st.dim("("+trimDisplay(app.VerifyError, 72)+")")
					} else {
						sigLabel = st.red("invalid（签名无效）")
					}
				case "unsigned":
					sigLabel = st.yellow("unsigned（无签名）")
				case "adhoc":
					sigLabel = st.yellow("adhoc")
				default:
					if app.Signer != "" {
						sigLabel = st.dim(trimDisplay(app.Signer, 48))
					} else {
						sigLabel = st.dim(app.Signature)
					}
				}
				fmt.Fprintf(w, "  • %s  %s\n", st.bold(padDisplay(trimDisplay(app.Name, 30), 30)), sigLabel)
			}
			if apps.Truncated {
				fmt.Fprintf(w, "  %s\n", st.dim("（应用清单已达采集上限，部分应用已截断）"))
			}
		}
	}

	// 8. System resources & traffic (Top 15 shown in terminal; Top 30 in JSON).
	if showSection("resources") {
		rc := rep.Core.Resources
		var headParts []string
		if rc.LoadAvg != "" {
			headParts = append(headParts, "负载 "+rc.LoadAvg)
		}
		for _, d := range rc.Disks {
			headParts = append(headParts, fmt.Sprintf("磁盘 %s %.1f/%.1fGB (%.1f%%)", d.Mount, d.UsedGB, d.TotalGB, d.UsedPct))
		}
		numberedSection("📊", "资源与流量概况", strings.Join(headParts, " · "))

		const maxTextTop = 15
		if len(rc.TopCPU) > 0 {
			fmt.Fprintf(w, "  %s\n", st.bold("Top 累计 CPU（按程序聚合）:"))
			for i, it := range rc.TopCPU {
				if i >= maxTextTop {
					fmt.Fprintf(w, "    %s\n", st.dim(fmt.Sprintf("… 完整 Top %d 见 gecko check --json", len(rc.TopCPU))))
					break
				}
				sig := shortSig(st, it.Signature, it.Signer)
				flag := ""
				if it.Flagged {
					flag = "  " + st.boldYel("[⚑ "+it.FlagReason+"]")
				}
				fmt.Fprintf(w, "    • %s %s %s %s%s%s\n",
					st.bold(padDisplay(trimDisplay(it.Name, 24), 24)),
					st.cyan(padDisplay(fmt.Sprintf("x%d", it.Count), 4)),
					padDisplay(fmt.Sprintf("累计 %s", fmtCPUTime(it.CPUTimeSec)), 14),
					st.dim(padDisplay(fmt.Sprintf("均 %.1f%% / 现 %.1f%%", it.AvgCPUPct, it.CPUPct), 22)),
					sig,
					flag,
				)
			}
		}
		if len(rc.TopMemory) > 0 {
			fmt.Fprintf(w, "  %s\n", st.bold("Top 内存占用（按程序聚合）:"))
			for i, it := range rc.TopMemory {
				if i >= maxTextTop {
					fmt.Fprintf(w, "    %s\n", st.dim(fmt.Sprintf("… 完整 Top %d 见 gecko check --json", len(rc.TopMemory))))
					break
				}
				sig := shortSig(st, it.Signature, it.Signer)
				fmt.Fprintf(w, "    • %s %s %s%s\n",
					st.bold(padDisplay(trimDisplay(it.Name, 24), 24)),
					st.cyan(padDisplay(fmt.Sprintf("x%d", it.Count), 4)),
					padDisplay(fmtMB(it.RSSMB), 10),
					sig,
				)
			}
		}
		if len(rc.TopNetwork) > 0 {
			fmt.Fprintf(w, "  %s\n", st.bold("Top 进程累计网络流量（按程序聚合）:"))
			for i, it := range rc.TopNetwork {
				if i >= maxTextTop {
					fmt.Fprintf(w, "    %s\n", st.dim(fmt.Sprintf("… 完整 Top %d 见 gecko check --json", len(rc.TopNetwork))))
					break
				}
				sig := shortSig(st, it.Signature, it.Signer)
				fmt.Fprintf(w, "    • %s %s %s %s%s\n",
					st.bold(padDisplay(trimDisplay(it.Name, 24), 24)),
					st.cyan(padDisplay(fmt.Sprintf("x%d", it.Count), 4)),
					padDisplay("↑ "+fmtBytes(it.BytesOut), 12),
					padDisplay("↓ "+fmtBytes(it.BytesIn), 12),
					sig,
				)
			}
		}
		if len(rc.TopDiskIO) > 0 {
			fmt.Fprintf(w, "  %s\n", st.bold("Top 进程累计磁盘 I/O（按程序聚合）:"))
			for i, it := range rc.TopDiskIO {
				if i >= maxTextTop {
					fmt.Fprintf(w, "    %s\n", st.dim(fmt.Sprintf("… 完整 Top %d 见 gecko check --json", len(rc.TopDiskIO))))
					break
				}
				fmt.Fprintf(w, "    • %s %s %s %s\n",
					st.bold(padDisplay(trimDisplay(it.Name, 24), 24)),
					st.cyan(padDisplay(fmt.Sprintf("x%d", it.Count), 4)),
					padDisplay("写 "+fmtBytes(it.WriteBytes), 13),
					padDisplay("读 "+fmtBytes(it.ReadBytes), 13),
				)
			}
		}
		if len(rc.NetInterface) > 0 {
			fmt.Fprintf(w, "  %s\n", st.bold("网卡累计流量:"))
			for _, nif := range rc.NetInterface {
				fmt.Fprintf(w, "    • %s  ↑ %s  ↓ %s\n", st.bold(nif.Name), fmtBytes(nif.BytesOut), fmtBytes(nif.BytesIn))
			}
		}
	}
}

func shortSig(st termStyle, status, signer string) string {
	switch status {
	case "invalid":
		return "  " + st.red("🔐 invalid")
	case "unsigned":
		return "  " + st.yellow("🔐 unsigned")
	case "adhoc":
		return "  " + st.dim("🔐 adhoc")
	default:
		if signer != "" {
			return "  " + st.dim("🔐 "+trimDisplay(signer, 36))
		}
		return ""
	}
}

func fmtCPUTime(sec int64) string {
	if sec < 60 {
		return fmt.Sprintf("%ds", sec)
	}
	if sec < 3600 {
		return fmt.Sprintf("%dm%ds", sec/60, sec%60)
	}
	return fmt.Sprintf("%dh%dm", sec/3600, (sec%3600)/60)
}

func fmtMB(mb float64) string {
	if mb >= 1024 {
		return fmt.Sprintf("%.2f GB", mb/1024)
	}
	return fmt.Sprintf("%.0f MB", mb)
}

func fmtBytes(b uint64) string {
	const (
		kb = 1024
		mb = 1024 * kb
		gb = 1024 * mb
	)
	switch {
	case b >= gb:
		return fmt.Sprintf("%.2f GB", float64(b)/float64(gb))
	case b >= mb:
		return fmt.Sprintf("%.1f MB", float64(b)/float64(mb))
	case b >= kb:
		return fmt.Sprintf("%.0f KB", float64(b)/float64(kb))
	default:
		return fmt.Sprintf("%d B", b)
	}
}

func shortParent(parent string) string {
	if i := strings.LastIndex(parent, "("); i > 0 {
		return filepath.Base(parent[:i]) + parent[i:]
	}
	return filepath.Base(parent)
}

func trimDisplay(s string, max int) string {
	r := []rune(s)
	if len(r) <= max {
		return s
	}
	return string(r[:max-1]) + "…"
}

// displayWidth estimates terminal columns occupied by s (ASCII = 1, CJK/wide = 2).
func displayWidth(s string) int {
	w := 0
	for _, r := range s {
		if r >= 0x1100 && (r <= 0x115f || r == 0x2329 || r == 0x232a ||
			(r >= 0x2e80 && r <= 0xa4cf && r != 0x303f) ||
			(r >= 0xac00 && r <= 0xd7a3) ||
			(r >= 0xf900 && r <= 0xfaff) ||
			(r >= 0xfe10 && r <= 0xfe19) ||
			(r >= 0xfe30 && r <= 0xfe6f) ||
			(r >= 0xff00 && r <= 0xff60) ||
			(r >= 0xffe0 && r <= 0xffe6)) {
			w += 2
		} else {
			w++
		}
	}
	return w
}

// padDisplay right-pads s with spaces to target terminal column width.
func padDisplay(s string, width int) string {
	dw := displayWidth(s)
	if dw >= width {
		return s
	}
	return s + strings.Repeat(" ", width-dw)
}

func joinList(items []string) string {
	if len(items) == 0 {
		return "无"
	}
	return strings.Join(items, "、")
}
