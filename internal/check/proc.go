package check

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"gecko/internal/model"
)

type processLoadResult struct {
	procs []Proc
	notes []string
	err   error
}

// Proc is a running process snapshot.
type Proc struct {
	PID        int
	PPID       int
	UID        int
	Exe        string
	Args       string
	ElapsedSec int64
}

func formatElapsed(sec int64) string {
	if sec <= 0 {
		return ""
	}
	days := sec / 86400
	hours := (sec % 86400) / 3600
	mins := (sec % 3600) / 60
	switch {
	case days > 0:
		return fmt.Sprintf("%dd%dh", days, hours)
	case hours > 0:
		return fmt.Sprintf("%dh%dm", hours, mins)
	case mins > 0:
		return fmt.Sprintf("%dm", mins)
	default:
		return fmt.Sprintf("%ds", sec)
	}
}

// runProcesses runs the process-level checks: suspicious executable paths,
// interpreter scripts in suspicious places, and coding agents started with
// sandbox/approval bypass flags.
func runProcesses(r *runner) checkRun {
	res := checkRun{findings: []model.Finding{}}
	addProcessCoverageNotes(r, &res)
	if r.procErr != nil {
		res.status = "skipped"
		res.reason = "无法枚举进程: " + r.procErr.Error()
		return res
	}
	runSuspiciousBinaries(r, &res)
	runInterpreterScripts(r, &res)
	runAgentFlags(r, &res)
	r.stats["processes_flagged"] = len(res.findings)
	return res
}

func addProcessCoverageNotes(r *runner, res *checkRun) {
	if r.procErr != nil {
		appendNote(&res.note, "进程枚举失败，依赖进程归属的结果不完整: "+r.procErr.Error())
	}
	for _, note := range r.procNotes {
		appendNote(&res.note, note)
	}
}

// runSuspiciousBinaries flags processes whose executable lives in a suspicious
// place. Processes sharing the same executable are grouped into one finding so
// a multi-process app (Electron, Chromium helpers) does not flood the report.
func runSuspiciousBinaries(r *runner, res *checkRun) {
	self := os.Getpid()

	type group struct {
		exe    string
		reason string
		pids   []int
		args   string
		uptime int64
	}
	var order []string
	groups := map[string]*group{}
	for _, p := range r.procs {
		if p.PID == self || p.PPID == self || p.Exe == "" {
			continue
		}
		// A bare name we could not resolve (other users' daemons, short-lived
		// helpers) is not evidence of anything; only absolute paths count.
		if !filepath.IsAbs(p.Exe) && !strings.Contains(p.Exe, "/") {
			continue
		}
		sus, reason := suspiciousPath(p.Exe, r.home)
		if !sus {
			continue
		}
		g := groups[p.Exe]
		if g == nil {
			g = &group{exe: p.Exe, reason: reason, args: processArgs(p), uptime: p.ElapsedSec}
			groups[p.Exe] = g
			order = append(order, p.Exe)
		}
		if p.ElapsedSec > g.uptime {
			g.uptime = p.ElapsedSec
		}
		g.pids = append(g.pids, p.PID)
	}

	const maxFindings = 30
	for _, exe := range order {
		if len(res.findings) >= maxFindings {
			break
		}
		g := groups[exe]
		sort.Ints(g.pids)
		ev := map[string]any{
			"exe":    exe,
			"reason": g.reason,
			"count":  len(g.pids),
			"pids":   g.pids,
		}
		if g.args != "" {
			ev["cmdline"] = g.args
		}
		if up := formatElapsed(g.uptime); up != "" {
			ev["uptime"] = up
		}
		applySignature(ev, exe)

		sig, _ := ev["signature"].(string)
		sev, detail := binarySeverity(g.reason, sig)
		if sev == "" {
			r.stats["processes_dev_build_ignored"]++
			continue
		}

		label := filepath.Base(exe)
		title := fmt.Sprintf("进程从可疑位置运行：%s（%d 个进程）", label, len(g.pids))
		if len(g.pids) == 1 {
			title = fmt.Sprintf("进程从可疑位置运行：%s (pid %d)", label, g.pids[0])
		}
		res.findings = append(res.findings, finding(
			"processes", "processes.suspicious_binary", sev, title, detail, ev,
		))
	}
}

// binarySeverity classifies a process whose executable sits in a suspicious
// location. Go build outputs are ignored (normal dev tooling), signed cache
// binaries are only inventory, and everything else is high.
func binarySeverity(reason, signature string) (severity, detail string) {
	switch reason {
	case "Go 构建产物":
		return "", ""
	case "缓存目录":
		if signature == "signed" || signature == "adhoc" {
			return model.SeverityInfo, "可执行文件位于缓存目录但带有代码签名，通常是开发工具下载的运行时；确认是你预期的工具即可。"
		}
		return model.SeverityHigh, "可执行文件位于缓存目录且没有有效签名；请确认它是否由你或已知工具启动。"
	default:
		return model.SeverityHigh, "可执行文件位于临时、下载或隐藏目录，或被删除后仍在运行。正常软件很少从这里启动；请确认它是否由你或已知工具启动。"
	}
}

// runInterpreterScripts inspects interpreter processes (python, node, shells…)
// for scripts that live in suspicious directories or have been deleted while
// still running.
func runInterpreterScripts(r *runner, res *checkRun) {
	self := os.Getpid()
	const maxFindings = 20
	count := 0
	for _, p := range r.procs {
		if count >= maxFindings {
			break
		}
		if p.PID == self || p.PPID == self || p.Exe == "" || !filepath.IsAbs(p.Exe) {
			continue
		}
		kind := interpKind(p.Exe)
		if kind == "" {
			continue
		}
		argv := strings.Fields(p.Args)
		if len(argv) < 2 {
			continue
		}
		script := scriptArg(kind, argv)
		if script == "" {
			continue
		}
		script = expandHome(script, r.home)
		if !filepath.IsAbs(script) {
			continue
		}
		sus, reason := suspiciousPath(script, r.home)
		sev := model.SeverityHigh
		if !sus {
			if _, err := os.Stat(script); os.IsNotExist(err) {
				sus = true
				reason = "脚本文件已不存在"
				sev = model.SeverityReview
			}
		}
		if !sus {
			continue
		}
		ev := map[string]any{
			"pid":     p.PID,
			"ppid":    p.PPID,
			"uid":     p.UID,
			"exe":     p.Exe,
			"script":  script,
			"reason":  reason,
			"cmdline": p.Args,
		}
		if up := formatElapsed(p.ElapsedSec); up != "" {
			ev["uptime"] = up
		}
		res.findings = append(res.findings, finding(
			"processes", "processes.suspicious_script", sev,
			fmt.Sprintf("进程运行可疑脚本：%s (pid %d)", filepath.Base(script), p.PID),
			"解释器进程加载的脚本位于可疑位置或文件已不存在（"+reason+"）。请确认该脚本是否由你或已知工具启动。",
			ev,
		))
		count++
	}
}

var agentDangerFlags = []string{
	"--dangerously-bypass-approvals-and-sandbox",
	"--dangerously-skip-permissions",
	"--yolo",
}

func agentDangerFlag(cmdline string) string {
	for _, f := range strings.Fields(cmdline) {
		for _, flag := range agentDangerFlags {
			if f == flag {
				return flag
			}
		}
	}
	return ""
}

// runAgentFlags reports coding agents started with flags that bypass their
// sandbox or approval prompts. This is a risky running exposure, not an
// intrusion.
func runAgentFlags(r *runner, res *checkRun) {
	self := os.Getpid()
	for _, p := range r.procs {
		if p.PID == self || p.PPID == self || p.Args == "" {
			continue
		}
		flag := agentDangerFlag(p.Args)
		if flag == "" {
			continue
		}
		name := filepath.Base(p.Exe)
		if p.Exe == "" || !strings.Contains(p.Exe, "/") {
			if fields := strings.Fields(p.Args); len(fields) > 0 {
				name = filepath.Base(fields[0])
			}
		}
		ev := map[string]any{
			"pid":     p.PID,
			"exe":     p.Exe,
			"flag":    flag,
			"cmdline": p.Args,
		}
		if up := formatElapsed(p.ElapsedSec); up != "" {
			ev["uptime"] = up
		}
		res.findings = append(res.findings, finding(
			"processes", "processes.agent_unsandboxed", model.SeverityReview,
			fmt.Sprintf("编程助手在跳过沙箱/审批模式下运行：%s (pid %d)", name, p.PID),
			"该进程带有 "+flag+"，可以在无提示、无沙箱的情况下执行任意命令；提示注入或模型误判会直接变成系统操作。确认这是你有意启动的，并避免长期驻留。",
			ev,
		))
	}
}
