//go:build linux

package check

import (
	"os"
	"path/filepath"
	"strings"
	"time"

	"gecko/internal/execx"
	"gecko/internal/model"
)

func runPersistence(r *runner) checkRun {
	res := checkRun{findings: []model.Finding{}}
	runCron(r, &res)
	runSystemd(r, &res)
	runXDGAutostart(r, &res)
	runAtJobs(r, &res)
	runAuthorizedKeys(r, &res)
	r.stats["persistence_flagged"] = len(res.findings)
	return res
}

type systemdHit struct {
	directive string
	command   string
	severity  string
	reason    string
}

// scanSystemdUnit evaluates the Exec* directives of one service unit file.
func scanSystemdUnit(r *runner, path string) []systemdHit {
	data, err := os.ReadFile(path)
	if err != nil || len(data) > 512*1024 {
		return nil
	}
	var hits []systemdHit
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		directive, value := "", ""
		for _, d := range []string{"ExecStartPre", "ExecStartPost", "ExecStart", "ExecReload"} {
			if strings.HasPrefix(line, d+"=") {
				directive = d
				value = strings.TrimSpace(strings.TrimPrefix(line, d+"="))
				break
			}
		}
		if directive == "" || value == "" {
			continue
		}
		sev, reason := evaluateCommand(strings.TrimLeft(value, "-@+!:"), r.home)
		if sev == "" {
			continue
		}
		hits = append(hits, systemdHit{directive: directive, command: value, severity: sev, reason: reason})
	}
	return hits
}

func emitSystemdFinding(res *checkRun, unitPath string, timerPath string, hits []systemdHit) {
	for _, h := range hits {
		ev := map[string]any{
			"unit":      unitPath,
			"directive": h.directive,
			"command":   h.command,
			"reason":    h.reason,
		}
		title := "可疑的 systemd 服务：" + filepath.Base(unitPath)
		detail := "服务单元 " + unitPath + " 的 " + h.directive + " 执行 " + h.command + "；判定原因：" + h.reason + "。"
		if timerPath != "" {
			ev["timer"] = timerPath
			title = "可疑的 systemd 定时器：" + filepath.Base(timerPath)
			detail = "定时器 " + timerPath + " 触发 " + unitPath + "，其 " + h.directive + " 执行 " + h.command + "；判定原因：" + h.reason + "。"
		}
		res.findings = append(res.findings, finding(
			"persistence", "persistence.suspicious_systemd_unit", h.severity, title, detail, ev,
		))
	}
}

func runSystemd(r *runner, res *checkRun) {
	dirs := []string{
		filepath.Join(r.home, ".config", "systemd", "user"),
		"/etc/systemd/system",
	}
	units := 0
	scanned := map[string]bool{}
	for _, dir := range dirs {
		entries, err := os.ReadDir(dir)
		if err != nil {
			if !os.IsNotExist(err) {
				appendNote(&res.note, "systemd 目录不可读: "+dir)
			}
			continue
		}
		for _, e := range entries {
			if e.IsDir() || !strings.HasSuffix(e.Name(), ".service") || units >= 300 {
				continue
			}
			path := filepath.Join(dir, e.Name())
			units++
			scanned[path] = true
			emitSystemdFinding(res, path, "", scanSystemdUnit(r, path))
		}
	}
	r.stats["systemd_units_scanned"] = units

	// systemd timers in the same directories; resolve the triggered unit and
	// scan its Exec* directives (vendor units live in /lib or /usr/lib).
	timers := 0
	for _, dir := range dirs {
		entries, err := os.ReadDir(dir)
		if err != nil {
			if !os.IsNotExist(err) {
				appendNote(&res.note, "systemd timer 目录不可读: "+dir)
			}
			continue
		}
		for _, e := range entries {
			if e.IsDir() || !strings.HasSuffix(e.Name(), ".timer") || timers >= 200 {
				continue
			}
			timerPath := filepath.Join(dir, e.Name())
			data, err := os.ReadFile(timerPath)
			if err != nil {
				continue
			}
			timers++
			unitName := strings.TrimSuffix(e.Name(), ".timer") + ".service"
			for _, line := range strings.Split(string(data), "\n") {
				line = strings.TrimSpace(line)
				if strings.HasPrefix(line, "Unit=") {
					if v := strings.TrimSpace(strings.TrimPrefix(line, "Unit=")); v != "" {
						unitName = v
					}
					break
				}
			}
			unitPath := findSystemdUnit(dir, unitName)
			if unitPath == "" || scanned[unitPath] {
				continue
			}
			scanned[unitPath] = true
			emitSystemdFinding(res, unitPath, timerPath, scanSystemdUnit(r, unitPath))
		}
	}
	r.stats["systemd_timers_scanned"] = timers
}

func findSystemdUnit(dir, name string) string {
	for _, candidate := range []string{
		filepath.Join(dir, name),
		filepath.Join("/etc/systemd/system", name),
		filepath.Join("/usr/lib/systemd/system", name),
		filepath.Join("/lib/systemd/system", name),
	} {
		if info, err := os.Stat(candidate); err == nil && !info.IsDir() {
			return candidate
		}
	}
	return ""
}

// runXDGAutostart scans .desktop entries in XDG autostart directories.
func runXDGAutostart(r *runner, res *checkRun) {
	dirs := []string{
		filepath.Join(r.home, ".config", "autostart"),
		"/etc/xdg/autostart",
	}
	scanned := 0
	for _, dir := range dirs {
		entries, err := os.ReadDir(dir)
		if err != nil {
			if !os.IsNotExist(err) {
				appendNote(&res.note, "XDG autostart 目录不可读: "+dir)
			}
			continue
		}
		for _, e := range entries {
			if e.IsDir() || !strings.HasSuffix(e.Name(), ".desktop") || scanned >= 300 {
				continue
			}
			path := filepath.Join(dir, e.Name())
			data, err := os.ReadFile(path)
			if err != nil || len(data) > 256*1024 {
				continue
			}
			scanned++
			desktopExec, hidden := parseDesktopEntry(string(data))
			if hidden || desktopExec == "" {
				continue
			}
			sev, reason := evaluateCommand(strings.TrimLeft(desktopExec, "-@+!:"), r.home)
			if sev == "" {
				continue
			}
			res.findings = append(res.findings, finding(
				"persistence", "persistence.suspicious_xdg_autostart", sev,
				"可疑的 XDG 自启动项："+e.Name(),
				"自启动项 "+path+" 执行 "+desktopExec+"；判定原因："+reason+"。",
				map[string]any{"file": path, "command": desktopExec, "reason": reason},
			))
		}
	}
	r.stats["xdg_autostart_scanned"] = scanned
}

// runAtJobs inspects queued `at` jobs when the at tool is available.
func runAtJobs(r *runner, res *checkRun) {
	if !execx.Available("atq") || !execx.Available("at") {
		return
	}
	out, _, err := execx.Run(3*time.Second, "atq")
	if err != nil || strings.TrimSpace(out) == "" {
		return
	}
	lines := strings.Split(strings.TrimSpace(out), "\n")
	r.stats["at_jobs"] = len(lines)
	for i, line := range lines {
		if i >= 20 {
			break
		}
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		jobID := fields[0]
		script, _, err := execx.Run(3*time.Second, "at", "-c", jobID)
		if err != nil || script == "" {
			continue
		}
		for _, sline := range strings.Split(script, "\n") {
			s := strings.TrimSpace(sline)
			if s == "" || strings.HasPrefix(s, "#") || strings.HasPrefix(s, "export ") {
				continue
			}
			sev, reason := evaluateCommand(s, r.home)
			if sev == "" {
				continue
			}
			res.findings = append(res.findings, finding(
				"persistence", "persistence.suspicious_at_job", sev,
				"可疑的 at 定时任务："+jobID,
				"at 任务 "+jobID+" 执行 "+s+"；判定原因："+reason+"。",
				map[string]any{"job": jobID, "command": s, "reason": reason},
			))
			break
		}
	}
}
