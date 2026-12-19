// Package check runs gecko's read-only machine checks and returns a report.
package check

import (
	"os"
	"runtime"
	"sort"
	"strings"
	"time"

	"gecko/internal/model"
	"gecko/internal/redact"
)

type Options struct {
	Version      string
	Only         []string
	UseSudo      bool
	BaselinePath string
	NoBaseline   bool
	// Timeout bounds every external command. Zero means no bound: gecko
	// prefers a visible hang over silently reduced coverage.
	Timeout time.Duration
	// OnSlow is called while a command keeps running. It never interrupts it.
	OnSlow func(name string, elapsed time.Duration)
	// OnStart is called just before a check begins, so interactive callers can
	// display the active check and a loading indicator before it finishes.
	OnStart func(index, total int, id, description string)
	// Emit receives each check as soon as it completes, so callers can stream
	// results instead of waiting for the whole run.
	Emit func(model.CheckEvent)
}

// checkIDs is also the order checks appear in the report.
var checkIDs = []string{
	"persistence", "processes", "listeners", "privacy_grants", "clipboard",
	"remote_access", "accounts_login", "system_integrity", "resources", "posture",
}

// IDs returns the supported check identifiers.
func IDs() []string { return append([]string(nil), checkIDs...) }

// ValidID reports whether id is a supported check identifier.
func ValidID(id string) bool {
	for _, c := range checkIDs {
		if c == id {
			return true
		}
	}
	return false
}

type runner struct {
	version   string
	home      string
	host      model.Host
	procs     []Proc
	procErr   error
	procNotes []string
	procExe   map[int]string
	procByPID map[int]Proc
	stats     map[string]int

	isRoot           bool
	useSudo          bool
	priv             bool
	privNote         string
	homeNote         string
	baselinePath     string
	baselineExplicit bool
	core             model.Core
}

// homeDependent lists checks whose scope depends on the resolved home directory.
var homeDependent = map[string]bool{
	"persistence":      true,
	"privacy_grants":   true,
	"clipboard":        true,
	"remote_access":    true,
	"system_integrity": true,
}

type checkRun struct {
	status   string // "" means ok
	reason   string
	note     string
	findings []model.Finding
	posture  []model.PostureItem
}

func skipped(reason string) checkRun {
	return checkRun{status: "skipped", reason: reason}
}

// resolveHome returns the invoking user's home even when running under sudo
// (sudo resets HOME to /root on Linux).
func resolveHome() string {
	if os.Geteuid() == 0 {
		if u := os.Getenv("SUDO_USER"); u != "" && u != "root" {
			if h := homeOfUser(u); h != "" {
				return h
			}
		}
	}
	home, _ := os.UserHomeDir()
	return home
}

// homeResolutionNote reports when a root run could not resolve the invoking
// user's home and fell back to root's home, so home-scoped checks are not
// silently pointed at the wrong directory.
func homeResolutionNote() string {
	if os.Geteuid() != 0 {
		return ""
	}
	u := os.Getenv("SUDO_USER")
	if u != "" && u != "root" && homeOfUser(u) != "" {
		return ""
	}
	return "以 root 运行但无法确定调用者主目录（SUDO_USER 缺失），主目录相关检查针对 root 的主目录"
}

func newRunner(version string, useSudo bool) *runner {
	home := resolveHome()
	r := &runner{
		version:   version,
		home:      home,
		homeNote:  homeResolutionNote(),
		host:      hostInfo(),
		procExe:   map[int]string{},
		procByPID: map[int]Proc{},
		stats:     map[string]int{},
		isRoot:    os.Geteuid() == 0,
		useSudo:   useSudo,
		privNote:  "需要 root 权限",
		core: model.Core{
			Accounts: model.CoreAccounts{LocalUsers: []string{}, AdminMembers: []string{}},
			Remote: model.CoreRemote{
				SSHDListening:          []string{},
				RemoteDesktopRunning:   []string{},
				RemoteDesktopInstalled: []string{},
			},
			Listeners: model.CoreListeners{Items: []model.CoreListenerItem{}},
		},
	}
	if r.isRoot {
		r.priv = true
	} else if useSudo {
		if _, _, err := runCmd("sudo", "-n", "true"); err == nil {
			r.priv = true
			r.privNote = ""
		} else {
			r.privNote = "sudo -n 不可用（需要密码或未授权）"
		}
	}
	loaded := loadProcesses()
	r.procs = loaded.procs
	r.procErr = loaded.err
	r.procNotes = loaded.notes
	for _, p := range r.procs {
		if p.Exe != "" {
			r.procExe[p.PID] = p.Exe
		}
		r.procByPID[p.PID] = p
	}
	return r
}

// Run executes the selected checks (all when Only is empty) and returns the
// assembled report. When Options.Emit is set, each check is also emitted as
// soon as it completes.
func Run(opts Options) model.Report {
	configureExec(opts.Timeout, opts.OnSlow)

	rep := model.Report{
		Schema:      model.SchemaVersion,
		Tool:        "gecko",
		Version:     opts.Version,
		CollectedAt: time.Now().Format(time.RFC3339),
		Findings:    []model.Finding{},
		Checks:      []model.Check{},
		Posture:     []model.PostureItem{},
	}

	r := newRunner(opts.Version, opts.UseSudo)
	rep.Host = r.host
	rep.Stats = r.stats
	r.stats["processes"] = len(r.procs)

	if !opts.NoBaseline {
		if opts.BaselinePath != "" {
			r.baselinePath = opts.BaselinePath
			r.baselineExplicit = true
		} else if p := DefaultBaselinePath(); baselineExistsOrLocked(p) {
			r.baselinePath = p
		}
	}

	selected := map[string]bool{}
	if len(opts.Only) == 0 {
		for _, id := range checkIDs {
			selected[id] = true
		}
	} else {
		for _, id := range opts.Only {
			selected[id] = true
		}
	}

	total := 0
	for _, id := range checkIDs {
		if selected[id] {
			total++
		}
	}

	index := 0
	for _, id := range checkIDs {
		if !selected[id] {
			continue
		}
		index++
		if opts.OnStart != nil {
			opts.OnStart(index, total, id, checkDescriptions[id])
		}
		mark := timedOutMark()
		before := snapshotStats(r.stats)
		start := time.Now()

		var res checkRun
		switch id {
		case "persistence":
			res = runPersistence(r)
		case "processes":
			res = runProcesses(r)
		case "listeners":
			res = runListeners(r)
		case "privacy_grants":
			res = runPrivacy(r)
		case "clipboard":
			res = runClipboard(r)
		case "remote_access":
			res = runRemoteAccess(r)
		case "accounts_login":
			res = runAccounts(r)
		case "system_integrity":
			res = runIntegrity(r)
		case "resources":
			res = runResources(r)
		case "posture":
			res = runPosture(r)
		}
		if res.status == "" {
			res.status = "ok"
		}
		// Coverage gaps must be visible on the check they belong to: a command
		// killed by --timeout and a root run pointed at the wrong home both
		// change what this check actually saw.
		appendNote(&res.note, timeoutNote(mark))
		if r.homeNote != "" && homeDependent[id] {
			appendNote(&res.note, r.homeNote)
		}
		duration := time.Since(start)

		chk := model.Check{
			ID:          id,
			Description: checkDescriptions[id],
			Status:      res.status,
			Reason:      redact.Clean(res.reason),
			Note:        redact.Clean(res.note),
			Count:       len(res.findings),
			DurationMS:  duration.Milliseconds(),
		}
		for _, f := range res.findings {
			switch f.Severity {
			case model.SeverityHigh:
				chk.High++
			case model.SeverityReview:
				chk.Review++
			case model.SeverityInfo:
				chk.Info++
			}
		}
		rep.Checks = append(rep.Checks, chk)
		rep.Findings = append(rep.Findings, res.findings...)
		rep.Posture = append(rep.Posture, res.posture...)
		if opts.Emit != nil {
			opts.Emit(buildEvent(index, total, chk, res, scannedFor(id, before, r)))
		}
	}

	r.core.Persistence.LaunchItems = r.stats["launch_items_scanned"]
	r.core.Persistence.BTMItems = r.stats["btm_items"]
	r.core.Persistence.CronEntries = r.stats["cron_entries_scanned"]
	r.core.Persistence.PeriodicScripts = r.stats["periodic_scanned"]
	r.core.Persistence.SystemdUnits = r.stats["systemd_units_scanned"]
	r.core.Persistence.SystemdTimers = r.stats["systemd_timers_scanned"]
	r.core.Persistence.XDGAutostart = r.stats["xdg_autostart_scanned"]
	r.core.Integrity.ShellRCFlagged = r.stats["shell_rc_flagged"]
	if r.stats["baseline_files"] > 0 {
		r.core.Integrity.BaselineLoaded = true
		r.core.Integrity.BaselineFiles = r.stats["baseline_files"]
	}
	rep.Core = r.core

	sortFindings(rep.Findings)
	if len(rep.Stats) == 0 {
		rep.Stats = nil
	}
	redact.SanitizeReport(&rep)
	return rep
}

// snapshotStats copies the stats map so a check's own counters can be derived.
func snapshotStats(stats map[string]int) map[string]int {
	out := make(map[string]int, len(stats))
	for k, v := range stats {
		out[k] = v
	}
	return out
}

// statsDelta returns the counters a check added or changed.
func statsDelta(before, after map[string]int) map[string]int {
	var out map[string]int
	for k, v := range after {
		if b, ok := before[k]; ok && b == v {
			continue
		}
		if out == nil {
			out = map[string]int{}
		}
		out[k] = v
	}
	return out
}

// scannedFor reports what a check actually looked at, so a caller can show
// evidence of work instead of only a verdict.
func scannedFor(id string, before map[string]int, r *runner) map[string]int {
	out := statsDelta(before, r.stats)
	if id == "processes" {
		if out == nil {
			out = map[string]int{}
		}
		out["processes"] = len(r.procs)
	}
	return out
}

// buildEvent renders one completed check for streaming output. Reason, note and
// posture strings pass through the same redaction as the final report.
func buildEvent(index, total int, chk model.Check, res checkRun, scanned map[string]int) model.CheckEvent {
	ev := model.CheckEvent{
		Type:        "check",
		Index:       index,
		Total:       total,
		ID:          chk.ID,
		Description: chk.Description,
		Status:      chk.Status,
		Reason:      chk.Reason,
		Note:        chk.Note,
		High:        chk.High,
		Review:      chk.Review,
		Info:        chk.Info,
		DurationMS:  chk.DurationMS,
		Scanned:     scanned,
	}
	if len(res.findings) > 0 {
		ev.Findings = res.findings
	}
	for _, p := range res.posture {
		ev.Posture = append(ev.Posture, model.PostureItem{
			Name:   redact.Clean(p.Name),
			Status: redact.Clean(p.Status),
			Detail: redact.Clean(p.Detail),
		})
	}
	return ev
}

var checkDescriptions = map[string]string{
	"persistence":      "启动项、定时任务、SSH 公钥",
	"processes":        "可疑进程、解释器脚本与第三方进程",
	"listeners":        "对外监听端口与已建立外连",
	"privacy_grants":   "macOS 隐私授权（TCC）",
	"clipboard":        "剪贴板管理工具、历史存储与后台监听",
	"remote_access":    "远程桌面、远程登录与 SSH 配置",
	"accounts_login":   "账号、权限与登录历史",
	"system_integrity": "系统文件、代理、根证书与基线完整性",
	"resources":        "系统负载、磁盘、CPU、内存与进程流量",
	"posture":          "系统防护配置（加固建议）",
}

var severityRank = map[string]int{
	model.SeverityHigh:   0,
	model.SeverityReview: 1,
	model.SeverityInfo:   2,
}

var checkRank = map[string]int{
	"persistence":      0,
	"processes":        1,
	"listeners":        2,
	"privacy_grants":   3,
	"clipboard":        4,
	"remote_access":    5,
	"accounts_login":   6,
	"system_integrity": 7,
	"resources":        8,
	"posture":          9,
}

func sortFindings(findings []model.Finding) {
	sort.SliceStable(findings, func(i, j int) bool {
		a, b := findings[i], findings[j]
		if severityRank[a.Severity] != severityRank[b.Severity] {
			return severityRank[a.Severity] < severityRank[b.Severity]
		}
		if checkRank[a.Check] != checkRank[b.Check] {
			return checkRank[a.Check] < checkRank[b.Check]
		}
		if a.Kind != b.Kind {
			return a.Kind < b.Kind
		}
		return a.Title < b.Title
	})
}

// finding builds a redacted finding.
func finding(check, kind, severity, title, detail string, evidence map[string]any) model.Finding {
	return model.Finding{
		Kind:     kind,
		Check:    check,
		Severity: severity,
		Title:    redact.Clean(title),
		Detail:   redact.Clean(detail),
		Evidence: redact.Evidence(evidence),
	}
}

// firstLine returns the first non-empty line of s, bounded for messages.
func firstLine(s string) string {
	for _, line := range strings.Split(s, "\n") {
		line = strings.TrimSpace(line)
		if line != "" {
			return redact.Truncate(line, 200)
		}
	}
	return ""
}

// HostInfo reports the machine identity gecko stamps on a report. Callers use
// it to print a header before a streamed run starts.
func HostInfo() model.Host { return hostInfo() }

func hostInfo() model.Host {
	h, _ := os.Hostname()
	user := os.Getenv("SUDO_USER")
	if user == "" || user == "root" {
		if u := os.Getenv("USER"); u != "" {
			user = u
		}
	}
	if user == "" {
		user = "unknown"
	}
	osName := runtime.GOOS
	if osName == "darwin" {
		osName = "macos"
	}
	return model.Host{
		OS:       osName,
		Version:  osVersion(),
		Arch:     runtime.GOARCH,
		Hostname: h,
		User:     user,
	}
}
