package check

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"gecko/internal/model"
)

type clipboardToolSpec struct {
	match    string // exact lowercase name (after stripping .app)
	prefix   string // optional lowercase prefix followed by space/version/helper
	label    string
	category string // "manager" or "launcher"
}

// knownClipboardTools lists dedicated clipboard managers ("manager") and
// productivity launchers that include clipboard history ("launcher").
// Matching is deliberately strict so unrelated tools like pbpaste or gpaste
// are never misclassified as Paste.
var knownClipboardTools = []clipboardToolSpec{
	// Dedicated clipboard managers (macOS & cross-platform)
	{match: "maccy", label: "Maccy", category: "manager"},
	{match: "paste", prefix: "paste helper", label: "Paste", category: "manager"},
	{match: "paste-helper", label: "Paste", category: "manager"},
	{match: "pastepal", label: "PastePal", category: "manager"},
	{match: "pastebot", label: "Pastebot", category: "manager"},
	{match: "copyclip", prefix: "copyclip ", label: "CopyClip", category: "manager"},
	{match: "clipy", label: "Clipy", category: "manager"},
	{match: "cleanclip", label: "CleanClip", category: "manager"},
	{match: "flycut", label: "Flycut", category: "manager"},
	{match: "copyq", label: "CopyQ", category: "manager"},
	{match: "cliptools", label: "ClipTools", category: "manager"},
	{match: "clipmenu", label: "Clipmenu", category: "manager"},
	{match: "clipmenud", label: "Clipmenu", category: "manager"},
	{match: "jumpcut", label: "Jumpcut", category: "manager"},
	{match: "clipbook", label: "ClipBook", category: "manager"},
	{match: "clipbar", label: "ClipBar", category: "manager"},
	{match: "ecopaste", label: "EcoPaste", category: "manager"},
	// Dedicated clipboard managers (Linux)
	{match: "clipit", label: "Clipit", category: "manager"},
	{match: "parcellite", label: "Parcellite", category: "manager"},
	{match: "diodon", label: "Diodon", category: "manager"},
	{match: "gpaste-daemon", label: "GPaste", category: "manager"},
	{match: "gpaste-ui", label: "GPaste", category: "manager"},
	{match: "gpaste", label: "GPaste", category: "manager"},
	{match: "klipper", label: "Klipper", category: "manager"},
	{match: "clipman", label: "Clipman", category: "manager"},
	{match: "xfce4-clipman", label: "Clipman", category: "manager"},
	{match: "greenclip", label: "Greenclip", category: "manager"},
	{match: "qlipper", label: "Qlipper", category: "manager"},
	// Productivity launchers with built-in clipboard history
	{match: "raycast", label: "Raycast", category: "launcher"},
	{match: "alfred", prefix: "alfred ", label: "Alfred", category: "launcher"},
	{match: "bettertouchtool", label: "BetterTouchTool", category: "launcher"},
	{match: "hammerspoon", label: "Hammerspoon", category: "launcher"},
	{match: "popclip", label: "PopClip", category: "launcher"},
	{match: "utools", label: "uTools", category: "launcher"},
}

// classifyClipboardTool maps an executable basename or .app bundle name to a
// canonical product label and category ("manager" or "launcher").
func classifyClipboardTool(name string) (label, category string) {
	s := strings.ToLower(strings.TrimSpace(name))
	s = strings.TrimSuffix(s, ".app")
	if s == "" {
		return "", ""
	}
	for _, spec := range knownClipboardTools {
		if s == spec.match {
			return spec.label, spec.category
		}
		if spec.prefix != "" && strings.HasPrefix(s, spec.prefix) {
			return spec.label, spec.category
		}
	}
	return "", ""
}

type clipboardHistorySpec struct {
	Tool    string
	Pattern string
	IsGlob  bool
}

// collectClipboardHistory gathers file metadata (size, permissions, mtime) for
// known clipboard history storage files using os.Stat only. It NEVER opens or
// reads any file contents.
func collectClipboardHistory(specs []clipboardHistorySpec) []model.ClipboardHistory {
	var out []model.ClipboardHistory
	seen := map[string]bool{}
	for _, spec := range specs {
		if spec.Pattern == "" {
			continue
		}
		var paths []string
		if spec.IsGlob {
			matches, err := filepath.Glob(spec.Pattern)
			if err != nil {
				continue
			}
			sort.Strings(matches)
			paths = matches
		} else {
			paths = []string{spec.Pattern}
		}
		for _, p := range paths {
			clean := filepath.Clean(p)
			if seen[clean] {
				continue
			}
			info, err := os.Stat(clean)
			if err != nil || info.IsDir() {
				continue
			}
			seen[clean] = true
			mode := info.Mode().Perm()
			out = append(out, model.ClipboardHistory{
				Tool:      spec.Tool,
				Path:      clean,
				SizeBytes: info.Size(),
				Mode:      fmt.Sprintf("%04o", mode),
				ModTime:   info.ModTime().UTC().Format(time.RFC3339),
				LoosePerm: mode&0o077 != 0,
			})
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Tool != out[j].Tool {
			return out[i].Tool < out[j].Tool
		}
		return out[i].Path < out[j].Path
	})
	return out
}

func isClipboardScriptRunner(base string) bool {
	b := strings.ToLower(strings.TrimSpace(base))
	switch b {
	case "sh", "bash", "zsh", "dash", "fish", "ksh",
		"python", "python3", "perl", "ruby", "node", "nodejs",
		"osascript", "swift", "pwsh", "powershell", "php", "deno", "bun":
		return true
	}
	if strings.HasPrefix(b, "python3.") || strings.HasPrefix(b, "python2.") {
		return true
	}
	return false
}

// clipboardWatcherReason identifies background CLI processes that continuously
// monitor or poll clipboard contents. It inspects only process metadata and
// command lines; it never reads the clipboard itself.
func clipboardWatcherReason(exe, cmdline string, elapsedSec int64) (reason string, high bool) {
	base := strings.ToLower(filepath.Base(strings.TrimSpace(exe)))
	if base == "" || base == "." {
		if fields := strings.Fields(cmdline); len(fields) > 0 {
			base = strings.ToLower(filepath.Base(fields[0]))
		}
	}
	lower := strings.ToLower(cmdline)
	fields := strings.Fields(lower)

	// 1. Wayland explicit clipboard watch daemon.
	if base == "wl-paste" {
		for _, f := range fields[1:] {
			if f == "--watch" || f == "-w" || strings.HasPrefix(f, "--watch=") {
				return "Wayland 剪贴板常驻监听 (wl-paste --watch)", false
			}
		}
		if elapsedSec >= 5 {
			return "剪贴板读取命令持续运行 (wl-paste)", false
		}
		return "", false
	}

	// 2. Direct clipboard read utilities lingering in the background.
	switch base {
	case "pbpaste":
		if elapsedSec >= 5 {
			return "剪贴板读取命令持续运行 (pbpaste)", false
		}
		return "", false
	case "xclip", "xsel":
		if hasClipboardReadFlag(fields[1:]) && elapsedSec >= 5 {
			return fmt.Sprintf("剪贴板读取命令持续运行 (%s)", base), false
		}
		return "", false
	}

	// 3. Shells / script interpreters polling or reading clipboard APIs.
	if !isClipboardScriptRunner(base) {
		return "", false
	}
	if !containsClipboardReadToken(lower) {
		return "", false
	}
	if containsLoopToken(lower) {
		return "脚本循环轮询读取剪贴板", true
	}
	if elapsedSec >= 5 {
		return "后台脚本持续读取剪贴板", false
	}
	return "", false
}

func hasClipboardReadFlag(args []string) bool {
	for _, a := range args {
		if a == "-o" || a == "-out" || a == "--output" {
			return true
		}
	}
	return false
}

func containsClipboardReadToken(lower string) bool {
	for _, tok := range []string{
		"pbpaste",
		"nspasteboard",
		"pyperclip",
		"wl-paste",
		"the clipboard",
		"xclip -o",
		"xclip -out",
		"xsel -o",
		"xsel --output",
	} {
		if strings.Contains(lower, tok) {
			return true
		}
	}
	// Handle xclip/xsel with flags before -o (e.g. `xclip -selection clipboard -o`).
	if (strings.Contains(lower, "xclip") || strings.Contains(lower, "xsel")) &&
		(strings.Contains(lower, " -o") || strings.Contains(lower, " -out") || strings.Contains(lower, " --output")) {
		return true
	}
	return false
}

func containsLoopToken(lower string) bool {
	for _, tok := range []string{
		"while ",
		"while(",
		"for (",
		"for(",
		"sleep ",
		"time.sleep",
		"setinterval",
		"repeat ",
		"watch ",
		"--watch",
	} {
		if strings.Contains(lower, tok) {
			return true
		}
	}
	return false
}

func runClipboard(r *runner) checkRun {
	res := checkRun{findings: []model.Finding{}}
	addProcessCoverageNotes(r, &res)
	self := os.Getpid()

	seenTools := map[string]bool{}
	seenWatchers := map[int]bool{}
	for _, p := range r.procs {
		if p.PID == 0 || p.PID == self || p.PPID == self {
			continue
		}
		base := ""
		if p.Exe != "" {
			base = filepath.Base(p.Exe)
		} else if fields := strings.Fields(p.Args); len(fields) > 0 {
			base = filepath.Base(fields[0])
		}

		label, category := classifyClipboardTool(base)
		if label != "" {
			key := label + "/" + strconv.Itoa(p.PID)
			if !seenTools[key] {
				seenTools[key] = true
				tool := model.ClipboardTool{
					Name:     label,
					Category: category,
					PID:      p.PID,
					Exe:      p.Exe,
					Parent:   formatParent(p.PPID, r.procByPID),
					Uptime:   formatElapsed(p.ElapsedSec),
				}
				r.core.Clipboard.Running = append(r.core.Clipboard.Running, tool)
				if category == "manager" {
					ev := map[string]any{
						"tool":     label,
						"category": category,
						"pid":      p.PID,
						"exe":      p.Exe,
					}
					if tool.Parent != "" {
						ev["parent"] = tool.Parent
					}
					if tool.Uptime != "" {
						ev["uptime"] = tool.Uptime
					}
					res.findings = append(res.findings, finding(
						"clipboard", "clipboard.manager_running", model.SeverityInfo,
						fmt.Sprintf("剪贴板管理工具正在运行：%s (pid %d)", label, p.PID),
						"剪贴板管理工具会持续监听系统剪贴板并可能落盘保存历史记录；建议确认来源可信，并已排除密码管理器/敏感内容、限制历史保留周期与云同步范围。",
						ev,
					))
				}
			}
			continue
		}

		if seenWatchers[p.PID] {
			continue
		}
		reason, high := clipboardWatcherReason(p.Exe, p.Args, p.ElapsedSec)
		if reason == "" {
			continue
		}
		seenWatchers[p.PID] = true
		procName := base
		if procName == "" {
			procName = fmt.Sprintf("pid(%d)", p.PID)
		}
		watcher := model.ClipboardWatcher{
			PID:     p.PID,
			Process: procName,
			Exe:     p.Exe,
			Parent:  formatParent(p.PPID, r.procByPID),
			CMDLine: p.Args,
			Uptime:  formatElapsed(p.ElapsedSec),
			Reason:  reason,
		}
		r.core.Clipboard.Watchers = append(r.core.Clipboard.Watchers, watcher)

		sev := model.SeverityReview
		if high {
			sev = model.SeverityHigh
		} else if sus, _ := suspiciousPath(p.Exe, r.home); sus {
			sev = model.SeverityHigh
		}
		ev := map[string]any{
			"pid":     p.PID,
			"process": procName,
			"exe":     p.Exe,
			"cmdline": p.Args,
			"reason":  reason,
		}
		if watcher.Parent != "" {
			ev["parent"] = watcher.Parent
		}
		if watcher.Uptime != "" {
			ev["uptime"] = watcher.Uptime
		}
		res.findings = append(res.findings, finding(
			"clipboard", "clipboard.watcher_process", sev,
			fmt.Sprintf("后台进程持续监听/读取剪贴板：%s (pid %d)", procName, p.PID),
			fmt.Sprintf("检测到非剪贴板管理器的进程在后台持续监听或轮询剪贴板（%s）；这可能是自动化脚本，也可能是剪贴板窃取/劫持程序，请核查其来源与父进程。", reason),
			ev,
		))
	}

	sort.Slice(r.core.Clipboard.Running, func(i, j int) bool {
		a, b := r.core.Clipboard.Running[i], r.core.Clipboard.Running[j]
		if a.Category != b.Category {
			return a.Category < b.Category // "launcher" vs "manager" — keep managers first below
		}
		if a.Name != b.Name {
			return a.Name < b.Name
		}
		return a.PID < b.PID
	})
	// Keep dedicated managers before launchers for clearer display.
	sort.SliceStable(r.core.Clipboard.Running, func(i, j int) bool {
		a, b := r.core.Clipboard.Running[i], r.core.Clipboard.Running[j]
		if a.Category == b.Category {
			return false
		}
		return a.Category == "manager"
	})

	if apps := installedClipboardApps(r.home); len(apps) > 0 {
		sort.Strings(apps)
		r.core.Clipboard.Installed = apps
	}

	history := collectClipboardHistory(clipboardHistorySpecs(r.home))
	if len(history) > 0 {
		r.core.Clipboard.HistoryFiles = history
		for _, h := range history {
			if !h.LoosePerm {
				continue
			}
			res.findings = append(res.findings, finding(
				"clipboard", "clipboard.history_loose_permissions", model.SeverityReview,
				fmt.Sprintf("剪贴板历史文件权限过宽：%s (%s)", h.Tool, h.Mode),
				"剪贴板历史存储文件可被同机其他本地用户读取或修改，可能暴露曾复制过的密码、令牌或私密文本；建议收紧为 0600。",
				map[string]any{
					"tool":       h.Tool,
					"path":       h.Path,
					"size_bytes": h.SizeBytes,
					"mode":       h.Mode,
					"mod_time":   h.ModTime,
				},
			))
		}
	}

	r.stats["clipboard_running"] = len(r.core.Clipboard.Running)
	r.stats["clipboard_installed"] = len(r.core.Clipboard.Installed)
	r.stats["clipboard_history_files"] = len(r.core.Clipboard.HistoryFiles)
	r.stats["clipboard_watchers"] = len(r.core.Clipboard.Watchers)
	return res
}
