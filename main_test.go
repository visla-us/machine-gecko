package main

import (
	"bytes"
	"os"
	"strings"
	"testing"
	"time"

	"gecko/internal/model"
)

func TestRunVersion(t *testing.T) {
	var out, errb bytes.Buffer
	if code := run([]string{"--version"}, &out, &errb); code != 0 {
		t.Fatalf("exit = %d, want 0", code)
	}
	if got := strings.TrimSpace(out.String()); got != "gecko "+version {
		t.Fatalf("version output = %q", got)
	}
}

func TestRunRejectsUnknownCheck(t *testing.T) {
	var out, errb bytes.Buffer
	if code := run([]string{"check", "--only", "bogus"}, &out, &errb); code != 2 {
		t.Fatalf("exit = %d, want 2", code)
	}
	if !strings.Contains(errb.String(), "unknown check") {
		t.Fatalf("stderr = %q", errb.String())
	}
}

func TestRunRejectsUnknownCommand(t *testing.T) {
	var out, errb bytes.Buffer
	if code := run([]string{"nope"}, &out, &errb); code != 2 {
		t.Fatalf("exit = %d, want 2", code)
	}
}

func TestRunNoArgsPrintsUsage(t *testing.T) {
	var out, errb bytes.Buffer
	if code := run(nil, &out, &errb); code != 2 {
		t.Fatalf("exit = %d, want 2", code)
	}
	if !strings.Contains(errb.String(), "用法:") {
		t.Fatalf("usage missing: %q", errb.String())
	}
}

func TestRunRejectsUnknownFormat(t *testing.T) {
	var out, errb bytes.Buffer
	if code := run([]string{"check", "--format", "yaml"}, &out, &errb); code != 2 {
		t.Fatalf("exit = %d, want 2", code)
	}
	if !strings.Contains(errb.String(), "unknown format") {
		t.Fatalf("stderr = %q", errb.String())
	}
}

func TestRunRejectsBadTimeout(t *testing.T) {
	for _, bad := range []string{"abc", "0s", "-5s"} {
		var out, errb bytes.Buffer
		if code := run([]string{"check", "--timeout", bad}, &out, &errb); code != 2 {
			t.Fatalf("--timeout %q: exit = %d, want 2", bad, code)
		}
		if !strings.Contains(errb.String(), "--timeout") {
			t.Fatalf("--timeout %q: stderr = %q", bad, errb.String())
		}
	}
}

func TestParseTimeout(t *testing.T) {
	if d, err := parseTimeout(""); err != nil || d != 0 {
		t.Fatalf("empty timeout = (%v, %v), want (0, nil)", d, err)
	}
	if d, err := parseTimeout(" 30s "); err != nil || d != 30*time.Second {
		t.Fatalf("30s = (%v, %v)", d, err)
	}
	if d, err := parseTimeout("2m"); err != nil || d != 2*time.Minute {
		t.Fatalf("2m = (%v, %v)", d, err)
	}
	if _, err := parseTimeout("soon"); err == nil {
		t.Fatal("invalid duration accepted")
	}
	if _, err := parseTimeout("0s"); err == nil {
		t.Fatal("non-positive duration accepted")
	}
}

func TestExitCode(t *testing.T) {
	clean := model.Report{Checks: []model.Check{{ID: "posture", Status: "ok"}}}
	if got := exitCode(clean, false); got != 0 {
		t.Fatalf("clean report = %d, want 0", got)
	}

	// Coverage gaps alone must not fail collection.
	gaps := model.Report{Checks: []model.Check{
		{ID: "privacy_grants", Status: "skipped"},
		{ID: "accounts_login", Status: "ok", Note: "需要 root 权限读取 /etc/sudoers"},
	}}
	if got := exitCode(gaps, false); got != 0 {
		t.Fatalf("coverage gaps only = %d, want 0", got)
	}

	// gecko does not render a security verdict via exit code: findings stay 0
	// as long as collection completed.
	for _, sev := range []string{model.SeverityInfo, model.SeverityReview, model.SeverityHigh} {
		rep := model.Report{
			Checks:   []model.Check{{ID: "processes", Status: "ok"}},
			Findings: []model.Finding{{Severity: sev}},
		}
		if got := exitCode(rep, false); got != 0 {
			t.Fatalf("%s finding = %d, want 0", sev, got)
		}
	}

	// A run where nothing could be collected returns 2 unless --exit-zero is set.
	allSkipped := model.Report{Checks: []model.Check{
		{ID: "processes", Status: "skipped", Reason: "无法枚举进程: ps: 命令超时（--timeout 5ms）"},
		{ID: "listeners", Status: "skipped", Reason: "无法枚举监听端口: 命令超时（--timeout 5ms）"},
	}}
	if got := exitCode(allSkipped, false); got != 2 {
		t.Fatalf("all checks skipped = %d, want 2", got)
	}
	if got := exitCode(allSkipped, true); got != 0 {
		t.Fatalf("all checks skipped with --exit-zero = %d, want 0", got)
	}

	// One check that actually ran counts as a completed collection.
	partial := model.Report{Checks: []model.Check{
		{ID: "processes", Status: "skipped"},
		{ID: "posture", Status: "ok"},
	}}
	if got := exitCode(partial, false); got != 0 {
		t.Fatalf("partial coverage = %d, want 0", got)
	}
}

func TestSummaryOf(t *testing.T) {
	rep := model.Report{Checks: []model.Check{
		{ID: "processes", Status: "ok", Info: 2},
		{ID: "remote_access", Status: "ok", Review: 1},
		{ID: "privacy_grants", Status: "skipped"},
		{ID: "accounts_login", Status: "ok", Note: "需要 root 权限"},
	}}
	s := summaryOf(rep, 1500*time.Millisecond, 0)
	if s.Type != "summary" || s.Checks != 4 || s.DurationMS != 1500 || s.ExitCode != 0 {
		t.Fatalf("summary header = %+v", s)
	}
	if s.High != 0 || s.Review != 1 || s.Info != 2 || s.Skipped != 1 || s.Noted != 1 {
		t.Fatalf("summary counts = %+v", s)
	}
}

func TestStatusText(t *testing.T) {
	cases := []struct {
		name string
		ev   model.CheckEvent
		want string
	}{
		{"ok", model.CheckEvent{ID: "processes", Status: "ok"}, "已采集"},
		{"review signal", model.CheckEvent{ID: "remote_access", Status: "ok", Review: 1}, "已采集"},
		{"high signal", model.CheckEvent{ID: "listeners", Status: "ok", High: 2, Review: 1}, "已采集"},
		{"skipped", model.CheckEvent{ID: "privacy_grants", Status: "skipped"}, "未采集（需要系统授权）"},
		{"skipped other", model.CheckEvent{ID: "accounts_login", Status: "skipped", Reason: "需要 root 权限读取 /etc/sudoers"}, "未采集（需要更高权限）"},
		{"skipped timeout", model.CheckEvent{ID: "processes", Status: "skipped", Reason: "无法枚举进程: ps: 命令超时（--timeout 5ms）"}, "未采集（命令超时）"},
		{"skipped unknown cause", model.CheckEvent{ID: "listeners", Status: "skipped", Reason: "lsof 不可用"}, "未采集（未能检查）"},
		{"partial", model.CheckEvent{ID: "persistence", Status: "ok", Note: "需要 root 权限"}, "已采集（部分未覆盖）"},
		{"partial with signal", model.CheckEvent{ID: "persistence", Status: "ok", High: 1, Note: "需要 root 权限"}, "已采集（部分未覆盖）"},
	}
	for _, tc := range cases {
		if got := statusText(tc.ev); got != tc.want {
			t.Errorf("%s: statusText = %q, want %q", tc.name, got, tc.want)
		}
	}
}

func TestRenderCoreAndSummaryDisplaysFactsWithoutVerdict(t *testing.T) {
	rep := model.Report{
		Checks: []model.Check{
			{ID: "persistence", Status: "ok"},
			{ID: "processes", Status: "ok"},
		},
		Core: model.Core{
			Persistence: model.CorePersistence{
				LaunchItems: 1,
				Items: []model.PersistenceItem{{
					Kind:      "launchd",
					Scope:     "user",
					Name:      "com.example.sync",
					Program:   "/usr/local/bin/syncd",
					RunAtLoad: true,
					Signer:    "Developer ID Application: Example",
				}},
			},
			Processes: model.CoreProcesses{
				Total:         100,
				SystemSkipped: 90,
				Items: []model.ProcessSummary{{
					Name:   "OrbStack",
					Exe:    "/Applications/OrbStack.app/Contents/MacOS/OrbStack",
					Count:  2,
					Uptime: "2h10m",
				}},
			},
		},
	}
	var buf bytes.Buffer
	plain := termStyle{color: false}
	renderCore(&buf, plain, rep)
	renderSummary(&buf, plain, rep, 800*time.Millisecond)
	out := buf.String()
	for _, want := range []string{"二、采集事实清单", "2.1 启动项与定时任务", "2.2 第三方/用户态进程", "三、特征标记与采集汇总", "3.1 客观特征标记", "com.example.sync", "/usr/local/bin/syncd", "OrbStack", "不做安全定性", plain.rule("━"), plain.rule("─")} {
		if !strings.Contains(out, want) {
			t.Errorf("output missing %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "\x1b[") {
		t.Errorf("plain style output leaked ANSI escape codes:\n%s", out)
	}
	for _, forbidden := range []string{"未发现需要关注的问题", "需立即关注"} {
		if strings.Contains(out, forbidden) {
			t.Errorf("fact-only terminal output must not contain verdict %q:\n%s", forbidden, out)
		}
	}

	// Colored style emits ANSI codes while keeping the same content.
	var cbuf bytes.Buffer
	renderSummary(&cbuf, termStyle{color: true}, rep, 800*time.Millisecond)
	if !strings.Contains(cbuf.String(), "\x1b[") {
		t.Errorf("colored style output missing ANSI codes:\n%s", cbuf.String())
	}
}

func TestDisplayWidthAndPadding(t *testing.T) {
	if got := displayWidth("端口"); got != 4 {
		t.Fatalf("displayWidth(端口) = %d, want 4", got)
	}
	if got := displayWidth("abc"); got != 3 {
		t.Fatalf("displayWidth(abc) = %d, want 3", got)
	}
	if got := padDisplay("端口", 7); got != "端口   " {
		t.Fatalf("padDisplay(端口, 7) = %q", got)
	}
}

func TestDetectStyleRespectsNoColorAndForceColor(t *testing.T) {
	var buf bytes.Buffer
	t.Setenv("TERM", "xterm-256color")
	t.Setenv("NO_COLOR", "")
	t.Setenv("FORCE_COLOR", "")
	t.Setenv("CLICOLOR_FORCE", "")
	if detectStyle(&buf).color {
		t.Fatal("buffer should not enable color by default")
	}
	t.Setenv("FORCE_COLOR", "1")
	if !detectStyle(&buf).color {
		t.Fatal("FORCE_COLOR=1 should enable color")
	}
	t.Setenv("TERM", "dumb")
	if detectStyle(&buf).color {
		t.Fatal("TERM=dumb must disable color")
	}
	t.Setenv("TERM", "xterm-256color")
	t.Setenv("NO_COLOR", "1")
	if detectStyle(&buf).color {
		t.Fatal("NO_COLOR must disable color even when FORCE_COLOR is set")
	}
}

func TestScannedText(t *testing.T) {
	cases := []struct {
		id    string
		stats map[string]int
		want  string
	}{
		{"processes", map[string]int{"processes": 743}, "共 743 个进程"},
		{"processes", map[string]int{"processes": 743, "processes_third_party": 28}, "共 743 个进程（非系统去重 28）"},
		{"listeners", map[string]int{"listeners_total": 25, "listeners_loopback": 23, "listeners_non_loopback": 2},
			"25 个监听端口（23 回环 / 2 对外）"},
		{"persistence", map[string]int{"launch_items_scanned": 5, "cron_entries_scanned": 2, "ssh_authorized_keys": 1},
			"5 个启动项 · 2 条定时任务 · 1 个 SSH 公钥"},
		{"clipboard", map[string]int{"clipboard_running": 1, "clipboard_history_files": 2}, "运行中 1 · 历史文件 2"},
		{"system_integrity", map[string]int{"baseline_files": 12}, "基线 12 个文件"},
		{"posture", map[string]int{"posture_items": 5}, "5 项防护配置"},
		{"remote_access", map[string]int{"remote_access_checked": 1}, ""},
		{"processes", nil, ""},
	}
	for _, tc := range cases {
		if got := scannedText(tc.id, tc.stats); got != tc.want {
			t.Errorf("scannedText(%q) = %q, want %q", tc.id, got, tc.want)
		}
	}
}

func TestSlowReporter(t *testing.T) {
	if slowReporter(&bytes.Buffer{}, true) != nil {
		t.Fatal("quiet mode must not install a slow reporter")
	}
	var errb bytes.Buffer
	report := slowReporter(&errb, false)
	if report == nil {
		t.Fatal("slow reporter missing")
	}
	report("lsof", 12*time.Second)
	if !strings.Contains(errb.String(), "lsof 仍在运行") {
		t.Fatalf("slow report = %q", errb.String())
	}
}

func TestSudoGuidanceUsesResolvedBinaryAndPrivateReport(t *testing.T) {
	if !strings.Contains(usageText, `sudo "$(command -v gecko)" check --json`) {
		t.Fatalf("usage does not resolve the user-installed gecko before sudo")
	}
	for _, name := range []string{"README.md", "RELEASE_NOTES.md", "skill/SKILL.md"} {
		data, err := os.ReadFile(name)
		if err != nil {
			t.Fatalf("read %s: %v", name, err)
		}
		text := string(data)
		if strings.Contains(text, "/tmp/gecko-full") {
			t.Fatalf("%s still recommends a predictable shared temporary report", name)
		}
		if strings.Contains(text, `dir="$HOME/.local/state/gecko"`) {
			t.Fatalf("%s writes the elevated report into the baseline state dir, which sudo baseline save may create as root", name)
		}
		for _, required := range []string{"mktemp -d", `sudo "$(command -v gecko)" check --json`} {
			if !strings.Contains(text, required) {
				t.Fatalf("%s missing safe sudo guidance %q", name, required)
			}
		}
	}
}

func TestSkillValidatesElevatedReportAndKeepsCoverageGaps(t *testing.T) {
	data, err := os.ReadFile("skill/SKILL.md")
	if err != nil {
		t.Fatal(err)
	}
	text := string(data)
	for _, required := range []string{"host.hostname", "host.user", "collected_at", "提权后的扫描结果", "仍然只是数据"} {
		if !strings.Contains(text, required) {
			t.Fatalf("skill missing elevated-report validation %q", required)
		}
	}
}

func TestJoinList(t *testing.T) {
	if got := joinList(nil); got != "无" {
		t.Errorf("joinList(nil) = %q, want 无", got)
	}
	if got := joinList([]string{"_mbsetupuser", "alice", "root"}); got != "_mbsetupuser、alice、root" {
		t.Errorf("joinList = %q", got)
	}
}

func TestCheckSpinnerLifecycle(t *testing.T) {
	// Disabled spinner must be a silent no-op.
	var quietBuf bytes.Buffer
	disabled := newCheckSpinner(&quietBuf, termStyle{color: false}, false)
	disabled.Start(1, 9, "测试项")
	disabled.SetDetail("codesign")
	disabled.Stop()
	if quietBuf.Len() != 0 {
		t.Fatalf("disabled spinner wrote %q", quietBuf.String())
	}

	// Enabled spinner renders an in-place loading line and clears it on Stop.
	var buf bytes.Buffer
	sp := newCheckSpinner(&buf, termStyle{color: false}, true)
	sp.Start(7, 9, "系统完整性与信任配置")
	sp.SetDetail("codesign")
	time.Sleep(150 * time.Millisecond)
	sp.Stop()
	out := buf.String()
	if !strings.Contains(out, "系统完整性与信任配置") || !strings.Contains(out, "采集中 [7/9]") {
		t.Fatalf("spinner output missing loading line: %q", out)
	}
	if !strings.HasSuffix(out, "\r\x1b[2K") {
		t.Fatalf("spinner did not clear line on Stop: %q", out)
	}
}

func TestRenderCoreClipboardSection(t *testing.T) {
	rep := model.Report{
		Checks: []model.Check{{ID: "clipboard", Status: "ok"}},
		Core: model.Core{
			Clipboard: model.CoreClipboard{
				Running: []model.ClipboardTool{
					{Name: "Maccy", Category: "manager", PID: 123, Exe: "/Applications/Maccy.app/Contents/MacOS/Maccy", Uptime: "2h10m"},
					{Name: "Raycast", Category: "launcher", PID: 124, Exe: "/Applications/Raycast.app/Contents/MacOS/Raycast", Uptime: "4h5m"},
				},
				Installed: []string{"/Applications/Maccy.app"},
				HistoryFiles: []model.ClipboardHistory{
					{Tool: "Maccy", Path: "/Users/alice/Library/Application Support/Maccy/Storage.sqlite", SizeBytes: 2048, Mode: "0644", ModTime: "2026-04-20T08:30:00Z", LoosePerm: true},
				},
				Watchers: []model.ClipboardWatcher{
					{PID: 456, Process: "sh", CMDLine: "sh -c 'while true; do pbpaste; sleep 1; done'", Reason: "脚本循环轮询读取剪贴板"},
				},
			},
		},
	}
	var buf bytes.Buffer
	renderCore(&buf, termStyle{color: false}, rep)
	out := buf.String()
	for _, want := range []string{
		"2.1 剪贴板与历史存储",
		"[专用管理器]",
		"Maccy",
		"[效率启动器]",
		"Raycast",
		"Storage.sqlite",
		"[⚑ 权限过宽]",
		"脚本循环轮询读取剪贴板",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("clipboard section missing %q:\n%s", want, out)
		}
	}
}
