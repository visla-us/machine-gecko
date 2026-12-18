package check

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"gecko/internal/model"
)

type baselineEntry struct {
	SHA256 string `json:"sha256"`
	Mode   string `json:"mode"`
}

type baselineFile struct {
	Schema         int                      `json:"schema"`
	Tool           string                   `json:"tool"`
	CreatedAt      string                   `json:"created_at"`
	Hostname       string                   `json:"hostname,omitempty"`
	OS             string                   `json:"os,omitempty"`
	Files          map[string]baselineEntry `json:"files"`
	Unreadable     []string                 `json:"unreadable,omitempty"`
	IncompleteDirs []string                 `json:"incomplete_dirs,omitempty"`
}

// DefaultBaselinePath is where `gecko baseline save` stores the baseline.
// During a sudo invocation it follows the invoking user's home, matching the
// rest of the scan, rather than silently switching to root's state directory.
func DefaultBaselinePath() string {
	sudoInvocation := os.Geteuid() == 0 && os.Getenv("SUDO_USER") != "" && os.Getenv("SUDO_USER") != "root"
	return defaultBaselinePath(resolveHome(), os.Getenv("XDG_STATE_HOME"), sudoInvocation)
}

func defaultBaselinePath(home, xdgState string, sudoInvocation bool) string {
	// A root-owned XDG_STATE_HOME inherited during sudo must not redirect the
	// invoking user's baseline to root's state tree.
	if xdgState != "" && !sudoInvocation {
		return filepath.Join(xdgState, "gecko", "baseline.json")
	}
	return filepath.Join(home, ".local", "state", "gecko", "baseline.json")
}

type baselineTargetsSpec struct {
	Fixed []string
	Globs []string
}

// baselineTargets lists the critical files tracked for tamper detection.
func baselineTargets(r *runner) baselineTargetsSpec {
	sshDir := filepath.Join(r.home, ".ssh")
	fixed := []string{
		"/etc/hosts",
		"/etc/passwd",
		"/etc/sudoers",
		"/etc/ssh/sshd_config",
		filepath.Join(sshDir, "authorized_keys"),
		filepath.Join(sshDir, "authorized_keys2"),
	}
	globs := []string{
		"/etc/sudoers.d/*",
		"/etc/ssh/sshd_config.d/*.conf",
		"/etc/cron.d/*",
	}
	if r.host.OS == "linux" {
		fixed = append(fixed, "/etc/shadow", "/etc/ld.so.preload", "/etc/crontab")
		globs = append(globs,
			"/etc/systemd/system/*.service",
			filepath.Join(r.home, ".config", "systemd", "user", "*.service"),
		)
	}
	return baselineTargetsSpec{Fixed: fixed, Globs: globs}
}

// captureBaseline hashes the critical files. Files that do not exist are
// skipped; files that exist but cannot be read are listed in unreadable.
func captureBaseline(r *runner) (files map[string]baselineEntry, unreadable []string, incompleteDirs []string) {
	files = map[string]baselineEntry{}
	spec := baselineTargets(r)
	seen := map[string]bool{}

	readOne := func(path string) (ok bool) {
		if seen[path] {
			return true
		}
		seen[path] = true
		info, err := os.Stat(path)
		if err != nil || info.IsDir() {
			return true // absent is not a read failure
		}
		data, ok, note := r.readFilePriv(path, 2*1024*1024)
		if !ok {
			if note != "" {
				unreadable = append(unreadable, path)
			}
			return false
		}
		sum := sha256.Sum256(data)
		files[path] = baselineEntry{
			SHA256: hex.EncodeToString(sum[:]),
			Mode:   fmt.Sprintf("%04o", info.Mode().Perm()),
		}
		return true
	}

	for _, p := range spec.Fixed {
		readOne(p)
	}
	for _, g := range spec.Globs {
		matches, _ := filepath.Glob(g)
		sort.Strings(matches)
		dirIncomplete := false
		for _, p := range matches {
			if !readOne(p) {
				dirIncomplete = true
			}
		}
		if dirIncomplete {
			incompleteDirs = append(incompleteDirs, filepath.Dir(g))
		}
	}
	sort.Strings(unreadable)
	sort.Strings(incompleteDirs)
	return files, unreadable, incompleteDirs
}

// sudoOwnerIDs reports the invoking user's uid/gid when gecko runs as root
// under sudo. SaveBaselineFile uses it to hand the state dir and baseline file
// back to that user, so later non-root runs can still read and update them.
func sudoOwnerIDs() (uid, gid int, ok bool) {
	if os.Geteuid() != 0 {
		return 0, 0, false
	}
	if u := os.Getenv("SUDO_USER"); u == "" || u == "root" {
		return 0, 0, false
	}
	uid, err := strconv.Atoi(os.Getenv("SUDO_UID"))
	if err != nil || uid <= 0 {
		return 0, 0, false
	}
	gid, err = strconv.Atoi(os.Getenv("SUDO_GID"))
	if err != nil || gid < 0 {
		return 0, 0, false
	}
	return uid, gid, true
}

// baselineExistsOrLocked reports whether the default baseline should be used.
// A root-owned state dir makes Stat fail with EACCES; keeping the path lets
// baselineDiff report it as unreadable instead of silently skipping the
// comparison.
func baselineExistsOrLocked(path string) bool {
	_, err := os.Stat(path)
	return err == nil || os.IsPermission(err)
}

// BaselineOptions configures `gecko baseline save`.
type BaselineOptions struct {
	Version string
	UseSudo bool
	Path    string
	// Timeout bounds every external command. Zero means no bound.
	Timeout time.Duration
	// OnSlow is called while a command keeps running. It never interrupts it.
	OnSlow func(name string, elapsed time.Duration)
}

// SaveBaselineFile writes a baseline snapshot to o.Path (default path when
// empty) and returns the number of hashed files, the unreadable count and
// where it was written.
func SaveBaselineFile(o BaselineOptions) (saved int, unreadable int, outPath string, err error) {
	configureExec(o.Timeout, o.OnSlow)
	r := newRunner(o.Version, o.UseSudo)
	path := o.Path
	if path == "" {
		path = DefaultBaselinePath()
	}
	files, unreadableList, incompleteDirs := captureBaseline(r)
	b := baselineFile{
		Schema:         1,
		Tool:           "gecko",
		CreatedAt:      time.Now().Format(time.RFC3339),
		Hostname:       r.host.Hostname,
		OS:             r.host.OS,
		Files:          files,
		Unreadable:     unreadableList,
		IncompleteDirs: incompleteDirs,
	}
	data, err := json.MarshalIndent(b, "", "  ")
	if err != nil {
		return 0, 0, path, err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return 0, 0, path, err
	}
	if err := os.WriteFile(path, append(data, '\n'), 0o600); err != nil {
		return 0, 0, path, err
	}
	_ = os.Chmod(path, 0o600)
	if uid, gid, ok := sudoOwnerIDs(); ok {
		// Best effort: a sudo save must not leave root-owned files in the
		// invoking user's home, otherwise later non-root runs can neither read
		// nor update the baseline.
		_ = os.Chown(filepath.Dir(path), uid, gid)
		_ = os.Chown(path, uid, gid)
	}
	return len(files), len(unreadableList), path, nil
}

func shortHash(h string) string {
	if len(h) > 12 {
		return h[:12]
	}
	return h
}

// baselineSeverity classifies changed/added files: privilege and auth config
// changes are high, other critical files are review.
func baselineSeverity(path string) string {
	critical := []string{
		"/etc/sudoers", "/etc/sudoers.d/", "/etc/ssh/sshd_config",
		"/etc/passwd", "/etc/shadow", "/etc/master.passwd",
		"/etc/ld.so.preload", "/etc/crontab", "/etc/cron.d/",
		"/etc/systemd/system/",
	}
	for _, c := range critical {
		if path == c || strings.HasPrefix(path, c) {
			return model.SeverityHigh
		}
	}
	if strings.HasSuffix(path, "/.ssh/authorized_keys") || strings.HasSuffix(path, "/.ssh/authorized_keys2") {
		return model.SeverityHigh
	}
	return model.SeverityReview
}

// baselineDiff compares the current critical files against a stored baseline.
func baselineDiff(r *runner, path string, explicit bool) (findings []model.Finding, note string, tracked int) {
	data, err := os.ReadFile(path)
	if err != nil {
		if explicit || os.IsPermission(err) {
			note := "基线文件不可读: " + path
			if os.IsPermission(err) && !explicit {
				note += "（可能由 sudo gecko baseline save 以 root 保存；请用 sudo 运行 gecko，或修正该路径权限）"
			}
			return nil, note, 0
		}
		return nil, "", 0
	}
	var b baselineFile
	if err := json.Unmarshal(data, &b); err != nil || b.Schema != 1 || b.Files == nil {
		return nil, "基线文件格式无效: " + path, 0
	}
	if b.Hostname != "" && r.host.Hostname != "" && b.Hostname != r.host.Hostname {
		appendNote(&note, fmt.Sprintf("基线来自主机 %s，当前主机为 %s", b.Hostname, r.host.Hostname))
	}

	cur, unreadableList, _ := captureBaseline(r)
	unreadable := map[string]bool{}
	for _, p := range unreadableList {
		unreadable[p] = true
	}
	incomplete := map[string]bool{}
	for _, d := range b.IncompleteDirs {
		incomplete[d] = true
	}

	paths := make([]string, 0, len(b.Files))
	for p := range b.Files {
		paths = append(paths, p)
	}
	sort.Strings(paths)
	var unreadableNow []string
	for _, p := range paths {
		if unreadable[p] {
			// Silently skipping these would claim a comparison that never
			// happened; report them as a coverage gap instead.
			unreadableNow = append(unreadableNow, p)
			continue
		}
		old := b.Files[p]
		now, ok := cur[p]
		if !ok {
			findings = append(findings, finding(
				"system_integrity", "system_integrity.baseline_missing", model.SeverityReview,
				"基线中的文件已不存在："+p,
				"该文件在保存基线时存在，现在已缺失；确认是否被删除或移动。",
				map[string]any{"path": p, "baseline_sha256": shortHash(old.SHA256), "baseline_mode": old.Mode},
			))
			continue
		}
		if old.SHA256 == now.SHA256 && old.Mode == now.Mode {
			continue
		}
		sev := baselineSeverity(p)
		title := "关键文件相对基线发生变化：" + p
		detail := "文件内容或权限与保存的基线不一致。若不是你或已知软件更新的改动，请立即核查文件当前内容。"
		if old.SHA256 == now.SHA256 {
			title = "关键文件权限相对基线发生变化：" + p
			detail = "文件权限与基线不一致；确认是否被有意修改。"
		}
		findings = append(findings, finding(
			"system_integrity", "system_integrity.baseline_changed", sev, title, detail,
			map[string]any{
				"path":            p,
				"baseline_sha256": shortHash(old.SHA256),
				"current_sha256":  shortHash(now.SHA256),
				"baseline_mode":   old.Mode,
				"current_mode":    now.Mode,
			},
		))
	}

	curPaths := make([]string, 0, len(cur))
	for p := range cur {
		curPaths = append(curPaths, p)
	}
	sort.Strings(curPaths)
	unreadableAtSave := map[string]bool{}
	for _, p := range b.Unreadable {
		unreadableAtSave[p] = true
	}
	for _, p := range curPaths {
		if _, ok := b.Files[p]; ok {
			continue
		}
		if unreadableAtSave[p] || incomplete[filepath.Dir(p)] {
			continue
		}
		findings = append(findings, finding(
			"system_integrity", "system_integrity.baseline_added", baselineSeverity(p),
			"基线之后新增了受监控文件："+p,
			"该路径在保存基线时不存在，现在出现了。确认这是你或已知软件新增的。",
			map[string]any{"path": p, "current_sha256": shortHash(cur[p].SHA256), "current_mode": cur[p].Mode},
		))
	}
	if len(unreadableNow) > 0 {
		appendNote(&note, fmt.Sprintf("%d 个基线文件当前不可读，未参与对比（需要 root 权限）: %s",
			len(unreadableNow), strings.Join(unreadableNow, ", ")))
	}
	return findings, note, len(b.Files)
}
