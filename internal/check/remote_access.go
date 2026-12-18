package check

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"gecko/internal/model"
)

var remoteToolNames = []struct{ match, label string }{
	{"teamviewer", "TeamViewer"},
	{"anydesk", "AnyDesk"},
	{"rustdesk", "RustDesk"},
	{"chrome-remote-desktop", "Chrome Remote Desktop"},
	{"remoting_host", "Chrome Remote Desktop"},
	{"screensharingd", "macOS 屏幕共享"},
	{"ardagent", "Apple Remote Desktop"},
	{"vncserver", "VNC Server"},
	{"xvnc", "VNC Server"},
	{"x11vnc", "x11vnc"},
	{"vino-server", "Vino VNC"},
	{"tigervnc", "TigerVNC"},
	{"xrdp", "xrdp"},
	{"nomachine", "NoMachine"},
	{"nxserver", "NoMachine"},
	{"splashtop", "Splashtop"},
	{"screenconnect", "ScreenConnect"},
	{"connectwise", "ConnectWise"},
	{"logmein", "LogMeIn"},
	{"parsec", "Parsec"},
	{"jumpdesktop", "Jump Desktop"},
}

func remoteToolLabel(name string) string {
	lower := strings.ToLower(name)
	for _, t := range remoteToolNames {
		if strings.Contains(lower, t.match) {
			return t.label
		}
	}
	return ""
}

// parseSSHConfigCommands extracts ProxyCommand and LocalCommand directives from
// an OpenSSH client config file along with their enclosing Host pattern.
func parseSSHConfigCommands(data string) []string {
	var out []string
	host := "*"
	for _, line := range strings.Split(data, "\n") {
		s := strings.TrimSpace(line)
		if s == "" || strings.HasPrefix(s, "#") {
			continue
		}
		fields := strings.Fields(s)
		if len(fields) < 2 {
			continue
		}
		key := strings.ToLower(fields[0])
		val := strings.TrimSpace(s[len(fields[0]):])
		val = strings.TrimLeft(val, " \t=")
		switch key {
		case "host":
			host = val
		case "proxycommand", "localcommand":
			if strings.EqualFold(val, "none") {
				continue
			}
			out = append(out, fmt.Sprintf("Host %s: %s %s", host, fields[0], val))
		}
	}
	return out
}

func sshProxyCommandFindings(r *runner) []model.Finding {
	path := filepath.Join(r.home, ".ssh", "config")
	data, err := os.ReadFile(path)
	if err != nil || len(data) > 256*1024 {
		return nil
	}
	cmds := parseSSHConfigCommands(string(data))
	if len(cmds) == 0 {
		return nil
	}
	if len(cmds) > 20 {
		cmds = append(cmds[:20], "…")
	}
	r.core.Remote.SSHProxyCommands = append([]string(nil), cmds...)
	return []model.Finding{finding(
		"remote_access", "remote_access.ssh_proxy_command", model.SeverityReview,
		fmt.Sprintf("~/.ssh/config 包含 ProxyCommand/LocalCommand（%d 条）", len(cmds)),
		"SSH 客户端配置了 ProxyCommand 或 LocalCommand，每次连接对应主机都会在本机执行指定命令；确认这些配置都是你预期的跳板或隧道。",
		map[string]any{"file": path, "commands": cmds},
	)}
}

// sshPermissionFindings flags ~/.ssh files that are readable or writable by
// other local users.
func sshPermissionFindings(r *runner) []model.Finding {
	var out []model.Finding
	sshDir := filepath.Join(r.home, ".ssh")
	for _, item := range []struct{ path, label string }{
		{sshDir, ".ssh 目录"},
		{filepath.Join(sshDir, "authorized_keys"), "authorized_keys"},
		{filepath.Join(sshDir, "config"), "SSH config"},
	} {
		info, err := os.Stat(item.path)
		if err != nil {
			continue
		}
		mode := info.Mode().Perm()
		if mode&0o077 == 0 {
			continue
		}
		out = append(out, finding(
			"remote_access", "remote_access.ssh_permissions", model.SeverityReview,
			fmt.Sprintf("~/.ssh 权限过宽：%s (%04o)", item.label, mode),
			"该文件/目录可被其他本地用户读取或修改，可能泄露密钥配置或被写入公钥。建议 ~/.ssh 目录 700、文件 600。",
			map[string]any{"path": item.path, "mode": fmt.Sprintf("%04o", mode)},
		))
	}
	return out
}

// parseSSHDConfigText extracts keyword/value pairs from sshd_config text.
// The first value seen wins, matching OpenSSH's first-obtained-value rule.
func parseSSHDConfigText(text string) map[string]string {
	out := map[string]string{}
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		key := strings.ToLower(fields[0])
		if _, exists := out[key]; exists {
			continue
		}
		out[key] = strings.ToLower(fields[1])
	}
	return out
}

func sshdConfigFiles() []string {
	files := []string{}
	if matches, err := filepath.Glob("/etc/ssh/sshd_config.d/*.conf"); err == nil {
		sort.Strings(matches)
		files = append(files, matches...)
	}
	files = append(files, "/etc/ssh/sshd_config")
	return files
}

// sshdEffectiveConfig returns the effective sshd settings, preferring
// `sshd -T` (authoritative, needs root for host keys) and falling back to
// parsing sshd_config plus sshd_config.d drop-ins.
func sshdEffectiveConfig(r *runner) (map[string]string, bool) {
	for _, bin := range []string{"/usr/sbin/sshd", "sshd"} {
		out, _, err := r.runPriv(bin, "-T")
		if err != nil || strings.TrimSpace(out) == "" {
			continue
		}
		cfg := map[string]string{}
		for _, line := range strings.Split(out, "\n") {
			fields := strings.Fields(line)
			if len(fields) >= 2 {
				cfg[strings.ToLower(fields[0])] = strings.ToLower(fields[1])
			}
		}
		if len(cfg) > 0 {
			return cfg, true
		}
	}

	merged := map[string]string{}
	found := false
	for _, path := range sshdConfigFiles() {
		data, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		found = true
		for k, v := range parseSSHDConfigText(string(data)) {
			if _, exists := merged[k]; !exists {
				merged[k] = v
			}
		}
	}
	return merged, found
}

func sshdConfigFindings(r *runner, addrs []string) []model.Finding {
	cfg, ok := sshdEffectiveConfig(r)
	if !ok {
		return []model.Finding{finding(
			"remote_access", "remote_access.sshd_exposed", model.SeverityReview,
			"SSH 服务对非回环地址开放："+strings.Join(addrs, ", "),
			"检测到 sshd 监听在非回环地址，但无法读取有效配置（执行 sshd -T 或读取 sshd_config 失败）；确认是否确实需要对外提供 SSH。",
			map[string]any{"addrs": addrs},
		)}
	}
	get := func(key, def string) string {
		if v, ok := cfg[key]; ok && v != "" {
			return v
		}
		return def
	}
	rootLogin := get("permitrootlogin", "prohibit-password")
	passAuth := get("passwordauthentication", "yes")
	emptyPass := get("permitemptypasswords", "no")
	r.core.Remote.SSHDConfig = map[string]string{
		"permitrootlogin":        rootLogin,
		"passwordauthentication": passAuth,
		"permitemptypasswords":   emptyPass,
	}
	ev := map[string]any{
		"addrs":                  addrs,
		"permitrootlogin":        rootLogin,
		"passwordauthentication": passAuth,
		"permitemptypasswords":   emptyPass,
	}

	var out []model.Finding
	if emptyPass == "yes" {
		out = append(out, finding(
			"remote_access", "remote_access.sshd_weak_config", model.SeverityHigh,
			"sshd 允许空密码登录", "sshd 配置启用了 PermitEmptyPasswords，空密码账户可以远程登录；请立即在 /etc/ssh/sshd_config 中关闭。", ev,
		))
	}
	if rootLogin == "yes" {
		out = append(out, finding(
			"remote_access", "remote_access.sshd_weak_config", model.SeverityReview,
			"sshd 允许 root 直接登录", "sshd 配置启用了 PermitRootLogin yes；建议改为 prohibit-password 或 no。", ev,
		))
	}
	switch {
	case passAuth != "no" && emptyPass != "yes":
		out = append(out, finding(
			"remote_access", "remote_access.sshd_exposed", model.SeverityReview,
			"SSH 服务对非回环地址开放（允许密码登录）："+strings.Join(addrs, ", "),
			"sshd 监听在非回环地址且允许密码认证，存在被暴力破解的风险；建议禁用密码登录、改用密钥，或限制来源地址。", ev,
		))
	case passAuth == "no":
		out = append(out, finding(
			"remote_access", "remote_access.sshd_exposed", model.SeverityInfo,
			"SSH 服务对非回环地址开放（仅密钥登录）："+strings.Join(addrs, ", "),
			"sshd 监听在非回环地址但已禁用密码认证，风险相对较低；确认这是预期开放的服务。", ev,
		))
	}
	return out
}

func runRemoteAccess(r *runner) checkRun {
	res := checkRun{findings: []model.Finding{}}
	addProcessCoverageNotes(r, &res)
	self := os.Getpid()

	// Running remote-desktop / remote-control tools.
	seen := map[string]bool{}
	for _, p := range r.procs {
		if p.PID == 0 || p.PID == self || p.PPID == self {
			continue
		}
		tool := ""
		if p.Exe != "" {
			tool = remoteToolLabel(filepath.Base(p.Exe))
		}
		if tool == "" {
			if fields := strings.Fields(p.Args); len(fields) > 0 {
				tool = remoteToolLabel(filepath.Base(fields[0]))
			}
		}
		if tool == "" {
			continue
		}
		key := tool + "/" + strconv.Itoa(p.PID)
		if seen[key] {
			continue
		}
		seen[key] = true
		ev := map[string]any{"tool": tool, "pid": p.PID, "exe": p.Exe}
		if p.Args != "" {
			ev["cmdline"] = p.Args
		}
		if up := formatElapsed(p.ElapsedSec); up != "" {
			ev["uptime"] = up
		}
		r.core.Remote.RemoteDesktopRunning = append(r.core.Remote.RemoteDesktopRunning, fmt.Sprintf("%s (pid %d)", tool, p.PID))
		res.findings = append(res.findings, finding(
			"remote_access", "remote_access.remote_desktop_running", model.SeverityReview,
			fmt.Sprintf("远程桌面/远程控制程序正在运行：%s (pid %d)", tool, p.PID),
			"检测到远程桌面或远程控制类程序在运行。确认这是你主动开启并预期会使用的；不使用时建议退出并关闭开机自启。", ev,
		))
	}

	// Installed remote-desktop apps (macOS).
	if apps := installedRemoteDesktopApps(r.home); len(apps) > 0 {
		sort.Strings(apps)
		r.core.Remote.RemoteDesktopInstalled = apps
		res.findings = append(res.findings, finding(
			"remote_access", "remote_access.remote_desktop_installed", model.SeverityInfo,
			fmt.Sprintf("已安装的远程桌面类应用：%d 个", len(apps)),
			"这些应用已安装但当前不一定在运行；确认都是你需要且信任的。",
			map[string]any{"apps": apps},
		))
	}

	// Non-loopback listeners for VNC / RDP / TeamViewer and sshd.
	lis, skip := platformListeners()
	if skip != "" {
		appendNote(&res.note, "无法枚举监听端口: "+skip)
	} else {
		portTools := map[int]string{3389: "RDP", 5900: "VNC", 5901: "VNC", 5902: "VNC", 5938: "TeamViewer"}
		sshdPids := map[int]bool{}
		for _, p := range r.procs {
			if strings.EqualFold(filepath.Base(p.Exe), "sshd") {
				sshdPids[p.PID] = true
			}
		}
		seenPort := map[string]bool{}
		var sshdAddrs []string
		for _, l := range lis {
			if isLoopbackHost(l.Host) {
				continue
			}
			if tool, ok := portTools[l.Port]; ok {
				key := l.Addr + "/" + strconv.Itoa(l.PID)
				if !seenPort[key] {
					seenPort[key] = true
					res.findings = append(res.findings, finding(
						"remote_access", "remote_access.remote_desktop_listening", model.SeverityReview,
						fmt.Sprintf("%s 端口在非回环地址监听：%s (pid %d %s)", tool, l.Addr, l.PID, l.Command),
						"远程桌面/远程控制服务的端口对局域网开放。确认这是预期行为，或改为只监听 127.0.0.1。",
						map[string]any{"addr": l.Addr, "port": l.Port, "pid": l.PID, "process": l.Command},
					))
				}
			}
			if sshdPids[l.PID] || strings.EqualFold(l.Command, "sshd") || l.Port == 22 {
				sshdAddrs = append(sshdAddrs, l.Addr)
			}
		}
		// On macOS Remote Login is socket-activated by launchd: port 22 may be
		// held by launchd itself, so also consult the disabled-overrides list.
		if enabled, known := macRemoteLoginEnabled(); known {
			r.core.Remote.RemoteLoginEnabled = &enabled
			if enabled && len(sshdAddrs) == 0 {
				sshdAddrs = append(sshdAddrs, "macOS Remote Login 已启用")
			}
		}
		if len(sshdAddrs) > 0 {
			sort.Strings(sshdAddrs)
			r.core.Remote.SSHDListening = sshdAddrs
			res.findings = append(res.findings, sshdConfigFindings(r, sshdAddrs)...)
		}
	}

	permFindings := sshPermissionFindings(r)
	res.findings = append(res.findings, permFindings...)
	if info, err := os.Stat(filepath.Join(r.home, ".ssh")); err == nil && info.IsDir() {
		ok := len(permFindings) == 0
		r.core.Remote.SSHPermissionsOK = &ok
	}
	res.findings = append(res.findings, sshProxyCommandFindings(r)...)
	r.stats["remote_access_checked"] = 1
	return res
}
