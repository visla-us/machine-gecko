package check

import (
	"fmt"
	"net"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"gecko/internal/model"
)

type listener struct {
	Addr    string
	Host    string
	Port    int
	PID     int
	Command string
}

func splitListenAddr(name string) (host string, port int, ok bool) {
	name = strings.TrimSpace(name)
	idx := strings.LastIndex(name, ":")
	if idx < 0 {
		return "", 0, false
	}
	port, err := strconv.Atoi(name[idx+1:])
	if err != nil {
		return "", 0, false
	}
	host = strings.Trim(name[:idx], "[]")
	if i := strings.Index(host, "%"); i >= 0 {
		host = host[:i]
	}
	return host, port, true
}

func isLoopbackHost(host string) bool {
	if host == "" {
		return false
	}
	if host == "localhost" || host == "::1" {
		return true
	}
	return strings.HasPrefix(host, "127.")
}

// parseLsofListeners parses `lsof -FpcnT` output for listening TCP sockets.
func parseLsofListeners(out string) []listener {
	var listeners []listener
	pid, cmd := 0, ""
	for _, line := range strings.Split(out, "\n") {
		if line == "" {
			continue
		}
		switch line[0] {
		case 'p':
			pid, _ = strconv.Atoi(line[1:])
			cmd = ""
		case 'c':
			cmd = line[1:]
		case 'n':
			addr := line[1:]
			host, port, ok := splitListenAddr(addr)
			if !ok {
				continue
			}
			listeners = append(listeners, listener{
				Addr: addr, Host: host, Port: port, PID: pid, Command: cmd,
			})
		}
	}
	return listeners
}

func localInterfaceAddrs() map[string]bool {
	out := map[string]bool{}
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return out
	}
	for _, a := range addrs {
		var ip net.IP
		switch v := a.(type) {
		case *net.IPNet:
			ip = v.IP
		case *net.IPAddr:
			ip = v.IP
		}
		if ip != nil {
			out[ip.String()] = true
		}
	}
	return out
}

func isWildcardHost(host string) bool {
	return host == "" || host == "*" || host == "0.0.0.0" || host == "::"
}

// isStaleBind reports whether host is a specific non-loopback address that no
// longer belongs to any local interface.
func isStaleBind(host string, local map[string]bool) bool {
	if isWildcardHost(host) || isLoopbackHost(host) {
		return false
	}
	return !local[host]
}

var serveBinaryRe = regexp.MustCompile(`\b(?:npx|bunx|pnpx|pnpm dlx|yarn dlx)\s+serve\b`)

// fileServerDir recognizes common ad-hoc file servers attached to a listener
// and returns the directory they serve.
func fileServerDir(cmdline, cwd, home string) (string, bool) {
	lower := strings.ToLower(cmdline)
	if lower == "" {
		return "", false
	}
	is := strings.Contains(lower, "-m http.server") ||
		strings.Contains(lower, "simplehttpserver") ||
		strings.Contains(lower, "http-server") ||
		strings.Contains(lower, "php -s ") ||
		strings.Contains(lower, "ruby -run -e httpd") ||
		serveBinaryRe.MatchString(lower)
	if !is {
		return "", false
	}
	fields := strings.Fields(cmdline)
	dir := ""
	for i, f := range fields {
		switch {
		case (f == "--directory" || f == "--dir" || f == "-d") && i+1 < len(fields):
			dir = fields[i+1]
		case strings.HasPrefix(f, "--directory="):
			dir = strings.TrimPrefix(f, "--directory=")
		}
	}
	if dir == "" {
		dir = cwd
	}
	if dir == "" {
		return "", true
	}
	dir = expandHome(dir, home)
	if !filepath.IsAbs(dir) && cwd != "" {
		dir = filepath.Join(cwd, dir)
	}
	return filepath.Clean(dir), true
}

// sensitiveServeDir reports whether dir is a place whose files should not be
// browsable by the local network.
func sensitiveServeDir(dir, home string) bool {
	if dir == "" {
		return false
	}
	dir = filepath.Clean(dir)
	if dir == "/" || dir == "/private" {
		return true
	}
	for _, p := range []string{"/tmp", "/private/tmp", "/var/tmp", "/private/var/tmp", "/Users/Shared"} {
		if dir == p || strings.HasPrefix(dir, p+"/") {
			return true
		}
	}
	if home != "" {
		home = filepath.Clean(home)
		if dir == home || strings.HasPrefix(home, dir+"/") {
			return true
		}
		for _, sub := range []string{".Trash", "Downloads", "Desktop", "Documents", "Library"} {
			p := filepath.Join(home, sub)
			if dir == p || strings.HasPrefix(dir, p+"/") {
				return true
			}
		}
	}
	return false
}

// runListeners reports non-loopback TCP listeners. Most are normal dev
// servers or system services and stay at info level; file servers exposing
// sensitive directories, listeners owned by suspicious processes, and stale
// binds are escalated.
func runListeners(r *runner) checkRun {
	res := checkRun{findings: []model.Finding{}}
	addProcessCoverageNotes(r, &res)
	lis, skipReason := platformListeners()
	if skipReason != "" {
		return skipped(skipReason)
	}

	seen := map[string]bool{}
	loopback := 0
	var exposed []listener
	for _, l := range lis {
		if isLoopbackHost(l.Host) {
			loopback++
			continue
		}
		key := l.Addr + "/" + strconv.Itoa(l.PID)
		if seen[key] {
			continue
		}
		seen[key] = true
		exposed = append(exposed, l)
	}
	sort.Slice(exposed, func(i, j int) bool {
		if exposed[i].Port != exposed[j].Port {
			return exposed[i].Port < exposed[j].Port
		}
		return exposed[i].Addr < exposed[j].Addr
	})

	var pids []int
	seenPid := map[int]bool{}
	for _, l := range exposed {
		if l.PID != 0 && !seenPid[l.PID] {
			seenPid[l.PID] = true
			pids = append(pids, l.PID)
		}
	}
	cwds := processCwdMap(pids)
	localIPs := localInterfaceAddrs()

	const maxFindings = 40
	for _, l := range exposed {
		if len(res.findings) >= maxFindings {
			break
		}
		proc := r.procByPID[l.PID]
		exe := proc.Exe
		if exe == "" {
			exe = r.procExe[l.PID]
		}
		procName := l.Command
		if procName == "" && exe != "" {
			procName = filepath.Base(exe)
		}
		cwd := cwds[l.PID]

		ev := map[string]any{
			"addr":    l.Addr,
			"port":    l.Port,
			"pid":     l.PID,
			"process": procName,
		}
		if exe != "" {
			ev["exe"] = exe
		}
		if proc.Args != "" {
			ev["cmdline"] = proc.Args
		}
		if cwd != "" {
			ev["cwd"] = cwd
		}
		if up := formatElapsed(proc.ElapsedSec); up != "" {
			ev["uptime"] = up
		}

		sev := model.SeverityInfo
		kind := "listeners.exposed"
		title := fmt.Sprintf("非回环监听：%s (pid %d %s)", l.Addr, l.PID, procName)
		detail := "该端口监听在非回环地址上，局域网内其他设备可以访问。确认它是你预期的开发服务或系统功能。"
		exeSus, exeWhy := false, ""
		if filepath.IsAbs(exe) {
			exeSus, exeWhy = suspiciousPath(exe, r.home)
		}

		switch {
		case l.PID == 0 || exe == "":
			sev = model.SeverityReview
			kind = "listeners.exposed_unknown_owner"
			detail = "该端口监听在非回环地址上，但无法确定所属进程（权限不足或进程已退出）。请确认它是什么。"
		case exeSus:
			sev = model.SeverityHigh
			kind = "listeners.exposed_untrusted"
			detail = "该端口监听在非回环地址上，且所属进程来自可疑位置（" + exeWhy + "）。请立即确认。"
			applySignature(ev, exe)
		case isStaleBind(l.Host, localIPs):
			sev = model.SeverityReview
			kind = "listeners.exposed_stale_bind"
			ev["stale_bind"] = true
			detail = "该端口绑定到一个当前不属于本机的 IP 地址，可能是网络变化后遗留的监听；确认它是否仍有必要。"
		default:
			if dir, ok := fileServerDir(proc.Args, cwd, r.home); ok {
				sev = model.SeverityReview
				kind = "listeners.exposed_file_server"
				title = fmt.Sprintf("非回环文件服务：%s (pid %d %s)", l.Addr, l.PID, procName)
				detail = "该进程是文件/静态目录服务，监听在非回环地址，局域网内其他设备可以浏览其中的文件。确认这是你有意共享的目录。"
				if dir != "" {
					ev["served_dir"] = dir
					if sensitiveServeDir(dir, r.home) {
						sev = model.SeverityHigh
						detail = "该进程是文件/静态目录服务，监听在非回环地址，且服务目录 " + dir + " 位于敏感位置（临时目录、废纸篓、主目录或下载目录），局域网内其他设备无需认证即可浏览和下载其中的文件。建议立刻停止该进程，或改为只监听 127.0.0.1。"
					}
				}
			}
		}
		res.findings = append(res.findings, finding("listeners", kind, sev, title, detail, ev))
		item := model.CoreListenerItem{
			Addr: l.Addr, Port: l.Port, PID: l.PID, Process: procName, Exe: exe,
			CMDLine: proc.Args, Cwd: cwd, Uptime: formatElapsed(proc.ElapsedSec),
			Severity: sev, Kind: kind,
		}
		if dir, ok := ev["served_dir"].(string); ok {
			item.ServedDir = dir
		}
		r.core.Listeners.Items = append(r.core.Listeners.Items, item)
	}

	r.stats["listeners_total"] = len(lis)
	r.stats["listeners_loopback"] = loopback
	r.stats["listeners_non_loopback"] = len(exposed)
	r.core.Listeners.Total = len(lis)
	r.core.Listeners.Loopback = loopback
	r.core.Listeners.NonLoopback = len(exposed)
	return res
}
