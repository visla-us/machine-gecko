package check

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"gecko/internal/model"
)

var sensitiveDomains = []string{
	"apple.com", "icloud.com", "github.com", "githubusercontent.com", "gitlab.com",
	"npmjs.org", "npmjs.com", "pypi.org", "pythonhosted.org", "google.com",
	"microsoft.com", "mozilla.org", "ubuntu.com", "debian.org", "docker.com",
	"docker.io", "cloudflare.com", "amazonaws.com", "azure.com",
}

func isLoopbackIP(ip string) bool {
	return ip == "::1" || strings.HasPrefix(ip, "127.")
}

func matchesSensitiveDomain(host string) bool {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	for _, d := range sensitiveDomains {
		if host == d || strings.HasSuffix(host, "."+d) {
			return true
		}
	}
	return false
}

// parseHosts inspects /etc/hosts content and returns non-local host entries
// and entries that map sensitive domains to non-loopback addresses.
func parseHosts(data string) (entries []string, hijacks []string) {
	for _, line := range strings.Split(data, "\n") {
		if i := strings.Index(line, "#"); i >= 0 {
			line = line[:i]
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		ip := fields[0]
		lowerIP := strings.ToLower(ip)
		if ip == "255.255.255.255" ||
			strings.HasPrefix(lowerIP, "ff02:") || strings.HasPrefix(lowerIP, "fe80:") ||
			isLoopbackIP(ip) {
			continue
		}
		for _, host := range fields[1:] {
			entry := ip + " " + host
			entries = append(entries, entry)
			if matchesSensitiveDomain(host) {
				hijacks = append(hijacks, entry)
			}
		}
	}
	return entries, hijacks
}

var (
	shellAliasShadow = regexp.MustCompile(`(?i)^\s*alias\s+(sudo|su|ssh|scp|security|curl|wget|python3|git|ps|lsof)=`)
	shellEnvInject   = regexp.MustCompile(`(?i)\b(?:DYLD_INSERT_LIBRARIES|DYLD_FRAMEWORK_PATH|LD_PRELOAD)\s*=`)
)

// shellRCLineRisk classifies a single shell init line.
func shellRCLineRisk(line string) (severity, reason string) {
	trimmed := strings.TrimSpace(line)
	if trimmed == "" || strings.HasPrefix(trimmed, "#") {
		return "", ""
	}
	if pipeToShell.MatchString(trimmed) {
		return model.SeverityHigh, "下载后通过管道交给 shell 执行"
	}
	if shellEnvInject.MatchString(trimmed) {
		return model.SeverityHigh, "注入动态链接库环境变量"
	}
	if base64Decode.MatchString(trimmed) {
		return model.SeverityReview, "使用 base64 解码"
	}
	if shellAliasShadow.MatchString(trimmed) {
		return model.SeverityReview, "用 alias 覆盖系统命令"
	}
	return "", ""
}

func worldWritable(path string) (bool, string) {
	info, err := os.Stat(path)
	if err != nil {
		return false, ""
	}
	mode := info.Mode().Perm()
	if mode&0o002 == 0 {
		return false, ""
	}
	return true, fmt.Sprintf("%04o", mode)
}

func runIntegrity(r *runner) checkRun {
	res := checkRun{findings: []model.Finding{}}

	if data, err := os.ReadFile("/etc/hosts"); err == nil {
		entries, hijacks := parseHosts(string(data))
		r.core.Integrity.HostsEntries = len(entries)
		r.core.Integrity.HostsHijacks = len(hijacks)
		if len(hijacks) > 0 {
			r.core.Integrity.HostsHijackItems = append([]string(nil), hijacks...)
			res.findings = append(res.findings, finding(
				"system_integrity", "system_integrity.hosts_hijack", model.SeverityReview,
				fmt.Sprintf("/etc/hosts 劫持了 %d 个敏感域名", len(hijacks)),
				"这些条目把系统更新、代码托管或包管理域名指向非回环地址，可能是本地开发配置，也可能是流量劫持；确认是你有意添加的。",
				map[string]any{"entries": hijacks},
			))
		}
		if len(entries) > 0 {
			total := len(entries)
			if len(entries) > 30 {
				entries = append(entries[:30], "…")
			}
			r.core.Integrity.HostsCustom = append([]string(nil), entries...)
			res.findings = append(res.findings, finding(
				"system_integrity", "system_integrity.hosts_entries", model.SeverityInfo,
				fmt.Sprintf("/etc/hosts 有 %d 条自定义解析", total),
				"确认这些域名解析都是你或公司 IT 添加的。",
				map[string]any{"entries": entries},
			))
		}
	}

	rcFiles := []string{".zshrc", ".zshenv", ".zprofile", ".bashrc", ".bash_profile", ".profile", ".config/fish/config.fish"}
	count := 0
	for _, rel := range rcFiles {
		if count >= 10 {
			break
		}
		path := filepath.Join(r.home, rel)
		data, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		if len(data) > 512*1024 {
			data = data[:512*1024]
		}
		for i, line := range strings.Split(string(data), "\n") {
			if count >= 10 {
				break
			}
			sev, reason := shellRCLineRisk(line)
			if sev == "" {
				continue
			}
			r.core.Integrity.ShellRCHits = append(r.core.Integrity.ShellRCHits, fmt.Sprintf("%s:%d [%s] %s", rel, i+1, reason, strings.TrimSpace(line)))
			res.findings = append(res.findings, finding(
				"system_integrity", "system_integrity.shell_rc_suspicious", sev,
				fmt.Sprintf("shell 启动文件含可疑内容：%s 第 %d 行", rel, i+1),
				"该行被判定为「"+reason+"」。shell 启动文件每次打开终端都会执行，请确认内容是本人或已知工具写入的。",
				map[string]any{"file": path, "line": i + 1, "line_text": line, "reason": reason},
			))
			count++
		}
	}
	r.stats["shell_rc_flagged"] = count

	for _, path := range []string{"/etc/passwd", "/etc/hosts", "/etc/sudoers", "/etc/ssh/sshd_config"} {
		if ok, mode := worldWritable(path); ok {
			res.findings = append(res.findings, finding(
				"system_integrity", "system_integrity.world_writable", model.SeverityHigh,
				"关键系统文件可被任意用户写入："+path,
				"该文件权限为 "+mode+"，任何本地用户都可以修改，可能被用来植入账号、劫持解析或篡改 SSH 配置；建议立即修复权限。",
				map[string]any{"path": path, "mode": mode},
			))
		}
	}

	res.findings = append(res.findings, integrityPlatformFindings(r, &res)...)

	if r.baselinePath != "" {
		fs, note, tracked := baselineDiff(r, r.baselinePath, r.baselineExplicit)
		res.findings = append(res.findings, fs...)
		appendNote(&res.note, note)
		r.stats["baseline_files"] = tracked
		r.core.Integrity.BaselineChanges = len(fs)
	}

	r.stats["integrity_checked"] = 1
	return res
}

// parseScutilProxy extracts enabled system proxies from `scutil --proxy`.
func parseScutilProxy(out string) []string {
	kv := map[string]string{}
	for _, line := range strings.Split(out, "\n") {
		idx := strings.Index(line, ":")
		if idx < 0 {
			continue
		}
		k := strings.TrimSpace(line[:idx])
		v := strings.TrimSpace(line[idx+1:])
		if k != "" && v != "" && !strings.HasPrefix(v, "<") {
			kv[k] = v
		}
	}
	var proxies []string
	if kv["HTTPEnable"] == "1" && kv["HTTPProxy"] != "" {
		addr := kv["HTTPProxy"]
		if kv["HTTPPort"] != "" {
			addr += ":" + kv["HTTPPort"]
		}
		proxies = append(proxies, "http://"+addr)
	}
	if kv["HTTPSEnable"] == "1" && kv["HTTPSProxy"] != "" {
		addr := kv["HTTPSProxy"]
		if kv["HTTPSPort"] != "" {
			addr += ":" + kv["HTTPSPort"]
		}
		proxies = append(proxies, "https://"+addr)
	}
	if kv["SOCKSEnable"] == "1" && kv["SOCKSProxy"] != "" {
		addr := kv["SOCKSProxy"]
		if kv["SOCKSPort"] != "" {
			addr += ":" + kv["SOCKSPort"]
		}
		proxies = append(proxies, "socks://"+addr)
	}
	if kv["ProxyAutoConfigEnable"] == "1" && kv["ProxyAutoConfigURLString"] != "" {
		proxies = append(proxies, "pac: "+kv["ProxyAutoConfigURLString"])
	}
	if kv["ProxyAutoDiscoveryEnable"] == "1" {
		proxies = append(proxies, "wpad: auto-discovery enabled")
	}
	return proxies
}

// parseTrustSettings extracts certificate names from `security dump-trust-settings`.
func parseTrustSettings(out, domain string) []string {
	var certs []string
	for _, line := range strings.Split(out, "\n") {
		trimmed := strings.TrimSpace(line)
		if !strings.HasPrefix(trimmed, "Cert ") {
			continue
		}
		idx := strings.Index(trimmed, ":")
		if idx < 0 {
			continue
		}
		name := strings.TrimSpace(trimmed[idx+1:])
		if name != "" {
			certs = append(certs, domain+": "+name)
		}
	}
	return certs
}

func emitProxyAndCAFindings(r *runner, proxies, cas []string) []model.Finding {
	var out []model.Finding
	if len(proxies) > 0 {
		r.core.Integrity.Proxies = append([]string(nil), proxies...)
		out = append(out, finding(
			"system_integrity", "system_integrity.proxy_configured", model.SeverityReview,
			fmt.Sprintf("系统已配置网络代理（%d 项）", len(proxies)),
			"当前系统存在启用的网络代理设置，所有或部分流量会经过代理服务器。确认这是你预期的代理工具或公司配置。",
			map[string]any{"proxies": proxies},
		))
	}
	if len(cas) > 0 {
		r.core.Integrity.CustomRootCAs = append([]string(nil), cas...)
		out = append(out, finding(
			"system_integrity", "system_integrity.custom_root_ca", model.SeverityReview,
			fmt.Sprintf("存在自定义受信任根证书（%d 个）", len(cas)),
			"自定义受信任根证书可签发任意域名证书，常用于抓包调试工具或企业网关，也可能被用于 HTTPS 中间人劫持；请确认全部来源可信。",
			map[string]any{"certs": cas},
		))
	}
	return out
}

// parseSystemExtensions parses `systemextensionsctl list` output into items.
func parseSystemExtensions(out string) []model.SystemExtensionItem {
	var items []model.SystemExtensionItem
	category := ""
	for _, line := range strings.Split(out, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "enabled\t") || strings.HasSuffix(trimmed, "extension(s)") {
			continue
		}
		if strings.HasPrefix(trimmed, "--- ") {
			rest := strings.TrimPrefix(trimmed, "--- ")
			if i := strings.Index(rest, " ("); i >= 0 {
				rest = rest[:i]
			}
			category = strings.TrimSpace(rest)
			continue
		}
		cols := strings.Split(line, "\t")
		if len(cols) < 4 {
			continue
		}
		enabled := strings.Contains(cols[0], "*")
		teamID := strings.TrimSpace(cols[2])
		bundleID := strings.TrimSpace(cols[3])
		if i := strings.Index(bundleID, " ("); i >= 0 {
			bundleID = strings.TrimSpace(bundleID[:i])
		}
		name := ""
		if len(cols) >= 5 {
			name = strings.TrimSpace(cols[4])
		}
		state := ""
		if len(cols) >= 6 {
			state = strings.Trim(strings.TrimSpace(cols[5]), "[]")
		}
		if bundleID == "" {
			continue
		}
		items = append(items, model.SystemExtensionItem{
			Category: category,
			BundleID: bundleID,
			Name:     name,
			TeamID:   teamID,
			State:    state,
			Enabled:  enabled,
		})
	}
	return items
}

// parseProfilesList extracts installed configuration profile summaries from
// `profiles list`.
func parseProfilesList(out string) []string {
	if strings.Contains(out, "There are no configuration profiles") {
		return nil
	}
	var profiles []string
	var curName, curID string
	flush := func() {
		if curName == "" && curID == "" {
			return
		}
		switch {
		case curName != "" && curID != "":
			profiles = append(profiles, curName+" ("+curID+")")
		case curName != "":
			profiles = append(profiles, curName)
		default:
			profiles = append(profiles, curID)
		}
		curName, curID = "", ""
	}
	for _, line := range strings.Split(out, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}
		if strings.Contains(trimmed, "attribute: name:") {
			flush()
			if i := strings.Index(trimmed, "attribute: name:"); i >= 0 {
				curName = strings.TrimSpace(trimmed[i+len("attribute: name:"):])
			}
			continue
		}
		if strings.Contains(trimmed, "profileIdentifier:") {
			if i := strings.Index(trimmed, "profileIdentifier:"); i >= 0 {
				curID = strings.TrimSpace(trimmed[i+len("profileIdentifier:"):])
			}
		}
	}
	flush()
	if len(profiles) > 40 {
		profiles = append(profiles[:40], "…")
	}
	return profiles
}
