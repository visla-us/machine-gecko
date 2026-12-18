//go:build linux

package check

import (
	"os"
	"path/filepath"
	"sort"
	"strings"

	"gecko/internal/execx"
	"gecko/internal/model"
)

func integrityPlatformFindings(r *runner, res *checkRun) []model.Finding {
	var out []model.Finding

	if data, err := os.ReadFile("/etc/ld.so.preload"); err == nil {
		var entries []string
		for _, line := range strings.Split(string(data), "\n") {
			s := strings.TrimSpace(line)
			if s == "" || strings.HasPrefix(s, "#") {
				continue
			}
			entries = append(entries, s)
		}
		if len(entries) > 0 {
			out = append(out, finding(
				"system_integrity", "system_integrity.ld_preload", model.SeverityHigh,
				"/etc/ld.so.preload 非空",
				"该文件会让所有动态链接程序预加载指定库，常被 rootkit 用于劫持系统调用；确认这些库都是你安装的。",
				map[string]any{"entries": entries},
			))
		}
	}

	out = append(out, emitProxyAndCAFindings(r, linuxProxies(), linuxCustomCAs())...)
	out = append(out, packageVerifyFindings(r, res)...)
	return out
}

func linuxProxies() []string {
	seen := map[string]bool{}
	var out []string
	add := func(k, v string) {
		v = strings.TrimSpace(strings.Trim(v, `"'`))
		if v == "" {
			return
		}
		entry := strings.ToLower(k) + "=" + v
		if !seen[entry] {
			seen[entry] = true
			out = append(out, entry)
		}
	}
	for _, k := range []string{"http_proxy", "https_proxy", "all_proxy", "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY"} {
		if v := os.Getenv(k); v != "" {
			add(k, v)
		}
	}
	if data, err := os.ReadFile("/etc/environment"); err == nil {
		for _, line := range strings.Split(string(data), "\n") {
			s := strings.TrimSpace(line)
			if s == "" || strings.HasPrefix(s, "#") {
				continue
			}
			idx := strings.Index(s, "=")
			if idx <= 0 {
				continue
			}
			k := strings.TrimSpace(strings.TrimPrefix(s[:idx], "export "))
			switch strings.ToLower(k) {
			case "http_proxy", "https_proxy", "all_proxy":
				add(k, s[idx+1:])
			}
		}
	}
	sort.Strings(out)
	return out
}

func linuxCustomCAs() []string {
	var cas []string
	for _, dir := range []string{"/usr/local/share/ca-certificates", "/etc/pki/ca-trust/source/anchors"} {
		entries, err := os.ReadDir(dir)
		if err != nil {
			continue
		}
		for _, e := range entries {
			if e.IsDir() {
				continue
			}
			name := e.Name()
			lower := strings.ToLower(name)
			if strings.HasSuffix(lower, ".crt") || strings.HasSuffix(lower, ".pem") {
				cas = append(cas, filepath.Join(dir, name))
			}
		}
	}
	sort.Strings(cas)
	return cas
}

// packageVerifyFindings verifies installed package files against the package
// manager's records (dpkg -V or rpm -Va). Modified conffiles are expected and
// only counted; modified non-conffile files are reported.
func packageVerifyFindings(r *runner, res *checkRun) []model.Finding {
	if execx.Available("dpkg") {
		if _, err := os.Stat("/var/lib/dpkg/status"); err == nil {
			stdout, stderr, err := runCmd("dpkg", "-V")
			if err != nil && strings.TrimSpace(stdout) == "" {
				appendNote(&res.note, "dpkg -V 未完成: "+cmdFailure(err, stderr))
				return nil
			}
			if err != nil {
				appendNote(&res.note, "dpkg -V 结果可能不完整: "+cmdFailure(err, stderr))
			}
			return parseDpkgVerify(stdout, r.stats)
		}
	}
	if execx.Available("rpm") {
		hasDB := false
		for _, dir := range []string{"/var/lib/rpm", "/usr/lib/sysimage/rpm"} {
			if _, err := os.Stat(dir); err == nil {
				hasDB = true
				break
			}
		}
		if hasDB {
			// --nofiles would disable verification of every package-file
			// attribute. --noscripts avoids running package verify scripts.
			stdout, stderr, err := runCmd("rpm", "-Va", "--nodigest", "--noscripts")
			if err != nil && strings.TrimSpace(stdout) == "" {
				appendNote(&res.note, "rpm -Va 未完成: "+cmdFailure(err, stderr))
				return nil
			}
			if err != nil {
				appendNote(&res.note, "rpm -Va 结果可能不完整: "+cmdFailure(err, stderr))
			}
			return parseRpmVerify(stdout, r.stats)
		}
	}
	return nil
}
