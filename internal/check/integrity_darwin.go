//go:build darwin

package check

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"gecko/internal/execx"
	"gecko/internal/model"
)

// integrityPlatformFindings collects macOS system proxy configuration, custom
// trusted root certificates, system extensions, configuration profiles and
// verified signature status for installed application bundles.
func integrityPlatformFindings(r *runner, res *checkRun) []model.Finding {
	var proxies []string
	if execx.Available("scutil") {
		if out, _, err := runCmd("scutil", "--proxy"); err == nil {
			proxies = parseScutilProxy(out)
		}
	}

	var cas []string
	if execx.Available("security") {
		for _, q := range []struct {
			domain string
			args   []string
		}{
			{"user", []string{"dump-trust-settings"}},
			{"admin", []string{"dump-trust-settings", "-d"}},
		} {
			out, errOut, err := runCmd("security", q.args...)
			if err != nil {
				combined := out + "\n" + errOut
				if strings.Contains(combined, "No Trust Settings were found") {
					continue
				}
				continue
			}
			cas = append(cas, parseTrustSettings(out, q.domain)...)
		}
	}

	out := emitProxyAndCAFindings(r, proxies, cas)

	if execx.Available("systemextensionsctl") {
		if raw, _, err := runCmd("systemextensionsctl", "list"); err == nil {
			exts := parseSystemExtensions(raw)
			if len(exts) > 0 {
				r.core.Integrity.SystemExtensions = exts
				r.stats["system_extensions"] = len(exts)
			}
		}
	}

	if execx.Available("profiles") {
		if raw, _, err := runCmd("profiles", "list"); err == nil {
			profs := parseProfilesList(raw)
			if len(profs) > 0 {
				r.core.Integrity.Profiles = profs
				r.stats["profiles"] = len(profs)
				out = append(out, finding(
					"system_integrity", "system_integrity.profiles_installed", model.SeverityReview,
					fmt.Sprintf("已安装配置描述文件（%d 个）", len(profs)),
					"配置描述文件可配置 VPN、代理、根证书或设备管理策略；请确认这些描述文件均来自你或所属组织。",
					map[string]any{"profiles": profs},
				))
			}
		}
	}

	out = append(out, collectInstalledApps(r)...)
	return out
}

const maxInstalledApps = 200

func appSignatureRank(sig string) int {
	switch sig {
	case "invalid":
		return 0
	case "unsigned":
		return 1
	case "adhoc":
		return 2
	case "unknown":
		return 3
	default:
		return 4
	}
}

// collectInstalledApps enumerates .app bundles in /Applications and
// ~/Applications and verifies their code signatures concurrently.
func collectInstalledApps(r *runner) []model.Finding {
	dirs := []string{"/Applications"}
	if r.home != "" {
		dirs = append(dirs, filepath.Join(r.home, "Applications"))
	}
	var paths []string
	truncated := false
	for _, dir := range dirs {
		entries, err := os.ReadDir(dir)
		if err != nil {
			continue
		}
		for _, e := range entries {
			if !strings.HasSuffix(strings.ToLower(e.Name()), ".app") {
				continue
			}
			if len(paths) >= maxInstalledApps {
				truncated = true
				break
			}
			paths = append(paths, filepath.Join(dir, e.Name()))
		}
	}
	if len(paths) == 0 {
		return nil
	}

	sigs := verifyPaths(paths)
	items := make([]model.InstalledApp, 0, len(paths))
	var findings []model.Finding
	unsignedOrInvalid := 0
	for _, p := range paths {
		sig := sigs[p]
		name := strings.TrimSuffix(filepath.Base(p), ".app")
		items = append(items, model.InstalledApp{
			Name:        name,
			Path:        p,
			Signature:   sig.Status,
			Signer:      sig.Authority,
			TeamID:      sig.TeamID,
			VerifyError: sig.VerifyError,
		})
		switch sig.Status {
		case "invalid":
			unsignedOrInvalid++
			ev := map[string]any{"app": name, "path": p, "signature": sig.Status, "signer": sig.Authority, "team_id": sig.TeamID}
			if sig.VerifyError != "" {
				ev["verify_error"] = sig.VerifyError
			}
			findings = append(findings, finding(
				"system_integrity", "system_integrity.app_invalid_signature", model.SeverityHigh,
				"已安装应用代码签名无效："+name,
				"应用 "+p+" 的代码签名校验失败（invalid），可能被篡改、资源变更或打包损坏；请结合 verify_error 核实来源。",
				ev,
			))
		case "unsigned":
			unsignedOrInvalid++
			findings = append(findings, finding(
				"system_integrity", "system_integrity.app_unsigned", model.SeverityReview,
				"已安装应用无代码签名："+name,
				"应用 "+p+" 没有任何代码签名（unsigned）；请确认它是你可信的开源或自建软件。",
				map[string]any{"app": name, "path": p, "signature": sig.Status},
			))
		}
	}

	sort.Slice(items, func(i, j int) bool {
		ri, rj := appSignatureRank(items[i].Signature), appSignatureRank(items[j].Signature)
		if ri != rj {
			return ri < rj
		}
		return strings.ToLower(items[i].Name) < strings.ToLower(items[j].Name)
	})

	r.core.Apps = model.CoreApps{
		Total:             len(items),
		UnsignedOrInvalid: unsignedOrInvalid,
		Items:             items,
		Truncated:         truncated,
	}
	r.stats["apps_scanned"] = len(items)
	r.stats["apps_unsigned_or_invalid"] = unsignedOrInvalid
	return findings
}
