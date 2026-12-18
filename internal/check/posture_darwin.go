//go:build darwin

package check

import (
	"regexp"
	"strings"
	"time"

	"gecko/internal/model"
)

var firewallState = regexp.MustCompile(`State = (\d+)`)

func runPosture(r *runner) checkRun {
	res := checkRun{findings: []model.Finding{}}

	// SIP
	if out, ok := cmdText(3*time.Second, "csrutil", "status"); !ok {
		res.addPosture("sip", "unknown", firstNonEmpty(out, "csrutil 不可用"))
	} else if strings.Contains(out, "status: enabled") {
		res.addPosture("sip", "ok", "enabled")
	} else if strings.Contains(out, "status: disabled") {
		res.addPosture("sip", "disabled", "disabled")
	} else {
		res.addPosture("sip", "unknown", firstLine(out))
	}

	// FileVault
	if out, ok := cmdText(3*time.Second, "fdesetup", "status"); !ok {
		res.addPosture("filevault", "unknown", firstNonEmpty(out, "fdesetup 不可用"))
	} else if strings.Contains(out, "FileVault is On") {
		res.addPosture("filevault", "ok", "on")
	} else if strings.Contains(out, "FileVault is Off") {
		res.addPosture("filevault", "disabled", "off")
	} else {
		res.addPosture("filevault", "unknown", firstLine(out))
	}

	// Gatekeeper
	if out, ok := cmdText(3*time.Second, "spctl", "--status"); !ok {
		res.addPosture("gatekeeper", "unknown", firstNonEmpty(out, "spctl 不可用"))
	} else if strings.Contains(out, "enabled") {
		res.addPosture("gatekeeper", "ok", "enabled")
	} else if strings.Contains(out, "disabled") {
		res.addPosture("gatekeeper", "disabled", "disabled")
	} else {
		res.addPosture("gatekeeper", "unknown", firstLine(out))
	}

	// Application firewall
	const fwBin = "/usr/libexec/ApplicationFirewall/socketfilterfw"
	if out, ok := cmdText(3*time.Second, fwBin, "--getglobalstate"); !ok {
		res.addPosture("firewall", "unknown", firstNonEmpty(out, "socketfilterfw 不可用"))
	} else if m := firewallState.FindStringSubmatch(out); len(m) == 2 {
		if m[1] == "0" {
			res.addPosture("firewall", "disabled", "off")
		} else {
			res.addPosture("firewall", "ok", "enabled")
		}
	} else {
		res.addPosture("firewall", "unknown", firstLine(out))
	}

	// XProtect version (informational).
	const xprotectPlist = "/Library/Apple/System/Library/CoreServices/XProtect.bundle/Contents/Info.plist"
	if out, ok := cmdText(3*time.Second, "defaults", "read", xprotectPlist, "CFBundleShortVersionString"); ok && out != "" {
		res.posture = append(res.posture, model.PostureItem{Name: "xprotect", Status: "ok", Detail: firstLine(out)})
	} else {
		res.posture = append(res.posture, model.PostureItem{Name: "xprotect", Status: "unknown", Detail: "无法读取 XProtect 版本"})
	}

	r.stats["posture_items"] = len(res.posture)
	return res
}
