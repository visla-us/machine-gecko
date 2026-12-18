//go:build darwin

package check

import (
	"strings"
	"time"

	"gecko/internal/execx"
)

type signInfo struct {
	Status    string
	Authority string
	TeamID    string
}

// signerOf inspects a Mach-O binary's code signature. Only results for
// already-suspicious paths are requested, so the codesign cost stays bounded.
func signerOf(path string) signInfo {
	out, errOut, err := execx.Run(3*time.Second, "codesign", "-dv", "--verbose=2", path)
	text := out + "\n" + errOut
	info := signInfo{Status: "unknown"}
	switch {
	case strings.Contains(text, "not signed at all"):
		info.Status = "unsigned"
	case strings.Contains(text, "Signature=adhoc"):
		info.Status = "adhoc"
	default:
		for _, line := range strings.Split(text, "\n") {
			line = strings.TrimSpace(line)
			if strings.HasPrefix(line, "Authority=") && info.Authority == "" {
				info.Authority = strings.TrimPrefix(line, "Authority=")
				info.Status = "signed"
			}
			if strings.HasPrefix(line, "TeamIdentifier=") {
				team := strings.TrimPrefix(line, "TeamIdentifier=")
				if team != "not set" {
					info.TeamID = team
				}
			}
		}
		if info.Status == "unknown" && err == nil && strings.Contains(text, "Signature size=") {
			info.Status = "signed"
		}
	}
	if info.Status == "signed" || info.Status == "adhoc" {
		// -dv displays metadata but does not establish integrity. Only downgrade
		// cached tooling after codesign has successfully verified the signature.
		_, _, verifyErr := execx.Run(3*time.Second, "codesign", "--verify", "--strict", "--verbose=2", path)
		if verifyErr != nil {
			info.Status = "invalid"
		}
	}
	return info
}

// applySignature adds signature fields to evidence on macOS.
func applySignature(ev map[string]any, path string) {
	sig := signerOf(path)
	ev["signature"] = sig.Status
	if sig.Authority != "" {
		ev["signer"] = sig.Authority
	}
	if sig.TeamID != "" {
		ev["team_id"] = sig.TeamID
	}
}
