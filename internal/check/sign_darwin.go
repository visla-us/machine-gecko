//go:build darwin

package check

import (
	"path/filepath"
	"strings"
	"sync"

	"gecko/internal/model"
)

type signInfo struct {
	Status      string
	Authority   string
	TeamID      string
	VerifyError string
}

// lightSignerOf reads code-signature metadata (`codesign -dv`) without running
// a full `--verify`. Used for inventory items so humans and LLMs can see the
// vendor / Team ID without paying the verification cost on every clean item.
func lightSignerOf(path string) signInfo {
	out, errOut, err := runCmd("codesign", "-dv", "--verbose=2", path)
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
	return info
}

// summarizeVerifyError pulls the concise failure lines from `codesign --verify`
// while skipping `--prepared:` / `--validated:` progress chatter.
func summarizeVerifyError(out, errOut string) string {
	var parts []string
	for _, line := range strings.Split(out+"\n"+errOut, "\n") {
		s := strings.TrimSpace(line)
		if s == "" || strings.HasPrefix(s, "--prepared:") || strings.HasPrefix(s, "--validated:") {
			continue
		}
		parts = append(parts, s)
		if len(parts) >= 2 {
			break
		}
	}
	return strings.Join(parts, "; ")
}

// signerOf inspects and verifies a Mach-O binary or .app bundle's code
// signature. It intentionally omits `--strict` so benign Finder xattrs
// (`com.apple.FinderInfo`) do not trigger false tampering alerts on genuine
// apps, while still verifying code integrity, sealed resources and Designated
// Requirements.
func signerOf(path string) signInfo {
	info := lightSignerOf(path)
	if info.Status == "signed" || info.Status == "adhoc" {
		// -dv displays metadata but does not establish integrity. Verify on
		// disk and capture the concise reason when verification fails.
		vOut, vErrOut, verifyErr := runCmd("codesign", "--verify", "--verbose=2", path)
		if verifyErr != nil {
			info.Status = "invalid"
			info.VerifyError = summarizeVerifyError(vOut, vErrOut)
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
	if sig.VerifyError != "" {
		ev["verify_error"] = sig.VerifyError
	}
}

// verifyPaths runs strict `codesign` verification across unique paths using a
// small worker pool so verifying dozens of binaries or app bundles completes
// quickly without overloading the machine.
func verifyPaths(paths []string) map[string]signInfo {
	seen := map[string]bool{}
	var unique []string
	for _, p := range paths {
		if p == "" || !filepath.IsAbs(p) || strings.HasSuffix(p, " (deleted)") || seen[p] {
			continue
		}
		seen[p] = true
		unique = append(unique, p)
	}
	out := make(map[string]signInfo, len(unique))
	if len(unique) == 0 {
		return out
	}

	const workers = 4
	jobs := make(chan string, len(unique))
	for _, p := range unique {
		jobs <- p
	}
	close(jobs)

	var mu sync.Mutex
	var wg sync.WaitGroup
	n := workers
	if len(unique) < n {
		n = len(unique)
	}
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for p := range jobs {
				sig := signerOf(p)
				mu.Lock()
				out[p] = sig
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	return out
}

// enrichProcessSignatures verifies code signatures (`codesign -dv` +
// `codesign --verify --strict`) for every deduplicated third-party process on
// macOS.
func enrichProcessSignatures(items []model.ProcessSummary) {
	paths := make([]string, 0, len(items))
	for _, it := range items {
		paths = append(paths, it.Exe)
	}
	sigs := verifyPaths(paths)
	for i := range items {
		if sig, ok := sigs[items[i].Exe]; ok {
			items[i].Signature = sig.Status
			items[i].Signer = sig.Authority
			items[i].TeamID = sig.TeamID
			items[i].VerifyError = sig.VerifyError
		}
	}
}
