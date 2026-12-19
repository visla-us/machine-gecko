//go:build darwin

package check

import (
	"os"
	"path/filepath"
	"strings"
)

// installedClipboardApps lists .app bundles in /Applications and
// ~/Applications whose names match known clipboard managers or launchers with
// clipboard history.
func installedClipboardApps(home string) []string {
	var out []string
	seen := map[string]bool{}
	dirs := []string{"/Applications"}
	if home != "" {
		dirs = append(dirs, filepath.Join(home, "Applications"))
	}
	for _, dir := range dirs {
		entries, err := os.ReadDir(dir)
		if err != nil {
			continue
		}
		for _, e := range entries {
			if !strings.HasSuffix(strings.ToLower(e.Name()), ".app") {
				continue
			}
			if label, _ := classifyClipboardTool(e.Name()); label != "" {
				full := filepath.Join(dir, e.Name())
				if !seen[full] {
					seen[full] = true
					out = append(out, full)
				}
			}
		}
	}
	return out
}

// clipboardHistorySpecs returns known macOS clipboard history storage file
// paths under home. gecko only calls os.Stat on these paths and never reads
// their contents.
func clipboardHistorySpecs(home string) []clipboardHistorySpec {
	if home == "" {
		return nil
	}
	j := func(elem ...string) string {
		parts := append([]string{home}, elem...)
		return filepath.Join(parts...)
	}
	return []clipboardHistorySpec{
		// Maccy (sandboxed & non-sandboxed)
		{Tool: "Maccy", Pattern: j("Library", "Containers", "org.p0deje.Maccy", "Data", "Library", "Application Support", "Maccy", "Storage.sqlite")},
		{Tool: "Maccy", Pattern: j("Library", "Application Support", "Maccy", "Storage.sqlite")},
		// Alfred
		{Tool: "Alfred", Pattern: j("Library", "Application Support", "Alfred", "Databases", "clipboard.alfdb")},
		{Tool: "Alfred", Pattern: j("Library", "Application Support", "Alfred 3", "Databases", "clipboard.alfdb")},
		// Raycast (encrypted local DB)
		{Tool: "Raycast", Pattern: j("Library", "Application Support", "com.raycast.macos", "raycast-enc.sqlite")},
		// Paste (App Store / Setapp / direct / Group Container)
		{Tool: "Paste", Pattern: j("Library", "Containers", "com.wiheads.paste", "Data", "Library", "Application Support", "com.wiheads.paste", "db.sqlite")},
		{Tool: "Paste", Pattern: j("Library", "Containers", "com.wiheads.paste-setapp", "Data", "Library", "Application Support", "com.wiheads.paste-setapp", "db.sqlite")},
		{Tool: "Paste", Pattern: j("Library", "Application Support", "com.wiheads.paste", "db.sqlite")},
		{Tool: "Paste", Pattern: j("Library", "Group Containers", "*com.wiheads.paste*", "db.sqlite"), IsGlob: true},
		// PastePal
		{Tool: "PastePal", Pattern: j("Library", "Containers", "com.onmyway133.PastePal", "Data", "Library", "Application Support", "PastePal", "PastePal.sqlite")},
		{Tool: "PastePal", Pattern: j("Library", "Group Containers", "*PastePal*", "PastePal.sqlite"), IsGlob: true},
		// CopyClip
		{Tool: "CopyClip", Pattern: j("Library", "Containers", "com.fiplab.clipboard", "Data", "Library", "Application Support", "CopyClip", "CopyClip.sqlite")},
		{Tool: "CopyClip", Pattern: j("Library", "Containers", "com.fiplab.copyclip2", "Data", "Library", "Application Support", "CopyClip 2", "CopyClip.sqlite")},
		// Clipy
		{Tool: "Clipy", Pattern: j("Library", "Application Support", "com.clipy-app.Clipy", "default.realm")},
		// CleanClip
		{Tool: "CleanClip", Pattern: j("Library", "Containers", "com.macaify.CleanClip", "Data", "Library", "Application Support", "CleanClip", "CleanClip.sqlite")},
		{Tool: "CleanClip", Pattern: j("Library", "Application Support", "CleanClip", "CleanClip.sqlite")},
		// Pastebot
		{Tool: "Pastebot", Pattern: j("Library", "Containers", "com.tapbots.Pastebot2Mac", "Data", "Library", "Application Support", "Pastebot", "Pastebot.sqlite")},
		// CopyQ
		{Tool: "CopyQ", Pattern: j("Library", "Application Support", "copyq", "copyq_tab_*.dat"), IsGlob: true},
		{Tool: "CopyQ", Pattern: j(".config", "copyq", "copyq_tab_*.dat"), IsGlob: true},
		// EcoPaste
		{Tool: "EcoPaste", Pattern: j("Library", "Application Support", "com.ayangweb.EcoPaste", "EcoPaste.db")},
		// Flycut
		{Tool: "Flycut", Pattern: j("Library", "Preferences", "com.generalarcade.flycut.plist")},
	}
}
