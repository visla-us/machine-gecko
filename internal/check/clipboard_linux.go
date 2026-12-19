//go:build linux

package check

import "path/filepath"

// installedClipboardApps is macOS-only; Linux clipboard managers are detected
// through running processes and local history storage files.
func installedClipboardApps(home string) []string { return nil }

// clipboardHistorySpecs returns known Linux clipboard history storage file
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
		{Tool: "CopyQ", Pattern: j(".config", "copyq", "copyq_tab_*.dat"), IsGlob: true},
		{Tool: "CopyQ", Pattern: j(".local", "share", "copyq", "copyq_tab_*.dat"), IsGlob: true},
		{Tool: "Klipper", Pattern: j(".local", "share", "klipper", "history2.lst")},
		{Tool: "Clipit", Pattern: j(".local", "share", "clipit", "history")},
		{Tool: "Parcellite", Pattern: j(".local", "share", "parcellite", "history")},
		{Tool: "GPaste", Pattern: j(".local", "share", "gpaste", "history.xml")},
		{Tool: "Clipman", Pattern: j(".local", "share", "clipman.json")},
		{Tool: "Clipman", Pattern: j(".cache", "clipman.json")},
		{Tool: "Greenclip", Pattern: j(".cache", "greenclip.history")},
	}
}
