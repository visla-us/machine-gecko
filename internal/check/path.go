package check

import (
	"path/filepath"
	"strings"
)

// allowedHidden are hidden directories under $HOME where developer tooling
// legitimately installs binaries. Everything else hidden is suspicious.
var allowedHidden = map[string]bool{
	".local":  true,
	".nvm":    true,
	".volta":  true,
	".cargo":  true,
	".bun":    true,
	".pyenv":  true,
	".asdf":   true,
	".rvm":    true,
	".rustup": true,
	".deno":   true,
	".kabi":   true,
	".venv":   true,
}

// suspiciousPath reports whether p is an unlikely place for a legitimate
// executable: temp/download/cache dirs, hidden directories (outside a small
// developer-tool allowlist), or relative paths.
func suspiciousPath(p, home string) (bool, string) {
	if p == "" {
		return false, ""
	}
	if strings.HasSuffix(p, " (deleted)") {
		return true, "可执行文件已被删除但仍在运行"
	}
	clean := filepath.Clean(p)
	if !filepath.IsAbs(clean) {
		return true, "相对路径"
	}

	// Go toolchains build binaries inside the build cache and in TMPDIR under
	// a go-build* directory. Common on dev machines (go run, MCP servers).
	for _, seg := range strings.Split(clean, string(filepath.Separator)) {
		if strings.HasPrefix(seg, "go-build") {
			return true, "Go 构建产物"
		}
	}

	for _, prefix := range []string{
		"/tmp", "/private/tmp",
		"/var/tmp", "/private/var/tmp",
		"/var/folders", "/private/var/folders",
		"/dev/shm",
		"/Users/Shared",
	} {
		if clean == prefix || strings.HasPrefix(clean, prefix+"/") {
			return true, "临时或共享目录"
		}
	}

	if home != "" {
		home = filepath.Clean(home)
		for _, d := range []struct{ rel, reason string }{
			{"Downloads", "下载目录"},
			{"Library/Caches", "缓存目录"},
		} {
			prefix := filepath.Join(home, d.rel)
			if clean == prefix || strings.HasPrefix(clean, prefix+"/") {
				return true, d.reason
			}
		}
		if rel, err := filepath.Rel(home, clean); err == nil && !strings.HasPrefix(rel, "..") && rel != "." {
			segs := strings.Split(rel, string(filepath.Separator))
			for i, seg := range segs {
				if seg == "" || seg == "." || seg == ".." {
					continue
				}
				if strings.HasPrefix(seg, ".") {
					if allowedHidden[seg] {
						continue
					}
					// node_modules/.bin holds standard npm/yarn/pnpm shims.
					if seg == ".bin" && i > 0 && segs[i-1] == "node_modules" {
						continue
					}
					return true, "隐藏目录"
				}
			}
		}
	}
	return false, ""
}
